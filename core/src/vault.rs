//! Non-discoverable credentials to be persisted as a single encrypted snapshot.
mod binding;
use crate::Entropy;
pub use binding::otp::OtpSecret;
pub const PLAIN: usize = 1 + 32 * 96;
#[allow(clippy::result_unit_err)]
pub trait Store {
    fn restore(&mut self, plain: &mut [u8; PLAIN]) -> Result<(), ()>;
    fn stage(&mut self, plain: &[u8; PLAIN], rng: &mut impl Entropy) -> Result<(), ()>;
    fn commit(&mut self) -> Result<(), ()>;
}

use crate::{volume::Disk, Algorithm};
use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type Sector = [u8; 512];
type Key = Zeroizing<[u8; 32]>;
const BODY: usize = 7 * 512;
const MAGIC: &[u8; 8] = b"ZWKMETA1";

// V1 stores the root on the card. V2 derives it from salt and a public board
// identifier. Neither version provides hardware-backed key isolation.
pub struct Vault<D> {
    file: D,
    root: Key,
    base: u32,
    markers: u32,
    head: Sector,
    staged: Option<Sector>,
    // Replace a missing/stale copy before replacing the last good one.
    first: u32,
}

fn mac(root: &Key, data: &[u8]) -> Hmac<Sha256> {
    let mut h = Hmac::<Sha256>::new_from_slice(&root[..]).expect("32-byte HMAC key");
    h.update(data);
    h
}

fn generation(header: &Sector) -> u64 {
    u64::from_le_bytes(header[12..20].try_into().unwrap())
}

fn cipher(root: &Key, header: &Sector) -> Aes256Gcm {
    // Independent key per write, including retries of a cancelled generation.
    // Separate domains from the ZWKMETA1 marker MAC. 32 random bytes in
    // header[20..52] plus a fresh 96-bit IV in header[52..64].
    let mut h = mac(root, b"ZWK-AES1");
    h.update(&header[..52]);
    let key: Key = Zeroizing::new(h.finalize().into_bytes().into());
    Aes256Gcm::new((&*key).into())
}

fn valid(root: &Key, alg: Algorithm, m: &Sector) -> bool {
    &m[..8] == MAGIC
        && m[8..12] == alg.id().to_le_bytes()
        && m[80..480].iter().all(|&n| n == 0)
        && (generation(m) != 0 || m[20..80].iter().all(|&n| n == 0))
        && mac(root, &m[..480]).verify_slice(&m[480..]).is_ok()
}

impl<D: Disk> Vault<D> {
    pub fn open(mut file: D, alg: Algorithm) -> Result<Self, &'static str> {
        if file.sectors() != 64 {
            return Err("Vault size fault\n");
        }
        let mut header = Zeroizing::new([0u8; 512]);
        file.read(0, &mut header)
            .map_err(|_| "Vault read fault\n")?;
        if &header[..8] != b"ZWKROOT1"
            || header[8..40].iter().all(|&v| v == 0)
            || Sha256::digest(&header[..40])[..] != header[40..72]
        {
            return Err("Vault root fault\n");
        }
        let root: Key = Zeroizing::new(header[8..40].try_into().unwrap());
        Self::from_key(file, alg, root, 0)
    }

    fn from_key(mut file: D, alg: Algorithm, root: Key, offset: u32) -> Result<Self, &'static str> {
        let base = if alg == Algorithm::Es256 { 0 } else { 32 };
        let markers = base + offset;
        let mut a = [0; 512];
        let mut b = [0; 512];
        file.read(markers + 1, &mut a)
            .map_err(|_| "Vault read fault\n")?;
        file.read(markers + 2, &mut b)
            .map_err(|_| "Vault read fault\n")?;
        let (head, first) = match (valid(&root, alg, &a), valid(&root, alg, &b)) {
            (true, true) if a == b => (a, 1),
            (true, true) if generation(&a).abs_diff(generation(&b)) != 1 => {
                return Err("Vault conflict\n")
            }
            (true, true) if generation(&a) > generation(&b) => (a, 2),
            (true, true) | (false, true) => (b, 1),
            (true, false) => (a, 2),
            (false, false) => return Err("Vault markers fault\n"),
        };
        Ok(Self {
            file,
            root,
            base,
            markers,
            head,
            staged: None,
            first,
        })
    }

    fn bank(&self, header: &Sector) -> u32 {
        self.base + if generation(header) & 1 == 0 { 8 } else { 16 }
    }

    fn checked_write(&mut self, sector: u32, data: &Sector) -> Result<(), ()> {
        self.file.write(sector, data)?;
        let mut check = [0; 512];
        self.file.read(sector, &mut check)?;
        (check == *data).then_some(()).ok_or(())
    }
}

impl<D: Disk> Store for Vault<D> {
    fn restore(&mut self, plain: &mut [u8; PLAIN]) -> Result<(), ()> {
        plain.fill(0);
        if generation(&self.head) == 0 {
            return Ok(());
        }
        let start = self.bank(&self.head);
        let mut body = Zeroizing::new([0u8; BODY]);
        for (i, chunk) in body.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            self.file.read(start + i as u32, chunk)?;
        }
        // Never roll back an authenticated marker to an earlier snapshot if
        // its data is unreadable. In particular don't resurrect deleted keys.
        let iv: [u8; 12] = self.head[52..64].try_into().unwrap();
        let tag: [u8; 16] = self.head[64..80].try_into().unwrap();
        cipher(&self.root, &self.head)
            .decrypt_inout_detached(
                &iv.into(),
                &self.head[..64],
                (&mut body[..]).into(),
                &tag.into(),
            )
            .map_err(|_| ())?;
        if body[PLAIN..].iter().any(|&n| n != 0) {
            return Err(());
        }
        plain.copy_from_slice(&body[..PLAIN]);
        Ok(())
    }

    fn stage(&mut self, plain: &[u8; PLAIN], rng: &mut impl Entropy) -> Result<(), ()> {
        self.staged = None;
        let mut m = [0; 512];
        m[..12].copy_from_slice(&self.head[..12]);
        let next = generation(&self.head).checked_add(1).ok_or(())?;
        m[12..20].copy_from_slice(&next.to_le_bytes());
        if !rng.fill(&mut m[20..64]) {
            return Err(());
        }
        let mut body = Zeroizing::new([0u8; BODY]);
        body[..PLAIN].copy_from_slice(plain);
        let iv: [u8; 12] = m[52..64].try_into().unwrap();
        let tag = cipher(&self.root, &m)
            .encrypt_inout_detached(&iv.into(), &m[..64], (&mut body[..]).into())
            .map_err(|_| ())?;
        m[64..80].copy_from_slice(&tag);
        let checksum = mac(&self.root, &m[..480]).finalize().into_bytes();
        m[480..].copy_from_slice(&checksum);
        let start = self.bank(&m);
        for (i, chunk) in body.as_chunks::<512>().0.iter().enumerate() {
            self.checked_write(start + i as u32, chunk)?;
        }
        self.staged = Some(m);
        Ok(())
    }

    fn commit(&mut self) -> Result<(), ()> {
        let m = self.staged.take().ok_or(())?;
        // A complete first marker is the commit point, even if power fails
        // during the mirror. A failed commit MUST latch the device offline.
        self.checked_write(self.markers + self.first, &m)?;
        self.checked_write(self.markers + 3 - self.first, &m)?;
        self.head = m;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    mod otp;
    use super::*;

    #[derive(Clone)]
    struct Memory {
        blocks: [Sector; 64],
        tear: Option<(usize, usize)>,
        writes: usize,
    }
    impl Disk for Memory {
        fn sectors(&self) -> u64 {
            64
        }
        fn read(&mut self, n: u32, out: &mut Sector) -> Result<(), ()> {
            *out = self.blocks[n as usize];
            Ok(())
        }
        fn write(&mut self, n: u32, src: &Sector) -> Result<(), ()> {
            let dst = &mut self.blocks[n as usize];
            self.writes += 1;
            if let Some((at, bytes)) = self.tear {
                if at == self.writes {
                    dst[..bytes].copy_from_slice(&src[..bytes]);
                    return Err(());
                }
            }
            *dst = *src;
            Ok(())
        }
    }
    struct Fill(u8);
    impl Entropy for Fill {
        fn fill(&mut self, bytes: &mut [u8]) -> bool {
            bytes.fill(self.0);
            self.0 += 1;
            true
        }
    }
    fn empty() -> Memory {
        let mut blocks = [[0; 512]; 64];
        let key = Zeroizing::new([71; 32]);
        blocks[0][..8].copy_from_slice(b"ZWKROOT1");
        blocks[0][8..40].copy_from_slice(&key[..]);
        let sum = Sha256::digest(&blocks[0][..40]);
        blocks[0][40..72].copy_from_slice(&sum);
        for (i, alg) in [(1, Algorithm::Es256), (33, Algorithm::MlDsa44)] {
            let mut m = [0; 512];
            m[..8].copy_from_slice(MAGIC);
            m[8..12].copy_from_slice(&alg.id().to_le_bytes());
            let check = mac(&key, &m[..480]).finalize().into_bytes();
            m[480..].copy_from_slice(&check);
            blocks[i] = m;
            blocks[i + 1] = m;
        }
        Memory {
            blocks,
            tear: None,
            writes: 0,
        }
    }
    fn boot(d: Memory) -> Vault<Memory> {
        Vault::open(d, Algorithm::Es256).unwrap()
    }
    fn load(mut v: Vault<Memory>) -> [u8; PLAIN] {
        let mut data = [0; PLAIN];
        v.restore(&mut data).unwrap();
        data
    }
    fn saved() -> Memory {
        let mut v = boot(empty());
        v.stage(&[1; PLAIN], &mut Fill(1)).unwrap();
        assert_eq!(load(boot(v.file.clone())), [0; PLAIN]);
        v.commit().unwrap();
        assert!(!v.file.blocks[16].windows(32).any(|x| x == [1; 32]));
        v.file.writes = 0;
        v.file
    }
    #[test]
    fn torn_sector_at_each_write_recovers_only_whole_generations() {
        let d = saved();
        for at in 1..=9 {
            for bytes in [0, 16, 127, 480, 511, 512] {
                let mut v = boot(d.clone());
                v.file.tear = Some((at, bytes));
                assert!(v
                    .stage(&[2; PLAIN], &mut Fill(12))
                    .and_then(|_| v.commit())
                    .is_err());
                let mut d = v.file;
                d.tear = None;
                let old_or_new = if at == 9 || (at == 8 && bytes == 512) {
                    2
                } else {
                    1
                };
                assert_eq!(load(boot(d.clone())), [old_or_new; PLAIN]);
                // A second update must retain at least one good marker.
                let mut v = boot(d);
                v.stage(&[3; PLAIN], &mut Fill(19)).unwrap();
                v.commit().unwrap();
                assert_eq!(load(boot(v.file)), [3; PLAIN]);
            }
        }
    }
    #[test]
    fn reset_and_corruption_never_restore_old_credentials() {
        let mut v = boot(saved());
        v.stage(&[0; PLAIN], &mut Fill(2)).unwrap();
        v.commit().unwrap();
        v.file.blocks[1][2] ^= 1;
        assert_eq!(load(boot(v.file.clone())), [0; PLAIN]);
        v.file.blocks[8][20] ^= 1;
        assert!(boot(v.file.clone()).restore(&mut [0; PLAIN]).is_err());
        v.file.blocks[2][2] ^= 1;
        assert!(Vault::open(v.file, Algorithm::Es256).is_err());
    }
    #[test]
    fn separate_profiles_and_reject_swapped_markers() {
        let mut d = saved();
        assert_eq!(
            load(Vault::open(d.clone(), Algorithm::MlDsa44).unwrap()),
            [0; PLAIN]
        );
        d.blocks[33] = d.blocks[1];
        d.blocks[34] = d.blocks[2];
        assert!(Vault::open(d.clone(), Algorithm::MlDsa44).is_err());
        d.blocks[0][10] ^= 1;
        assert!(Vault::open(d, Algorithm::Es256).is_err());
    }

    fn armed() -> Memory {
        let mut d = empty();
        for (i, alg) in [Algorithm::Es256, Algorithm::MlDsa44]
            .into_iter()
            .enumerate()
        {
            let mut v = Vault::open(&mut d, alg).unwrap();
            let mut data = [0; PLAIN];
            data[0] = 1;
            data[1..33].fill(9 + i as u8);
            data[33..65].fill(15);
            data[65..97].fill(7 + i as u8);
            v.stage(&data, &mut Fill(50 + i as u8)).unwrap();
            v.commit().unwrap();
        }
        d.blocks[32][..8].copy_from_slice(b"ZWKARM02");
        let check = Sha256::digest(d.blocks[0]);
        d.blocks[32][8..40].copy_from_slice(&check);
        d.writes = 0;
        d
    }

    #[test]
    fn bound_preserves_both_profiles_and_rejects_a_clone_without_writes() {
        let mut d = armed();
        let original = d.clone();
        let a = 0xcedf1234;
        let b = 0xcedf1235;
        for alg in [Algorithm::Es256, Algorithm::MlDsa44] {
            let expected = load(Vault::open(original.clone(), alg).unwrap());
            let v = Vault::open_bound(d, alg, a, &mut Fill(20)).unwrap();
            d = v.file.clone();
            assert_eq!(load(v), expected);
            assert_eq!(d.blocks[0], d.blocks[32]);
            assert_ne!(d.blocks[0][8..40], original.blocks[0][8..40]);
            let writes = d.writes;
            assert!(Vault::open_bound(&mut d, alg, b, &mut Fill(10)).is_err());
            assert!(Vault::open(&mut d, alg).is_err());
            assert_eq!(d.writes, writes);
        }
        // A subsequent insert or reset only affects its own profile.
        let mut v = Vault::open_bound(d, Algorithm::Es256, a, &mut Fill(31)).unwrap();
        v.stage(&[0; PLAIN], &mut Fill(39)).unwrap();
        v.commit().unwrap();
        let mut d = v.file;
        let mut value = [0; PLAIN];
        Vault::open_bound(&mut d, Algorithm::Es256, a, &mut Fill(38))
            .unwrap()
            .restore(&mut value)
            .unwrap();
        assert_eq!(value, [0; PLAIN]);
        assert_eq!(
            load(Vault::open_bound(d, Algorithm::MlDsa44, a, &mut Fill(10)).unwrap())[0],
            1
        );
    }

    #[test]
    fn no_implicit_binding_or_write_on_bad_source() {
        for mut d in [empty(), armed()] {
            for id in [0, 0xffff_ffff, u64::MAX] {
                assert!(Vault::open_bound(&mut d, Algorithm::Es256, id, &mut Fill(1)).is_err());
            }
            // A damaged PQ profile also blocks ES migration.
            d.blocks[48][2] ^= 1;
            assert!(Vault::open_bound(&mut d, Algorithm::Es256, 123, &mut Fill(4)).is_err());
            assert_eq!(d.writes, 0);
        }
    }

    #[test]
    fn migration_cut_retains_source_or_recovers_bound_card() {
        let original = armed();
        let expected = load(boot(original.clone()));
        for at in [1, 9, 13, 18, 19, 20] {
            let mut d = original.clone();
            d.tear = Some((at, 35));
            assert!(Vault::open_bound(&mut d, Algorithm::Es256, 123, &mut Fill(10)).is_err());
            d.tear = None;
            if at < 20 {
                assert_eq!(load(boot(d)), expected);
            } else {
                let writes = d.writes;
                assert!(Vault::open_bound(&mut d, Algorithm::Es256, 124, &mut Fill(16)).is_err());
                assert_eq!(d.writes, writes);
                let v = Vault::open_bound(d, Algorithm::Es256, 123, &mut Fill(21)).unwrap();
                assert_eq!(v.file.blocks[0], v.file.blocks[32]);
                assert_eq!(load(v), expected);
            }
        }
    }
}
