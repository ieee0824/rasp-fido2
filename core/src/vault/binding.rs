//! Board binding for accidental card swaps. The serial is a public identifier,
//! not entropy. A person who knows it can reproduce the derived storage key.
pub(super) mod otp;
use super::*;
use crate::ctap::Authenticator;

const BOUND: &[u8; 8] = b"ZWKBRD02";
const ARMED: &[u8; 8] = b"ZWKARM02";
const PROFILES: [Algorithm; 2] = [Algorithm::Es256, Algorithm::MlDsa44];
const V2_OFFSET: u32 = 2;
const IO: &str = "Binding I/O fault\n";
const INVALID: &str = "Binding verification fault\n";
const WRONG: &str = "Board binding fault\n";
type Result<T> = core::result::Result<T, &'static str>;
type Snapshot = Zeroizing<[u8; PLAIN]>;

fn derive(serial: u64, header: &Sector) -> Key {
    let mut root = Zeroizing::new([0; 32]);
    // Fixed cost to limit casual guessing on copies. Not a password or
    // protection from someone who can read or substitute the original ID.
    pbkdf2::pbkdf2_hmac::<Sha256>(&serial.to_le_bytes(), &header[..40], 16_384, &mut root[..]);
    root
}

fn is_armed(primary: &Sector, second: &Sector) -> bool {
    &primary[..8] == b"ZWKROOT1"
        && &second[..8] == ARMED
        && second[8..40] == Sha256::digest(primary)[..]
        && second[40..].iter().all(|&n| n == 0)
}

fn read_profile<D: Disk>(v: &mut Vault<D>, alg: Algorithm) -> Result<Snapshot> {
    let mut data = Zeroizing::new([0; PLAIN]);
    v.restore(&mut data).map_err(|_| INVALID)?;
    if !Authenticator::new(alg).load(&data) {
        return Err(INVALID);
    }
    Ok(data)
}

fn write_header(file: &mut impl Disk, n: u32, value: &Sector) -> Result<()> {
    file.write(n, value).map_err(|_| IO)?;
    let mut check = Zeroizing::new([0; 512]);
    file.read(n, &mut check).map_err(|_| IO)?;
    if *check != *value {
        return Err(IO);
    }
    Ok(())
}

// Each format uses different marker sectors. Preserve both current source
// bodies by advancing the existing generations, then re-open and compare.
fn reseal(
    file: &mut impl Disk,
    key: &Key,
    sources: &[Snapshot; 2],
    heads: &[Sector; 2],
    offset: u32,
    rng: &mut impl Entropy,
) -> Result<()> {
    for (i, alg) in PROFILES.into_iter().enumerate() {
        let base = 32 * i as u32;
        {
            let mut v = Vault {
                file: &mut *file,
                root: key.clone(),
                base,
                markers: base + offset,
                head: heads[i],
                first: 1,
                staged: None,
            };
            v.stage(&sources[i], rng).map_err(|_| IO)?;
            v.commit().map_err(|_| IO)?;
        }
        let mut check = Vault::from_key(&mut *file, alg, key.clone(), offset)?;
        if read_profile(&mut check, alg)? != sources[i] {
            return Err(INVALID);
        }
    }
    Ok(())
}

// Before changing either root header, authenticate BOTH source profiles.
// Stage in opposite banks + separate marker pairs (3/4 and 35/36). Generation
// zero also gets a real authenticated, encrypted empty snapshot.
fn migrate(file: &mut impl Disk, serial: u64, rng: &mut impl Entropy) -> Result<Key> {
    let mut header = [0; 512];
    header[..8].copy_from_slice(BOUND);
    if !rng.fill(&mut header[8..40]) || header[8..40].iter().all(|&v| v == 0) {
        return Err("Binding entropy fault\n");
    }
    let key = derive(serial, &header);
    let tag = mac(&key, &header[..480]).finalize().into_bytes();
    header[480..].copy_from_slice(&tag);
    let mut sources = [Zeroizing::new([0; PLAIN]), Zeroizing::new([0; PLAIN])];
    let mut heads = [[0; 512]; 2];
    for (i, alg) in PROFILES.into_iter().enumerate() {
        let mut legacy = Vault::open(&mut *file, alg)?;
        sources[i] = read_profile(&mut legacy, alg)?;
        heads[i] = legacy.head;
    }
    reseal(file, &key, &sources, &heads, V2_OFFSET, rng)?;
    // Sector 32 commits the migration and supersedes the explicit opt-in.
    // Sector 0 removes the original cleartext root from the logical file.
    write_header(file, 32, &header)?;
    write_header(file, 0, &header)?;
    Ok(key)
}

impl<D: Disk> Vault<D> {
    /// An ordinary V1 card is never implicitly claimed. Migration first
    /// requires a matching one-time opt-in prepared by the host.
    pub fn open_bound(
        mut file: D,
        alg: Algorithm,
        serial: u64,
        rng: &mut impl Entropy,
    ) -> Result<Self> {
        if file.sectors() != 64 || matches!(serial, 0 | 0xffff_ffff | u64::MAX) {
            return Err(WRONG);
        }
        let mut a = Zeroizing::new([0; 512]);
        let mut b = Zeroizing::new([0; 512]);
        file.read(0, &mut a).map_err(|_| IO)?;
        file.read(32, &mut b).map_err(|_| IO)?;
        let key = if is_armed(&a, &b) {
            migrate(&mut file, serial, rng)?
        } else {
            // Never interpret wrong-board data as unbound, including a
            // first boot interrupted while replacing the V1 root.
            let header = if &b[..8] == BOUND { &*b } else { &*a };
            if &header[..8] != BOUND {
                return Err(WRONG);
            }
            let key = derive(serial, header);
            mac(&key, &header[..480])
                .verify_slice(&header[480..])
                .map_err(|_| WRONG)?;
            if a != b {
                // Only repair a missing/torn primary after authenticating the
                // committed shadow AND both of its encrypted snapshots.
                if &b[..8] != BOUND {
                    return Err(INVALID);
                }
                for profile in PROFILES {
                    let mut v = Vault::from_key(&mut file, profile, key.clone(), V2_OFFSET)?;
                    read_profile(&mut v, profile)?;
                }
                write_header(&mut file, 0, &b)?;
            }
            key
        };
        Self::from_key(file, alg, key, V2_OFFSET)
    }
}
