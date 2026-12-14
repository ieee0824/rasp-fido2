//! V3 uses a provisioned 256-bit customer OTP secret. Nothing here can
//! program fuses. Only the dedicated migration path can accept a V2 file.
use super::*;
const FORMAT: &[u8; 8] = b"ZWKOTP03";
const CONSENT: &[u8; 8] = b"ZWKARM03";
const OFFSET: u32 = 4; // commit marker pairs 5/6 and 37/38
const JOURNAL: u32 = 31;
const FAULT: &str = "OTP vault fault\n";
const BAD_KEY: &str = "OTP secret fault\n";

/// Read twice before use. The sanity checks catch erased and some obviously
/// partial values; provisioning quality cannot be proven from readback.
pub struct OtpSecret(Key);
impl OtpSecret {
    pub fn from_readings(first: Zeroizing<[u8; 32]>, second: Zeroizing<[u8; 32]>) -> Result<Self> {
        if first != second
            || first[..16] == first[16..]
            || first
                .as_chunks::<4>()
                .0
                .iter()
                .any(|w| *w == [0; 4] || *w == [255; 4])
        {
            return Err(BAD_KEY);
        }
        Ok(Self(first))
    }
    fn derive(&self, serial: u64, h: &Sector) -> Key {
        let mut k = mac(&self.0, b"ZeroW FIDO2 OTP root v3\0");
        k.update(&serial.to_le_bytes());
        k.update(&h[..40]); // format and 32 fresh bytes of salt
        Zeroizing::new(k.finalize().into_bytes().into())
    }
}

fn read(d: &mut impl Disk, n: u32) -> Result<Sector> {
    let mut s = [0; 512];
    d.read(n, &mut s).map_err(|_| IO)?;
    Ok(s)
}

fn complete(h: &Sector) -> bool {
    &h[..8] == FORMAT && Sha256::digest(&h[..480])[..] == h[480..]
}

fn verify(secret: &OtpSecret, serial: u64, h: &Sector) -> Result<Key> {
    if !complete(h) || h[8..40].iter().all(|x| *x == 0) {
        return Err(FAULT);
    }
    let key = secret.derive(serial, h);
    mac(&key, &h[..448])
        .verify_slice(&h[448..480])
        .map_err(|_| FAULT)?;
    Ok(key)
}

fn check_inputs(d: &impl Disk, serial: u64) -> Result<()> {
    if d.sectors() != 64 || matches!(serial, 0 | 0xffff_ffff | u64::MAX) {
        return Err(FAULT);
    }
    Ok(())
}

// Refuse implicit V2 enrollment. A digest binds the opt-in to the exact V2
// headers and marker pairs. It is an accident guard, not authentication.
fn check_consent(file: &mut impl Disk, header: &Sector) -> Result<()> {
    let consent = read(file, 7)?;
    if &consent[..8] != CONSENT || consent[40..].iter().any(|&n| n != 0) {
        return Err(FAULT);
    }
    let mut hash = Sha256::new();
    for base in [0u32, 32] {
        let a = read(file, base + 3)?;
        let b = read(file, base + 4)?;
        if a != b || matches!(generation(&a), 0 | u64::MAX) {
            return Err(FAULT);
        }
        hash.update(header);
        hash.update(a);
        hash.update(b);
    }
    if hash.finalize()[..] != consent[8..40] {
        return Err(FAULT);
    }
    Ok(())
}

fn prepare(
    file: &mut impl Disk,
    header: &Sector,
    secret: &OtpSecret,
    serial: u64,
    rng: &mut impl Entropy,
    confirm: impl FnOnce() -> bool,
) -> Result<Sector> {
    if &header[..8] != BOUND {
        return Err(FAULT);
    }
    check_consent(file, header)?;
    let old = derive(serial, header);
    mac(&old, &header[..480])
        .verify_slice(&header[480..])
        .map_err(|_| FAULT)?;
    let mut sources = [Zeroizing::new([0; PLAIN]), Zeroizing::new([0; PLAIN])];
    let mut heads = [[0; 512]; 2];
    let mut h = [0; 512];
    h[..8].copy_from_slice(FORMAT);
    for (i, alg) in PROFILES.into_iter().enumerate() {
        let mut v = Vault::from_key(&mut *file, alg, old.clone(), V2_OFFSET)?;
        sources[i] = read_profile(&mut v, alg)?;
        heads[i] = v.head;
        let start = 40 + 8 * i;
        let g = generation(&v.head).checked_add(1).ok_or(FAULT)?;
        h[start..start + 8].copy_from_slice(&g.to_le_bytes());
    }
    if !confirm() {
        return Err(FAULT);
    }
    if !rng.fill(&mut h[8..40]) || h[8..40].iter().all(|&n| n == 0) {
        return Err(FAULT);
    }
    let key = secret.derive(serial, &h);
    let tag = mac(&key, &h[..448]).finalize().into_bytes();
    h[448..480].copy_from_slice(&tag);
    let sum = Sha256::digest(&h[..480]);
    h[480..].copy_from_slice(&sum);
    reseal(file, &key, &sources, &heads, OFFSET, rng)?;
    // The journal is authoritative only after both snapshots round-trip.
    // A partial journal leaves both V2 snapshots and their headers available.
    write_header(file, JOURNAL, &h)?;
    Ok(h)
}

// Resume only a committed migration. Authenticate both banks, and require
// the precise migration generations, before ever clearing a source bank.
// A newer insertion or reset makes an old journal ineligible for cleanup.
fn finish(file: &mut impl Disk, h: &Sector, key: &Key) -> Result<()> {
    let mut obsolete = [0; 2];
    for (i, alg) in PROFILES.into_iter().enumerate() {
        let mut v = Vault::from_key(&mut *file, alg, key.clone(), OFFSET)?;
        let g = generation(&v.head);
        let start = 40 + 8 * i;
        if g < 2 || g.to_le_bytes() != h[start..start + 8] {
            return Err(FAULT);
        }
        read_profile(&mut v, alg)?;
        obsolete[i] = v.base + if g & 1 == 0 { 16 } else { 8 };
    }
    write_header(file, 32, h)?;
    // Logical removal only. The SD controller may retain old flash pages.
    for n in [1, 2, 3, 4, 33, 34, 35, 36, 7] {
        write_header(file, n, &[0; 512])?;
    }
    for start in obsolete {
        for n in start..start + 7 {
            write_header(file, n, &[0; 512])?;
        }
    }
    write_header(file, 0, h)
}

impl<D: Disk> Vault<D> {
    /// Normal operation: no fallback, enrollment, cleanup, or writes on open.
    pub fn open_otp(mut file: D, alg: Algorithm, serial: u64, secret: &OtpSecret) -> Result<Self> {
        check_inputs(&file, serial)?;
        let h = read(&mut file, 0)?;
        if h != read(&mut file, 32)? || h != read(&mut file, JOURNAL)? {
            return Err(FAULT);
        }
        let key = verify(secret, serial, &h)?;
        Self::from_key(file, alg, key, OFFSET)
    }

    /// Only available to a caller explicitly choosing the migration path.
    /// An interrupted commit can finish without reusing a stale user gesture.
    pub fn migrate_to_otp(
        mut file: D,
        alg: Algorithm,
        serial: u64,
        secret: &OtpSecret,
        rng: &mut impl Entropy,
        confirm: impl FnOnce() -> bool,
    ) -> Result<Self> {
        check_inputs(&file, serial)?;
        let a = read(&mut file, 0)?;
        let b = read(&mut file, 32)?;
        let journal = read(&mut file, JOURNAL)?;
        if a == b && a == journal {
            return Self::open_otp(file, alg, serial, secret);
        }
        let next = if complete(&journal) {
            if (complete(&a) && a != journal) || (complete(&b) && b != journal) {
                return Err(FAULT);
            }
            journal
        } else {
            if a != b {
                return Err(FAULT);
            }
            prepare(&mut file, &a, secret, serial, rng, confirm)?
        };
        let key = verify(secret, serial, &next)?;
        finish(&mut file, &next, &key)?;
        Self::open_otp(file, alg, serial, secret)
    }
}
