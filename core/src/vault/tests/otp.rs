//! Host-only V2 -> V3 migration and interruption tests, with synthetic fuses.
use super::*;
use std::{sync::OnceLock, vec::Vec};

const SERIAL: u64 = 0x1234_abcd;
const ES: Algorithm = Algorithm::Es256;
const PQ: Algorithm = Algorithm::MlDsa44;

fn readings(first: [u8; 32], second: [u8; 32]) -> Result<OtpSecret, &'static str> {
    OtpSecret::from_readings(Zeroizing::new(first), Zeroizing::new(second))
}

fn secret(seed: u8) -> OtpSecret {
    let value = core::array::from_fn(|i| seed + i as u8);
    readings(value, value).unwrap()
}

#[test]
fn incomplete_unstable_and_repeated_otp_readings_fail() {
    let valid = core::array::from_fn(|i| 1 + i as u8);
    let mut unstable = valid;
    unstable[31] ^= 1;
    assert!(readings(valid, unstable).is_err());
    let mut repeated = valid;
    repeated.copy_within(..16, 16);
    assert!(readings(repeated, repeated).is_err());
    for i in 0..8 {
        for byte in [0, 255] {
            let mut incomplete = valid;
            incomplete[4 * i..4 * i + 4].fill(byte);
            assert!(readings(incomplete, incomplete).is_err());
        }
    }
}

// Capture the real migration once. Replaying its deterministic write prefix up
// to each fault avoids re-running the V2 PBKDF for every sector and byte cut.
struct Recorder {
    disk: Memory,
    writes: Vec<(u32, Sector)>,
}

impl Disk for Recorder {
    fn sectors(&self) -> u64 {
        self.disk.sectors()
    }
    fn read(&mut self, n: u32, out: &mut Sector) -> Result<(), ()> {
        self.disk.read(n, out)
    }
    fn write(&mut self, n: u32, data: &Sector) -> Result<(), ()> {
        self.writes.push((n, *data));
        self.disk.write(n, data)
    }
}

struct Fixture {
    v2: Memory,
    trace: Recorder,
    expected: [[u8; PLAIN]; 2],
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut v2 = armed();
        let mut expected = [[0; PLAIN]; 2];
        for (i, alg) in [ES, PQ].into_iter().enumerate() {
            let mut v = Vault::open_bound(&mut v2, alg, SERIAL, &mut Fill(20)).unwrap();
            v.restore(&mut expected[i]).unwrap();
            // Exercise both choices of bank. ES has an additional credential
            // and a previous V2 ciphertext in the other bank.
            if alg == ES {
                let data = &mut expected[i];
                data[0] = 2;
                data[97..129].fill(13);
                data[129..161].fill(14);
                data[161..193].fill(15);
                v.stage(data, &mut Fill(33)).unwrap();
                v.commit().unwrap();
            }
        }
        let mut digest = Sha256::new();
        for idx in [0, 3, 4, 32, 35, 36] {
            digest.update(v2.blocks[idx]);
        }
        v2.blocks[7][..8].copy_from_slice(b"ZWKARM03");
        v2.blocks[7][8..40].copy_from_slice(&digest.finalize());
        v2.writes = 0;
        let mut trace = Recorder {
            disk: v2.clone(),
            writes: Vec::new(),
        };
        Vault::migrate_to_otp(&mut trace, ES, SERIAL, &secret(1), &mut Fill(40), || true).unwrap();
        Fixture {
            v2,
            trace,
            expected,
        }
    })
}

fn verify_clean(d: &mut Memory) {
    let before = d.writes;
    let f = fixture();
    assert_eq!(&d.blocks[0][..8], b"ZWKOTP03");
    assert_eq!(d.blocks[0], d.blocks[32]);
    assert_eq!(d.blocks[0], d.blocks[31]);
    for (i, alg) in [ES, PQ].into_iter().enumerate() {
        let mut plain = [0; PLAIN];
        Vault::open_otp(&mut *d, alg, SERIAL, &secret(1))
            .unwrap()
            .restore(&mut plain)
            .unwrap();
        assert_eq!(plain, f.expected[i]);
        let base = i * 32;
        assert_eq!(d.blocks[base + 5], d.blocks[base + 6]);
        let old = generation(&f.v2.blocks[base + 3]);
        assert_eq!(generation(&d.blocks[base + 5]), old + 1);
        // Neither V1 nor V2 markers may remain. Both old source banks must
        // be cleared, including every sector of the profile not booted here.
        for n in 1..=4 {
            assert_eq!(d.blocks[base + n], [0; 512]);
        }
        let bank = base + if old.is_multiple_of(2) { 8 } else { 16 };
        for sector in &d.blocks[bank..bank + 7] {
            assert_eq!(*sector, [0; 512]);
        }
    }
    assert_eq!(d.blocks[7], [0; 512]);
    // No old non-zero sector survives anywhere, even in unused space.
    for sector in f.v2.blocks.iter().filter(|s| **s != [0; 512]) {
        assert!(!d.blocks.contains(sector));
    }
    let otp: [u8; 32] = core::array::from_fn(|i| 1 + i as u8);
    assert!(!d.blocks.as_flattened().windows(32).any(|w| w == otp));
    assert_eq!(d.writes, before);
}

fn refuse(d: &mut Memory, serial: u64, key: &OtpSecret) {
    let before = d.clone();
    assert!(Vault::open_otp(&mut *d, ES, serial, key).is_err());
    assert!(
        Vault::migrate_to_otp(&mut *d, ES, serial, key, &mut Fill(55), || panic!(
            "invalid source must not ask for confirmation"
        ))
        .is_err()
    );
    assert_eq!(d.writes, before.writes);
    assert!(d.blocks == before.blocks);
}

#[test]
fn both_profiles_survive_and_no_serial_readable_snapshot_remains() {
    let mut d = fixture().trace.disk.clone();
    verify_clean(&mut d);
    let before = d.writes;
    assert!(Vault::open(&mut d, ES).is_err());
    assert!(Vault::open_bound(&mut d, ES, SERIAL, &mut Fill(80)).is_err());
    refuse(&mut d, SERIAL, &secret(2));
    refuse(&mut d, SERIAL + 1, &secret(1));
    Vault::migrate_to_otp(&mut d, PQ, SERIAL, &secret(1), &mut Fill(80), || panic!()).unwrap();
    assert_eq!(d.writes, before);
}

#[test]
fn consent_source_and_entropy_checked_before_writes() {
    let f = fixture();
    let key = secret(1);
    // Consent, headers, mirrored markers, and both live ciphertexts.
    for n in [7, 0, 32, 3, 36, 16, 40] {
        let mut d = f.v2.clone();
        d.blocks[n][12] ^= 1;
        refuse(&mut d, SERIAL, &key);
    }
    let mut d = f.v2.clone();
    d.blocks[7].fill(0);
    refuse(&mut d, SERIAL, &key);
    let mut d = f.v2.clone();
    for serial in [0, 0xffff_ffff, u64::MAX, SERIAL + 1] {
        refuse(&mut d, serial, &key);
    }
    let mut prompted = false;
    assert!(
        Vault::migrate_to_otp(&mut d, ES, SERIAL, &key, &mut Fill(77), || {
            prompted = true;
            false
        })
        .is_err()
    );
    assert!(prompted);
    assert!(Vault::migrate_to_otp(&mut d, ES, SERIAL, &key, &mut Fill(0), || true).is_err());
    assert_eq!(d.writes, 0);
    assert!(d.blocks == f.v2.blocks);
}

#[test]
fn every_torn_write_keeps_v2_intact_or_resumes_only_with_the_right_otp() {
    let f = fixture();
    let journal = f.trace.writes.iter().position(|(n, _)| *n == 31).unwrap() + 1;
    let mut prefix = f.v2.clone();
    for (idx, &(sector, data)) in f.trace.writes.iter().enumerate() {
        let at = idx + 1;
        for bytes in [0, 35, 448, 480, 511, 512] {
            let mut d = prefix.clone();
            d.tear = Some((at, bytes));
            assert!(d.write(sector, &data).is_err());
            d.tear = None;
            if at < journal || (at == journal && bytes < 512) {
                // Before commitment both valid V2 roots, markers, active
                // banks, and the explicit consent must remain intact.
                for n in [0, 3, 4, 7, 32, 35, 36]
                    .into_iter()
                    .chain(16..23)
                    .chain(40..47)
                {
                    assert_eq!(d.blocks[n], f.v2.blocks[n]);
                }
                assert!(Vault::open_otp(&mut d, ES, SERIAL, &secret(1)).is_err());
                assert_eq!(d.writes, at);
            } else {
                refuse(&mut d, SERIAL, &secret(2));
                Vault::migrate_to_otp(&mut d, PQ, SERIAL, &secret(1), &mut Fill(90), || {
                    panic!("resume re-prompted after write {at}")
                })
                .unwrap();
                assert!(d.blocks == f.trace.disk.blocks, "write {at}, cut {bytes}");
            }
        }
        prefix.write(sector, &data).unwrap();
    }
    assert!(prefix.blocks == f.trace.disk.blocks);
}

#[test]
fn retry_after_partial_journal_requires_fresh_consent_and_reseals() {
    let mut d = fixture().v2.clone();
    let at = fixture()
        .trace
        .writes
        .iter()
        .position(|(n, _)| *n == 31)
        .unwrap()
        + 1;
    d.tear = Some((at, 480));
    assert!(Vault::migrate_to_otp(&mut d, ES, SERIAL, &secret(1), &mut Fill(40), || true).is_err());
    d.tear = None;
    let mut prompted = false;
    Vault::migrate_to_otp(&mut d, PQ, SERIAL, &secret(1), &mut Fill(77), || {
        prompted = true;
        true
    })
    .unwrap();
    assert!(prompted);
    verify_clean(&mut d);
}

#[test]
fn committed_journal_cannot_erase_corrupt_or_newer_profile() {
    let mut d = fixture().trace.disk.clone();
    // A normal reset advances the ES bank to the opposite parity. Never
    // replay migration cleanup against that now-current generation.
    let mut v = Vault::open_otp(&mut d, ES, SERIAL, &secret(1)).unwrap();
    v.stage(&[0; PLAIN], &mut Fill(88)).unwrap();
    v.commit().unwrap();
    d.blocks[0][0] ^= 1;
    refuse(&mut d, SERIAL, &secret(1));
    // Missing completion header with damaged *other* profile.
    let mut d = fixture().trace.disk.clone();
    d.blocks[0][0] ^= 1;
    d.blocks[48][20] ^= 1;
    refuse(&mut d, SERIAL, &secret(1));
}
