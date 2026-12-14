//! HMAC_DRBG (§10.1.2 SP 800-90A Rev.1), refreshed on every request.
//! Source checks detect some hardware faults, not the entropy rate.
use crate::Entropy;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

struct State {
    key: [u8; 32],
    v: [u8; 32],
}

impl Drop for State {
    fn drop(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
    }
}

impl State {
    fn mac(&self, suffix: &[u8], input: &[u8]) -> [u8; 32] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC supports 32-byte keys");
        mac.update(&self.v);
        mac.update(suffix);
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
    fn update(&mut self, seed: &[u8]) {
        self.key = self.mac(&[0], seed);
        self.v = self.mac(&[], &[]);
        if !seed.is_empty() {
            self.key = self.mac(&[1], seed);
            self.v = self.mac(&[], &[]);
        }
    }
    fn generate(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            self.v = self.mac(&[], &[]);
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(&[]);
    }
}
pub struct Conditioned<F> {
    word: F,
    previous: Option<u32>,
    state: State,
    failed: bool,
}
impl<F: FnMut() -> Option<u32>> Conditioned<F> {
    pub fn new(word: F) -> Option<Self> {
        let mut this = Self {
            word,
            previous: None,
            state: State {
                key: [0; 32],
                v: [1; 32],
            },
            failed: false,
        };
        // Initial 32 bytes of entropy input plus a 16-byte random nonce.
        this.refresh().then_some(this)
    }
    fn refresh(&mut self) -> bool {
        let mut seed = Zeroizing::new([0u8; 48]);
        for chunk in seed.as_chunks_mut::<4>().0 {
            let Some(word) = (self.word)() else {
                return false;
            };
            if self.previous == Some(word) {
                return false;
            }
            self.previous = Some(word);
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        if (1..=6).any(|n| seed[4 * n..] == seed[..48 - 4 * n]) {
            return false;
        }
        self.state.update(&seed[..]);
        true
    }
}
impl<F: FnMut() -> Option<u32>> Entropy for Conditioned<F> {
    fn fill(&mut self, bytes: &mut [u8]) -> bool {
        if self.failed || bytes.len() > 65536 || !self.refresh() {
            self.failed = true;
            bytes.zeroize();
            return false;
        }
        self.state.generate(bytes);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hmac_drbg_two_generates() {
        // Independent Python hmac.digest calculation with input bytes 0..47.
        let mut s = State {
            key: [0; 32],
            v: [1; 32],
        };
        s.update(&core::array::from_fn::<_, 48, _>(|i| i as u8));
        let mut buf = [0; 32];
        s.generate(&mut buf);
        s.generate(&mut buf);
        assert_eq!(
            buf,
            [
                0x08, 0x76, 0x76, 0x56, 0xd3, 0xe9, 0x66, 0x9e, 0xb6, 0x68, 0xd1, 0xe1, 0xf5, 0xb8,
                0x0d, 0x27, 0xbb, 0x1a, 0xee, 0x12, 0xff, 0x71, 0x9e, 0xeb, 0x83, 0xe3, 0xdc, 0xe0,
                0x06, 0x71, 0x8c, 0x16
            ]
        );
    }
    #[test]
    fn source_faults_latch() {
        assert!(Conditioned::new(|| Some(42)).is_none());
        let mut flip = false;
        assert!(Conditioned::new(|| {
            flip = !flip;
            Some(flip as u32)
        })
        .is_none());
        let mut i = 0;
        let mut rng = Conditioned::new(|| {
            i += 1;
            (i != 25).then_some(i)
        })
        .unwrap();
        let mut bytes = [0; 32];
        assert!(rng.fill(&mut bytes));
        assert_ne!(bytes, [0; 32]);
        assert!(!rng.fill(&mut bytes));
        assert_eq!(bytes, [0; 32]);
        assert!(!rng.fill(&mut bytes));
    }
}
