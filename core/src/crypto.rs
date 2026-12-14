//! Key handling shared by the simulator and firmware. Encoding errors never truncate a key.
use crate::{Algorithm, Entropy};
use minicbor::Encoder;
use ml_dsa::{Keypair, MlDsa44, SigningKey as MlKey};
use p256::ecdsa::{signature::RandomizedSigner, Signature, SigningKey};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

struct Random<'a, R>(&'a mut R);

#[derive(Debug)]
struct Unavailable;

impl core::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("entropy unavailable")
    }
}
impl core::error::Error for Unavailable {}

impl<R: Entropy> TryRng for Random<'_, R> {
    type Error = Unavailable;

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Unavailable> {
        self.0.fill(dest).then_some(()).ok_or(Unavailable)
    }
    fn try_next_u32(&mut self) -> Result<u32, Unavailable> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Unavailable> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}
impl<R: Entropy> TryCryptoRng for Random<'_, R> {}

pub(crate) fn valid_secret(alg: Algorithm, secret: &[u8; 32]) -> bool {
    match alg {
        Algorithm::Es256 => p256::SecretKey::from_slice(secret).is_ok(),
        Algorithm::MlDsa44 => true,
    }
}

pub(crate) fn public_key(alg: Algorithm, secret: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let len = out.len();
    let mut c = Encoder::new(out);
    match alg {
        Algorithm::Es256 => {
            let key = SigningKey::from_slice(secret).ok()?;
            let point = key.verifying_key().to_sec1_point(false);
            let xy = point.as_bytes().get(1..65)?;
            c.map(5)
                .ok()?
                .u8(1)
                .ok()?
                .u8(2)
                .ok()?
                .u8(3)
                .ok()?
                .i32(alg.id())
                .ok()?
                .i8(-1)
                .ok()?
                .u8(1)
                .ok()?
                .i8(-2)
                .ok()?
                .bytes(&xy[..32])
                .ok()?
                .i8(-3)
                .ok()?
                .bytes(&xy[32..])
                .ok()?;
        }
        Algorithm::MlDsa44 => {
            let key = MlKey::<MlDsa44>::from_seed(secret.into());
            let public = key.verifying_key().encode();
            c.map(3)
                .ok()?
                .u8(1)
                .ok()?
                .u8(7)
                .ok()?
                .u8(3)
                .ok()?
                .i32(alg.id())
                .ok()?
                .i8(-1)
                .ok()?
                .bytes(&public)
                .ok()?;
        }
    }
    Some(len - c.into_writer().len())
}

pub(crate) fn sign(
    alg: Algorithm,
    secret: &[u8; 32],
    message: &[u8],
    out: &mut [u8],
    rng: &mut impl Entropy,
) -> Option<usize> {
    let mut rng = Random(rng);
    let mut write = |bytes: &[u8]| {
        out.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(bytes.len())
    };
    match alg {
        Algorithm::Es256 => {
            let key = SigningKey::from_slice(secret).ok()?;
            let sig: Signature = key.try_sign_with_rng(&mut rng, message).ok()?;
            write(sig.to_der().as_bytes())
        }
        Algorithm::MlDsa44 => {
            let key = MlKey::<MlDsa44>::from_seed(secret.into());
            let sig = key
                .expanded_key()
                .sign_randomized(message, b"", &mut rng)
                .ok()?;
            write(&sig.encode())
        }
    }
}

/// Boot-time round trip with a throwaway key, before exposing USB.
pub fn self_test(alg: Algorithm, rng: &mut impl Entropy) -> bool {
    use ml_dsa::Verifier;
    let mut secret = Zeroizing::new([0; 32]);
    let mut raw = [0; 2420];
    let msg = b"Zero W startup check";
    if !rng.fill(&mut *secret) {
        return false;
    }
    let Some(len) = sign(alg, &secret, msg, &mut raw, rng) else {
        return false;
    };
    match alg {
        Algorithm::Es256 => {
            let Ok(key) = SigningKey::from_slice(&secret[..]) else {
                return false;
            };
            let Ok(sig) = Signature::from_der(&raw[..len]) else {
                return false;
            };
            let vk = key.verifying_key();
            vk.verify(msg, &sig).is_ok() && vk.verify(b"changed", &sig).is_err()
        }
        Algorithm::MlDsa44 => {
            let vk = MlKey::<MlDsa44>::from_seed((&*secret).into()).verifying_key();
            let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(&raw[..len]) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok() && vk.verify(b"changed", &sig).is_err()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Source(bool);
    impl Entropy for Source {
        fn fill(&mut self, dest: &mut [u8]) -> bool {
            dest.fill(13);
            self.0
        }
    }
    #[test]
    fn both_profiles_need_entropy_and_fit() {
        for (alg, size) in [(Algorithm::Es256, 77), (Algorithm::MlDsa44, 1322)] {
            let key = [77; 32];
            assert!(valid_secret(alg, &key));
            assert!(self_test(alg, &mut Source(true)));
            assert!(sign(alg, &key, b"test", &mut [0; 2420], &mut Source(false)).is_none());
            assert!(sign(alg, &key, b"test", &mut [0; 8], &mut Source(true)).is_none());
            assert_eq!(public_key(alg, &key, &mut [0; 1322]), Some(size));
            assert_eq!(public_key(alg, &key, &mut [0; 76]), None);
        }
        assert!(!valid_secret(Algorithm::Es256, &[0; 32]));
    }
}
