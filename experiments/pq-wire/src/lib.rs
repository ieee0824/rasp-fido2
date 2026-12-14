//! Feasibility probe only. This is not a CTAP request handler.
#![no_std]
#![forbid(unsafe_code)]

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, Seed, Signer, SigningKey};

pub fn public_key(seed: &Seed) -> EncodedVerifyingKey<MlDsa44> {
    SigningKey::<MlDsa44>::from_seed(seed)
        .verifying_key()
        .encode()
}

/// Deterministic pure ML-DSA with an empty context. The test supplies the
/// complete authenticatorData || clientDataHash. No OS RNG or allocator.
pub fn sign(seed: &Seed, message: &[u8]) -> Result<EncodedSignature<MlDsa44>, ml_dsa::Error> {
    let key = SigningKey::<MlDsa44>::from_seed(seed);
    Ok(key.try_sign(message)?.encode())
}
