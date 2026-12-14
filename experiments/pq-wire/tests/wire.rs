//! Fixed fixtures only. Build the responses, not a general-purpose CTAP codec.
use minicbor::Encoder;
use ml_dsa::{MlDsa44, Seed, Signature, Verifier, VerifyingKey};
use pq_wire::{public_key, sign};
use sha2::{Digest, Sha256};

const ID: [u8; 32] = [0x42; 32];
const ALG: i32 = -48;

fn auth_data(flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(b"example.test").to_vec();
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    data
}

fn message(data: &[u8], operation: &str) -> Vec<u8> {
    let json = format!(
        r#"{{"type":"webauthn.{operation}","challenge":"AAECAwQFBgcICQoLDA0ODw","origin":"https://example.test"}}"#
    );
    let mut input = data.to_vec();
    input.extend_from_slice(&Sha256::digest(json.as_bytes()));
    input
}

fn reports(bytes: usize) -> usize {
    1 + bytes.saturating_sub(57).div_ceil(59)
}

#[test]
fn registration_and_assertion() -> Result<(), Box<dyn std::error::Error>> {
    let seed = Seed::from([0u8; 32]); // Public test seed, never provision a device with it.
    let public = public_key(&seed);
    assert_eq!(public.len(), 1312);
    // SHA-256 of the raw public key from Python cryptography 50.0.2
    // MLDSA44PrivateKey.from_seed_bytes(bytes(32)).public_key().public_bytes_raw()
    assert_eq!(
        Sha256::digest(public.as_slice()).as_slice(),
        &[
            0xeb, 0x4e, 0x73, 0x2, 0x84, 0x21, 0x53, 0xb0, 0xfa, 0x19, 0xe8, 0x62, 0x7, 0x39, 0xad,
            0x25, 0x8a, 0xf4, 0x92, 0x9c, 0x26, 0xdd, 0x89, 0x7, 0x9a, 0x7e, 0xc7, 0xd4, 0x28,
            0x22, 0x8, 0xe1
        ]
    );
    let vk = VerifyingKey::<MlDsa44>::decode(&public);
    let mut cose = Encoder::new(Vec::new());
    cose.map(3)?
        .u8(1)?
        .u8(7)?
        .u8(3)?
        .i32(ALG)?
        .i8(-1)?
        .bytes(&public)?;
    assert_eq!(cose.writer().len(), 1322);

    let mut data = auth_data(0x41); // UP | AT
    data.extend_from_slice(&[0; 16]); // AAGUID fixture
    data.extend_from_slice(&(ID.len() as u16).to_be_bytes());
    data.extend_from_slice(&ID);
    data.extend_from_slice(cose.writer());
    let create = message(&data, "create");
    let att = sign(&seed, &create).unwrap();
    vk.verify(&create, &Signature::decode(&att).unwrap())
        .unwrap();
    let mut registration = Encoder::new(vec![0]); // CTAP success byte
    registration
        .map(3)?
        .u8(1)?
        .str("packed")?
        .u8(2)?
        .bytes(&data)?
        .u8(3)?
        .map(2)?
        .str("alg")?
        .i32(ALG)?
        .str("sig")?
        .bytes(&att)?;

    let data = auth_data(0x01); // UP
    let get = message(&data, "get");
    let raw = sign(&seed, &get).unwrap();
    assert_eq!(raw.len(), 2420);
    let sig = Signature::decode(&raw).unwrap();
    vk.verify(&get, &sig).unwrap();
    for i in [0, 32, 37] {
        // rpIdHash, UP flag, clientDataHash
        let mut changed = get.clone();
        changed[i] ^= 1;
        assert!(vk.verify(&changed, &sig).is_err());
    }
    let mut assertion = Encoder::new(vec![0]);
    assertion
        .map(3)?
        .u8(1)?
        .map(2)?
        .str("id")?
        .bytes(&ID)?
        .str("type")?
        .str("public-key")?
        .u8(2)?
        .bytes(&data)?
        .u8(3)?
        .bytes(&raw)?;

    for (name, response, expected) in [
        ("makeCredential", registration, (3858, 66)),
        ("getAssertion", assertion, (2521, 43)),
    ] {
        let len = response.writer().len();
        println!("{name}: {len} bytes, {} HID reports", reports(len));
        assert_eq!((len, reports(len)), expected);
        assert!(len <= 4096);
    }
    Ok(())
}
