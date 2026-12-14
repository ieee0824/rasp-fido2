//! Validate the whole wire representation first, including unrecognized fields.
//! Typed parsing can then skip unknown values without accepting malformed CBOR.
use super::{Algorithm, Credential, Error, Result, GET, MAKE};
use minicbor::Decoder;
use sha2::{Digest, Sha256};

impl From<minicbor::decode::Error> for Error {
    fn from(e: minicbor::decode::Error) -> Self {
        if e.is_type_mismatch() {
            Self::UnexpectedType
        } else {
            Self::InvalidCbor
        }
    }
}

pub(super) struct Request<'a> {
    pub rp: [u8; 32],
    pub client_hash: &'a [u8; 32],
    pub matched: Option<usize>,
    pub up: bool,
}

fn map(d: &mut Decoder<'_>) -> Result<u64> {
    d.map()?.ok_or(Error::InvalidCbor)
}

fn array(d: &mut Decoder<'_>) -> Result<u64> {
    d.array()?.ok_or(Error::InvalidCbor)
}

// CTAP canonical encoding sorts scalar map keys by the bytes of their
// shortest encoding. All nested values are visited, including unknown fields.
fn canonical(d: &mut Decoder<'_>, depth: u8) -> Result<()> {
    let input = d.input();
    let pos = d.position();
    let head = *input.get(pos).ok_or(Error::InvalidCbor)?;
    let major = head >> 5;
    let valid = match head & 31 {
        0..=23 => true,
        24 => input.get(pos + 1).is_some_and(|b| *b >= 24),
        25 => input.get(pos + 1).is_some_and(|b| *b != 0),
        26 => input.get(pos + 1..pos + 3).is_some_and(|b| b != [0; 2]),
        27 => input.get(pos + 1..pos + 5).is_some_and(|b| b != [0; 4]),
        _ => false,
    };
    if !valid {
        return Err(Error::InvalidCbor);
    }
    match major {
        0 | 1 => {
            d.int()?;
        }
        2 => {
            d.bytes()?;
        }
        3 => {
            d.str()?;
        }
        4 if depth < 4 => {
            for _ in 0..array(d)? {
                canonical(d, depth + 1)?;
            }
        }
        5 if depth < 4 => {
            let mut previous: &[u8] = &[];
            for _ in 0..map(d)? {
                let start = d.position();
                if !matches!(input.get(start), Some(0..=0x7f)) {
                    return Err(Error::InvalidCbor);
                }
                canonical(d, depth + 1)?;
                let key = &input[start..d.position()];
                if key <= previous {
                    return Err(Error::InvalidCbor);
                }
                previous = key;
                canonical(d, depth + 1)?;
            }
        }
        7 if matches!(head, 0xf4..=0xf6) => d.skip()?,
        _ => return Err(Error::InvalidCbor),
    }
    Ok(())
}

fn rp_hash(id: &str) -> Result<[u8; 32]> {
    if id.is_empty() || id.contains('\0') {
        return Err(Error::InvalidParameter);
    }
    Ok(Sha256::digest(id.as_bytes()).into())
}

fn rp_entity(d: &mut Decoder<'_>) -> Result<[u8; 32]> {
    let mut rp = None;
    for _ in 0..map(d)? {
        match d.str()? {
            "id" => rp = Some(rp_hash(d.str()?)?),
            "name" | "icon" => {
                d.str()?;
            }
            _ => d.skip()?,
        }
    }
    rp.ok_or(Error::Missing)
}

fn user_entity(d: &mut Decoder<'_>) -> Result<()> {
    let mut id = None;
    for _ in 0..map(d)? {
        match d.str()? {
            "id" => id = Some(d.bytes()?),
            "name" | "displayName" | "icon" => {
                d.str()?;
            }
            _ => d.skip()?,
        }
    }
    if !(1..=64).contains(&id.ok_or(Error::Missing)?.len()) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

fn algorithms(d: &mut Decoder<'_>, alg: Algorithm) -> Result<bool> {
    let mut supported = false;
    for _ in 0..array(d)? {
        let (mut kind, mut number) = (None, None);
        for _ in 0..map(d)? {
            match d.str()? {
                "type" => kind = Some(d.str()?),
                "alg" => number = Some(d.i32()?),
                _ => d.skip()?,
            }
        }
        let kind = kind.ok_or(Error::Missing)?;
        let number = number.ok_or(Error::Missing)?;
        supported |= kind == "public-key" && number == alg.id();
    }
    Ok(supported)
}

fn descriptors(d: &mut Decoder<'_>, rp: &[u8; 32], slots: &[Credential]) -> Result<Option<usize>> {
    let mut matched = None;
    for _ in 0..array(d)? {
        let (mut kind, mut id) = (None, None);
        for _ in 0..map(d)? {
            match d.str()? {
                "type" => kind = Some(d.str()?),
                "id" => id = Some(d.bytes()?),
                "transports" => {
                    for _ in 0..array(d)? {
                        d.str()?;
                    }
                }
                _ => d.skip()?,
            }
        }
        let kind = kind.ok_or(Error::Missing)?;
        let id = id.ok_or(Error::Missing)?;
        // Validate the rest of the list even after a match.
        if matched.is_none() && kind == "public-key" {
            matched = slots.iter().position(|s| s.id == id && &s.rp == rp);
        }
    }
    Ok(matched)
}

fn options(d: &mut Decoder<'_>, cmd: u8) -> Result<bool> {
    let mut up = true;
    for _ in 0..map(d)? {
        let name = d.str()?;
        let value = d.bool()?;
        match name {
            "rk" if value || cmd == GET => return Err(Error::UnsupportedOption),
            "uv" if value => return Err(Error::InvalidOption),
            "up" if cmd == MAKE && !value => return Err(Error::InvalidOption),
            "up" => up = value,
            _ => {}
        }
    }
    Ok(up)
}

pub(super) fn parse<'a>(
    body: &'a [u8],
    cmd: u8,
    alg: Algorithm,
    slots: &[Credential],
) -> Result<Request<'a>> {
    let mut d = Decoder::new(body);
    canonical(&mut d, 0).map_err(|_| Error::InvalidCbor)?;
    if d.position() != body.len() {
        return Err(Error::InvalidCbor);
    }
    d.set_position(0);
    let (mut rp, mut client_hash, mut matched) = (None, None, None);
    let mut has_user = false;
    let mut supported = None;
    let mut up = true;
    for _ in 0..map(&mut d)? {
        match (cmd, d.u64()?) {
            (MAKE, 1) | (GET, 2) => {
                client_hash = Some(d.bytes()?.try_into().map_err(|_| Error::InvalidLength)?);
            }
            (MAKE, 2) => rp = Some(rp_entity(&mut d)?),
            (MAKE, 3) => {
                user_entity(&mut d)?;
                has_user = true;
            }
            (MAKE, 4) => supported = Some(algorithms(&mut d, alg)?),
            (GET, 1) => rp = Some(rp_hash(d.str()?)?),
            (MAKE, 5) | (GET, 3) => {
                matched = descriptors(&mut d, rp.as_ref().ok_or(Error::Missing)?, slots)?;
            }
            (MAKE, 6) | (GET, 4) => {
                // This profile advertises no extensions.
                for _ in 0..map(&mut d)? {
                    d.str()?;
                    d.skip()?;
                }
            }
            (MAKE, 7) | (GET, 5) => up = options(&mut d, cmd)?,
            (MAKE, 8 | 9) | (GET, 6 | 7) => return Err(Error::PinAuthInvalid),
            (MAKE, 10) => return Err(Error::InvalidParameter), // enterprise attestation
            _ => d.skip()?,
        }
    }
    let rp = rp.ok_or(Error::Missing)?;
    let client_hash = client_hash.ok_or(Error::Missing)?;
    if cmd == MAKE {
        if !has_user || supported.is_none() {
            return Err(Error::Missing);
        }
        if supported == Some(false) {
            return Err(Error::Algorithm);
        }
    }
    Ok(Request {
        rp,
        client_hash,
        matched,
        up,
    })
}
