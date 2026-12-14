//! Single-profile, non-discoverable CTAP2 credentials.
//! The transport supplies user presence and owns the transaction deadline.
mod request;
#[cfg(test)]
mod tests;

use crate::{
    crypto,
    vault::{Store, PLAIN},
    Algorithm, Entropy,
};
use minicbor::{encode::write::Cursor, Encoder};
use request::Request;
use zeroize::{Zeroize, Zeroizing};

const MAKE: u8 = 0x01;
const GET: u8 = 0x02;
const INFO: u8 = 0x04;
const RESET: u8 = 0x07;
const SLOTS: usize = 32;
const MAX_MESSAGE: usize = 4096;
const RECORD: usize = 96;
const _: () = assert!(PLAIN == 1 + SLOTS * RECORD);

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
enum Error {
    InvalidCommand = 0x01,
    InvalidParameter = 0x02,
    InvalidLength = 0x03,
    UnexpectedType = 0x11,
    InvalidCbor = 0x12,
    Missing = 0x14,
    Excluded = 0x19,
    Algorithm = 0x26,
    Full = 0x28,
    UnsupportedOption = 0x2b,
    InvalidOption = 0x2c,
    NoCredentials = 0x2e,
    NotAllowed = 0x30,
    PinAuthInvalid = 0x33,
    TooLarge = 0x39,
    Other = 0x7f,
}

type Result<T> = core::result::Result<T, Error>;

impl<E> From<minicbor::encode::Error<E>> for Error {
    fn from(_: minicbor::encode::Error<E>) -> Self {
        Error::TooLarge
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NeedsTouch,
    /// Length in bytes, including the CTAP status byte.
    Reply(usize),
}

struct Credential {
    id: [u8; 32],
    rp: [u8; 32],
    secret: [u8; 32],
}

impl Credential {
    const EMPTY: Self = Self {
        id: [0; 32],
        rp: [0; 32],
        secret: [0; 32],
    };

    fn clear(&mut self) {
        self.secret.zeroize();
        self.id.zeroize();
        self.rp.zeroize();
    }

    fn distinct(&self, previous: &[Self]) -> bool {
        self.id != [0; 32]
            && self.secret != [0; 32]
            && self.id != self.secret
            && !previous.iter().any(|s| {
                s.id == self.id
                    || s.secret == self.secret
                    || s.id == self.secret
                    || s.secret == self.id
            })
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.clear();
    }
}

enum Pending {
    Idle,
    Insert,
    Reset,
}

pub struct Authenticator {
    algorithm: Algorithm,
    slots: [Credential; SLOTS],
    used: usize,
    pending: Pending,
}

impl Authenticator {
    pub const fn new(algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            slots: [const { Credential::EMPTY }; SLOTS],
            used: 0,
            pending: Pending::Idle,
        }
    }

    pub(crate) fn wipe(&mut self) {
        self.finish(false);
        for slot in &mut self.slots[..self.used] {
            slot.clear();
        }
        self.used = 0;
    }

    /// Decode only a profile-bound, authenticated vault plaintext.
    pub(crate) fn load(&mut self, plain: &[u8; PLAIN]) -> bool {
        self.wipe();
        let used = usize::from(plain[0]);
        if used > SLOTS || plain[1 + used * RECORD..].iter().any(|b| *b != 0) {
            return false;
        }
        for record in plain[1..].as_chunks::<RECORD>().0.iter().take(used) {
            let (previous, free) = self.slots.split_at_mut(self.used);
            let slot = &mut free[0];
            slot.id.copy_from_slice(&record[..32]);
            slot.rp.copy_from_slice(&record[32..64]);
            slot.secret.copy_from_slice(&record[64..]);
            self.used += 1;
            if !slot.distinct(previous) || !crypto::valid_secret(self.algorithm, &slot.secret) {
                self.wipe();
                return false;
            }
        }
        true
    }

    pub(crate) fn pending(&self) -> bool {
        !matches!(self.pending, Pending::Idle)
    }

    /// Serialize the prospective state, without changing the active RAM view.
    pub(crate) fn stage(
        &self,
        store: &mut impl Store,
        rng: &mut impl Entropy,
    ) -> core::result::Result<(), ()> {
        let count = match self.pending {
            Pending::Idle => return Err(()),
            Pending::Insert => self.used + 1,
            Pending::Reset => 0,
        };
        let mut plain = Zeroizing::new([0u8; PLAIN]);
        plain[0] = count as u8;
        for (record, slot) in plain[1..]
            .as_chunks_mut::<RECORD>()
            .0
            .iter_mut()
            .zip(&self.slots[..count])
        {
            record[..32].copy_from_slice(&slot.id);
            record[32..64].copy_from_slice(&slot.rp);
            record[64..].copy_from_slice(&slot.secret);
        }
        store.stage(&plain, rng)
    }

    /// Pending credentials live in the first unused slot until commit.
    /// Persistent mode must pass the durable result, not the USB send result.
    pub fn finish(&mut self, commit: bool) {
        match self.pending {
            Pending::Insert if commit => self.used += 1,
            Pending::Insert => self.slots[self.used].clear(),
            Pending::Reset if commit => {
                for slot in &mut self.slots[..self.used] {
                    slot.clear();
                }
                self.used = 0;
            }
            _ => {}
        }
        self.pending = Pending::Idle;
    }

    /// On NeedsTouch, keep the request immutable and retry only after a fresh
    /// touch (a distinct confirmation for Reset). Never cache presence.
    pub fn process(
        &mut self,
        request: &[u8],
        presence: bool,
        reset_allowed: bool,
        rng: &mut impl Entropy,
        out: &mut [u8; MAX_MESSAGE],
    ) -> Outcome {
        self.finish(false);
        out.fill(0);
        let result = self.dispatch(request, presence, reset_allowed, rng, &mut out[1..]);
        match result {
            Ok(outcome) => outcome,
            Err(status) => {
                self.finish(false);
                out.fill(0);
                out[0] = status as u8;
                Outcome::Reply(1)
            }
        }
    }

    fn dispatch(
        &mut self,
        request: &[u8],
        presence: bool,
        reset_allowed: bool,
        rng: &mut impl Entropy,
        out: &mut [u8],
    ) -> Result<Outcome> {
        if request.len() > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        let (&cmd, data) = request.split_first().ok_or(Error::InvalidLength)?;
        match cmd {
            INFO | RESET if !data.is_empty() => Err(Error::InvalidLength),
            INFO => info(self.algorithm, out),
            RESET if !reset_allowed => Err(Error::NotAllowed),
            RESET if !presence => Ok(Outcome::NeedsTouch),
            RESET => {
                self.pending = Pending::Reset;
                Ok(Outcome::Reply(1))
            }
            MAKE | GET => {
                let req = request::parse(data, cmd, self.algorithm, &self.slots[..self.used])?;
                if cmd == GET && req.matched.is_none() {
                    return Err(Error::NoCredentials);
                }
                if req.up && !presence {
                    return Ok(Outcome::NeedsTouch);
                }
                if cmd == GET {
                    let index = req.matched.ok_or(Error::NoCredentials)?;
                    return signed(self.algorithm, &self.slots[index], &req, false, rng, out);
                }
                // An exclude-list hit must not be revealed until after touch.
                if req.matched.is_some() {
                    return Err(Error::Excluded);
                }
                let (used, free) = self.slots.split_at_mut(self.used);
                let slot = free.first_mut().ok_or(Error::Full)?;
                self.pending = Pending::Insert;
                slot.rp = req.rp;
                if !rng.fill(&mut slot.id) {
                    return Err(Error::Other);
                }
                // An invalid P-256 scalar is rare but possible. Bound retries
                // and fail closed on a stuck source or a repeated key.
                for _ in 0..8 {
                    if !rng.fill(&mut slot.secret) || !slot.distinct(used) {
                        return Err(Error::Other);
                    }
                    if crypto::valid_secret(self.algorithm, &slot.secret) {
                        return signed(self.algorithm, slot, &req, true, rng, out);
                    }
                }
                Err(Error::Other)
            }
            _ => Err(Error::InvalidCommand),
        }
    }
}

// Model identifiers, never derived from the individual board or a secret.
fn aaguid(algorithm: Algorithm) -> &'static [u8; 16] {
    match algorithm {
        Algorithm::Es256 => b"ZeroW-ES256-v001",
        Algorithm::MlDsa44 => b"ZeroW-MLD44-v001",
    }
}

#[rustfmt::skip]
fn info(algorithm: Algorithm, out: &mut [u8]) -> Result<Outcome> {
    let mut e = Encoder::new(Cursor::new(out));
    e.map(5)?
        .u8(1)?.array(1)?.str("FIDO_2_0")?
        .u8(3)?.bytes(aaguid(algorithm))?
        .u8(4)?.map(3)?
            .str("rk")?.bool(false)?
            .str("up")?.bool(true)?
            .str("plat")?.bool(false)?
        .u8(5)?.u16(MAX_MESSAGE as u16)?
        .u8(10)?.array(1)?.map(2)?
            .str("alg")?.i32(algorithm.id())?
            .str("type")?.str("public-key")?;
    Ok(Outcome::Reply(1 + e.writer().position()))
}

fn signed(
    algorithm: Algorithm,
    slot: &Credential,
    req: &Request,
    registration: bool,
    rng: &mut impl Entropy,
    out: &mut [u8],
) -> Result<Outcome> {
    // rpIdHash | flags | zero signCount | [AT data] | clientDataHash.
    const COSE_MAX: usize = 1322;
    const PREFIX: usize = 37 + 16 + 2 + 32;
    let mut message = [0u8; PREFIX + COSE_MAX + 32];
    message[..32].copy_from_slice(&slot.rp);
    message[32] = u8::from(req.up);
    let len = if registration {
        message[32] |= 0x40;
        message[37..53].copy_from_slice(aaguid(algorithm));
        message[53..55].copy_from_slice(&32u16.to_be_bytes());
        message[55..PREFIX].copy_from_slice(&slot.id);
        let n = crypto::public_key(
            algorithm,
            &slot.secret,
            &mut message[PREFIX..PREFIX + COSE_MAX],
        )
        .ok_or(Error::Other)?;
        PREFIX + n
    } else {
        37
    };
    message[len..len + 32].copy_from_slice(req.client_hash);
    let mut signature = [0u8; 2420];
    let n = crypto::sign(
        algorithm,
        &slot.secret,
        &message[..len + 32],
        &mut signature,
        rng,
    )
    .ok_or(Error::Other)?;
    let mut e = Encoder::new(Cursor::new(out));
    e.map(3)?.u8(1)?;
    if registration {
        e.str("packed")?;
    } else {
        e.map(2)?
            .str("id")?
            .bytes(&slot.id)?
            .str("type")?
            .str("public-key")?;
    }
    e.u8(2)?.bytes(&message[..len])?.u8(3)?;
    if registration {
        e.map(2)?.str("alg")?.i32(algorithm.id())?.str("sig")?;
    }
    e.bytes(&signature[..n])?;
    Ok(Outcome::Reply(1 + e.writer().position()))
}
