//! Main owns all credentials. IRQ only owns HID. Each request needs a fresh gesture.
use crate::{
    ctap::{Authenticator, Outcome},
    hid::Hid,
    pad::{Gesture, Level},
    vault::{Store, PLAIN},
    Algorithm, Entropy,
};
use zeroize::{Zeroize, Zeroizing};

pub trait Link {
    fn access<T>(&mut self, f: impl FnOnce(&mut Hid) -> T) -> T;
}
impl Link for Hid {
    fn access<T>(&mut self, f: impl FnOnce(&mut Hid) -> T) -> T {
        f(self)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Indicator {
    Idle,
    Touch,
    Reset,
}

#[derive(Clone, Copy)]
pub enum Input {
    Button(bool),
    Pad(Level),
}

impl From<bool> for Input {
    fn from(value: bool) -> Self {
        Self::Button(value)
    }
}

impl From<Level> for Input {
    fn from(value: Level) -> Self {
        Self::Pad(value)
    }
}

struct Touch {
    gesture: Option<Gesture>,
    start: u32,
    since: u32,
    level: bool,
    phase: u8,
    reset: bool,
}

impl Touch {
    fn new(now: u32, input: Input, reset: bool) -> Self {
        Self {
            gesture: matches!(input, Input::Pad(_)).then(|| Gesture::new(now)),
            start: now,
            since: now,
            level: matches!(input, Input::Button(true)),
            phase: 0,
            reset,
        }
    }
    fn confirmed(&mut self, now: u32, input: Input) -> bool {
        let pressed = match (&mut self.gesture, input) {
            (Some(gesture), Input::Pad(level)) => return gesture.advance(now, level, self.reset),
            (None, Input::Button(pressed)) => pressed,
            _ => return false,
        };
        if self.level != pressed {
            self.level = pressed;
            self.since = now;
        }
        // Stable release then press. Reset additionally requires a second
        // release and a separate two-second press.
        let delay = if self.phase == 3 { 2000 } else { 20 };
        if pressed != (self.phase % 2 == 1) || now.wrapping_sub(self.since) < delay {
            return false;
        }
        self.phase += 1;
        self.phase == if self.reset { 4 } else { 2 }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RestoreError {
    State,
    Storage,
    Malformed,
}

enum Storage {
    Fresh,
    Volatile,
    Ready,
    Failed,
}

pub struct Device {
    auth: Authenticator,
    storage: Storage,
    boot: Option<u32>,
    touch: Option<Touch>,
    token: u32,
    len: usize,
    input: [u8; 4096],
    output: [u8; 4096],
}

impl Device {
    pub const fn new(alg: Algorithm, boot_ms: u32) -> Self {
        Self {
            auth: Authenticator::new(alg),
            storage: Storage::Fresh,
            boot: Some(boot_ms),
            touch: None,
            token: 0,
            len: 0,
            input: [0; 4096],
            output: [0; 4096],
        }
    }
    fn clear(&mut self) {
        self.input[..self.len].zeroize();
        self.len = 0;
        self.touch = None;
    }

    /// Boot only. A failed restore or ambiguous write requires a fresh device
    /// and authenticated reload. Never silently switch to volatile credentials.
    pub fn restore(&mut self, store: &mut impl Store) -> Result<(), RestoreError> {
        if !matches!(self.storage, Storage::Fresh) {
            return Err(RestoreError::State);
        }
        self.storage = Storage::Failed;
        let mut plain = Zeroizing::new([0u8; PLAIN]);
        store
            .restore(&mut plain)
            .map_err(|_| RestoreError::Storage)?;
        if !self.auth.load(&plain) {
            return Err(RestoreError::Malformed);
        }
        self.storage = Storage::Ready;
        Ok(())
    }

    fn unavailable(&mut self, link: &mut impl Link) -> Indicator {
        self.clear();
        link.access(|h| {
            if let Some((token, _)) = h.request() {
                h.respond(token, &[0x7f]);
            }
        });
        Indicator::Idle
    }

    /// Poll at least once per millisecond when waiting for user presence.
    pub fn step(
        &mut self,
        link: &mut impl Link,
        now: u32,
        input: impl Into<Input>,
        rng: &mut impl Entropy,
        busy: impl FnOnce(),
    ) -> Indicator {
        if !matches!(self.storage, Storage::Fresh | Storage::Volatile) {
            return self.unavailable(link);
        }
        self.storage = Storage::Volatile;
        self.poll(link, now, input.into(), rng, busy, |d, link, _, n| {
            let accepted = link.access(|h| h.respond(d.token, &d.output[..n]));
            d.auth.finish(accepted);
        })
    }

    /// Supply the same vault that was used by restore. No storage operation
    /// runs under the IRQ lock, even the final commit record.
    pub fn step_with_store(
        &mut self,
        link: &mut impl Link,
        now: u32,
        input: impl Into<Input>,
        rng: &mut impl Entropy,
        busy: impl FnOnce(),
        store: &mut impl Store,
    ) -> Indicator {
        if !matches!(self.storage, Storage::Ready) {
            return self.unavailable(link);
        }
        self.poll(link, now, input.into(), rng, busy, |d, link, rng, n| {
            if d.auth.pending() {
                if !link.access(|h| h.request().is_some_and(|(token, _)| token == d.token)) {
                    d.auth.finish(false);
                    return;
                }
                let staged = d.auth.stage(store, rng);
                if staged.is_ok() && !link.access(|h| h.begin_commit(d.token)) {
                    // Cancelled while staging. Only a future commit can publish
                    // the inactive bank, and each commit gets a new stage.
                    d.auth.finish(false);
                    return;
                }
                if staged.is_err() || store.commit().is_err() {
                    d.storage = Storage::Failed;
                    d.auth.wipe();
                    link.access(|h| h.respond(d.token, &[0x7f]));
                    return;
                }
                // RAM tracks durable state even when a reset invalidated the reply.
                d.auth.finish(true);
            }
            link.access(|h| h.respond(d.token, &d.output[..n]));
        })
    }

    fn poll<L: Link, R: Entropy>(
        &mut self,
        link: &mut L,
        now: u32,
        input: Input,
        rng: &mut R,
        busy: impl FnOnce(),
        reply: impl FnOnce(&mut Self, &mut L, &mut R, usize),
    ) -> Indicator {
        if self.boot.is_some_and(|t| now.wrapping_sub(t) >= 10_000) {
            self.boot = None;
        }
        let current = link.access(|hid| {
            let Some((token, request)) = hid.request() else {
                return false;
            };
            if self.len == 0 {
                self.token = token;
                self.len = request.len();
                self.input[..self.len].copy_from_slice(request);
            }
            self.token == token
        });
        if !current {
            self.clear();
            return Indicator::Idle;
        }

        let token = self.token;
        let presence = self.touch.is_some();
        if let Some(touch) = self.touch.as_mut() {
            if now.wrapping_sub(touch.start) >= 30_000 {
                link.access(|h| h.respond(token, &[0x2f]));
                self.clear();
                return Indicator::Idle;
            }
            if !touch.confirmed(now, input) {
                return if touch.reset {
                    Indicator::Reset
                } else {
                    Indicator::Touch
                };
            }
            link.access(|h| h.processing(token));
        }

        // No HID borrow or IRQ lock crosses the signing call. A CANCEL
        // or bus reset can invalidate this token while the CPU signs.
        busy();
        // A reset accepted in the boot window may finish its gesture later.
        let reset_allowed = self.boot.is_some() || self.touch.as_ref().is_some_and(|t| t.reset);
        match self.auth.process(
            &self.input[..self.len],
            presence,
            reset_allowed,
            rng,
            &mut self.output,
        ) {
            Outcome::NeedsTouch => {
                let reset = self.input[0] == 7;
                self.touch = Some(Touch::new(now, input, reset));
                link.access(|h| h.waiting_for_touch(token));
                if reset {
                    Indicator::Reset
                } else {
                    Indicator::Touch
                }
            }
            Outcome::Reply(n) => {
                reply(self, link, rng, n);
                self.output[..n].zeroize();
                self.clear();
                Indicator::Idle
            }
        }
    }
}
