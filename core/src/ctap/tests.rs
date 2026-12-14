use super::*;
use minicbor::Decoder;
use std::vec::Vec;

struct Counter(u8);
impl Entropy for Counter {
    fn fill(&mut self, out: &mut [u8]) -> bool {
        if self.0 == 255 {
            return false;
        }
        self.0 += 1;
        out.fill(self.0);
        true
    }
}

fn request(cmd: u8, alg: Algorithm, id: Option<&[u8]>, option: Option<(&str, bool)>) -> Vec<u8> {
    let mut buf = [0; 512];
    buf[0] = cmd;
    let mut e = Encoder::new(Cursor::new(&mut buf[1..]));
    let n = if cmd == MAKE { 4 } else { 2 };
    e.map(n + u64::from(id.is_some()) + u64::from(option.is_some()))
        .unwrap();
    if cmd == MAKE {
        e.u8(1).unwrap().bytes(&[9; 32]).unwrap();
        e.u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str("example.test")
            .unwrap();
        e.u8(3)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&[1])
            .unwrap();
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i32(alg.id()).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
    } else {
        e.u8(1).unwrap().str("example.test").unwrap();
        e.u8(2).unwrap().bytes(&[3; 32]).unwrap();
    }
    if let Some(id) = id {
        e.u8(if cmd == MAKE { 5 } else { 3 })
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap();
        e.str("id").unwrap().bytes(id).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
    }
    if let Some((name, value)) = option {
        e.u8(if cmd == MAKE { 7 } else { 5 })
            .unwrap()
            .map(1)
            .unwrap();
        e.str(name).unwrap().bool(value).unwrap();
    }
    let len = e.writer().position();
    buf[..=len].to_vec()
}

fn auth_data(out: &[u8]) -> &[u8] {
    assert_eq!(out[0], 0);
    let mut d = Decoder::new(&out[1..]);
    assert_eq!(d.map().unwrap(), Some(3));
    assert_eq!(d.u8().unwrap(), 1);
    d.skip().unwrap();
    assert_eq!(d.u8().unwrap(), 2);
    d.bytes().unwrap()
}

fn reject(auth: &mut Authenticator, req: &[u8], error: Error) {
    let mut out = [0xa5; MAX_MESSAGE];
    let mut unused = Counter(0);
    assert_eq!(
        auth.process(req, true, false, &mut unused, &mut out),
        Outcome::Reply(1)
    );
    assert_eq!(out[0], error as u8);
    assert!(out[1..].iter().all(|b| *b == 0));
    assert_eq!(unused.0, 0);
    auth.finish(true);
}

#[test]
fn registration_and_reset_are_transactional() {
    let alg = Algorithm::Es256;
    let mut auth = Authenticator::new(alg);
    let mut rng = Counter(0);
    let mut out = [0; MAX_MESSAGE];
    let create = request(MAKE, alg, None, None);
    assert_eq!(
        auth.process(&create, false, true, &mut rng, &mut out),
        Outcome::NeedsTouch
    );
    assert_eq!(rng.0, 0);
    for commit in [false, true] {
        auth.process(&create, true, true, &mut rng, &mut out);
        assert_eq!(auth_data(&out)[32], 0x41);
        assert_eq!(auth.used, 0);
        auth.finish(commit);
        if !commit {
            assert_eq!(auth.slots[0].secret, [0; 32]);
        }
    }
    let id = auth.slots[0].id;
    let exclude = request(MAKE, alg, Some(&id), None);
    assert_eq!(
        auth.process(&exclude, false, false, &mut rng, &mut out),
        Outcome::NeedsTouch
    );
    reject(&mut auth, &exclude, Error::Excluded);
    reject(&mut auth, &[RESET], Error::NotAllowed);
    assert_eq!(
        auth.process(&[RESET], false, true, &mut rng, &mut out),
        Outcome::NeedsTouch
    );
    for commit in [false, true] {
        assert_eq!(
            auth.process(&[RESET], true, true, &mut rng, &mut out),
            Outcome::Reply(1)
        );
        assert_eq!(out[0], 0);
        assert_eq!(auth.used, 1);
        auth.finish(commit);
    }
    assert_eq!(auth.used, 0);
    assert_eq!(auth.slots[0].secret, [0; 32]);
}

#[test]
fn pq_presence_and_rp_binding() {
    let alg = Algorithm::MlDsa44;
    let mut auth = Authenticator::new(alg);
    let mut rng = Counter(0);
    let mut out = [0; MAX_MESSAGE];
    let create = request(MAKE, alg, None, None);
    assert_eq!(
        auth.process(&create, true, false, &mut rng, &mut out),
        Outcome::Reply(3858)
    );
    let id: [u8; 32] = auth_data(&out)[55..87].try_into().unwrap();
    auth.finish(true);
    reject(
        &mut auth,
        &request(GET, alg, None, None),
        Error::NoCredentials,
    );
    reject(
        &mut auth,
        &request(GET, alg, Some(&[3; 32]), None),
        Error::NoCredentials,
    );
    let mut wrong_rp = request(GET, alg, Some(&id), None);
    wrong_rp[4] ^= 1;
    reject(&mut auth, &wrong_rp, Error::NoCredentials);
    for up in [true, false] {
        let get = request(GET, alg, Some(&id), (!up).then_some(("up", false)));
        if up {
            assert_eq!(
                auth.process(&get, false, false, &mut rng, &mut out),
                Outcome::NeedsTouch
            );
        }
        assert_eq!(
            auth.process(&get, up, false, &mut rng, &mut out),
            Outcome::Reply(2521)
        );
        assert_eq!(auth_data(&out)[32], u8::from(up));
    }
}

#[test]
fn bad_cbor_and_truncation_never_reach_crypto() {
    let alg = Algorithm::Es256;
    let mut auth = Authenticator::new(alg);
    let req = request(MAKE, alg, None, None);
    for end in 1..req.len() {
        reject(&mut auth, &req[..end], Error::InvalidCbor);
    }
    for bad in &[
        &[GET, 0xa1, 1, 0x78, 1, 65][..],        // Nonminimal length
        &[GET, 0xa2, 1, 0, 1, 0],                // Duplicate
        &[MAKE, 0xa2, 2, 0, 1, 0],               // Wrong order
        &[GET, 0xa1, 9, 0xa2, 1, 0, 1, 0],       // Duplicate inside unknown field
        &[GET, 0xa1, 9, 0x81, 0x81, 0x81, 0x80], // Depth 5
        &[GET, 0xbf, 0xff],                      // Indefinite map
        &[GET, 0xa0, 0x00],                      // Trailing byte
        &[GET, 0xa1, 9, 0xc0, 0x60],             // Tagged value
        &[GET, 0xa1, 9, 0x61, 0xff],             // Invalid UTF-8
    ] {
        reject(&mut auth, bad, Error::InvalidCbor);
    }
    reject(&mut auth, &[GET, 0xa1, 1, 0], Error::UnexpectedType);
    reject(&mut auth, &[GET, 0xa0], Error::Missing);
    reject(&mut auth, &[INFO, 0], Error::InvalidLength);
    reject(&mut auth, &[RESET, 0], Error::InvalidLength);
    reject(&mut auth, &[MAKE; MAX_MESSAGE + 1], Error::TooLarge);
}

#[test]
fn unsupported_features_and_full_store_fail_closed() {
    let alg = Algorithm::MlDsa44;
    let mut auth = Authenticator::new(alg);
    reject(
        &mut auth,
        &request(MAKE, Algorithm::Es256, None, None),
        Error::Algorithm,
    );
    for (opt, error) in [
        (("up", false), Error::InvalidOption),
        (("uv", true), Error::InvalidOption),
        (("rk", true), Error::UnsupportedOption),
    ] {
        reject(&mut auth, &request(MAKE, alg, None, Some(opt)), error);
    }
    auth.used = SLOTS;
    reject(&mut auth, &request(MAKE, alg, None, None), Error::Full);
    assert_eq!(auth.used, SLOTS);
}

#[test]
fn entropy_failure_during_id_secret_or_signature_rolls_back() {
    let alg = Algorithm::Es256;
    let mut auth = Authenticator::new(alg);
    let create = request(MAKE, alg, None, None);
    for i in 253..=255 {
        let mut out = [0; MAX_MESSAGE];
        let mut rng = Counter(i);
        assert_eq!(
            auth.process(&create, true, true, &mut rng, &mut out),
            Outcome::Reply(1)
        );
        assert_eq!(out[0], Error::Other as u8);
        auth.finish(true);
        assert_eq!(auth.used, 0);
        assert_eq!(auth.slots[0].secret, [0; 32]);
    }
}

#[test]
fn info_advertises_the_selected_profile_only() {
    for alg in [Algorithm::Es256, Algorithm::MlDsa44] {
        let mut auth = Authenticator::new(alg);
        let mut out = [0; MAX_MESSAGE];
        let Outcome::Reply(len) = auth.process(&[INFO], false, false, &mut Counter(255), &mut out)
        else {
            panic!("GetInfo must not require presence");
        };
        assert_eq!(out[0], 0);
        let mut d = Decoder::new(&out[1..len]);
        assert_eq!(d.map().unwrap(), Some(5));
        assert_eq!(d.u8().unwrap(), 1);
        assert_eq!(d.array().unwrap(), Some(1));
        assert_eq!(d.str().unwrap(), "FIDO_2_0");
        assert_eq!(d.u8().unwrap(), 3);
        assert_eq!(d.bytes().unwrap(), aaguid(alg));
        assert_eq!(d.u8().unwrap(), 4);
        assert_eq!(d.map().unwrap(), Some(3));
        for (key, value) in [("rk", false), ("up", true), ("plat", false)] {
            assert_eq!(d.str().unwrap(), key);
            assert_eq!(d.bool().unwrap(), value);
        }
        assert_eq!(d.u8().unwrap(), 5);
        assert_eq!(d.u16().unwrap(), 4096);
        assert_eq!(d.u8().unwrap(), 10);
        assert_eq!(d.array().unwrap(), Some(1));
        assert_eq!(d.map().unwrap(), Some(2));
        assert_eq!(d.str().unwrap(), "alg");
        assert_eq!(d.i32().unwrap(), alg.id());
        assert_eq!(d.str().unwrap(), "type");
        assert_eq!(d.str().unwrap(), "public-key");
        assert_eq!(d.position(), len - 1);
    }
}

// Exercise the boundary between the IRQ-owned transport, the button and
// the main-loop authenticator. The first ID emitted by Counter is [1; 32].
use crate::{
    device::{Device, Indicator, Link},
    hid::Hid,
};

fn submit(hid: &mut Hid, command: u8, body: &[u8], now: u32) {
    let mut first = [0u8; 64];
    first[..4].copy_from_slice(&if command == 0x86 { u32::MAX } else { 1 }.to_be_bytes());
    first[4] = command;
    first[5..7].copy_from_slice(&(body.len() as u16).to_be_bytes());
    let n = body.len().min(57);
    first[7..7 + n].copy_from_slice(&body[..n]);
    hid.receive(&first, now);
    for (i, part) in body[n..].chunks(59).enumerate() {
        let mut frame = [0u8; 64];
        frame[3] = 1;
        frame[4] = i as u8;
        frame[5..5 + part.len()].copy_from_slice(part);
        hid.receive(&frame, now);
    }
}
fn channel() -> Hid {
    let mut hid = Hid::new();
    submit(&mut hid, 0x86, b"abcdefgh", 0);
    assert_eq!(hid.next_report().unwrap()[18], 1);
    hid
}

#[test]
fn held_button_bounce_timeout_and_reset_window() {
    let alg = Algorithm::Es256;
    let mut dev = Device::new(alg, 0);
    let mut h = channel();
    let mut rng = Counter(0);
    submit(&mut h, 0x90, &request(MAKE, alg, None, None), 0);
    for (t, pressed) in [
        (0, true),
        (100, true),
        (120, false),
        (125, true),
        (500, true),
        (600, false),
        (620, false),
        (650, true),
        (665, false),
    ] {
        assert_eq!(
            dev.step(&mut h, t, pressed, &mut rng, || {}),
            Indicator::Touch
        );
    }
    assert_eq!(rng.0, 0);
    dev.step(&mut h, 30000, false, &mut rng, || {});
    assert_eq!(h.next_report().unwrap()[7], 0x2f);
    for now in [30001, u32::MAX, 0] {
        submit(&mut h, 0x90, &[RESET], now);
        dev.step(&mut h, now, false, &mut rng, || {});
        assert_eq!(h.next_report().unwrap()[7], 0x30);
    }
}

#[test]
fn reset_needs_a_distinct_second_long_press() {
    let mut dev = Device::new(Algorithm::Es256, 0);
    let mut h = channel();
    submit(&mut h, 0x90, &[RESET], 0);
    for (t, pressed) in [
        (0, false),
        (25, false),
        (30, true),
        (60, true),
        (2200, true),
        (2300, false),
        (2330, false),
        (2350, true),
        (4349, true),
    ] {
        assert_eq!(
            dev.step(&mut h, t, pressed, &mut Counter(0), || {}),
            Indicator::Reset
        );
    }
    assert_eq!(
        dev.step(&mut h, 4350, true, &mut Counter(0), || {}),
        Indicator::Idle
    );
    assert_eq!(&h.next_report().unwrap()[4..8], &[0x90, 0, 1, 0]);
}

#[test]
fn cancelled_signing_does_not_install_a_key() {
    // Trigger cancellation at the first transport access after key generation.
    use core::cell::Cell;
    struct SignRng<'a> {
        counter: Counter,
        used: &'a Cell<bool>,
    }
    impl Entropy for SignRng<'_> {
        fn fill(&mut self, out: &mut [u8]) -> bool {
            self.used.set(true);
            self.counter.fill(out)
        }
    }
    struct Hook<'a> {
        hid: Hid,
        sign: &'a Cell<bool>,
    }
    impl Link for Hook<'_> {
        fn access<T>(&mut self, f: impl FnOnce(&mut Hid) -> T) -> T {
            if self.sign.replace(false) {
                submit(&mut self.hid, 0x91, &[], 70);
            }
            f(&mut self.hid)
        }
    }
    let sign = Cell::new(false);
    let alg = Algorithm::MlDsa44;
    let mut dev = Device::new(alg, 0);
    let mut h = Hook {
        hid: channel(),
        sign: &sign,
    };
    let mut rng = SignRng {
        counter: Counter(0),
        used: &sign,
    };
    submit(&mut h.hid, 0x90, &request(MAKE, alg, None, None), 0);
    for (t, pressed) in [(0, false), (25, false), (40, true), (70, true)] {
        dev.step(&mut h, t, pressed, &mut rng, || {});
    }
    assert_eq!(rng.counter.0, 3);
    assert_eq!(&h.hid.next_report().unwrap()[4..8], &[0x90, 0, 1, 0x2d]);
    submit(
        &mut h.hid,
        0x90,
        &request(GET, alg, Some(&[1; 32]), None),
        80,
    );
    dev.step(&mut h, 80, false, &mut rng, || {});
    assert_eq!(h.hid.next_report().unwrap()[7], 0x2e);
}

#[test]
fn raw_pad_registration_requires_a_fresh_uninterrupted_gesture() {
    use crate::pad::{Level, Sensor};
    let clear = Some([2, 4]);
    let held = Some([9, 11]);
    let mut pad = Sensor::new(0);
    let mut dev = Device::new(Algorithm::Es256, 0);
    let mut h = channel();
    let mut rng = Counter(0);
    for t in 0..1800 {
        let level = pad.sample(t, if t < 1600 { clear } else { held });
        assert_eq!(dev.step(&mut h, t, level, &mut rng, || {}), Indicator::Idle);
    }
    assert_eq!(pad.sample(1800, held), Level::Contact);
    submit(
        &mut h,
        0x90,
        &request(MAKE, Algorithm::Es256, None, None),
        1801,
    );
    let mut now = 1801;
    for (pair, ms) in [
        (held, 200), // Already held at submission.
        (clear, 200),
        (held, 200),
        (None, 1), // Lost edge invalidates this contact even if released next.
        (clear, 200),
        (held, 200),
        (clear, 90), // Release must be stable before approval.
    ] {
        for _ in 0..ms {
            let level = pad.sample(now, pair);
            assert_eq!(
                dev.step(&mut h, now, level, &mut rng, || {}),
                Indicator::Touch
            );
            now += 1;
        }
    }
    assert_eq!(rng.0, 0);
    assert_eq!(&h.next_report().unwrap()[4..8], &[0xbb, 0, 1, 2]);
    for t in now..now + 30 {
        dev.step(&mut h, t, pad.sample(t, clear), &mut rng, || {});
    }
    let reply = h.next_report().unwrap();
    assert_eq!(reply[4], 0x90);
    assert_eq!(reply[7], 0);
    assert!(rng.0 > 0);
}

mod persistence {
    use super::*;
    use crate::device::RestoreError;
    use core::cell::RefCell;
    use core::result::Result as StdResult;

    // Simulate IRQ activity inside both storage calls. Any concurrent access
    // to a locked HID or premature publication of success fails the test.
    struct Wire<'a>(&'a RefCell<Hid>);
    impl Link for Wire<'_> {
        fn access<T>(&mut self, f: impl FnOnce(&mut Hid) -> T) -> T {
            f(&mut self.0.borrow_mut())
        }
    }

    #[derive(PartialEq)]
    enum Event {
        Normal,
        ReadError,
        StageError,
        CommitError,
        MirrorError,
        CancelStage,
        CancelCommit,
        ResetCommit,
    }
    struct Card<'a> {
        wire: &'a RefCell<Hid>,
        active: [u8; PLAIN],
        staged: [u8; PLAIN],
        event: Event,
        calls: [u8; 3],
    }
    impl<'a> Card<'a> {
        fn new(wire: &'a RefCell<Hid>) -> Self {
            Self {
                wire,
                active: [0; PLAIN],
                staged: [0; PLAIN],
                event: Event::Normal,
                calls: [0; 3],
            }
        }
        fn still_processing(&self, now: u32) {
            let mut h = self.wire.borrow_mut();
            h.tick(now);
            assert_eq!(&h.next_report().unwrap()[4..8], &[0xbb, 0, 1, 1]);
            assert!(h.next_report().is_none());
        }
    }
    impl Store for Card<'_> {
        fn restore(&mut self, plain: &mut [u8; PLAIN]) -> StdResult<(), ()> {
            self.calls[0] += 1;
            plain.copy_from_slice(&self.active);
            (self.event != Event::ReadError).then_some(()).ok_or(())
        }
        fn stage(&mut self, plain: &[u8; PLAIN], _: &mut impl Entropy) -> StdResult<(), ()> {
            self.calls[1] += 1;
            self.still_processing(2500);
            self.staged.copy_from_slice(plain);
            match self.event {
                Event::StageError => return Err(()),
                Event::CancelStage => submit(&mut self.wire.borrow_mut(), 0x91, &[], 2510),
                _ => {}
            }
            Ok(())
        }
        fn commit(&mut self) -> StdResult<(), ()> {
            self.calls[2] += 1;
            self.still_processing(2700);
            match self.event {
                Event::CommitError => return Err(()),
                Event::CancelCommit => submit(&mut self.wire.borrow_mut(), 0x91, &[], 2710),
                Event::ResetCommit => self.wire.borrow_mut().bus_reset(),
                _ => {}
            }
            self.active.copy_from_slice(&self.staged);
            (self.event != Event::MirrorError).then_some(()).ok_or(())
        }
    }

    fn exchange(dev: &mut Device, card: &mut Card<'_>, cmd: u8) -> Option<u8> {
        let body = match cmd {
            MAKE => request(MAKE, ALG, None, None),
            GET => request(GET, ALG, Some(&[1; 32]), None),
            _ => Vec::from([cmd]),
        };
        let mut wire = Wire(card.wire);
        submit(&mut wire.0.borrow_mut(), 0x90, &body, 0);
        let mut rng = Counter(0);
        for (t, level) in [
            (0, false),
            (25, false),
            (40, true),
            (70, true),
            (100, false),
            (130, false),
            (150, true),
            (2200, true),
        ] {
            if dev.step_with_store(&mut wire, t, level, &mut rng, || {}, card) == Indicator::Idle {
                break;
            }
        }
        let mut h = wire.0.borrow_mut();
        let first = h.next_report()?;
        assert_eq!(first[4], 0x90);
        while h.next_report().is_some() {}
        Some(first[7])
    }
    const ALG: Algorithm = Algorithm::Es256;
    fn boot(card: &mut Card<'_>) -> Device {
        let mut dev = Device::new(ALG, 0);
        dev.restore(card).unwrap();
        dev
    }

    #[test]
    fn cold_boot_preserves_registration_and_reset_without_read_side_writes() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0));
        assert_eq!(card.active[0], 1);
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, INFO), Some(0));
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0));
        assert_eq!(card.calls, [2, 1, 1]);
        assert_eq!(exchange(&mut dev, &mut card, RESET), Some(0));
        assert_eq!(card.active, [0; PLAIN]);
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0x2e));
        assert_eq!(card.calls, [3, 2, 2]);
    }

    #[test]
    fn no_writes_or_fallback_when_unrestored_or_faulted() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = Device::new(ALG, 0);
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0x7f));
        assert_eq!(card.calls, [0; 3]);
        card.event = Event::ReadError;
        assert_eq!(dev.restore(&mut card), Err(RestoreError::Storage));
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0x7f));
        assert_eq!(dev.restore(&mut card), Err(RestoreError::State));
        assert_eq!(card.calls, [1, 0, 0]);
        for event in [Event::StageError, Event::CommitError] {
            let mut card = Card::new(&wire);
            let mut dev = boot(&mut card);
            card.event = event;
            assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0x7f));
            assert_eq!(
                card.calls,
                [1, 1, u8::from(card.event == Event::CommitError)]
            );
            assert_eq!(card.active, [0; PLAIN]);
            let before = card.calls;
            assert_eq!(exchange(&mut dev, &mut card, RESET), Some(0x7f));
            assert_eq!(card.calls, before);
            let mut h = wire.borrow_mut();
            submit(&mut h, 0x90, &[INFO], 0);
            dev.step(&mut *h, 0, false, &mut Counter(0), || {});
            assert_eq!(h.next_report().unwrap()[7], 0x7f);
        }
    }

    #[test]
    fn ambiguous_reset_blocks_old_ram_keys_until_authenticated_reload() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0));
        card.event = Event::MirrorError;
        assert_eq!(exchange(&mut dev, &mut card, RESET), Some(0x7f));
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0x7f));
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0x2e));
    }

    #[test]
    fn cancel_before_publish_preserves_keys_but_late_cancel_cannot_undo_commit() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = boot(&mut card);
        card.event = Event::CancelStage;
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0x2d));
        assert_eq!(card.calls, [1, 1, 0]);
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0x2e));
        card.event = Event::CancelCommit;
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0));
        card.event = Event::CancelStage;
        assert_eq!(exchange(&mut dev, &mut card, RESET), Some(0x2d));
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0));
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0));
    }

    #[test]
    fn bus_reset_during_commit_loses_only_the_reply() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = boot(&mut card);
        card.event = Event::ResetCommit;
        assert_eq!(exchange(&mut dev, &mut card, MAKE), None);
        wire.replace(channel());
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0));
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, GET), Some(0));
    }

    #[test]
    fn bad_counts_padding_keys_and_duplicate_ids_reject_the_entire_snapshot() {
        let wire = RefCell::new(channel());
        let mut card = Card::new(&wire);
        let mut dev = boot(&mut card);
        assert_eq!(exchange(&mut dev, &mut card, MAKE), Some(0));
        let good = card.active;
        for case in 0..5 {
            card.active = good;
            match case {
                0 => card.active[0] = 33,
                1 => card.active[PLAIN - 1] = 1,
                2 => card.active[65..97].fill(0xff), // out-of-range P-256 scalar
                _ => {
                    card.active[0] = 2;
                    card.active.copy_within(1..97, 97);
                    if case == 3 {
                        card.active[161..193].fill(3);
                    } else {
                        card.active[97..129].fill(4);
                    }
                }
            }
            let mut dev = Device::new(ALG, 0);
            assert_eq!(dev.restore(&mut card), Err(RestoreError::Malformed));
            assert_eq!(exchange(&mut dev, &mut card, GET), Some(0x7f));
        }
    }
}
