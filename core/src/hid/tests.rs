use super::*;
use std::vec::Vec;

fn frame(cid: u32, cmd: u8, body: &[u8]) -> [u8; 64] {
    let mut report = [0; 64];
    report[..4].copy_from_slice(&cid.to_be_bytes());
    report[4] = cmd;
    report[5..7].copy_from_slice(&(body.len() as u16).to_be_bytes());
    let n = body.len().min(57);
    report[7..7 + n].copy_from_slice(&body[..n]);
    report
}

fn continuation(cid: u32, seq: u8, bytes: &[u8]) -> [u8; 64] {
    let mut report = [0; 64];
    report[..4].copy_from_slice(&cid.to_be_bytes());
    report[4] = seq;
    report[5..5 + bytes.len()].copy_from_slice(bytes);
    report
}

fn fragments(cid: u32, cmd: u8, bytes: &[u8]) -> Vec<[u8; 64]> {
    let mut result = std::vec![frame(cid, cmd, bytes)];
    for (seq, part) in bytes[bytes.len().min(57)..].chunks(59).enumerate() {
        result.push(continuation(cid, seq as u8, part));
    }
    result
}

fn allocate(hid: &mut Hid) -> u32 {
    hid.receive(&frame(BROADCAST, INIT, b"12345678"), 0);
    let response = hid.next_report().unwrap();
    assert_eq!(&response[..15], b"\xff\xff\xff\xff\x86\0\x1112345678");
    let cid = u32::from_be_bytes(response[15..19].try_into().unwrap());
    assert!(!matches!(cid, 0 | BROADCAST));
    assert_eq!(&response[19..24], &[2, 0, 1, 0, 0x0c]);
    assert_eq!(&response[24..], &[0; 40]);
    cid
}

#[test]
fn channel_allocation_and_validation() {
    let mut hid = Hid::new();
    let a = allocate(&mut hid);
    let b = allocate(&mut hid);
    assert_ne!(a, b);
    for cid in [0, BROADCAST, 0xffff_fffe] {
        hid.receive(&frame(cid, PING, &[]), 0);
        assert_eq!(
            hid.next_report(),
            Some(frame(cid, ERROR, &[INVALID_CHANNEL]))
        );
    }
    for (cmd, len, err) in [
        (INIT, 7, INVALID_LEN),
        (INIT, 9, INVALID_LEN),
        (CBOR, 0, INVALID_LEN),
        (0x83, 1, INVALID_CMD),
        (ERROR, 1, INVALID_CMD),
    ] {
        hid.receive(&frame(a, cmd, &[0; 9][..len]), 0);
        assert_eq!(hid.next_report(), Some(frame(a, ERROR, &[err])));
    }

    for _ in 0..3 {
        allocate(&mut hid);
    }
    hid.receive(&frame(a, PING, &[]), 0);
    assert_eq!(hid.next_report(), Some(frame(a, ERROR, &[INVALID_CHANNEL])));
    hid.receive(&frame(b, PING, &[]), 0);
    assert_eq!(hid.next_report(), Some(frame(b, PING, &[])));
}

#[test]
fn ping_boundaries_padding_and_backpressure() {
    let mut hid = Hid::new();
    let cid = allocate(&mut hid);
    for n in [0, 1, 57, 58, 116, 117, 4096, 4097] {
        let data: Vec<_> = (0..n).map(|i| i as u8).collect();
        let reports = fragments(cid, PING, &data);
        for report in &reports {
            hid.receive(report, 0);
        }
        if n > 4096 {
            assert_eq!(hid.next_report(), Some(frame(cid, ERROR, &[INVALID_LEN])));
        } else {
            for report in reports {
                assert!(!hid.try_send(|out| {
                    assert_eq!(out, &report);
                    false
                }));
                assert_eq!(hid.next_report(), Some(report));
            }
        }
        assert!(hid.next_report().is_none());
        assert!(hid.request().is_none());
    }
    let mut padded = frame(cid, PING, &[0x42]);
    padded[8..].fill(0xff);
    hid.receive(&padded, 0);
    assert_eq!(hid.next_report(), Some(frame(cid, PING, &[0x42])));
}

#[test]
fn timeout_sequence_and_spurious_continuations() {
    let mut hid = Hid::new();
    let cid = allocate(&mut hid);
    let other = allocate(&mut hid);
    hid.receive(&continuation(cid, 0, &[1]), 0);
    assert!(hid.next_report().is_none());
    let first = frame(cid, CBOR, &[0; 58]);
    hid.receive(&first, 0);
    hid.receive(&continuation(other, 0, &[1]), 100);
    assert!(hid.request().is_none());
    assert!(hid.next_report().is_none());
    hid.receive(&continuation(cid, 1, &[1]), 110);
    assert_eq!(hid.next_report(), Some(frame(cid, ERROR, &[INVALID_SEQ])));
    hid.receive(&first, u32::MAX - 99);
    hid.tick(399);
    assert!(hid.next_report().is_none());
    hid.receive(&continuation(cid, 0, &[1]), 400);
    assert_eq!(hid.next_report(), Some(frame(cid, ERROR, &[MSG_TIMEOUT])));
    assert!(hid.request().is_none());
    assert!(hid.next_report().is_none());
}

#[test]
fn cancellation_invalidates_only_the_matching_cbor_request() {
    let mut hid = Hid::new();
    let cid = allocate(&mut hid);
    let other = allocate(&mut hid);
    hid.receive(&frame(cid, CBOR, &[1]), 0);
    let token = hid.request().unwrap().0;
    hid.tick(99);
    assert!(hid.next_report().is_none());
    hid.tick(100);
    assert_eq!(
        hid.next_report(),
        Some(frame(cid, KEEPALIVE, &[PROCESSING]))
    );
    hid.waiting_for_touch(token);
    assert_eq!(hid.next_report(), Some(frame(cid, KEEPALIVE, &[UP_NEEDED])));
    hid.tick(200);
    assert_eq!(hid.next_report(), Some(frame(cid, KEEPALIVE, &[UP_NEEDED])));
    hid.receive(&frame(other, CANCEL, &[]), 200);
    hid.receive(&frame(cid, CANCEL, &[1]), 201);
    assert!(hid.next_report().is_none());
    assert_eq!(hid.request(), Some((token, &[1][..])));
    hid.processing(token);
    assert_eq!(
        hid.next_report(),
        Some(frame(cid, KEEPALIVE, &[PROCESSING]))
    );
    hid.receive(&frame(cid, CANCEL, &[]), 300);
    assert!(hid.request().is_none());
    assert!(!hid.respond(token, &[0]));
    assert_eq!(hid.next_report(), Some(frame(cid, CBOR, &[0x2d])));
    hid.receive(&frame(cid, CANCEL, &[]), 301);
    assert!(hid.next_report().is_none());
}

#[test]
fn resynchronization_and_reset_reject_stale_results() {
    let mut hid = Hid::new();
    let cid = allocate(&mut hid);
    hid.receive(&frame(cid, CBOR, &[1]), 0);
    let first = hid.request().unwrap().0;
    hid.waiting_for_touch(first);
    hid.receive(&frame(cid, INIT, b"abcdefgh"), 1);
    let reply = hid.next_report().unwrap();
    assert_eq!(&reply[7..15], b"abcdefgh");
    assert_eq!(&reply[15..19], &cid.to_be_bytes());
    assert!(hid.next_report().is_none());
    hid.receive(&frame(cid, CBOR, &[2]), 2);
    let second = hid.request().unwrap().0;
    assert!(!hid.respond(first, &[0]));
    assert_ne!(first, second);
    hid.bus_reset();
    assert!(hid.next_report().is_none());
    hid.receive(&frame(cid, PING, &[]), 10);
    assert_eq!(
        hid.next_report(),
        Some(frame(cid, ERROR, &[INVALID_CHANNEL]))
    );
    let new = allocate(&mut hid);
    hid.receive(&frame(new, CBOR, &[4]), 20);
    let third = hid.request().unwrap().0;
    assert_ne!(third, second);
    assert!(!hid.respond(second, &[0]));
    assert!(hid.respond(third, &[0; 100]));
    assert!(hid.next_report().is_some());
    hid.receive(&frame(new, INIT, b"abcdefgh"), 30);
    assert_eq!(hid.next_report().unwrap()[4], INIT);
    assert!(hid.next_report().is_none());
}

#[test]
fn competing_channels_cannot_modify_an_active_transaction() {
    let mut hid = Hid::new();
    let cid = allocate(&mut hid);
    let other = allocate(&mut hid);
    let input = [0x11; 4096];
    let reports = fragments(cid, CBOR, &input);
    hid.receive(&reports[0], 0);
    hid.receive(&frame(other, PING, &[]), 5);
    assert_eq!(
        hid.next_report(),
        Some(frame(other, ERROR, &[CHANNEL_BUSY]))
    );
    for report in &reports[1..] {
        assert!(hid.request().is_none());
        hid.receive(report, 10);
    }
    let (token, incoming) = hid.request().unwrap();
    assert_eq!(incoming, input);
    hid.receive(&frame(other, INIT, b"abcdefgh"), 20);
    assert_eq!(
        hid.next_report(),
        Some(frame(other, ERROR, &[CHANNEL_BUSY]))
    );
    let payload = [0x55; 3858];
    assert!(hid.respond(token, &payload));
    let replies = fragments(cid, CBOR, &payload);
    assert_eq!(replies.len(), 66);
    assert_eq!(hid.next_report(), Some(replies[0]));
    hid.receive(&frame(BROADCAST, INIT, b"12345678"), 30);
    assert_eq!(
        hid.next_report(),
        Some(frame(BROADCAST, ERROR, &[CHANNEL_BUSY]))
    );
    for report in &replies[1..] {
        assert_eq!(hid.next_report(), Some(*report));
    }
    assert!(hid.next_report().is_none());
    hid.receive(&frame(other, PING, &[]), 40);
    assert_eq!(hid.next_report(), Some(frame(other, PING, &[])));
}

#[test]
fn durability_boundary_stops_cancel_but_not_keepalive_or_resync() {
    let mut h = Hid::new();
    let cid = allocate(&mut h);
    h.receive(&frame(cid, CBOR, &[1]), 0);
    let token = h.request().unwrap().0;
    assert!(!h.begin_commit(token + 1));
    assert!(h.begin_commit(token));
    assert!(!h.begin_commit(token));
    h.receive(&frame(cid, CANCEL, &[]), 10);
    assert!(h.next_report().is_none());
    h.tick(100);
    assert_eq!(h.next_report(), Some(frame(cid, KEEPALIVE, &[PROCESSING])));
    h.receive(&frame(cid, INIT, b"abcdefgh"), 120);
    assert!(!h.respond(token, &[0]));
    assert_eq!(h.next_report().unwrap()[4], INIT);
    assert!(h.next_report().is_none());
}
