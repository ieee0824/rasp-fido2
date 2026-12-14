//! Host register model for exercising the actual transfer state machine.
//! No analog PHY, timing or peripheral side effects outside the cases below.
use super::super::{Event, Usb};
use super::*;
use std::{cell::RefCell, collections::VecDeque};

#[derive(Default)]
struct Bus {
    regs: std::collections::BTreeMap<usize, u32>,
    rx: VecDeque<u32>,
    data: VecDeque<u32>,
    tx: Vec<u8>,
    time: u32,
}
thread_local!(static BUS: RefCell<Bus> = RefCell::default());

pub fn read(reg: usize) -> u32 {
    BUS.with_borrow_mut(|b| match reg {
        GINTSTS if !b.rx.is_empty() => RXFLVL | b.regs.get(&GINTSTS).copied().unwrap_or(0),
        GRXSTSP => b.rx.pop_front().unwrap(),
        FIFO0 => b.data.pop_front().unwrap(),
        GRSTCTL => 1 << 31,  // AHB idle and flush / reset complete
        0x918 | 0x938 => 64, // Tx FIFO free space
        _ => *b.regs.get(&reg).unwrap_or(&0),
    })
}
pub fn write(reg: usize, value: u32) {
    BUS.with_borrow_mut(|b| match reg {
        GRSTCTL if value & (1 << 4) != 0 => {
            b.rx.clear();
            b.data.clear();
        }
        GINTSTS | GOTGINT => *b.regs.entry(reg).or_default() &= !value,
        FIFO0 | FIFO1 => b.tx.extend_from_slice(&value.to_le_bytes()),
        _ => {
            b.regs.insert(reg, value);
        }
    });
}
pub fn micros() -> u32 {
    BUS.with_borrow_mut(|b| {
        b.time += 1;
        b.time
    })
}
pub fn delay_us(_: u32) {}
pub fn power_on() -> Result<(), &'static str> {
    BUS.with_borrow_mut(|b| *b = Bus::default());
    let mut reply = mailbox::REQUEST;
    reply[1] = 0x8000_0000;
    reply[4] = 0x8000_0008;
    reply[6] = 1;
    mailbox::validate(reply)
}
fn packet(ep: u32, kind: u32, data: &[u8]) {
    BUS.with_borrow_mut(|b| {
        b.rx.push_back(ep | kind << 17 | (data.len() as u32) << 4);
        for chunk in data.chunks(4) {
            let mut padded = [0; 4];
            padded[..chunk.len()].copy_from_slice(chunk);
            b.data.push_back(u32::from_le_bytes(padded));
        }
        b.rx.push_back(ep | (if kind == 6 { 4 } else { 3 }) << 17);
    });
}
fn setup(usb: &mut Usb, req: [u8; 8]) -> Option<Event> {
    // Host ACKed the previous EP0 transfer.
    write(IN0, read(IN0) & !ENABLE);
    packet(0, 6, &req);
    usb.poll()
}

#[test]
fn enumerate_hid_and_echo_one_packet_then_reset() {
    let mut usb = Usb::new().unwrap();
    assert!(usb.ready());
    assert_eq!(usb.progress(), 1);
    BUS.with_borrow_mut(|b| {
        b.regs.insert(GINTSTS, USBRST);
    });
    assert!(matches!(usb.poll(), Some(Event::Reset)));
    assert_eq!(usb.progress(), 2);
    assert!(!usb.send(&[1; 64]));
    setup(&mut usb, [0x80, 6, 0, 1, 0, 0, 8, 0]);
    BUS.with_borrow_mut(|b| assert_eq!(std::mem::take(&mut b.tx), &[18, 1, 0, 2, 0, 0, 0, 64]));
    setup(&mut usb, [0, 5, 5, 0, 0, 0, 0, 0]);
    assert_eq!(read(DCFG) >> 4 & 127, 5);
    assert_eq!(usb.progress(), 7);
    assert!(matches!(
        setup(&mut usb, [0, 9, 1, 0, 0, 0, 0, 0]),
        Some(Event::Reset)
    ));
    assert_eq!(usb.progress(), 8);
    let bytes = std::array::from_fn(|i| i as u8);
    packet(1, 2, &bytes[..63]);
    assert!(usb.poll().is_none());
    packet(1, 2, &bytes);
    assert!(matches!(usb.poll(),Some(Event::Report(data)) if data == bytes));
    assert!(usb.send(&bytes));
    assert!(!usb.send(&bytes)); // pending IN not overwritten
    BUS.with_borrow(|b| assert_eq!(b.tx, bytes));
    BUS.with_borrow_mut(|b| {
        b.regs.insert(GINTSTS, USBRST);
    });
    assert!(matches!(usb.poll(), Some(Event::Reset)));
    assert_eq!(read(DCFG) >> 4 & 127, 0);
    assert!(!usb.send(&bytes));
}

#[test]
fn control_output_report_rejects_short_transfer_and_recovers() {
    let mut usb = Usb::new().unwrap();
    setup(&mut usb, [0, 9, 1, 0, 0, 0, 0, 0]);
    let req = [0x21, 9, 0, 2, 0, 0, 64, 0];
    setup(&mut usb, req);
    assert_eq!(read(OUT0 + SIZE), ONE_PACKET | 64);
    packet(0, 2, &[3; 63]);
    assert!(usb.poll().is_none());
    assert_ne!(read(IN0) & STALL, 0);
    setup(&mut usb, req);
    packet(0, 2, &[5; 64]);
    assert!(matches!(usb.poll(),Some(Event::Report(data)) if data == [5;64]));
    assert_eq!(read(IN0) & STALL, 0);
    assert!(usb.poll().is_none());
}

#[test]
fn lost_vbus_invalidates_pending_reports_before_transmission() {
    let mut usb = Usb::new().unwrap();
    setup(&mut usb, [0, 9, 1, 0, 0, 0, 0, 0]);
    BUS.with_borrow_mut(|b| {
        b.regs.insert(GOTGINT, SESSION_END);
    });
    assert!(!usb.send(&[7; 64]));
    assert!(matches!(usb.poll(), Some(Event::Reset)));
    assert!(!usb.send(&[7; 64]));
    assert!(usb.poll().is_none());
}

#[test]
fn reset_and_address_pending_together_preserve_setup() {
    let mut usb = Usb::new().unwrap();
    assert_eq!(read(GINTMSK), USBRST | ENUMDONE | RXFLVL);
    assert_eq!(read(GAHBCFG), 1);
    assert_eq!(read(OUT0 + SIZE), (1 << 29) | ONE_PACKET | 8);
    BUS.with_borrow_mut(|b| {
        b.regs.insert(GINTSTS, USBRST | ENUMDONE);
    });
    packet(0, 6, &[0, 5, 12, 0, 0, 0, 0, 0]);
    assert!(matches!(usb.poll(), Some(Event::Reset)));
    assert_eq!(usb.progress(), 2);
    assert!(usb.poll().is_none());
    assert_eq!(usb.progress(), 7);
    assert_eq!((read(DCFG) >> 4) & 127, 12);
    assert_eq!(read(IN0 + SIZE), ONE_PACKET);
    assert_ne!(read(IN0) & ENABLE, 0);
}

#[test]
fn distinguish_speed_rx_and_setup_completion() {
    let mut usb = Usb::new().unwrap();
    BUS.with_borrow_mut(|b| {
        b.regs.insert(GINTSTS, ENUMDONE);
    });
    usb.poll();
    assert_eq!(usb.progress(), 3);
    BUS.with_borrow_mut(|b| b.rx.push_back(1 << 17));
    usb.poll();
    assert_eq!(usb.progress(), 4);
    packet(0, 6, &[0x80, 6, 0, 1, 0, 0, 8, 0]);
    let done = BUS.with_borrow_mut(|b| b.rx.pop_back().unwrap());
    usb.poll();
    assert_eq!(usb.progress(), 5);
    BUS.with_borrow_mut(|b| b.rx.push_back(done));
    usb.poll();
    assert_eq!(usb.progress(), 6);
}
