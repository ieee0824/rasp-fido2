//! Pi Zero W USB device. Poll from one context only. One packet per endpoint
//! is outstanding; EP1 OUT NAKs between a completed report and the next arm.
//! No busy wait depends on a host acknowledging or sending a USB packet.
#[path = "usb/control.rs"]
mod control;
#[path = "usb/hardware.rs"]
mod hardware;

use control::{Action, Control};
use hardware::*;

pub enum Event {
    Reset,
    Report([u8; 64]),
}

pub struct Usb {
    live: bool,
    progress: u8,
    control: Control,
    setup: Option<[u8; 8]>,
    accepting_set_report: bool,
    ep0_data: Option<[u8; 64]>,
    ep1_data: Option<[u8; 64]>,
}

impl Usb {
    /// Called once, after the board timer starts, before IRQs are unmasked.
    pub fn new() -> Result<Self, &'static str> {
        init()?;
        Ok(Self {
            live: true,
            progress: 1,
            control: Control::default(),
            setup: None,
            accepting_set_report: false,
            ep0_data: None,
            ep1_data: None,
        })
    }

    /// ACT pulse count. Track the furthest enumeration stage since disconnect.
    pub fn progress(&self) -> u8 {
        if self.control.configured {
            8
        } else {
            self.progress
        }
    }

    pub fn ready(&self) -> bool {
        self.live
    }

    fn reset_state(&mut self) {
        self.control = Control::default();
        self.setup = None;
        self.accepting_set_report = false;
        self.ep0_data = None;
        self.ep1_data = None;
    }

    fn fault(&mut self) -> Option<Event> {
        self.reset_state();
        self.live = false;
        modify(DCTL, 0, SOFT_DISCONNECT);
        Some(Event::Reset)
    }

    /// Consume only when true. EPENA stays set until the host ACKs the packet.
    pub fn send(&mut self, report: &[u8; 64]) -> bool {
        self.live
            && self.control.configured
            && !self.control.in_halt
            && read(GINTSTS) & (USBRST | DISCONNECT) == 0
            && read(GOTGINT) & SESSION_END == 0
            && transmit(IN1, report)
    }

    pub fn poll(&mut self) -> Option<Event> {
        if !self.live {
            return None;
        }
        // Bound work per IRQ, including malformed packets.
        for _ in 0..8 {
            let status = read(GINTSTS);
            // Device-mode VBUS loss is also signalled via GOTGINT, including
            // on boards that stay powered after the data cable is removed.
            let otg = read(GOTGINT);
            if otg != 0 {
                write(GOTGINT, otg);
            }
            if status & (USBRST | DISCONNECT) != 0 || otg & SESSION_END != 0 {
                write(GINTSTS, status & (USBRST | DISCONNECT));
                self.reset_state();
                if status & DISCONNECT != 0 || otg & SESSION_END != 0 {
                    self.progress = 1;
                } else {
                    self.progress = self.progress.max(2);
                }
                if !bus_reset() {
                    return self.fault();
                }
                return Some(Event::Reset);
            }
            if status & ENUMDONE != 0 {
                self.progress = self.progress.max(3);
                write(GINTSTS, ENUMDONE);
                modify(DCTL, 0, (1 << 8) | (1 << 10)); // clear global NAKs
            }
            if status & RXFLVL == 0 {
                break;
            }

            // Pop exactly one receive status. The shared FIFO holds payload
            // words only for SETUP_RX (6) and OUT_RX (2), in this same order.
            self.progress = self.progress.max(4);
            let rx = read(GRXSTSP);
            let ep = rx & 15;
            let n = ((rx >> 4) & 0x7ff) as usize;
            match ((rx >> 17) & 15, ep) {
                (6, _) => {
                    let data = receive(n);
                    self.setup = if ep == 0 && n == 8 {
                        self.progress = self.progress.max(5);
                        Some(data[..8].try_into().unwrap())
                    } else {
                        None
                    };
                    self.accepting_set_report = false;
                    self.ep0_data = None;
                }
                (4, 0) => {
                    write(OUT0 + INT, (1 << 3) | (1 << 15)); // SETUP done
                    if let Some(event) = self.setup_done() {
                        return Some(event);
                    }
                }
                (2, _) => {
                    let data = receive(n);
                    if ep == 1 {
                        self.ep1_data = (n == 64).then_some(data);
                    } else if ep == 0 && self.accepting_set_report {
                        self.ep0_data = (n == 64).then_some(data);
                    }
                }
                (3, 1) => {
                    write(OUT1 + INT, 1);
                    let packet = self.ep1_data.take();
                    if self.control.configured && !self.control.out_halt {
                        arm_out(OUT1);
                        if let Some(data) = packet {
                            return Some(Event::Report(data));
                        }
                    }
                }
                (3, 0) => {
                    write(OUT0 + INT, 1);
                    arm_setup();
                    if self.accepting_set_report {
                        self.accepting_set_report = false;
                        if let Some(data) = self.ep0_data.take() {
                            if transmit(IN0, &[]) {
                                return Some(Event::Report(data));
                            }
                        }
                        stall_control();
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn setup_done(&mut self) -> Option<Event> {
        if self.setup.is_some() {
            self.progress = self.progress.max(6);
        }
        let action = self
            .setup
            .take()
            .map_or(Action::Stall, |p| self.control.decode(p));
        // A new SETUP supersedes a previous control transfer, even after a stall.
        modify(IN0, STALL, 0);
        if action == Action::ReceiveReport {
            arm_out(OUT0);
        } else {
            arm_setup();
        }
        let mut event = None;
        let sent = match action {
            Action::Data(data) => transmit(IN0, data),
            Action::Byte(byte) => transmit(IN0, &[byte]),
            Action::Status(halted) => transmit(IN0, &[halted as u8, 0]),
            Action::Address(address) => {
                // The DWC2 latches DAD for the next transaction after status.
                modify(DCFG, 0x7f << 4, (address as u32) << 4);
                let sent = transmit(IN0, &[]);
                if sent {
                    self.progress = 7;
                }
                sent
            }
            Action::Configure(enabled) => {
                if !configure(enabled) {
                    return self.fault();
                }
                self.ep1_data = None;
                self.control = Control {
                    configured: enabled,
                    ..Control::default()
                };
                event = Some(Event::Reset);
                transmit(IN0, &[])
            }
            Action::Halt { input, halt } => {
                let ep = if input { IN1 } else { OUT1 };
                if input {
                    self.control.in_halt = halt;
                } else {
                    self.control.out_halt = halt;
                    self.ep1_data = None;
                }
                if halt {
                    modify(ep, 0, STALL);
                } else {
                    modify(ep, STALL, SET_DATA0);
                    if !input {
                        arm_out(OUT1);
                    }
                }
                transmit(IN0, &[])
            }
            Action::SetIdle(duration) => {
                self.control.idle = duration;
                transmit(IN0, &[])
            }
            Action::ReceiveReport => {
                self.accepting_set_report = true;
                return None;
            }
            Action::Stall => false,
        };
        if !sent {
            stall_control();
        }
        event
    }
}

fn stall_control() {
    modify(IN0, 0, STALL);
    modify(OUT0, 0, STALL);
}
