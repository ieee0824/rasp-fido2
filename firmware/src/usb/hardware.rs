//! BCM2835 DWC2, device mode, slave (programmed I/O) transfers.
//! Register references: Linux drivers/usb/dwc2/hw.h, Circle's dwhci.h.
//! The ARM MMU and D-cache must be off. No DMA. IRQ 9 signals reset, speed detection and RX FIFO activity.
//! Access only from a single, serialized USB service context.
#[cfg(not(test))]
#[path = "mmio.rs"]
mod io;
#[cfg(test)]
#[path = "register_test.rs"]
mod io;
#[path = "mailbox.rs"]
mod mailbox;
use io::{delay_us, micros, power_on};
pub use io::{read, write};

pub const GOTGINT: usize = 0x004;
pub const SESSION_END: u32 = 1 << 2;
const GAHBCFG: usize = 0x008;
const GINTMSK: usize = 0x018;
const GUSBCFG: usize = 0x00c;
const GRSTCTL: usize = 0x010;
pub const GINTSTS: usize = 0x014;
pub const GRXSTSP: usize = 0x020;
pub const DCFG: usize = 0x800;
pub const DCTL: usize = 0x804;
pub const IN0: usize = 0x900;
pub const IN1: usize = 0x920;
pub const OUT0: usize = 0xb00;
pub const OUT1: usize = 0xb20;
pub const INT: usize = 8;
const SIZE: usize = 16;
const FIFO0: usize = 0x1000;
const FIFO1: usize = 0x2000;

pub const USBRST: u32 = 1 << 12;
pub const ENUMDONE: u32 = 1 << 13;
pub const RXFLVL: u32 = 1 << 4;
pub const DISCONNECT: u32 = 1 << 29;
pub const SOFT_DISCONNECT: u32 = 1 << 1;
pub const STALL: u32 = 1 << 21;
pub const SET_DATA0: u32 = 1 << 28;
const ENABLE: u32 = 1 << 31;
const DISABLE: u32 = 1 << 30;
const SET_NAK: u32 = 1 << 27;
const CLEAR_NAK: u32 = 1 << 26;
const ACTIVE: u32 = 1 << 15;
const INTERRUPT: u32 = 3 << 18;
const ONE_PACKET: u32 = 1 << 19;

pub fn modify(reg: usize, clear: u32, set: u32) {
    write(reg, (read(reg) & !clear) | set);
}

fn wait(reg: usize, mask: u32, expected: u32, timeout_us: u32) -> bool {
    let start = micros();
    while read(reg) & mask != expected {
        if micros().wrapping_sub(start) >= timeout_us {
            return false;
        }
    }
    true
}

fn flush(command: u32) -> bool {
    write(GRSTCTL, command);
    let done = wait(GRSTCTL, (1 << 5) | (1 << 4), 0, 1_000);
    delay_us(1);
    done
}

fn flush_tx(fifo: u32) -> bool {
    flush((1 << 5) | fifo << 6)
}

pub fn init() -> Result<(), &'static str> {
    power_on()?;
    if !wait(GRSTCTL, 1 << 31, 1 << 31, 100_000) {
        return Err("USB AHB idle fault\n");
    }
    // Select 8-bit UTMI+ before the reset latches the PHY settings.
    modify(GUSBCFG, (1 << 3) | (1 << 4) | (1 << 6), 0);
    write(GRSTCTL, 1);
    if !wait(GRSTCTL, 1, 0, 10_000) {
        return Err("USB soft reset fault\n");
    }
    // Let the PHY settle after soft reset, and check the AHB again before
    // programming FIFO registers (Linux dwc2_core_reset, Circle Reset).
    delay_us(100_000);
    if !wait(GRSTCTL, 1 << 31, 1 << 31, 10_000) {
        return Err("USB post-reset fault\n");
    }
    write(GAHBCFG, 0); // PIO only, mask IRQ while initializing
    if read(GAHBCFG) & (1 << 5) != 0 {
        return Err("USB DMA fault\n");
    }

    // Force peripheral mode on the 8-bit UTMI+ PHY. No SRP/HNP, TRDT = 9.
    modify(GUSBCFG, (1 << 29) | 0x3f58, (1 << 30) | (9 << 10) | 7);
    delay_us(25_000);
    write(0xe00, 0); // PCGCCTL, enable PHY and core clocks
    delay_us(40_000);
    if !wait(GINTSTS, 1, 0, 100_000) {
        return Err("USB peripheral mode fault\n");
    }
    write(DCTL, SOFT_DISCONNECT);
    write(DCFG, (1 << 18) | 1); // EPMISCNT=1, FS on the HS-capable PHY
    write(GINTMSK, 0);
    write(0x024, 512); // GRXFSIZ, words
    write(0x028, (64 << 16) | 512); // EP0 Tx
    write(0x104, (64 << 16) | 576); // EP1 Tx
                                    // Only flush the shared Rx FIFO with the pull-up disconnected. A
                                    // bus reset and the first SETUP may already be pending together.
    if !flush(1 << 4) || !bus_reset() {
        return Err("USB FIFO reset fault\n");
    }
    modify(DCTL, 0, 1 << 11); // DCTL.PWRONPRGDONE, as in Linux dwc2 gadget
    delay_us(10);
    modify(DCTL, 1 << 11, 0);
    delay_us(3_000);
    write(GINTSTS, !0);
    // Only route sources handled by poll(). Endpoint summary IRQs are
    // unnecessary: in slave mode transfer status words arrive via RXFLVL.
    write(GINTMSK, USBRST | ENUMDONE | RXFLVL);
    write(GAHBCFG, 1); // global interrupt enable, DMA stays off
    write(DCTL, 1 << 8 | 1 << 10); // clear soft disconnect and global NAKs
    Ok(())
}

pub fn bus_reset() -> bool {
    modify(DCFG, 0x7f << 4, 0);
    for ep in [IN0, IN1, OUT0, OUT1] {
        let cancel = if ep == IN1 && read(ep) & ENABLE != 0 {
            DISABLE
        } else {
            0
        };
        write(ep, SET_NAK | cancel);
        write(ep + INT, !0);
    }
    if !flush_tx(0x10) {
        return false;
    }
    write(0x81c, 0x10001); // DAINTMSK: EP0 IN and OUT
    write(0x810, 9); // DIEPMSK: timeout and completion
    write(0x814, 9); // DOEPMSK: setup and completion
    write(IN0, ACTIVE); // EP0 encodes MPS=64 as zero
    arm_setup();
    true
}

pub fn configure(enabled: bool) -> bool {
    if read(IN1) & ENABLE != 0 {
        modify(IN1, 0, SET_NAK | DISABLE);
        if !wait(IN1, ENABLE, 0, 1_000) {
            return false;
        }
    }
    if !flush_tx(1) {
        return false;
    }
    write(IN1 + INT, !0);
    write(OUT1 + INT, !0);
    let flags = if enabled {
        ACTIVE | INTERRUPT | 64 | SET_DATA0
    } else {
        0
    };
    write(IN1, flags | SET_NAK | 1 << 22); // dedicated Tx FIFO 1
    write(OUT1, flags | SET_NAK);
    if enabled {
        arm_out(OUT1);
    }
    true
}

/// The initial SETUP transaction is always exactly eight bytes. Do not
/// arm an HID data transfer until a SET_REPORT request has been decoded.
pub fn arm_setup() {
    write(OUT0 + SIZE, (1 << 29) | ONE_PACKET | 8);
    write(OUT0, ACTIVE | CLEAR_NAK | ENABLE);
}

pub fn arm_out(ep: usize) {
    write(ep + SIZE, ONE_PACKET | 64);
    modify(ep, STALL | SET_NAK, ENABLE | CLEAR_NAK);
}

pub fn transmit(ep: usize, data: &[u8]) -> bool {
    if read(ep) & (ENABLE | STALL) != 0 || read(ep + 0x18) & 0xffff < data.len().div_ceil(4) as u32
    {
        return false;
    }
    write(ep + INT, !0);
    write(ep + SIZE, ONE_PACKET | data.len() as u32);
    modify(ep, SET_NAK, ENABLE | CLEAR_NAK);
    let fifo = if ep == IN0 { FIFO0 } else { FIFO1 };
    for chunk in data.chunks(4) {
        let mut word = [0; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        write(fifo, u32::from_le_bytes(word));
    }
    true
}

pub fn receive(count: usize) -> [u8; 64] {
    // Drain the entire packet even if malformed. Caller rejects a wrong length.
    let mut bytes = [0; 64];
    for i in 0..count.div_ceil(4) {
        let word = read(FIFO0);
        if i < 16 {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    bytes
}
