//! Initial Zero W, BCM2835 only. Physical registers and ordering follow
//! https://datasheets.raspberrypi.com/bcm2835/bcm2835-peripherals.pdf
//! sections 1.3, 6, 7, 12 and 13. The MMU and data cache remain off.

use core::arch::{asm, global_asm};
use core::ptr::{addr_of, read_volatile, write_volatile};

global_asm!(include_str!("boot.S"), options(raw));

const ST: usize = 0x2000_3000;
const IRQ: usize = 0x2000_b200;
const RNG: usize = 0x2010_4000;
const GPIO: usize = 0x2020_0000;
const UART: usize = 0x2020_1000;
const TIMER1: u32 = 1 << 1;
const BUTTON: u32 = 17;
const LED: u32 = 27;

// ARMv6 DMB. Also a compiler barrier. MMIO from unrelated BCM peripherals
// can arrive out of order, particularly when IRQ and main use different ones.
#[inline(always)]
fn barrier() {
    unsafe {
        asm!("mcr p15, 0, {zero}, c7, c10, 5", zero = in(reg) 0u32,
             options(nostack, preserves_flags));
    }
}

// These private helpers are used only with aligned, physical MMIO addresses.
#[inline(always)]
fn read(addr: usize) -> u32 {
    barrier();
    let result = unsafe { read_volatile(addr as *const u32) };
    barrier();
    result
}

#[inline(always)]
fn write(addr: usize, val: u32) {
    barrier();
    unsafe { write_volatile(addr as *mut u32, val) }
    barrier();
}

fn function(pin: u32, mode: u32) {
    let addr = GPIO + (pin / 10) as usize * 4;
    let shift = (pin % 10) * 3;
    write(addr, (read(addr) & !(7 << shift)) | (mode << shift));
}

pub fn init() {
    // Unmask the timer and USB only after main has installed the bus state.
    write(IRQ + 0x0c, 0); // FIQ control
    write(IRQ + 0x1c, u32::MAX);
    write(IRQ + 0x20, u32::MAX);
    write(IRQ + 0x24, 0xff);

    led(false);
    // GPIO27 is adjacent to the pad. Keep it as an input on touch boards.
    function(LED, if cfg!(feature = "touch") { 0 } else { 1 });
    function(BUTTON, 0);
    // Pull up the active-low input, even if the external pull-up is absent.
    write(GPIO + 0x94, 2);
    delay_us(5);
    write(GPIO + 0x98, 1 << BUTTON);
    delay_us(5);
    write(GPIO + 0x94, 0);
    write(GPIO + 0x98, 0);

    // PL011 TX only. 48 MHz (config.txt) / (16 * 115200) = 26 + 3/64.
    write(UART + 0x30, 0);
    function(14, 4); // ALT0
    write(UART + 0x38, 0);
    write(UART + 0x44, 0x7ff);
    write(UART + 0x24, 26);
    write(UART + 0x28, 3);
    write(UART + 0x2c, 0x70); // 8N1 with FIFO
    write(UART + 0x30, 0x101);

    // BCM2835 RNG hardware warm-up. See Linux drivers/char/hw_random/bcm2835-rng.c.
    write(RNG, 0);
    write(RNG + 4, 0x0004_0000);
    write(RNG, 1);
}

/// Only non-sensitive static diagnostics belong on this TX line.
pub fn write_str(s: &str) {
    for b in s.bytes() {
        let start = micros();
        while read(UART + 0x18) & (1 << 5) != 0 {
            if micros().wrapping_sub(start) >= 2_000 {
                return;
            }
        }
        write(UART, b as u32);
    }
}

/// Raw RNG output only. The caller must health-check and condition it.
pub fn rng_word() -> Option<u32> {
    let start = micros();
    while read(RNG + 4) >> 24 == 0 {
        if micros().wrapping_sub(start) >= 250_000 {
            return None;
        }
    }
    Some(read(RNG + 8))
}

#[cfg(not(any(feature = "qemu-test", feature = "touch")))]
pub fn button() -> bool {
    read(GPIO + 0x34) & (1 << BUTTON) == 0
}

/// Switch only the weak pulls, never the pin direction. The BCM2835 pull
/// clock must stay asserted for 150 cycles even if the edge arrives earlier.
#[cfg(all(feature = "touch", not(feature = "qemu-test")))]
pub fn pad_read() -> Option<[u8; 2]> {
    const BIT: u32 = 1 << BUTTON;
    const LEVEL: usize = GPIO + 0x34;
    fn edge(high: bool) -> Option<u8> {
        let target = if high { BIT } else { 0 };
        write(GPIO + 0x94, if high { 2 } else { 1 });
        delay_us(5);
        write(GPIO + 0x98, BIT);
        // Same peripheral throughout this burst. No timer reads or barriers
        // between polls. An interrupt can shorten a count, so use medians.
        let mut count = 0;
        while count < fido_core::pad::LIMIT {
            if unsafe { read_volatile(LEVEL as *const u32) } & BIT == target {
                break;
            }
            count += 1;
        }
        delay_us(5);
        write(GPIO + 0x94, 0);
        write(GPIO + 0x98, 0);
        delay_us(15);
        (read(LEVEL) & BIT == target).then_some(count)
    }

    let started_high = read(LEVEL) & BIT != 0;
    let down = edge(false);
    let up = edge(true); // Always restore pull-up, including after a bad edge.
    started_high.then_some([down?, up?])
}

/// Onboard active-low GPIO47, configured at ARM entry by boot.S.
pub fn act(on: bool) {
    write(GPIO + if on { 0x2c } else { 0x20 }, 1 << 15);
}

pub fn led(on: bool) {
    if !cfg!(feature = "touch") {
        write(GPIO + if on { 0x1c } else { 0x28 }, 1 << LED);
    }
}

/// Free-running low word, wrapping every ~71.6 min. Use wrapping_sub.
pub fn micros() -> u32 {
    read(ST + 4)
}

/// Milliseconds modulo 2^32. Dividing just the low word would break timeouts
/// at the microsecond counter rollover.
pub fn millis() -> u32 {
    loop {
        let high = read(ST + 8);
        let low = micros();
        if high == read(ST + 8) {
            return ((((high as u64) << 32) | low as u64) / 1_000) as u32;
        }
    }
}

pub fn delay_us(us: u32) {
    let start = micros();
    while micros().wrapping_sub(start) < us {
        core::hint::spin_loop();
    }
}

pub fn enable_irqs() {
    arm_timer();
    // BCM2835 GPU IRQ 9 is the USB controller (IRQ bank 1).
    let usb = if cfg!(feature = "qemu-test") {
        0
    } else {
        1 << 9
    };
    write(IRQ + 0x10, TIMER1 | usb);
    unsafe { asm!("cpsie i", options(nostack, preserves_flags)) }
}

/// Call at IRQ entry. The free-running timer continues while IRQs are masked,
/// so schedule from now instead of relying on a count of interrupts.
pub fn ack_timer_irq() {
    if read(ST) & TIMER1 != 0 {
        arm_timer();
    }
}

fn arm_timer() {
    loop {
        write(ST, TIMER1); // write one to clear
        let now = micros();
        write(ST + 0x10, now.wrapping_add(1_000));
        if micros().wrapping_sub(now) < 1_000 {
            break;
        }
    }
}

/// Single-core critical section. Restore the prior IRQ mask so nesting works.
/// The panic strategy is abort and FIQ remains masked throughout.
#[inline]
pub fn with_irqs_disabled<R>(f: impl FnOnce() -> R) -> R {
    let cpsr: u32;
    unsafe {
        asm!("mrs {state}, cpsr", "cpsid i", state = out(reg) cpsr,
            options(nostack, preserves_flags));
    }
    let result = f();
    if cpsr & (1 << 7) == 0 {
        unsafe { asm!("cpsie i", options(nostack, preserves_flags)) }
    }
    result
}

/// Diagnostic only. A guard detects overwrite after the fact, not all overflow.
pub fn stack_guards_ok() -> bool {
    extern "C" {
        static __irq_bottom: u32;
        static __svc_bottom: u32;
    }
    // The linker reserves these low words and boot.S initializes them.
    unsafe {
        read_volatile(addr_of!(__irq_bottom)) == 0xa55a_9669
            && read_volatile(addr_of!(__svc_bottom)) == 0xa55a_9669
    }
}

// Only the emulator build enables UART input. Hardware builds are TX-only.
#[cfg(feature = "qemu-test")]
pub mod test_port {
    use super::*;
    pub fn enable() {
        write(UART + 0x30, 0x301);
    }
    pub fn get() -> Option<u8> {
        if read(UART + 0x18) & 0x10 == 0 {
            Some(read(UART) as u8)
        } else {
            None
        }
    }
    pub fn put(byte: u8) {
        while read(UART + 0x18) & 0x20 != 0 {
            core::hint::spin_loop();
        }
        write(UART, byte as u32);
    }
}
