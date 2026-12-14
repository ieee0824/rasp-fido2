//! BCM2835 customer OTP read only, rows 36 through 43. Call at boot with
//! D-cache off and exclusive use of the VideoCore property mailbox.
//! https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#write-and-read-customer-otp-values

use crate::board::micros;
use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

const MAIL: usize = 0x2000_b880;
#[path = "otp/protocol.rs"]
mod protocol;
use protocol::REQUEST;

#[repr(C, align(64))]
struct Message([u32; 16]);
static mut MESSAGE: Message = Message([0; 16]);
static BUSY: AtomicBool = AtomicBool::new(false);

fn drain() {
    // ARMv6 DSB, including a compiler memory barrier.
    unsafe {
        asm!("mcr p15, 0, {z}, c7, c10, 4", z=in(reg) 0u32, options(nostack, preserves_flags));
    }
}

fn reg(addr: usize) -> u32 {
    drain();
    // Only aligned BCM2835 mailbox registers are used here.
    unsafe { read_volatile(addr as *const u32) }
}

/// Return the eight little-endian customer words without logging them.
/// All zeros means only that zeros were returned. It does not prove the
/// rows are writable, unlocked, or safe to use as a key.
pub fn read() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err("OTP mailbox unavailable\n");
    }
    let start = micros();
    while reg(MAIL + 0x38) & (1 << 31) != 0 {
        if micros().wrapping_sub(start) >= 500_000 {
            BUSY.store(false, Ordering::Release);
            return Err("OTP mailbox full\n");
        }
    }

    let p = addr_of_mut!(MESSAGE).cast::<[u32; 16]>();
    // Shared L2 alias, property channel 8.
    let request = p as u32 | 0x4000_0008;
    // BUSY gives us exclusive use until we hand this buffer to VideoCore.
    unsafe {
        write_volatile(p, REQUEST);
        drain();
        write_volatile((MAIL + 0x20) as *mut u32, request);
    }
    let start = micros();
    loop {
        if reg(MAIL + 0x18) & (1 << 30) == 0 && reg(MAIL) == request {
            break;
        }
        if micros().wrapping_sub(start) >= 1_000_000 {
            // A late DMA reply is possible. Quarantine this static buffer
            // for the rest of this boot. Never reuse it or read its data.
            return Err("OTP mailbox timeout\n");
        }
    }
    drain();

    // Matching reply returned ownership. Avoid copying a secret-bearing
    // 64-byte response onto the stack. Wipe even malformed replies.
    let word = |i: usize| unsafe { read_volatile(p.cast::<u32>().add(i)) };
    let mut scratch = Zeroizing::new([0u8; 32]);
    let result = if protocol::decode(word, &mut scratch) {
        Ok(scratch.clone())
    } else {
        Err("OTP mailbox invalid reply\n")
    };
    for i in 0..16 {
        unsafe { write_volatile(p.cast::<u32>().add(i), 0) };
    }
    drain();
    BUSY.store(false, Ordering::Release);
    result
}
