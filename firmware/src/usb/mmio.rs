use super::mailbox;
pub use crate::board::{delay_us, micros};
use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};

const BASE: usize = 0x2098_0000;
const MAILBOX: usize = 0x2000_b880;
#[inline]
pub fn read(reg: usize) -> u32 {
    // SAFETY: module-private callers use aligned constant DWC2 register offsets.
    unsafe { read_volatile((BASE + reg) as *const u32) }
}
#[inline]
pub fn write(reg: usize, value: u32) {
    // SAFETY: as for read(); these registers are not RAM or shared Rust data.
    unsafe { write_volatile((BASE + reg) as *mut u32, value) }
}
// Keep the buffer separate from the stack even if firmware replies late.
// https://github.com/raspberrypi/firmware/wiki/Mailbox-property-interface
#[repr(C, align(32))]
struct Message([u32; 8]);
static mut POWER: Message = Message([0; 8]);

pub fn power_on() -> Result<(), &'static str> {
    let p = addr_of_mut!(POWER).cast::<[u32; 8]>();
    let address = mailbox::channel_word(p as u32);
    let start = micros();
    // SAFETY: boot only, IRQ masked. No ARM D-cache. Keep the buffer reserved
    // even on timeout: VideoCore might still write a late response.
    unsafe {
        write_volatile(p, mailbox::REQUEST);
        while read_volatile((MAILBOX + 0x38) as *const u32) & (1 << 31) != 0 {
            if micros().wrapping_sub(start) >= 500_000 {
                return Err("Mailbox full\n");
            }
        }
        // ARMv6 DSB before ringing the doorbell, DMB after matching the reply.
        asm!("mcr p15, 0, {z}, c7, c10, 4", z=in(reg) 0u32, options(nostack, preserves_flags));
        write_volatile((MAILBOX + 0x20) as *mut u32, address);
        let sent = micros();
        let mut other = false;
        while micros().wrapping_sub(sent) < 1_000_000 {
            if read_volatile((MAILBOX + 0x18) as *const u32) & (1 << 30) != 0 {
                continue;
            }
            if read_volatile(MAILBOX as *const u32) != address {
                other = true;
                continue;
            }
            asm!("mcr p15, 0, {z}, c7, c10, 5", z=in(reg) 0u32, options(nostack, preserves_flags));
            return mailbox::validate(read_volatile(p));
        }
        if other {
            Err("Mailbox mismatch\n")
        } else {
            Err("Mailbox timeout\n")
        }
    }
}
