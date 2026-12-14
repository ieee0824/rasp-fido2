//! BCM2835 eMMC (SDHCI), SDHC/SDXC, native 1-bit PIO only.
//!
//! Zero W normally uses SDHOST for the slot under Linux so that SDHCI can
//! service Wi-Fi. We do not use Wi-Fi. Disconnect that pin group before
//! routing SD1 to the slot. No filesystem, partition or write policy here.
//! See BCM2835 ARM Peripherals chapters 5 and 6, and Linux sdhci-iproc.c.
use crate::board::{delay_us, micros};
use core::arch::asm;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use fido_core::volume::Disk;

const GPIO: usize = 0x2020_0000;
const MAIL: usize = 0x2000_b880;
const SD: usize = 0x2030_0000;
const BLOCK: usize = SD + 4;
const ARG: usize = SD + 8;
const CMD: usize = SD + 12;
const RESP: usize = SD + 0x10;
const DATA: usize = SD + 0x20;
const STATUS: usize = SD + 0x24;
const CTRL0: usize = SD + 0x28;
const CTRL1: usize = SD + 0x2c;
const INT: usize = SD + 0x30;
const MASK: usize = SD + 0x34;
const EN: usize = SD + 0x38;
const CTRL2: usize = SD + 0x3c;

const CMD_DONE: u32 = 1;
const TRANSFER_DONE: u32 = 2;
const WRITE_READY: u32 = 1 << 4;
const READ_READY: u32 = 1 << 5;
const ERRORS: u32 = 0xffff_8000;
const R1_ERRORS: u32 = 0xfff9_a008;
const READY_FOR_DATA: u32 = 1 << 8;
const TRAN: u32 = 4 << 9;

#[inline]
fn barrier() {
    // ARMv6 DMB. The USB ISR may access other peripherals between calls.
    unsafe {
        asm!("mcr p15, 0, {z}, c7, c10, 5", z=in(reg) 0u32, options(nostack, preserves_flags));
    }
}
#[inline]
fn reg(addr: usize) -> u32 {
    barrier();
    // All callers use aligned registers within BCM2835 peripheral space.
    unsafe { read_volatile(addr as *const u32) }
}
#[inline]
fn put(addr: usize, v: u32) {
    barrier();
    unsafe {
        write_volatile(addr as *mut u32, v);
    }
}

// Same-address writes within two SD clocks may be lost. Leave >4
// cycles at the slow identification clock. DATA is a streaming FIFO.
fn ctl(addr: usize, value: u32) {
    put(addr, value);
    delay_us(25);
}

fn wait(addr: usize, bits: u32, value: u32, us: u32) -> Result<(), ()> {
    let start = micros();
    while reg(addr) & bits != value {
        if micros().wrapping_sub(start) >= us {
            return Err(());
        }
    }
    Ok(())
}

#[repr(C, align(32))]
struct Property([u32; 8]);
// The firmware can keep ownership after a timeout. Do not put this on
// the stack or reuse for USB. Card::open is called once during boot.
static mut MESSAGE: Property = Property([0; 8]);
#[cfg(all(feature = "bound", not(feature = "qemu-test")))]
static mut SERIAL_MESSAGE: Property = Property([0; 8]);

fn property(tag: u32, id: u32, value: u32) -> Result<u32, ()> {
    let [echo, result] = exchange(addr_of_mut!(MESSAGE), tag, id, value)?;
    (echo == id).then_some(result).ok_or(())
}

/// Read the board identifier once during single-core startup. It is public,
/// and must not be treated as a secret or a source of entropy.
#[cfg(all(feature = "bound", not(feature = "qemu-test")))]
pub fn board_serial() -> Result<u64, &'static str> {
    // GET_BOARD_SERIAL has no request payload. Start with zeros so firmware
    // that only updates the response length cannot supply a usable identity.
    let [lo, hi] = exchange(addr_of_mut!(SERIAL_MESSAGE), 0x0001_0004, 0, 0)
        .map_err(|_| "Serial mailbox fault\n")?;
    let serial = u64::from(lo) | (u64::from(hi) << 32);
    match serial {
        0 | 0xffff_ffff | u64::MAX => Err("Board serial unavailable\n"),
        _ => Ok(serial),
    }
}

fn exchange(buffer: *mut Property, tag: u32, id: u32, value: u32) -> Result<[u32; 2], ()> {
    let p = buffer.cast::<[u32; 8]>();
    let request = p as u32 | 0x4000_0008;
    // Single-core boot, D-cache off, shared L2 bus alias, property channel 8.
    unsafe {
        write_volatile(p, [32, 0, tag, 8, 0, id, value, 0]);
    }
    wait(MAIL + 0x38, 1 << 31, 0, 500_000)?;
    unsafe {
        asm!("mcr p15, 0, {z}, c7, c10, 4", z=in(reg) 0u32, options(nostack, preserves_flags));
    }
    put(MAIL + 0x20, request);
    let start = micros();
    while micros().wrapping_sub(start) < 1_000_000 {
        if reg(MAIL + 0x18) & (1 << 30) == 0 && reg(MAIL) == request {
            barrier();
            let result = unsafe { read_volatile(p) };
            if result[0] == 32
                && result[1] == 0x8000_0000
                && result[2] == tag
                && result[3] == 8
                && result[4] == 0x8000_0008
            {
                return Ok([result[5], result[6]]);
            }
            return Err(());
        }
    }
    Err(())
}

fn function(pin: u32, mode: u32) {
    let fsel = GPIO + 4 * (pin / 10) as usize;
    let shift = 3 * (pin % 10);
    put(fsel, (reg(fsel) & !(7 << shift)) | (mode << shift));
}
fn pins() {
    // Disconnect both SD1 pin groups first. GPIO47 is the ACT LED.
    for pin in (34..=39).chain(48..=53) {
        function(pin, 0);
    }
    // SD_CLK no pull, CMD and DAT0..3 pulled high. GPPUDCLK1 uses pin-32.
    for (pull, mask) in [(0, 1 << 16), (2, 0x1f << 17)] {
        put(GPIO + 0x94, pull);
        delay_us(5);
        put(GPIO + 0x9c, mask);
        delay_us(5);
        put(GPIO + 0x94, 0);
        put(GPIO + 0x9c, 0);
    }
    // ALT3 = SD1. Configure the CMD and DAT lines before SD_CLK.
    for pin in (48..=53).rev() {
        function(pin, 7);
    }
}

fn clock(hz: u32, target: u32) -> Result<(), ()> {
    wait(STATUS, 3, 0, 500_000)?;
    ctl(CTRL1, reg(CTRL1) & !4);
    // SDHCI v3 divided clock. bits 7:6 encode divider bits 9:8.
    let d = hz.div_ceil(2 * target);
    if !(1..=1023).contains(&d) {
        return Err(());
    }
    let cfg = 1 | (0xe << 16) | ((d & 255) << 8) | ((d >> 8) << 6);
    ctl(CTRL1, cfg);
    wait(CTRL1, 2, 2, 500_000)?;
    ctl(CTRL1, cfg | 4);
    delay_us(2_000); // at least 74 clocks before GO_IDLE_STATE
    Ok(())
}

fn completion(bits: u32) -> Result<(), ()> {
    let start = micros();
    loop {
        let status = reg(INT);
        if status & ERRORS != 0 || micros().wrapping_sub(start) >= 1_000_000 {
            return Err(());
        }
        if status & bits == bits {
            // W1C only our bit. FIFO-ready can arrive with CMD_DONE.
            ctl(INT, bits);
            return Ok(());
        }
    }
}

fn command(index: u32, arg: u32) -> Result<u32, ()> {
    const R1: u32 = (2 << 16) | (1 << 19) | (1 << 20);
    const R2: u32 = (1 << 16) | (1 << 19);
    const R3: u32 = 2 << 16;
    const DATA_PRESENT: u32 = 1 << 21;
    let flags = match index {
        0 => 0,
        2 | 9 => R2,
        41 => R3,
        7 => R1 | (1 << 16), // R1b
        3 | 8 | 13 | 55 => R1,
        17 => R1 | DATA_PRESENT | (1 << 4),
        24 => R1 | DATA_PRESENT,
        _ => return Err(()),
    };
    let inhibit = if matches!(index, 7 | 17 | 24) { 3 } else { 1 };
    wait(STATUS, inhibit, 0, 500_000)?;
    ctl(INT, u32::MAX);
    if flags & DATA_PRESENT != 0 {
        ctl(BLOCK, (1 << 16) | 512);
    }
    ctl(ARG, arg);
    // Transfer mode + command must be a single aligned 32-bit write.
    ctl(CMD, (index << 24) | flags);
    completion(CMD_DONE)?;
    let r = reg(RESP);
    if matches!(index, 7 | 13 | 17 | 24 | 55) && r & R1_ERRORS != 0 {
        return Err(());
    }
    if index == 7 {
        // A controller may omit the busy IRQ if DAT0 never went low.
        wait(STATUS, 2, 0, 500_000)?;
        if reg(INT) & ERRORS != 0 {
            return Err(());
        }
    }
    Ok(r)
}

pub struct Card {
    rca: u32,
    count: u64,
    usable: bool,
}

impl Card {
    /// Call once after board::init, before USB or other mailbox users start.
    /// No media writes, even in recovery. Only block-addressed SDHC/SDXC.
    pub fn open() -> Result<Self, &'static str> {
        if property(0x28001, 0, 3).map_err(|_| "SD power mailbox\n")? & 3 != 1 {
            return Err("SD power\n");
        }
        let hz = property(0x30002, 1, 0).map_err(|_| "SD clock mailbox\n")?;
        if !(10_000_000..=500_000_000).contains(&hz) {
            return Err("SD base clock\n");
        }
        // Reinitialize after VideoCore. No assumptions about RCA, bus width,
        // clock rate, or stale transfer state left by the bootloader.
        ctl(CTRL1, 1 << 24);
        wait(CTRL1, 7 << 24, 0, 1_000_000).map_err(|_| "SD host reset\n")?;
        ctl(CTRL0, 0); // default timing, 1-bit (slot supply is fixed on Zero W)
        ctl(CTRL2, 0);
        pins();
        clock(hz, 400_000).map_err(|_| "SD ID clock\n")?;
        ctl(EN, 0);
        ctl(INT, u32::MAX);
        ctl(MASK, 0x017f_0033); // command/data errors, ready, transfer/command done

        // BCM2835 has unreliable card-detect. Probe using CMD8.
        command(0, 0).map_err(|_| "SD CMD0\n")?;
        delay_us(2_000);
        if command(8, 0x1aa).map_err(|_| "SD CMD8\n")? & 0xfff != 0x1aa {
            return Err("SD voltage\n");
        }
        let start = micros();
        loop {
            command(55, 0).map_err(|_| "SD CMD55\n")?;
            let ocr = command(41, 0x40ff_8000).map_err(|_| "SD ACMD41\n")?;
            if ocr & (1 << 31) != 0 {
                if ocr & (1 << 30) == 0 {
                    return Err("SDHC required\n");
                }
                break;
            }
            if micros().wrapping_sub(start) > 2_000_000 {
                return Err("SD card busy\n");
            }
            delay_us(10_000);
        }
        command(2, 0).map_err(|_| "SD CMD2\n")?;
        let r6 = command(3, 0).map_err(|_| "SD CMD3\n")?;
        let rca = r6 & 0xffff_0000;
        if rca == 0 || r6 & 0xe000 != 0 {
            return Err("SD RCA\n");
        }
        command(9, rca).map_err(|_| "SD CMD9\n")?;
        // SDHCI strips the last 8 bits (CRC7 and end bit) from R2.
        // CSD_STRUCTURE [127:126] -> RESP3[23:22]; C_SIZE [69:48] -> RESP1[29:8].
        if (reg(RESP + 12) >> 22) & 3 != 1 {
            return Err("SD CSD version\n");
        }
        let size = (reg(RESP + 4) >> 8) & 0x003f_ffff;
        let count = (u64::from(size) + 1) * 1024;
        command(7, rca).map_err(|_| "SD CMD7\n")?;
        let card = Self {
            rca,
            count,
            usable: true,
        };
        card.wait_ready().map_err(|_| "SD select\n")?;
        clock(hz, 12_500_000).map_err(|_| "SD data clock\n")?;
        Ok(card)
    }

    fn wait_ready(&self) -> Result<(), ()> {
        let start = micros();
        loop {
            let status = command(13, self.rca)?;
            if status & (0xf << 9 | READY_FOR_DATA) == TRAN | READY_FOR_DATA {
                return Ok(());
            }
            if micros().wrapping_sub(start) > 1_000_000 {
                return Err(());
            }
            delay_us(1000);
        }
    }

    // Invalidate the handle on any failed transfer. Never retry a partially
    // completed write or allow later I/O to reuse its controller state.
    fn start(&mut self, index: u32, lba: u32, ready: u32) -> Result<(), ()> {
        if !self.usable || u64::from(lba) >= self.count {
            return Err(());
        }
        self.usable = false;
        command(index, lba)?;
        completion(ready)
    }
}

impl Disk for Card {
    fn sectors(&self) -> u64 {
        self.count
    }

    fn read(&mut self, lba: u32, sector: &mut [u8; 512]) -> Result<(), ()> {
        self.start(17, lba, READ_READY)?;
        for out in sector.as_chunks_mut::<4>().0 {
            *out = reg(DATA).to_le_bytes();
        }
        completion(TRANSFER_DONE)?;
        self.usable = true;
        Ok(())
    }

    fn write(&mut self, lba: u32, sector: &[u8; 512]) -> Result<(), ()> {
        self.start(24, lba, WRITE_READY)?;
        for word in sector.as_chunks::<4>().0 {
            put(DATA, u32::from_le_bytes(*word));
        }
        completion(TRANSFER_DONE)?;
        self.wait_ready()?;
        self.usable = true;
        Ok(())
    }
}
