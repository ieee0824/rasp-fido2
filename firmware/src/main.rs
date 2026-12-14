#![no_std]
#![no_main]

mod board;
#[cfg(all(feature = "otp", not(feature = "qemu-test")))]
mod otp;
#[cfg(feature = "persist")]
mod sd;
#[cfg(not(feature = "qemu-test"))]
mod usb;
#[cfg(feature = "qemu-test")]
#[path = "test_uart.rs"]
mod usb;

use core::cell::{RefCell, UnsafeCell};
#[cfg(not(all(feature = "touch", feature = "qemu-test")))]
use fido_core::device::Indicator;
use fido_core::{
    crypto,
    device::{Device, Link},
    entropy::Conditioned,
    hid::Hid,
    Algorithm,
};
use usb::{Event, Usb};

const PROFILE: Algorithm = if cfg!(feature = "pq") {
    Algorithm::MlDsa44
} else {
    Algorithm::Es256
};

struct Bus {
    usb: Usb,
    hid: Hid,
}

struct Shared(UnsafeCell<RefCell<Option<Bus>>>);
// SAFETY: One ARM11 core, FIQ masked. access() masks IRQ before even forming
// a reference. RefCell prevents accidental reentrant mutable borrows.
unsafe impl Sync for Shared {}
impl Shared {
    fn access<R>(&self, f: impl FnOnce(&mut Option<Bus>) -> R) -> R {
        board::with_irqs_disabled(|| {
            let cell = unsafe { &*self.0.get() };
            f(&mut cell.borrow_mut())
        })
    }
}
static BUS: Shared = Shared(UnsafeCell::new(RefCell::new(None)));
#[cfg(all(feature = "touch", not(feature = "qemu-test")))]
static PAD_LED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(all(feature = "touch", not(feature = "qemu-test")))]
fn indicate_pad(now: u32, level: fido_core::pad::Level, mode: Indicator) {
    use fido_core::pad::Level;
    let on = match level {
        Level::Calibrating => now % 200 < 100,
        Level::Invalid => now % 2000 < 600 && now % 200 < 80,
        Level::Contact => false,
        Level::Clear | Level::Between => match mode {
            Indicator::Idle => level == Level::Clear || now % 1000 < 900,
            Indicator::Touch => now % 500 < 250,
            Indicator::Reset => now % 160 < 80,
        },
    };
    PAD_LED.store(on, core::sync::atomic::Ordering::Relaxed);
}

struct LinkHandle;
impl Link for LinkHandle {
    fn access<R>(&mut self, f: impl FnOnce(&mut Hid) -> R) -> R {
        BUS.access(|slot| f(&mut slot.as_mut().unwrap().hid))
    }
}

#[no_mangle]
pub extern "C" fn rust_irq() {
    board::ack_timer_irq();
    BUS.access(|slot| {
        let Some(Bus { usb, hid }) = slot else {
            return;
        };
        let now = board::millis();
        match usb.poll() {
            Some(Event::Report(data)) => hid.receive(&data, now),
            Some(Event::Reset) => hid.bus_reset(),
            None => {}
        }
        // Keep USB diagnostics until configured. Touch boards use ACT for
        // calibration, live pad feedback and user-presence prompts thereafter.
        #[cfg(not(feature = "qemu-test"))]
        {
            let progress = usb.progress();
            let on = if progress == 8 {
                #[cfg(feature = "touch")]
                let active = PAD_LED.load(core::sync::atomic::Ordering::Relaxed);
                #[cfg(not(feature = "touch"))]
                let active = true;
                active
            } else {
                let phase = now % 4000;
                phase < u32::from(progress) * 400 && phase % 400 < 160
            };
            board::act(on);
        }
        hid.tick(now);
        hid.try_send(|packet| usb.send(packet));
        if !usb.ready() {
            fail("USB fault\n");
        }
    });
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    board::init();
    let boot = board::millis();
    board::write_str("Zero W start\n");
    // Stretch the ARM entry marker. Do not block after USB attaches.
    #[cfg(not(feature = "qemu-test"))]
    board::delay_us(850_000);
    board::act(false);
    let Some(mut rng) = Conditioned::new(board::rng_word) else {
        fail("RNG fault\n")
    };
    if !crypto::self_test(PROFILE, &mut rng) || !board::stack_guards_ok() {
        fail("Self-test fault\n");
    }
    board::write_str("Self-test OK\n");
    let mut device = Device::new(PROFILE, boot);
    #[cfg(feature = "persist")]
    let mut vault = {
        use fido_core::{vault::Vault, volume::Volume};
        let card = sd::Card::open().unwrap_or_else(|why| storage_fault(why, "Card fault\n"));
        let volume = Volume::open(card).unwrap_or_else(|why| storage_fault(why, "Volume fault\n"));
        #[cfg(not(feature = "bound"))]
        let mut vault =
            Vault::open(volume, PROFILE).unwrap_or_else(|why| storage_fault(why, "Vault fault\n"));
        #[cfg(feature = "bound")]
        let mut vault = {
            #[cfg(feature = "qemu-test")]
            let serial = usb::TEST_SERIAL;
            #[cfg(not(feature = "qemu-test"))]
            let serial =
                sd::board_serial().unwrap_or_else(|why| storage_fault(why, "Board ID fault\n"));
            #[cfg(feature = "otp")]
            {
                #[cfg(feature = "qemu-test")]
                let read = usb::read_test_otp;
                #[cfg(not(feature = "qemu-test"))]
                let read = otp::read;
                let secret = (|| fido_core::vault::OtpSecret::from_readings(read()?, read()?))()
                    .unwrap_or_else(|_| fail("OTP secret fault\n"));
                #[cfg(feature = "otp-migrate")]
                let opened = Vault::migrate_to_otp(
                    volume,
                    PROFILE,
                    serial,
                    &secret,
                    &mut rng,
                    confirm_migration,
                );
                #[cfg(not(feature = "otp-migrate"))]
                let opened = Vault::open_otp(volume, PROFILE, serial, &secret);
                opened.unwrap_or_else(|_| fail("OTP vault fault\n"))
            }
            #[cfg(not(feature = "otp"))]
            Vault::open_bound(volume, PROFILE, serial, &mut rng)
                .unwrap_or_else(|why| storage_fault(why, "Binding fault\n"))
        };
        device
            .restore(&mut vault)
            .unwrap_or_else(|_| fail("Restore fault\n"));
        board::write_str("Storage OK\n");
        vault
    };
    let usb = Usb::new().unwrap_or_else(|why| fail(why));
    BUS.access(|slot| {
        *slot = Some(Bus {
            usb,
            hid: Hid::new(),
        })
    });
    board::write_str("READY\n");
    board::enable_irqs();
    #[cfg(feature = "qemu-test")]
    let mut simulated = usb::Gesture::default();
    #[cfg(feature = "touch")]
    let mut pad = fido_core::pad::Sensor::new(board::millis());
    loop {
        let now = board::millis();
        #[cfg(all(feature = "qemu-test", not(feature = "touch")))]
        let pressed = simulated.pressed(now);
        #[cfg(all(feature = "qemu-test", feature = "touch"))]
        let pressed = pad.sample(now, simulated.edges(now));
        #[cfg(not(any(feature = "qemu-test", feature = "touch")))]
        let pressed = board::button();
        #[cfg(all(feature = "touch", not(feature = "qemu-test")))]
        let pressed = pad.sample(now, board::pad_read());
        #[cfg(not(feature = "persist"))]
        let mode = device.step(&mut LinkHandle, now, pressed, &mut rng, || board::led(true));
        #[cfg(feature = "persist")]
        let mode = device.step_with_store(
            &mut LinkHandle,
            now,
            pressed,
            &mut rng,
            || board::led(true),
            &mut vault,
        );
        if !board::stack_guards_ok() {
            fail("Stack fault\n");
        }
        #[cfg(all(feature = "qemu-test", feature = "touch"))]
        if pressed != fido_core::pad::Level::Calibrating {
            simulated.track(now, mode);
        }
        #[cfg(all(feature = "qemu-test", not(feature = "touch")))]
        simulated.track(now, mode);
        #[cfg(all(feature = "touch", not(feature = "qemu-test")))]
        indicate_pad(now, pressed, mode);
        #[cfg(not(feature = "touch"))]
        board::led(match mode {
            Indicator::Idle => false,
            Indicator::Touch => now % 500 < 250,
            Indicator::Reset => now % 160 < 80,
        });
        board::delay_us(200);
    }
}

#[cfg(all(feature = "otp-migrate", not(feature = "qemu-test")))]
fn confirm_migration() -> bool {
    use fido_core::pad::{self, Level};
    let ok = pad::confirm_migration(
        board::millis(),
        || {
            board::delay_us(200);
            (board::millis(), board::pad_read())
        },
        |now, level| {
            board::act(match level {
                Level::Calibrating | Level::Invalid => now % 200 < 100,
                Level::Contact => false,
                Level::Clear | Level::Between => now % 1200 < 400 && now % 200 < 100,
            })
        },
    );
    board::act(ok);
    ok
}

#[cfg(all(feature = "otp-migrate", feature = "qemu-test"))]
fn confirm_migration() -> bool {
    usb::test_migration()
}

#[cfg(feature = "persist")]
fn storage_fault(detail: &'static str, category: &'static str) -> ! {
    board::write_str(detail);
    fail(category)
}

fn fail(reason: &'static str) -> ! {
    board::with_irqs_disabled(|| {
        board::write_str(reason);
        let count = match reason {
            "RNG fault\n" => 1,
            "Self-test fault\n" => 2,
            "Mailbox full\n" => 1,
            "Mailbox timeout\n" => 2,
            "Mailbox mismatch\n" => 3,
            "Mailbox response fault\n" => 4,
            "Mailbox tag fault\n" => 5,
            "Mailbox device absent\n" => 6,
            "Mailbox power off\n" => 7,
            "USB DMA fault\n" => 3,
            "USB AHB idle fault\n" => 4,
            "USB soft reset fault\n" => 5,
            "USB post-reset fault\n" => 6,
            "USB peripheral mode fault\n" => 7,
            "USB FIFO reset fault\n" => 8,
            "USB fault\n" => 9,
            "Card fault\n" => 1,
            "Volume fault\n" => 2,
            "Vault fault\n" => 3,
            "Restore fault\n" => 4,
            "Board ID fault\n" => 5,
            "Binding fault\n" => 6,
            "OTP secret fault\n" => 7,
            "OTP vault fault\n" => 8,
            _ => 10,
        };
        loop {
            board::act(false);
            board::delay_us(1_600_000);
            let prefix = match reason {
                "Card fault\n" | "Volume fault\n" | "Vault fault\n" | "Restore fault\n"
                | "Board ID fault\n" | "Binding fault\n" | "OTP secret fault\n"
                | "OTP vault fault\n" => 3,
                r if r.starts_with("Mailbox ") => 2,
                _ => 1,
            };
            for _ in 0..prefix {
                board::act(true);
                board::led(true);
                board::delay_us(1_200_000);
                board::act(false);
                board::led(false);
                board::delay_us(500_000);
            }
            for _ in 0..count {
                board::act(true);
                board::delay_us(150_000);
                board::act(false);
                board::delay_us(250_000);
            }
        }
    })
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    fail("Panic\n")
}
