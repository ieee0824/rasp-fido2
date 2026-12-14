//! Emulator only. Replaces the entire DWC2 module, never compiled into USB images.
use crate::board::test_port;
use fido_core::device::Indicator;
// Test identifiers cannot be compiled into a USB transport.
#[cfg(feature = "bound")]
pub const TEST_SERIAL: u64 = if cfg!(feature = "qemu-other") {
    0x12345679
} else {
    0x12345678
};
#[allow(dead_code)]
pub enum Event {
    Reset,
    Report([u8; 64]),
}
pub struct Usb {
    report: [u8; 64],
    used: usize,
}
impl Usb {
    pub fn new() -> Result<Self, &'static str> {
        test_port::enable();
        Ok(Self {
            report: [0; 64],
            used: 0,
        })
    }
    pub fn ready(&self) -> bool {
        true
    }
    pub fn poll(&mut self) -> Option<Event> {
        while let Some(byte) = test_port::get() {
            self.report[self.used] = byte;
            self.used += 1;
            if self.used == 64 {
                self.used = 0;
                return Some(Event::Report(self.report));
            }
        }
        None
    }
    pub fn send(&mut self, report: &[u8; 64]) -> bool {
        for &b in report {
            test_port::put(b);
        }
        true
    }
}
#[derive(Default)]
pub struct Gesture(Option<u32>);
impl Gesture {
    #[cfg(not(feature = "touch"))]
    pub fn pressed(&self, now: u32) -> bool {
        self.0.is_some_and(|t| now.wrapping_sub(t) > 50)
    }
    #[cfg(feature = "touch")]
    pub fn edges(&self, now: u32) -> Option<[u8; 2]> {
        // Host scheduling can leave a >20 ms sample gap and correctly cancel
        // a gesture. Provide a second complete tap to a still waiting test.
        let down = self
            .0
            .is_some_and(|t| matches!(now.wrapping_sub(t), 300..600 | 1300..1600));
        Some(if down { [12, 15] } else { [2, 4] })
    }
    pub fn track(&mut self, now: u32, mode: Indicator) {
        if mode == Indicator::Touch {
            self.0.get_or_insert(now);
        } else {
            self.0 = None;
        }
    }
}

// Only the UART transport has synthetic OTP data. Both boards share the
// same public serial, so refusal cannot be explained by serial checks.
#[cfg(feature = "otp")]
pub fn read_test_otp() -> Result<zeroize::Zeroizing<[u8; 32]>, &'static str> {
    let mut b = core::array::from_fn(|i| i as u8 + 1);
    if cfg!(feature = "qemu-wrong-otp") {
        b[17] ^= 1;
    }
    if cfg!(feature = "qemu-empty-otp") {
        b.fill(0);
    }
    Ok(zeroize::Zeroizing::new(b))
}
#[cfg(feature = "otp-migrate")]
pub fn test_migration() -> bool {
    let mut now = 0;
    fido_core::pad::confirm_migration(
        0,
        || {
            now += 1;
            let pressed = matches!(now,2000..2400|3000..5500);
            (now, Some(if pressed { [12, 15] } else { [2, 4] }))
        },
        |_, _| {},
    )
}
