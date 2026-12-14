//! Binary CTAPHID test transport. Never exposed as a system authenticator.
use fido_core::{
    device::{Device, Indicator},
    hid::Hid,
    Algorithm, Entropy,
};
use std::{
    env,
    io::{self, Read, Write},
    sync::mpsc::{sync_channel, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

struct Local;
impl Entropy for Local {
    fn fill(&mut self, bytes: &mut [u8]) -> bool {
        getrandom::fill(bytes).is_ok()
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let usage =
        "usage: simulator --auto-touch --profile es256|ml-dsa-44 (binary HID on stdin/stdout)";
    if args.len() != 3 || args[0] != "--auto-touch" || args[1] != "--profile" {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, usage));
    }
    let alg = match args[2].as_str() {
        "es256" => Algorithm::Es256,
        "ml-dsa-44" => Algorithm::MlDsa44,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, usage)),
    };
    let (tx, rx) = sync_channel(8);
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            let mut report = [0u8; 64];
            if input.read_exact(&mut report).is_err() || tx.send(report).is_err() {
                break;
            }
        }
    });
    let mut output = io::stdout().lock();
    let mut hid = Hid::new();
    let mut device = Device::new(alg, 0);
    let start = Instant::now();
    let mut touch: Option<(u32, u32)> = None;
    loop {
        let received = rx.recv_timeout(Duration::from_millis(2));
        let now = start.elapsed().as_millis() as u32;
        match received {
            Ok(report) => hid.receive(&report, now),
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Err(RecvTimeoutError::Timeout) => {}
        }
        hid.tick(now);
        let token = hid.request().map(|(token, _)| token);
        let pressed = touch.is_some_and(|(id, t)| Some(id) == token && now.wrapping_sub(t) >= 50);
        match device.step(&mut hid, now, pressed, &mut Local, || {}) {
            Indicator::Touch => {
                touch.get_or_insert((token.unwrap(), now));
            }
            // Automatic test touches must never authorize a reset.
            Indicator::Reset => {
                if let Some(t) = token {
                    hid.respond(t, &[0x30]);
                }
                touch = None;
            }
            Indicator::Idle => touch = None,
        }
        while let Some(report) = hid.next_report() {
            output.write_all(&report)?;
        }
        output.flush()?;
    }
}

// Compile the real USB state machine against fake registers on the host.
#[cfg(test)]
#[path = "../../firmware/src/usb.rs"]
mod usb;

#[cfg(test)]
#[path = "../../firmware/src/otp/protocol.rs"]
mod otp_protocol;
