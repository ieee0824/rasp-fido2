//! CTAPHID, 64-byte reports without a report ID (CTAP 2.3 §11.2).
//!
//! One transaction owns the payload buffer until its last response report has
//! been accepted. Only complete CBOR requests are visible to the main loop.

use zeroize::Zeroize;

const BROADCAST: u32 = u32::MAX;
const MAX_MESSAGE: usize = 4096;
const FIRST: usize = 57;
const REST: usize = 59;
const FRAGMENT_TIMEOUT_MS: u32 = 500;
const KEEPALIVE_MS: u32 = 100;

// Wire values include the initialization packet flag.
const PING: u8 = 0x81;
const INIT: u8 = 0x86;
const CBOR: u8 = 0x90;
const CANCEL: u8 = 0x91;
const KEEPALIVE: u8 = 0xbb;
const ERROR: u8 = 0xbf;

const INVALID_CMD: u8 = 0x01;
const INVALID_LEN: u8 = 0x03;
const INVALID_SEQ: u8 = 0x04;
const MSG_TIMEOUT: u8 = 0x05;
const CHANNEL_BUSY: u8 = 0x06;
const INVALID_CHANNEL: u8 = 0x0b;
const OTHER: u8 = 0x7f;

const PROCESSING: u8 = 1;
const UP_NEEDED: u8 = 2;
const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2d;

#[derive(Clone, Copy)]
enum Stage {
    Idle,
    Receiving {
        cmd: u8,
        received: usize,
        last: u32,
    },
    Handling {
        status: u8,
        due: bool,
        last: u32,
        committing: bool,
    },
    Sending {
        cmd: u8,
        sent: usize,
    },
}

pub struct Hid {
    channels: [u32; 4],
    last_channel: u32,
    cid: u32,
    token: u32,
    stage: Stage,
    payload: [u8; MAX_MESSAGE],
    len: usize,
    // Independent of the transaction, so a competing CID cannot overwrite it.
    errors: [(u32, u8); 8],
    error_count: usize,
    sent_error: bool,
}

impl Default for Hid {
    fn default() -> Self {
        Self::new()
    }
}

impl Hid {
    pub const fn new() -> Self {
        Self {
            channels: [0; 4],
            last_channel: 0,
            cid: 0,
            token: 0,
            stage: Stage::Idle,
            payload: [0; MAX_MESSAGE],
            len: 0,
            errors: [(0, 0); 8],
            error_count: 0,
            sent_error: false,
        }
    }

    /// Drop every queued report and invalidate all CIDs. Preserve both
    /// counters so old work cannot be mistaken for a post-reset request.
    pub fn bus_reset(&mut self) {
        self.abort();
        self.channels.fill(0);
        self.error_count = 0;
        self.sent_error = false;
    }

    fn abort(&mut self) {
        self.payload[..self.len].zeroize();
        self.len = 0;
        self.cid = 0;
        self.stage = Stage::Idle;
    }

    fn error(&mut self, cid: u32, code: u8) {
        // Bound error traffic if a host keeps writing but never reads IN.
        if self.error_count < self.errors.len() {
            self.errors[self.error_count] = (cid, code);
            self.error_count += 1;
        }
    }

    fn abort_with_error(&mut self, code: u8) {
        self.error(self.cid, code);
        self.abort();
    }

    fn init(&mut self, cid: u32, nonce: &[u8]) {
        self.abort();
        // Resynchronization also invalidates queued errors on this CID.
        let mut keep = 0;
        for i in 0..self.error_count {
            if self.errors[i].0 != cid {
                self.errors[keep] = self.errors[i];
                keep += 1;
            }
        }
        self.error_count = keep;
        let assigned = if cid == BROADCAST {
            self.last_channel += 1;
            if self.last_channel == BROADCAST {
                self.last_channel = 1;
            }
            // No channel-close command exists. A new allocation evicts
            // the oldest allocation only while the transaction slot is idle.
            self.channels.rotate_right(1);
            self.channels[0] = self.last_channel;
            self.last_channel
        } else {
            cid
        };
        self.cid = cid;
        self.payload[..8].copy_from_slice(nonce);
        self.payload[8..12].copy_from_slice(&assigned.to_be_bytes());
        // Protocol v2, firmware 0.1.0, CBOR + NMSG.
        self.payload[12..17].copy_from_slice(&[2, 0, 1, 0, 0x0c]);
        self.len = 17;
        self.stage = Stage::Sending { cmd: INIT, sent: 0 };
    }

    pub fn receive(&mut self, report: &[u8; 64], now_ms: u32) {
        self.tick(now_ms);
        let cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        let cmd = report[4];
        if cmd & 0x80 == 0 {
            self.continuation(cid, cmd, &report[5..], now_ms);
            return;
        }
        let len = u16::from_be_bytes([report[5], report[6]]) as usize;
        // CANCEL never elicits a reply of its own, including on other CIDs.
        if cmd == CANCEL {
            if len == 0
                && cid == self.cid
                && matches!(
                    self.stage,
                    Stage::Handling {
                        committing: false,
                        ..
                    }
                )
            {
                self.respond(self.token, &[CTAP2_ERR_KEEPALIVE_CANCEL]);
            }
            return;
        }
        if cid == 0 || !(self.channels.contains(&cid) || (cid == BROADCAST && cmd == INIT)) {
            self.error(cid, INVALID_CHANNEL);
            return;
        }
        if !matches!(self.stage, Stage::Idle) && (cid != self.cid || cid == BROADCAST) {
            self.error(cid, CHANNEL_BUSY);
            return;
        }
        if cmd == INIT {
            if len == 8 {
                self.init(cid, &report[7..15]);
            } else {
                self.error(cid, INVALID_LEN);
            }
            return;
        }
        if matches!(self.stage, Stage::Receiving { .. }) {
            self.abort_with_error(INVALID_SEQ);
            return;
        }
        if !matches!(self.stage, Stage::Idle) {
            self.error(cid, CHANNEL_BUSY);
            return;
        }
        if !matches!(cmd, PING | CBOR) {
            self.error(cid, INVALID_CMD);
            return;
        }
        if len > MAX_MESSAGE || (len == 0 && cmd == CBOR) {
            self.error(cid, INVALID_LEN);
            return;
        }
        self.cid = cid;
        self.len = len;
        self.append(cmd, 0, &report[7..], now_ms);
    }

    fn continuation(&mut self, cid: u32, seq: u8, bytes: &[u8], now: u32) {
        // Ignore unsolicited continuations, including on a competing CID.
        if let Stage::Receiving { cmd, received, .. } = self.stage {
            if cid == self.cid {
                if seq as usize != (received - FIRST) / REST {
                    self.abort_with_error(INVALID_SEQ);
                } else {
                    self.append(cmd, received, bytes, now);
                }
            }
        }
    }

    fn append(&mut self, cmd: u8, offset: usize, bytes: &[u8], now: u32) {
        let count = bytes.len().min(self.len - offset);
        let received = offset + count;
        self.payload[offset..received].copy_from_slice(&bytes[..count]);
        if received < self.len {
            self.stage = Stage::Receiving {
                cmd,
                received,
                last: now,
            };
        } else if cmd == PING {
            self.stage = Stage::Sending { cmd, sent: 0 };
        } else if let Some(next) = self.token.checked_add(1) {
            self.token = next;
            self.stage = Stage::Handling {
                status: PROCESSING,
                due: false,
                last: now,
                committing: false,
            };
        } else {
            // Never reissue a transaction token within the same boot.
            self.abort_with_error(OTHER);
        }
    }

    /// Call periodically, including while the CPU is signing. The caller
    /// controls the user-presence deadline and CTAP operation timeouts.
    pub fn tick(&mut self, now_ms: u32) {
        match &mut self.stage {
            Stage::Receiving { last, .. } if now_ms.wrapping_sub(*last) >= FRAGMENT_TIMEOUT_MS => {
                self.abort_with_error(MSG_TIMEOUT);
            }
            Stage::Handling { due, last, .. } if now_ms.wrapping_sub(*last) >= KEEPALIVE_MS => {
                *due = true;
                *last = now_ms;
            }
            _ => {}
        }
    }

    pub fn request(&self) -> Option<(u32, &[u8])> {
        if matches!(self.stage, Stage::Handling { .. }) {
            Some((self.token, &self.payload[..self.len]))
        } else {
            None
        }
    }

    pub fn waiting_for_touch(&mut self, token: u32) {
        self.status(token, UP_NEEDED);
    }

    pub fn processing(&mut self, token: u32) {
        self.status(token, PROCESSING);
    }

    fn status(&mut self, token: u32, value: u8) {
        if let Stage::Handling { status, due, .. } = &mut self.stage {
            if self.token == token && *status != value {
                *status = value;
                *due = true;
            }
        }
    }

    /// Atomically arbitrate CANCEL vs the irreversible vault write. Keep sending
    /// PROCESSING during the write. INIT and bus reset can still drop the reply.
    pub(crate) fn begin_commit(&mut self, token: u32) -> bool {
        if let Stage::Handling { committing, .. } = &mut self.stage {
            if self.token == token && !*committing {
                *committing = true;
                return true;
            }
        }
        false
    }

    /// Queue the entire CTAP response, including its status byte. A false
    /// return suppresses stale replies but cannot undo a durable commit.
    pub fn respond(&mut self, token: u32, payload: &[u8]) -> bool {
        if self.token != token || !matches!(self.stage, Stage::Handling { .. }) {
            return false;
        }
        if payload.is_empty() || payload.len() > MAX_MESSAGE {
            self.abort_with_error(OTHER);
            return false;
        }
        self.payload[..self.len].zeroize();
        self.len = payload.len();
        self.payload[..self.len].copy_from_slice(payload);
        self.stage = Stage::Sending { cmd: CBOR, sent: 0 };
        true
    }

    /// Advance only when the USB peripheral accepts the report. Never keep
    /// a second software queue of stale packets outside this state machine.
    pub fn try_send(&mut self, send: impl FnOnce(&[u8; 64]) -> bool) -> bool {
        let ready = matches!(
            self.stage,
            Stage::Sending { .. } | Stage::Handling { due: true, .. }
        );
        // Alternate under load so a stream of bogus requests cannot suppress
        // the active CID's response or keepalives indefinitely.
        if self.error_count != 0 && (!self.sent_error || !ready) {
            let (cid, code) = self.errors[0];
            if !send(&packet(cid, ERROR, &[code], 0)) {
                return false;
            }
            self.errors[..self.error_count].rotate_left(1);
            self.error_count -= 1;
            self.sent_error = true;
            return true;
        }
        match &mut self.stage {
            Stage::Handling { status, due, .. } if *due => {
                if !send(&packet(self.cid, KEEPALIVE, &[*status], 0)) {
                    return false;
                }
                *due = false;
            }
            Stage::Sending { cmd, sent } => {
                if !send(&packet(self.cid, *cmd, &self.payload[..self.len], *sent)) {
                    return false;
                }
                *sent += if *sent == 0 { FIRST } else { REST };
                if *sent >= self.len {
                    self.abort();
                }
            }
            _ => return false,
        }
        self.sent_error = false;
        true
    }

    pub fn next_report(&mut self) -> Option<[u8; 64]> {
        let mut result = None;
        self.try_send(|report| {
            result = Some(*report);
            true
        });
        result
    }
}

fn packet(cid: u32, cmd: u8, data: &[u8], offset: usize) -> [u8; 64] {
    let mut packet = [0; 64];
    packet[..4].copy_from_slice(&cid.to_be_bytes());
    let body = if offset == 0 {
        packet[4] = cmd;
        packet[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        &mut packet[7..]
    } else {
        packet[4] = ((offset - FIRST) / REST) as u8;
        &mut packet[5..]
    };
    let n = body.len().min(data.len() - offset);
    body[..n].copy_from_slice(&data[offset..offset + n]);
    packet
}

#[cfg(test)]
mod tests;
