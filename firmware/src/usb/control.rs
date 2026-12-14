//! Single interface, no report IDs. Every descriptor fits one EP0 packet.
//! CTAP 2.3 §11.2.8; USB 2.0 ch. 9; HID 1.11 §§6–7.

// 0xffff:0001 is a lab placeholder. Obtain a VID/PID before distribution.
const DEVICE: &[u8] = &[18, 1, 0, 2, 0, 0, 0, 64, 0xff, 0xff, 1, 0, 0, 1, 0, 1, 0, 1];
const PRODUCT: &[u8] = &[
    26, 3, b'Z', 0, b'e', 0, b'r', 0, b'o', 0, b' ', 0, b'W', 0, b' ', 0, b'F', 0, b'I', 0, b'D',
    0, b'O', 0, b'2', 0,
];
const REPORT: &[u8] = &[
    0x06, 0xd0, 0xf1, // FIDO Alliance usage page
    0x09, 1, 0xa1, 1, // authenticator, application collection
    0x09, 0x20, 0x15, 0, 0x26, 0xff, 0, 0x75, 8, 0x95, 64, 0x81, 2, // input
    0x09, 0x21, 0x15, 0, 0x26, 0xff, 0, 0x75, 8, 0x95, 64, 0x91, 2, // output
    0xc0,
];
#[rustfmt::skip]
const CONFIG: &[u8] = &[
    9, 2, 41, 0, 1, 1, 0, 0x80, 250, // bus powered, 500 mA once configured
    9, 4, 0, 0, 2, 3, 0, 0, 0,       // HID, no boot protocol
    9, 0x21, 0x11, 1, 0, 1, 0x22, REPORT.len() as u8, 0,
    7, 5, 0x81, 3, 64, 0, 1,
    7, 5, 0x01, 3, 64, 0, 1,
];

#[derive(Debug, PartialEq)]
pub enum Action {
    Data(&'static [u8]),
    Byte(u8),
    Status(bool),
    Address(u8),
    Configure(bool),
    Halt { input: bool, halt: bool },
    SetIdle(u8),
    ReceiveReport,
    Stall,
}

#[derive(Default)]
pub struct Control {
    pub configured: bool,
    pub idle: u8,
    pub in_halt: bool,
    pub out_halt: bool,
}

impl Control {
    pub fn decode(&self, packet: [u8; 8]) -> Action {
        use Action::*;
        let [ty, request, vl, vh, il, ih, ll, lh] = packet;
        let value = u16::from_le_bytes([vl, vh]);
        let index = u16::from_le_bytes([il, ih]);
        let length = u16::from_le_bytes([ll, lh]);
        let data =
            |descriptor: &'static [u8]| Data(&descriptor[..descriptor.len().min(length as usize)]);

        match (ty, request, value, index, length) {
            (0x80, 6, 0x0100, 0, 1..) => data(DEVICE),
            (0x80, 6, 0x0200, 0, 1..) => data(CONFIG),
            (0x80, 6, 0x0300, 0, 1..) => data(&[4, 3, 9, 4]),
            (0x80, 6, 0x0301, 0 | 0x0409, 1..) => data(PRODUCT),
            (0x81, 6, 0x2100, 0, 1..) => data(&CONFIG[18..27]),
            (0x81, 6, 0x2200, 0, 1..) => data(REPORT),
            (0, 5, 0..=127, 0, 0) if !self.configured => Address(vl),
            (0, 9, 0..=1, 0, 0) => Configure(vl == 1),
            (0x80, 8, 0, 0, 1) => Byte(self.configured as u8),
            (0x80, 0, 0, 0, 2) | (0x82, 0, 0, 0 | 0x80, 2) => Status(false),
            _ if !self.configured => Stall,
            (0x81, 0, 0, 0, 2) => Status(false),
            (0x81, 10, 0, 0, 1) => Byte(0),
            (1, 11, 0, 0, 0) => Configure(true),
            (0x82, 0, 0, 1, 2) => Status(self.out_halt),
            (0x82, 0, 0, 0x81, 2) => Status(self.in_halt),
            (2, 1 | 3, 0, 1 | 0x81, 0) => Halt {
                input: il == 0x81,
                halt: request == 3,
            },
            (0x21, 10, _, 0, 0) if vl == 0 => SetIdle(vh),
            (0xa1, 2, 0, 0, 1) => Byte(self.idle),
            (0x21, 9, 0x0200, 0, 64) => ReceiveReport, // HID SET_REPORT (output)
            _ => Stall,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Action::*, *};
    #[test]
    fn descriptors_obey_setup_length_and_layout() {
        let c = Control::default();
        assert_eq!(c.decode([0x80, 6, 0, 1, 0, 0, 8, 0]), Data(&DEVICE[..8]));
        assert_eq!(c.decode([0x80, 6, 0, 2, 0, 0, 255, 0]), Data(CONFIG));
        assert_eq!(c.decode([0x81, 6, 0, 0x22, 0, 0, 255, 0]), Data(REPORT));
        assert_eq!(
            c.decode([0x81, 6, 0, 0x21, 0, 0, 9, 0]),
            Data(&CONFIG[18..27])
        );
        assert_eq!(CONFIG.len(), CONFIG[2] as usize);
        assert_eq!(REPORT.len(), CONFIG[25] as usize);
        assert_eq!(PRODUCT.len(), PRODUCT[0] as usize);
        assert_eq!(
            &CONFIG[27..],
            &[7, 5, 129, 3, 64, 0, 1, 7, 5, 1, 3, 64, 0, 1]
        );
        for descriptor in [CONFIG, DEVICE, REPORT, PRODUCT] {
            assert!(descriptor.len() < 64);
        }
    }

    #[test]
    fn validates_state_endpoint_report_type_and_length() {
        let mut c = Control::default();
        assert_eq!(c.decode([0, 5, 127, 0, 0, 0, 0, 0]), Address(127));
        assert_eq!(c.decode([0, 5, 128, 0, 0, 0, 0, 0]), Stall);
        let set_report = [0x21, 9, 0, 2, 0, 0, 64, 0];
        assert_eq!(c.decode(set_report), Stall);
        c.configured = true;
        assert_eq!(c.decode(set_report), ReceiveReport);
        assert_eq!(c.decode([0x21, 9, 0, 2, 0, 0, 63, 0]), Stall);
        assert_eq!(c.decode([0x21, 9, 0, 1, 0, 0, 64, 0]), Stall);
        assert_eq!(c.decode([2, 1, 0, 0, 0x82, 0, 0, 0]), Stall);
        assert_eq!(
            c.decode([2, 3, 0, 0, 0x81, 0, 0, 0]),
            Halt {
                input: true,
                halt: true
            }
        );
    }
}
