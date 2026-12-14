//! BCM2835 mailbox channel 8. The ARM and VideoCore must see the same
//! GPU L2 view (default disable_l2cache=0 on the original Zero W).
//! https://github.com/raspberrypi/firmware/wiki/Mailbox-property-interface
const SET_POWER: u32 = 0x0002_8001;
const USB_HCD: u32 = 3;
const RESPONSE: u32 = 1 << 31;
pub const REQUEST: [u32; 8] = [32, 0, SET_POWER, 8, 0, USB_HCD, 3, 0];

pub fn channel_word(physical: u32) -> u32 {
    // link.ld places the aligned buffer below 32 MiB.
    debug_assert_eq!(physical & 0xc000_000f, 0);
    physical | 0x4000_0000 | 8
}

pub fn validate(reply: [u32; 8]) -> Result<(), &'static str> {
    if reply[1] != RESPONSE {
        return Err("Mailbox response fault\n");
    }
    if reply[2] != SET_POWER || reply[4] != RESPONSE | 8 || reply[5] != USB_HCD {
        return Err("Mailbox tag fault\n");
    }
    // In a reply, bit 1 means absent, not WAIT as in a request.
    if reply[6] & 2 != 0 {
        return Err("Mailbox device absent\n");
    }
    if reply[6] & 1 == 0 {
        return Err("Mailbox power off\n");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pi_zero_w_l2_channel_and_reply() {
        assert_eq!(channel_word(0x0004_0020), 0x4004_0028);
        assert_eq!(validate(REQUEST), Err("Mailbox response fault\n"));
        let mut r = REQUEST;
        r[1] = RESPONSE;
        assert_eq!(validate(r), Err("Mailbox tag fault\n"));
        r[4] = RESPONSE | 8;
        assert_eq!(validate(r), Err("Mailbox device absent\n"));
        r[6] = 0;
        assert_eq!(validate(r), Err("Mailbox power off\n"));
        r[6] = 1;
        assert_eq!(validate(r), Ok(()));
        r[5] = 4;
        assert_eq!(validate(r), Err("Mailbox tag fault\n"));
    }
}
