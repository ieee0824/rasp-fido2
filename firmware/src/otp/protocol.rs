const GET_CUSTOMER_OTP: u32 = 0x0003_0021;
// vcmailbox request: offset 0, count 8, eight output slots, end tag.
pub(super) const REQUEST: [u32; 16] = [
    64,
    0,
    GET_CUSTOMER_OTP,
    40,
    40,
    0,
    8,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];
const RESPONSE: [u32; 7] = [64, 0x8000_0000, GET_CUSTOMER_OTP, 40, 0x8000_0028, 0, 8];

// Validate all framing before reading any secret words. The caller owns
// and wipes the destination and the original firmware response.
pub(super) fn decode(word: impl Fn(usize) -> u32, out: &mut [u8; 32]) -> bool {
    if !RESPONSE.iter().enumerate().all(|(i, &v)| word(i) == v) || word(15) != 0 {
        return false;
    }
    for (i, dst) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *dst = word(i + 7).to_le_bytes();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response() -> [u32; 16] {
        let mut msg = REQUEST;
        msg[1] = 0x8000_0000;
        msg[4] = 0x8000_0028;
        for (i, word) in msg[7..15].iter_mut().enumerate() {
            *word = 0x0302_0100 + (i as u32 * 0x0404_0404);
        }
        msg
    }
    #[test]
    fn customer_read_only_message_and_word_order() {
        assert_eq!(&REQUEST[..7], &[64, 0, 0x30021, 40, 40, 0, 8]);
        assert_eq!(REQUEST[7..], [0; 9]);
        let mut dst = [0; 32];
        let msg = response();
        assert!(decode(|n| msg[n], &mut dst));
        assert_eq!(dst, core::array::from_fn(|i| i as u8));
    }
    #[test]
    fn malformed_reply_never_touches_key_words() {
        for idx in [0, 1, 2, 3, 4, 5, 6, 15] {
            let mut msg = response();
            msg[idx] ^= 1;
            let mut dst = [0; 32];
            assert!(!decode(
                |i| {
                    assert!(!(7..15).contains(&i));
                    msg[i]
                },
                &mut dst
            ));
            assert_eq!(dst, [0; 32]);
        }
    }
}
