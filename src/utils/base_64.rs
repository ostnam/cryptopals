use std::hint::unreachable_unchecked;
use std::ops::{Shl as _, Shr as _};

const B64_CHAR_TABLE: [u8; 64] = [
    65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
    97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 43, 44,
];

pub fn encode(buf: &[u8]) -> Vec<u8> {
    let mut res = Vec::new();
    let mut pos = 0;
    while pos < buf.len() * 8 {
        let to_encode = get_next_6_bits(buf, pos);
        pos += 6;
        let as_b64 = unsafe {
            // Safety: to_encode's value is contained in 0..63
            B64_CHAR_TABLE.get_unchecked(to_encode as usize)
        };
        res.push(*as_b64);
    }

    // add padding
    if buf.len() % 3 == 1 {
        res.push(61);
        res.push(61);
    } else if buf.len() % 3 == 2 {
        res.push(61);
    }

    res
}

fn get_next_6_bits(buf: &[u8], pos: usize) -> u8 {
    debug_assert!(pos % 6 == 0);
    let res = match pos % 8 {
        0 => buf[pos / 8].shr(2),
        2 => buf[pos / 8] & 0b0011_1111,
        4 => {
            let first_4_bits = buf[pos / 8] & 0b0000_1111;
            let next_byte = buf.get(pos / 8 + 1).copied().unwrap_or(0);
            let last_2_bits = next_byte.shr(6);
            first_4_bits.shl(2) | last_2_bits
        }
        6 => {
            let first_2_bits = buf[pos / 8] & 0b0000_0011;
            let next_byte = buf.get(pos / 8 + 1).copied().unwrap_or(0);
            let last_4_bits = next_byte.shr(4);
            first_2_bits.shl(4) | last_4_bits
        }
        _ => unsafe {
            // Safety: pos is a multiple of 6
            unreachable_unchecked()
        }
    };
    debug_assert!(res <= 63);
    res
}

mod tests {
    use super::*;
    fn run_encode(s: &str) -> String {
        String::from_utf8(
            encode(s.as_bytes())
        ).unwrap()
    }

    #[test]
    fn test_get_next_6_bits() {
        assert_eq!(
            get_next_6_bits(&[77], 0),
            19,
        );
        assert_eq!(
            get_next_6_bits(&[77, 97], 6),
            22,
        );
    }

    #[test]
    fn test_b64_encode() {
        assert_eq!(
           run_encode("light work."),
           "bGlnaHQgd29yay4=",
        );
        assert_eq!(
           run_encode("light work"),
           "bGlnaHQgd29yaw==",
        );
    }
}
