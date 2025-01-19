use core::f64;

use crate::utils::base_64;
use crate::utils::char_freq;
use crate::utils::xor;

#[test]
fn challenge_1_1() {
    let input = hex::decode(
        "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d"
    ).unwrap();
    assert_eq!(
       String::from_utf8(base_64::encode(&input)).unwrap(),
       "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t",
    );
}

#[test]
fn challenge_1_2() {
    let input = hex::decode("1c0111001f010100061a024b53535009181c").unwrap();
    let xor_pair = hex::decode("686974207468652062756c6c277320657965").unwrap();
    let xord = xor::xor_bytes(&input, &xor_pair).unwrap();
    assert_eq!(
        &*xord,
        hex::decode("746865206b696420646f6e277420706c6179").unwrap(),
    );
}

#[test]
fn challenge_1_3() {
    let input = hex::decode("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736").unwrap();
    let mut min_mse = f64::MAX;
    let mut msg = None;

    for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ".bytes() {
        let buf = std::iter::repeat(c)
            .take(input.len())
            .collect::<Vec<_>>();
        let decoded = xor::xor_bytes(&input, &buf).unwrap();
        let decoded_str = std::str::from_utf8(&decoded).unwrap();
        let char_freq = char_freq::get_letter_freq(decoded_str);
        let err = char_freq::char_freq_mean_err(&char_freq::ENG_CHAR_FREQ_TBL, &char_freq);
        if err < min_mse {
            min_mse = err;
            msg = Some(
                decoded_str.to_string()
            );
        }
    }

    assert_eq!(
        &msg.unwrap()[29..],
        "bacon",
    );
}
