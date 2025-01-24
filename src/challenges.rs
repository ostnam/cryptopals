use rayon::prelude::*;

use lib::utils::base_64;
use lib::utils::freq_2mer;
use lib::utils::freq_char;
use lib::utils::xor;

fn main() {}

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
        let char_freq = freq_char::get_letter_freq(decoded_str);
        let err = freq_char::freq_mean_err(&freq_char::ENG_CHAR_FREQ_TBL, &char_freq);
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

#[test]
fn challenge_1_4() {
    let inputs = include_str!("../data/data_1-4.txt")
        .lines()
        .par_bridge()
        .map(|x| hex::decode(x.trim()).unwrap());

    let (msg, _score) = inputs
        .map(|input| {
            let mut min_mse = f64::MAX;
            let mut msg = None;
            for c in u8::MIN..=u8::MAX {
                let decoded = xor::xor_bytes(
                    &input,
                    &vec![c; input.len()],
                ).unwrap();
                let Ok(decoded_str) = std::str::from_utf8(&decoded).map(|s| s.trim()) else {
                    continue;
                };
                let char_freq = freq_2mer::get_2mer_freq(decoded_str);
                let err = freq_char::freq_mean_err(
                    &freq_2mer::ENG_2MER_FREQ_TBL,
                    &char_freq,
                );
                if err < min_mse {
                    min_mse = err;
                    msg = Some(decoded_str.to_string());
                }
            }
            (msg, min_mse)
        })
        .min_by(|a, b| a.1.total_cmp(&b.1)).unwrap();

    assert_eq!(
        &msg.unwrap()[22..],
        "jumping",
    );
}

#[test]
fn challenge_1_5() {
    let src = "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal";
    let key = "ICE";
    let mut out = Vec::new();
    for (a, b) in src.bytes().zip(key.bytes().cycle()) {
        out.push(a ^ b);
    }

    assert_eq!(
        hex::encode(out),
        "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f",
    )
}
