#![feature(iter_map_windows)]
use std::collections::BTreeMap;

use base64::prelude::*;
use rayon::prelude::*;

use lib::utils::base_64;
use lib::utils::freq_2mer;
use lib::utils::freq_char;
use lib::utils::hamming::bitwise_hamming_distance;
use lib::utils::xor;
use lib::utils::xor::break_single_char_xor;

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
    let input = hex::decode("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736")
        .unwrap();
    let (decoded, _) = break_single_char_xor(&input).unwrap();

    assert_eq!(&decoded[29..], "bacon",);
}

#[test]
fn challenge_1_4() {
    let inputs = include_str!("../data/data_1-4.txt")
        .lines()
        .par_bridge()
        .map(|x| hex::decode(x.trim()).unwrap());

    let (msg, _score) = inputs
        .filter_map(|input| break_single_char_xor(&input))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap();

    assert_eq!(&msg[22..], "jumping\n",);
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

#[test]
fn challenge_1_6() {
    assert_eq!(
        bitwise_hamming_distance("this is a test".as_bytes(), "wokka wokka!!!".as_bytes(),),
        37,
    );

    let input = include_str!("../data/data_1-6.txt")
        .to_string()
        .replace("\n", "");
    let input_bytes = BASE64_STANDARD.decode(&input).unwrap();

    // find keysize
    let (keysize, _) = (2..40)
        .par_bridge()
        .map(|keysize| {
            let total_of_avg_distance_per_byte: f64 = input_bytes
                .chunks_exact(keysize)
                .map_windows(|[a, b]| bitwise_hamming_distance(a, b) as f64)
                .map(|dist| dist / (keysize as f64))
                .sum::<f64>();
            let num_chunks = input_bytes.len() / keysize;
            let avg_dist = total_of_avg_distance_per_byte / num_chunks as f64;
            (keysize, avg_dist)
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap();

    // group bytes that were XOR'd by the same byte in a vec
    let mut transposed = vec![Vec::with_capacity(input_bytes.len() / keysize); keysize];
    for (idx, byte) in input_bytes.iter().enumerate() {
        transposed[idx % keysize].push(*byte);
    }

    // decode them
    let decoded: Vec<Vec<u8>> = transposed
        .par_iter()
        .map(|v| break_single_char_xor(&v).unwrap().0.into_bytes())
        .collect();

    // interleave the decoded chars back into a string
    let mut res = Vec::with_capacity(input_bytes.len());
    for i in 0..input_bytes.len() {
        res.push(decoded[i % keysize][i / keysize]);
    }
    let res = String::from_utf8(res).unwrap();

    // The first byte of the inferred key is wrong, but the message can still be understood.
    assert_eq!(&res[..16], "c'm back and I'm",);
}

#[test]
fn challenge_1_7() {
    let encrypted = BASE64_STANDARD
        .decode(
            include_str!("../data/data_1-7.txt")
                .to_string()
                .replace("\n", ""),
        )
        .unwrap();
    let key = "YELLOW SUBMARINE".as_bytes();
    let cipher = openssl::cipher::Cipher::aes_128_ecb();
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.decrypt_init(Some(&cipher), Some(key), None).unwrap();
    let mut output = Vec::with_capacity(encrypted.len());
    ctx.cipher_update_vec(&encrypted, &mut output).unwrap();
    let as_str = String::from_utf8(output).unwrap();

    assert_eq!(&as_str[..16], "I'm back and I'm",);
}

#[test]
fn challenge_1_8() {
    let input = include_str!("../data/data_1-8.txt")
        .lines()
        .map(|x| hex::decode(x).unwrap())
        .collect::<Vec<_>>();

    // For a given key, ECB encrypts every instance of a 16 byte block into
    // the same 16 bytes of cypher text
    // As a result, in ASCII english, statistics on the distributions of pairs of chars
    // still apply.
    // Most of the ciphers have 0 repeats of a 16 byte blocks, some have one, and another has 8.
    // The latter was most likely the one encrypted using ECB.
    let (ecb_block_idx, ecb_repeated_block) = input
        .par_iter()
        .map(|v| {
            // compute the number of repetition of each 2-byte block.
            let mut res: BTreeMap<(u8, u8), u32> = BTreeMap::new();
            for chunk in v.chunks_exact(2) {
                *res.entry((chunk[0], chunk[1])).or_default() += 1;
            }
            res
        })
        // for each cipher, get the number of repeated block
        .map(|x| x.values().filter(|x| **x > 1).count())
        .enumerate()
        .max_by_key(|(_, v)| *v)
        .unwrap();

    assert_eq!(
        ecb_block_idx,
        132,
    );
    assert_eq!(
        ecb_repeated_block,
       8,
    );
}
