use std::num::NonZero;

use base64::prelude::*;

use lib::symmetric_crypto::cbc_decrypt;
use lib::utils::pkcs::pkcs7_pad;

#[test]
fn challenge_2_9() {
    assert_eq!(
        pkcs7_pad("YELLOW SUBMARINE".as_bytes(), NonZero::new(20).unwrap()),
        "YELLOW SUBMARINE\x04\x04\x04\x04".as_bytes(),
    );
}

#[test]
fn challenge_2_10() {
    let input = include_str!("../data/data_2-10.txt").replace("\n", "");
    let input = BASE64_STANDARD.decode(input).unwrap();

    let decrypted = cbc_decrypt(
        &input,
        b"YELLOW SUBMARINE",
        openssl::cipher::Cipher::aes_128_ecb(),
        &[0_u8; 16],
    ).unwrap();

    assert_eq!(
        &String::from_utf8(decrypted).unwrap()[..16],
        "I'm back and I'm",
    );
}
