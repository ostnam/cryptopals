use std::num::NonZero;

use base64::prelude::*;

use lib::symmetric_crypto::{cbc_decrypt, BlockMode};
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

pub mod challenge_2_11 {
    use std::collections::{BTreeMap, BTreeSet};

    use bio::stats::combinatorics::combinations;
    use lib::symmetric_crypto::{cbc_encrypt, ecb_encrypt};
    use rand::{Rng, SeedableRng as _};

    use super::*;

    fn encryption_oracle(
        mut rng: impl Rng,
        mode: BlockMode,
        plaintext: &[u8],
        key: &[u8],
    ) -> Box<[u8]> {
        let mut to_encrypt = Vec::with_capacity(plaintext.len());
        for _ in 0..=rng.random_range(5..=10) {
            to_encrypt.push(rng.random());
        }
        to_encrypt.extend_from_slice(plaintext);
        for _ in 0..=rng.random_range(5..=10) {
            to_encrypt.push(rng.random());
        }
        let cipher = openssl::cipher::Cipher::aes_128_ecb();
        let block_size: u8 = cipher.block_size().try_into().unwrap();
        let plaintext = pkcs7_pad(&to_encrypt, NonZero::try_from(block_size).unwrap());
        let encrypted = match mode {
            BlockMode::Cbc => {
                let mut iv = vec![0_u8; cipher.block_size()];
                rng.fill(iv.as_mut_slice()); 
                cbc_encrypt(
                    &plaintext,
                    key,
                    cipher,
                    &iv,
                ).unwrap()
            }
            BlockMode::Ecb => ecb_encrypt(&plaintext, key, cipher),
        };
        encrypted
    }

    fn ecb_cbc_oracle(ciphertext: &[u8], block_size: usize) -> BlockMode {
        const P_VALUE: f64 = 0.01;
        let mut seen = BTreeSet::new();
        let mut has_repeat = false;
        for chunk in ciphertext.chunks_exact(block_size) {
            let seen_before = !seen.insert(chunk);
            if seen_before {
                has_repeat = true;
                break;
            }
        }
        let num_possible_chunks = (256.0_f64).powi(block_size as i32);
        let p_chunks_different = (num_possible_chunks - 1.0) / num_possible_chunks;
        // https://en.wikipedia.org/wiki/Birthday_problem#Simple_exponentiation
        let probability_no_repeat = p_chunks_different.powf(combinations(
            (ciphertext.len() / block_size) as u64,
            2,
        ));
        let probability_repeat = 1.0 - probability_no_repeat;
        if has_repeat && probability_repeat <= P_VALUE {
            BlockMode::Ecb
        } else {
            BlockMode::Cbc
        }
    }

    #[test]
    fn run() {
        let mut rng = rand::rngs::StdRng::from_os_rng(); // initialize CSPRNG
        let plaintext = vec![20_u8; 46];
        for _ in 0..100 {
            let mut key = [0_u8; 16];
            rng.fill(&mut key);
            let mode = if rng.random_bool(0.5) { BlockMode::Cbc } else { BlockMode::Ecb };
            let ciphertext = encryption_oracle(&mut rng, mode, &plaintext, &key);
            assert_eq!(
                ecb_cbc_oracle(&ciphertext, 16),
                mode,
            );
        }
    }
}
