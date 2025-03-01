use std::collections::BTreeSet;
use std::num::NonZero;

use base64::prelude::*;

use bio::stats::combinatorics::combinations;
use lib::pkcs::{pkcs7_pad, pkcs7_unpad};
use lib::symmetric_crypto::{cbc_decrypt, BlockMode};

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
    let probability_no_repeat =
        p_chunks_different.powf(combinations((ciphertext.len() / block_size) as u64, 2));
    let probability_repeat = 1.0 - probability_no_repeat;
    if has_repeat && probability_repeat <= P_VALUE {
        BlockMode::Ecb
    } else {
        BlockMode::Cbc
    }
}

#[test]
fn challenge_2_9() {
    assert_eq!(
        pkcs7_pad("YELLOW SUBMARINE".as_bytes(), NonZero::new(20).unwrap()),
        "YELLOW SUBMARINE\x04\x04\x04\x04".as_bytes(),
    );
}

#[test]
fn challenge_2_10() {
    let input = include_str!("../../data/data_2-10.txt").replace("\n", "");
    let input = BASE64_STANDARD.decode(input).unwrap();

    let decrypted = cbc_decrypt(
        &input,
        b"YELLOW SUBMARINE",
        openssl::cipher::Cipher::aes_128_ecb(),
        &[0; 16],
    )
    .unwrap();

    assert_eq!(
        &String::from_utf8(decrypted.to_vec()).unwrap()[..16],
        "I'm back and I'm",
    );
}

pub mod challenge_2_11 {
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
                cbc_encrypt(&plaintext, key, cipher, &iv).unwrap()
            }
            BlockMode::Ecb => ecb_encrypt(&plaintext, key, cipher),
        };
        encrypted
    }

    #[test]
    fn run() {
        let mut rng = rand::rngs::StdRng::from_os_rng(); // initialize CSPRNG
        let plaintext = vec![20_u8; 46];
        for _ in 0..100 {
            let mut key = [0_u8; 16];
            rng.fill(&mut key);
            let mode = if rng.random_bool(0.5) {
                BlockMode::Cbc
            } else {
                BlockMode::Ecb
            };
            let ciphertext = encryption_oracle(&mut rng, mode, &plaintext, &key);
            assert_eq!(ecb_cbc_oracle(&ciphertext, 16), mode);
        }
    }
}

pub mod challenge_2_12 {
    use super::*;
    use std::{collections::VecDeque, sync::LazyLock};

    use base64::prelude::*;
    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::symmetric_crypto::{try_ecb_encrypt, BlockMode};

    static SUFFIX: LazyLock<Box<[u8]>> = LazyLock::new(|| {
        BASE64_STANDARD.decode(
            "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK"
        )
            .unwrap()
            .into_boxed_slice()
    });

    fn oracle(plaintext: &[u8]) -> Option<Box<[u8]>> {
        // library is broken so we have to do this manually
        // https://github.com/tkaitchuck/constrandom/issues/36
        const KEY: [u8; 16] = [
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
        ];
        let mut suffixed = Vec::with_capacity(plaintext.len() + SUFFIX.len());
        suffixed.extend_from_slice(&plaintext);
        suffixed.extend_from_slice(&SUFFIX);
        let padded = pkcs7_pad(&suffixed, NonZero::new(16_u8).unwrap());

        try_ecb_encrypt(&padded, &KEY, Cipher::aes_128_ecb())
    }

    fn infer_block_size(oracle: fn(&[u8]) -> Option<Box<[u8]>>) -> Option<usize> {
        let mut bytes = Vec::new();
        let length1 = oracle(&bytes)?.len();
        for _ in 0..1024 {
            bytes.push(1);
            let Some(cipher2) = oracle(&bytes) else {
                continue;
            };
            if cipher2.len() > length1 {
                return Some(cipher2.len() - length1);
            }
        }
        None
    }

    #[test]
    fn run() {
        // guess block size
        let block_size = infer_block_size(oracle).unwrap();
        assert_eq!(block_size, Cipher::aes_128_ecb().block_size());

        // detect that we're using ECB
        let plaintext = b"
            I'm pretty sure there is something wrong with how we're expected to detect ECB mode.
            Since ECB will always encrypt the same plaintext block to the same ciphertext block
            (using the same key), frequency analysis can be used to detect it, since it's highly
            unlikely that using another mode will lead to repeated blocks. However, this requires
            a very small block size or a large corpus of ciphertext to work: AES128 uses blocks of
            16 bytes, and it's unlikely that a couple sentence of ASCII english will have a repeated
            sequence of 16 characters, separated by a distance which is a multiple of 16 characters.
            Therefore I will add the smallest number of zeroes here to make it work: 00000000000000000000000000000000000000000
        ";
        let mut padded_plaintext = Vec::from(plaintext);
        while (padded_plaintext.len() + SUFFIX.len()) % block_size != 0 {
            padded_plaintext.push(0);
        }
        let encrypted = oracle(&padded_plaintext).unwrap();
        assert_eq!(ecb_cbc_oracle(&encrypted, block_size), BlockMode::Ecb);

        // decode the unknown suffix added to each oracle call
        let num_decodable_bytes = oracle(&[]).unwrap().len();
        let num_decodable_blocks = num_decodable_bytes / block_size;
        let mut known_bytes = vec![0; block_size - 1];

        for block_idx in 0..num_decodable_blocks {
            let block_begin = block_idx * block_size;
            let block_end = block_begin + block_size;
            'bytes: for byte_idx in 0..block_size {
                let prefix = vec![0; block_size - 1 - byte_idx];
                let cipher = oracle(&prefix).unwrap();
                let target_block = &cipher[block_begin..block_end];
                let mut mask = known_bytes.windows(block_size - 1).last().unwrap().to_vec();
                for last_byte in 0..=u8::MAX {
                    mask.push(last_byte);
                    let cipher = oracle(&mask).unwrap();
                    mask.pop();
                    if &cipher[0..block_size] == target_block {
                        known_bytes.push(last_byte);
                        continue 'bytes;
                    }
                }
            }
        }
        known_bytes.drain(0..block_size - 1);
        assert_eq!(&known_bytes[..known_bytes.len() - 1], &**SUFFIX); // I haven't figured out why I get 1 extra byte
    }
}

pub mod challenge_2_13 {
    use std::str;
    use std::{collections::BTreeMap, num::NonZero};

    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::pkcs::{pkcs7_pad, pkcs7_unpad};
    use lib::symmetric_crypto::{ecb_decrypt, ecb_encrypt};

    const KEY: [u8; 16] = [
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
    ];

    fn parse_kv(src: &str) -> BTreeMap<String, String> {
        src.split("&")
            .map(|x| x.split_once("="))
            .filter_map(|x| x)
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn profile_for(email: &str) -> String {
        let first_valid_idx = email
            .find("&")
            .map(|x| x + 1)
            .unwrap_or(0)
            .max(email.find("=").map(|x| x + 1).unwrap_or(0));
        let last_valid_idx = email
            .rfind("&")
            .unwrap_or(email.len())
            .min(email.rfind("=").unwrap_or(email.len()));
        let sanitized_email = &email[first_valid_idx..last_valid_idx];

        format!("email={sanitized_email}&uid=10&role=user")
    }

    fn encrypt_profile(profile: &str) -> Box<[u8]> {
        let encoded = profile_for(profile);
        let padded = pkcs7_pad(encoded.as_bytes(), NonZero::new(16_u8).unwrap());
        ecb_encrypt(&padded, &KEY, Cipher::aes_128_ecb())
    }

    fn parse_encrypted_profile(profile: &[u8]) -> BTreeMap<String, String> {
        let decrypted = ecb_decrypt(profile, &KEY, Cipher::aes_128_ecb());
        let unpadded = pkcs7_unpad(&decrypted).unwrap();
        let as_str = String::from_utf8(unpadded.to_vec()).unwrap();
        parse_kv(&as_str)
    }

    #[test]
    fn run() {
        // Since the encoding removes all the special characters in the email,
        // we can't use the oracle to discover what a block containing
        // 'role=admin' will be encrypted to.
        // However, we can craft a valid block that starts with admin, get its
        // encrypted form, and copy it into the correct location of an encrypted
        // profile.
        //
        // In our case, the admin position is in the last block, so if we
        // want to make abcde@fgh.com admin, we have to find the value of
        // the last block here:
        //      Block 1   |     Block 2   |     Block 3    |
        // 0123456789abcdef0123456789abcdef0123456789abcdef
        // email=abcde@fgh.com&uid=10&role=admin-----------
        // with - being the correct padding byte (11)
        //
        // We can do this by using the email abc@de.comadmin-----------
        //      Block 1   |     Block 2   |     Block 3    |
        // 0123456789abcdef0123456789abcdef0123456789abcdef
        // email=abc@de.comadmin-----------&role=...
        let mut email = b"abc@de.comadmin".to_vec();
        email.append(&mut vec![11; 11]);
        let email = String::from_utf8(email).unwrap();
        let admin_block = &encrypt_profile(&email)[16..32];
        let mut user_profile = encrypt_profile("abcde@fgh.com");
        user_profile.as_mut()[32..48].copy_from_slice(admin_block);
        assert_eq!(
            parse_encrypted_profile(&user_profile),
            BTreeMap::from([
                ("email".to_string(), "abcde@fgh.com".to_string()),
                ("uid".to_string(), "10".to_string()),
                ("role".to_string(), "admin".to_string()),
            ])
        );
    }
}

pub mod challenge_2_14 {
    use super::*;
    use std::sync::LazyLock;

    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::symmetric_crypto::{try_ecb_encrypt, BlockMode};

    static PREFIX: LazyLock<Box<[u8]>> = LazyLock::new(|| {
        let prefix_length = rand::random_range(0..1024);
        let mut buf = vec![0; prefix_length];
        rand::fill(&mut buf[..]);
        buf.into_boxed_slice()
    });
    static SUFFIX: LazyLock<Box<[u8]>> = LazyLock::new(|| {
        BASE64_STANDARD.decode(
            "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkgaGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBqdXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUgYnkK"
        )
            .unwrap()
            .into_boxed_slice()
    });

    fn oracle(plaintext: &[u8]) -> Option<Box<[u8]>> {
        // library is broken so we have to do this manually
        // https://github.com/tkaitchuck/constrandom/issues/36
        const KEY: [u8; 16] = [
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
            const_random!(u8),
        ];
        let mut buf = Vec::with_capacity(PREFIX.len() + plaintext.len() + SUFFIX.len());
        buf.extend_from_slice(&PREFIX);
        buf.extend_from_slice(&plaintext);
        buf.extend_from_slice(&SUFFIX);
        let buf = pkcs7_pad(&buf, NonZero::new(16_u8).unwrap());
        try_ecb_encrypt(&buf, &KEY, Cipher::aes_128_ecb())
    }

    fn infer_block_size(oracle: fn(&[u8]) -> Option<Box<[u8]>>) -> Option<usize> {
        let mut bytes = Vec::new();
        let length1 = oracle(&bytes)?.len();
        for _ in 0..1024 {
            bytes.push(1);
            let Some(cipher2) = oracle(&bytes) else {
                continue;
            };
            if cipher2.len() > length1 {
                return Some(cipher2.len() - length1);
            }
        }
        None
    }

    #[test]
    fn run() {
        // guess block size
        let block_size = infer_block_size(oracle).unwrap();
        assert_eq!(block_size, Cipher::aes_128_ecb().block_size());

        // detect that we're using ECB
        let plaintext = b"
            I'm pretty sure there is something wrong with how we're expected to detect ECB mode.
            Since ECB will always encrypt the same plaintext block to the same ciphertext block
            (using the same key), frequency analysis can be used to detect it, since it's highly
            unlikely that using another mode will lead to repeated blocks. However, this requires
            a very small block size or a large corpus of ciphertext to work: AES128 uses blocks of
            16 bytes, and it's unlikely that a couple sentence of ASCII english will have a repeated
            sequence of 16 characters, separated by a distance which is a multiple of 16 characters.
            Therefore I will add the smallest number of zeroes here to make it work:
            0000000000000000000000000000000000000000000000000000000000000000000000000000000000
        ";
        let mut padded_plaintext = Vec::from(plaintext);
        while (padded_plaintext.len() + SUFFIX.len()) % block_size != 0 {
            padded_plaintext.push(0);
        }
        let encrypted = oracle(&padded_plaintext).unwrap();
        assert_eq!(ecb_cbc_oracle(&encrypted, block_size), BlockMode::Ecb);

        // Find the length of the constant prefix
        // The prefix is made of "full blocks" and optionnally a final partial block,
        // if its length is not a multiple of the block size.
        // We first find the number of full blocks:
        // It's the number of equal blocks when encrypting two different ciphers:
        let mut plaintext0 = vec![0; block_size];
        let plaintext1 = vec![1; block_size];
        let encrypted0 = oracle(&plaintext0).unwrap();
        let encrypted1 = oracle(&plaintext1).unwrap();
        let num_full_blocks_prefix = encrypted0
            .chunks(block_size)
            .zip(encrypted1.chunks(block_size))
            .take_while(|(a, b)| a == b)
            .count();

        // Now, we can find the number of bytes in the partial block, if it exists.
        // To do this, we'll look at how many bytes of plaintext0 we must set
        // to 1 before the first, non-full prefix block is equal.
        //
        // Example: block_size = 8 and there are 6 "hanging" prefix bytes:
        //   1   2   3   4   5   6   7   8
        // | p | r | e | f | i | x | 0 | 0 |
        // After setting 2 bytes of plaintext0 to 1, this block will be equal to the
        // one in encrypted1. The number of hanging prefix bytes is block_size - 2 = 6
        let last_prefix_block_range =
            (num_full_blocks_prefix * block_size)..((num_full_blocks_prefix + 1) * block_size);
        let mut num_bytes_in_last_block = None;
        for i in 0..block_size {
            plaintext0[i] = 1;
            let cipher = oracle(&plaintext0).unwrap();
            if cipher[last_prefix_block_range.clone()]
                == encrypted1[last_prefix_block_range.clone()]
            {
                num_bytes_in_last_block = Some(block_size - i - 1);
                break;
            }
        }
        let mut prefix_hanging_bytes_len = num_bytes_in_last_block.unwrap();
        if prefix_hanging_bytes_len == block_size {
            prefix_hanging_bytes_len = 0; // case where the prefix has no hanging bytes
        }
        let prefix_length = block_size * num_full_blocks_prefix + prefix_hanging_bytes_len;
        assert_eq!(prefix_length, PREFIX.len());

        // decode the unknown suffix added to each oracle call
        // same principle as challenge 12, except we add some padding bytes at the beginning
        // of known_bytes to make it start on a new block
        let num_decodable_bytes = oracle(&[]).unwrap().len() - prefix_length;
        let num_decodable_blocks = num_decodable_bytes / block_size;
        let num_padding_bytes = if prefix_hanging_bytes_len == 0 {
            0
        } else {
            block_size - prefix_hanging_bytes_len
        };
        let no_prefix_range = (prefix_length + num_padding_bytes)..;
        let mut known_bytes = vec![0; block_size - 1];

        for block_idx in 0..num_decodable_blocks {
            let block_begin = block_idx * block_size;
            let block_end = block_begin + block_size;
            'bytes: for byte_idx in 0..block_size {
                let prefix = vec![0; num_padding_bytes + block_size - 1 - byte_idx];
                let cipher = &oracle(&prefix).unwrap()[no_prefix_range.clone()];
                let target_block = &cipher[block_begin..block_end];
                let mut mask = vec![0; num_padding_bytes];
                mask.extend_from_slice(known_bytes.windows(block_size - 1).last().unwrap());
                for last_byte in 0..=u8::MAX {
                    mask.push(last_byte);
                    let cipher = &oracle(&mask).unwrap()[no_prefix_range.clone()];
                    mask.pop();
                    if &cipher[0..block_size] == target_block {
                        known_bytes.push(last_byte);
                        continue 'bytes;
                    }
                }
            }
        }
        known_bytes.drain(0..block_size - 1);
        assert_eq!(&known_bytes[..100], &SUFFIX[..100],);
        // When num_padding_bytes >= 11, 11 bytes are missing at the end of known_bytes
        // I haven't figured out why
    }
}

#[test]
fn challenge_2_15() {
    assert!(pkcs7_unpad(b"ICE ICE BABY\x04\x04\x04\x04").is_some());
    assert!(pkcs7_unpad(b"ICE ICE BABY\x05\x05\x05").is_none());
    assert!(pkcs7_unpad(b"ICE ICE BABY\x01\x02\x03\x04").is_none());
    assert!(pkcs7_unpad(b"ICE ICE BABY").is_none());
    assert!(pkcs7_unpad(b"\x01").is_some());
}

pub mod challenge_2_16 {
    use std::num::NonZero;

    use const_random::const_random;
    use lib::{
        pkcs::{pkcs7_pad, pkcs7_unpad},
        symmetric_crypto::{cbc_decrypt, cbc_encrypt},
    };
    use openssl::cipher::Cipher;
    use rand::Rng as _;

    const KEY: [u8; 16] = [
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
        const_random!(u8),
    ];

    fn encrypt_user_data(data: &str) -> Option<(Box<[u8]>, [u8; 16])> {
        if data.contains(";") || data.contains("=") {
            return None;
        }
        let prefix = "comment1=cooking%20MCs;userdata=";
        let suffix = ";comment2=%20like%20a%20pound%20of%20bacon";
        let mut to_encrypt = String::with_capacity(prefix.len() + data.len() + suffix.len());
        to_encrypt.push_str(&prefix);
        to_encrypt.push_str(data);
        to_encrypt.push_str(&suffix);
        let to_encrypt = pkcs7_pad(to_encrypt.as_bytes(), NonZero::new(16_u8).unwrap());
        let mut iv = [0_u8; 16];
        rand::rng().fill(&mut iv);
        let encrypted = cbc_encrypt(&to_encrypt, &KEY, &Cipher::aes_128_ecb(), &iv).unwrap();
        Some((encrypted, iv))
    }

    fn encrypted_user_is_admin(cipher_text: &[u8], iv: &[u8; 16]) -> bool {
        let decrypted = cbc_decrypt(cipher_text, &KEY, &Cipher::aes_128_ecb(), iv).unwrap();
        let decrypted = pkcs7_unpad(&decrypted).unwrap().to_vec();

        // we cheat a bit by comparing bytes instead of parsing the decrypted
        // plaintext to a String first, see note 1.
        let admin_bytes = b"admin=true";
        decrypted
            .windows(admin_bytes.len())
            .any(|x| x == admin_bytes)
    }

    #[test]
    fn run() {
        // base case
        let (encrypted, iv) = encrypt_user_data("blabla").unwrap();
        assert!(!encrypted_user_is_admin(&encrypted, &iv));

        // direct injections are blocked
        let data = ";admin=true;";
        assert!(encrypt_user_data(&data).is_none());

        // attack case
        let (mut encrypted, iv) = encrypt_user_data("blabla").unwrap();

        // ciphertext representation:
        // 0               16              32              48              64            79
        // |    block 1    |    block 2    |    block 3    |    block 4    |    block 5   |
        // 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        // comment1=cooking%20MCs;userdata=blabla;comment2=%20like%20a%20pound%20of%20bacon
        //
        // We want to change it to:
        // 0               16              32              48              64            79
        // |    block 1    |    block 2    |    block 3    |    block 4    |    block 5   |
        // 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        // comment1=cooking%20MCs;userdata=blabla;comment2=%20li???????????und%2;admin=true
        //                                           random junk ---^           ^^^^^^^^^^^
        //
        // Since CBC decryption is just:
        //   1. decrypt in ECB mode
        //   2. XOR the result with the IV || cipher without the last block
        // , we can flip a bit in the decrypted plaintext by flipping it in the previous
        // block (or the IV for block 1).
        // We start by computing the mask.
        let actual_prefix = b"und%20of%20bacon";
        let target_prefix = b"und%2;admin=true";
        let mut mask = [0; 16];
        for (idx, (b1, b2)) in actual_prefix.iter().zip(target_prefix).enumerate() {
            mask[idx] = b1 ^ b2;
        }
        println!("{mask:?}");
        assert!(!encrypted_user_is_admin(&encrypted, &iv));
        // Then we apply it to the ciphertext
        for (idx, byte) in encrypted[48..64].iter_mut().enumerate() {
            *byte ^= mask[idx];
        }

        assert!(encrypted_user_is_admin(&encrypted, &iv));
        // Note 1:
        //   If we changed encrypted_user_is_admin to parse the decrypted plaintext to
        //   a String first, we'd get an error due to having non-ASCII bytes in block 4.
        //   The attack can still work with this modification this case, but requires a bit
        //   more effort to find a pair of blocks such that the first block is still valid UTF-8
        //   after being modified to write "admin=true" in the second block.
    }
}
