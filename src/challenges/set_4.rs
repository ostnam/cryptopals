use lib::md4::MD4;
use rand::{Rng as _, RngExt as _};

use lib::sha1_smol::{Blocks, Sha1, Sha1State};
use lib::signing::{sha1_smol_padding, sign_sha1_prefix};

mod challenge_4_25 {
    use std::sync::LazyLock;

    use base64::prelude::*;
    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::{symmetric_crypto::run_ctr, xor::xor_bytes};

    static PLAINTEXT: LazyLock<Box<[u8]>> = LazyLock::new(|| {
        let res = include_str!("../../data/data_4-25.txt").replace("\n", "");
        let res = BASE64_STANDARD.decode(res).unwrap();
        res.into_boxed_slice()
    });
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
    /// We are doing something horrible: reusing a nonce.
    /// How to handle nonces isn't described in the challenge.
    /// If we use a different nonce, the edit function cannot really seek
    /// into the ciphertext and modify a specific portion of it, it must
    /// decrypt it in its entirety and reencrypt it under the new nonce.
    const NONCE: u64 = const_random!(u64);
    static CIPHER: LazyLock<Box<[u8]>> =
        LazyLock::new(|| run_ctr(&PLAINTEXT, &KEY, &Cipher::aes_128_ecb(), NONCE).unwrap());

    fn edit(ciphertext: &mut [u8], offset: usize, new_text: &[u8]) {
        // we could only generate the part of the keystream of the edited text but
        // this requires less code
        let keystream = run_ctr(
            &vec![0; ciphertext.len()],
            &KEY,
            &Cipher::aes_128_ecb(),
            NONCE,
        )
        .unwrap();
        let encoded_newtext =
            xor_bytes(new_text, &keystream[offset..offset + new_text.len()]).unwrap();
        ciphertext[offset..].copy_from_slice(&encoded_newtext);
    }

    #[test]
    fn run() {
        let mut keystream = CIPHER.clone();
        edit(&mut keystream, 0, &vec![0; CIPHER.len()]);
        let recovered_plaintext = xor_bytes(&CIPHER, &keystream).unwrap();
        assert_eq!(recovered_plaintext, *PLAINTEXT);
    }
}

mod challenge_4_26 {
    use std::num::NonZero;

    use const_random::const_random;
    use openssl::cipher::Cipher;
    use rand::{Rng as _, RngExt as _};

    use lib::pkcs::{pkcs7_pad, pkcs7_unpad};
    use lib::symmetric_crypto::run_ctr;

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

    fn encrypt_user_data(data: &str) -> Option<(Box<[u8]>, u64)> {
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
        let iv = rand::rng().random();
        let encrypted = run_ctr(&to_encrypt, &KEY, &Cipher::aes_128_ecb(), iv).unwrap();
        Some((encrypted, iv))
    }

    fn encrypted_user_is_admin(cipher_text: &[u8], iv: u64) -> bool {
        let decrypted = run_ctr(cipher_text, &KEY, &Cipher::aes_128_ecb(), iv).unwrap();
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
        // This is a copy-paste of challenge_2_16, except we use CTR in the 2
        // functions above, and the index of the bytes modified in the ciphertext
        // is changed.
        //
        // base case:
        let (encrypted, iv) = encrypt_user_data("blabla").unwrap();
        assert!(!encrypted_user_is_admin(&encrypted, iv));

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
        // comment1=cooking%20MCs;userdata=blabla;comment2=%20like%20a%20pound%2;admin=true
        //                                                                      ^^^^^^^^^^^
        //
        // Since the ciphertext is keystream ^ plaintext, any bit flipped in the ciphertext
        // will also be flipped in the plaintext after decryption.
        let actual_prefix = b"und%20of%20bacon";
        let target_prefix = b"und%2;admin=true";
        let mut mask = [0; 16];
        for (idx, (b1, b2)) in actual_prefix.iter().zip(target_prefix).enumerate() {
            mask[idx] = b1 ^ b2;
        }
        assert!(!encrypted_user_is_admin(&encrypted, iv));
        // Then we apply it to the ciphertext
        for (idx, byte) in encrypted[64..80].iter_mut().enumerate() {
            *byte ^= mask[idx];
        }

        assert!(encrypted_user_is_admin(&encrypted, iv));
    }
}

mod challenge_4_27 {
    use std::num::NonZero;

    use const_random::const_random;
    use lib::{
        pkcs::{pkcs7_pad, pkcs7_unpad},
        symmetric_crypto::{cbc_decrypt, cbc_encrypt},
        xor::xor_bytes,
    };
    use openssl::cipher::Cipher;
    use rand::{Rng as _, RngExt as _};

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

    fn encrypt_user_data(data: &str) -> Option<Box<[u8]>> {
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
        let encrypted = cbc_encrypt(&to_encrypt, &KEY, &Cipher::aes_128_ecb(), &KEY).unwrap();
        Some(encrypted)
    }

    fn verify_ciphertext(cipher_text: &[u8]) -> Result<String, Vec<u8>> {
        let decrypted = cbc_decrypt(cipher_text, &KEY, &Cipher::aes_128_ecb(), &KEY).unwrap();
        let decrypted = pkcs7_unpad(&decrypted).unwrap().to_vec();
        String::from_utf8(decrypted.clone()).map_err(|_| decrypted)
    }

    #[test]
    fn run() {
        // base case
        let encrypted = encrypt_user_data("blabla").unwrap();
        assert!(verify_ciphertext(&encrypted).is_ok());

        let mut attack_buf = encrypted.clone();
        attack_buf[16..32].clone_from_slice(&[0; 16]);
        for i in 32..48 {
            attack_buf[i] = attack_buf[i - 32];
        }
        // the attack cipher is C1 || 0 || C1
        // the decryption will first ECB decrypt it to the blocks:
        // B1 || B2 || B1, which are XOR'd with:
        // IV || C1 || 00, producing the plaintexts
        // P1 || xx || P1 ^ K
        // and P1 ^ (P1 ^ K):
        //   == (P1 ^ P1) ^ K   (XOR is associative)
        //   == 0 ^ K
        //   == K

        let error = verify_ciphertext(&attack_buf).unwrap_err();
        assert_eq!(KEY, *xor_bytes(&error[0..16], &error[32..48]).unwrap(),)
    }
}

#[test]
fn challenge_4_28() {
    let mut rng = rand::rng();
    let mut key = [0_u8; 16];
    rng.fill(&mut key);
    let mut msg = [0_u8; 512];
    rng.fill(&mut msg);
    let sig1 = sign_sha1_prefix(&key, &msg);
    let sig2 = sign_sha1_prefix(&key, &msg);
    assert_eq!(sig1, sig2);

    rng.fill(&mut msg);
    let sig3 = sign_sha1_prefix(&key, &msg);
    assert_ne!(sig1, sig3);

    rng.fill(&mut key);
    let sig4 = sign_sha1_prefix(&key, &msg);
    assert_ne!(sig3, sig4);
}

#[test]
fn challenge_4_29() {
    let key = rand::rng().random::<u128>().to_be_bytes();
    let msg = b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
    let not_admin = sign_sha1_prefix(&key, msg);

    // convert the hash into a state
    let mut attack_sha = Sha1 {
        blocks: Blocks {
            len: 0,
            block: [0; 64],
        },
        len: 128,
        state: Sha1State {
            state: [
                u32::from_be_bytes([not_admin[0], not_admin[1], not_admin[2], not_admin[3]]),
                u32::from_be_bytes([not_admin[4], not_admin[5], not_admin[6], not_admin[7]]),
                u32::from_be_bytes([not_admin[8], not_admin[9], not_admin[10], not_admin[11]]),
                u32::from_be_bytes([not_admin[12], not_admin[13], not_admin[14], not_admin[15]]),
                u32::from_be_bytes([not_admin[16], not_admin[17], not_admin[18], not_admin[19]]),
            ],
        },
    };
    attack_sha.update(b";admin=true");
    let admin_hash = attack_sha.digest().bytes();
    // without knowing the key, we just have generated a valid signature
    // we'll verify that it is the same as
    // SHA1(key || og_msg || padding || ";admin=true" )
    let mut equivalent = key.to_vec();
    equivalent.extend_from_slice(msg);
    let mut padded = sha1_smol_padding(&equivalent).to_vec();
    padded.extend_from_slice(b";admin=true");
    assert_eq!(admin_hash, sign_sha1_prefix(&padded, &[]),);
}

#[test]
fn challenge_4_30() {
    let key = &rand::rng().random::<u128>().to_be_bytes();
    let msg = b"comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";

    let mut to_hash = key.to_vec();
    to_hash.extend_from_slice(msg);
    let mut not_admin_hasher = MD4::default();
    let not_admin_hash = not_admin_hasher.hash(&to_hash);

    let mut ref_hasher = MD4::default();
    let mut padded = ref_hasher.pad(&to_hash);

    // convert the hash into a state
    let mut attack_hasher = MD4 {
        a: u32::from_le_bytes([
            not_admin_hash[0],
            not_admin_hash[1],
            not_admin_hash[2],
            not_admin_hash[3],
        ]),
        b: u32::from_le_bytes([
            not_admin_hash[4],
            not_admin_hash[5],
            not_admin_hash[6],
            not_admin_hash[7],
        ]),
        c: u32::from_le_bytes([
            not_admin_hash[8],
            not_admin_hash[9],
            not_admin_hash[10],
            not_admin_hash[11],
        ]),
        d: u32::from_le_bytes([
            not_admin_hash[12],
            not_admin_hash[13],
            not_admin_hash[14],
            not_admin_hash[15],
        ]),
        n_previously_hashed_bits: padded.len() * 8,
    };
    padded.extend_from_slice(b";admin=true");
    ref_hasher.n_previously_hashed_bits = 0;
    assert_eq!(attack_hasher.hash(b";admin=true"), ref_hasher.hash(&padded));
}

mod challenge_4_31_32 {
    use std::time::Duration;

    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use axum_test::TestServer;
    use const_random::const_random;
    use serde::{Deserialize, Serialize};

    use lib::signing::sign_sha1_prefix;
    use spin_sleep::SubsecondNanoseconds;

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

    #[derive(Serialize, Deserialize)]
    struct RouteParams {
        file: String,
        signature: String,
    }

    fn insecure_eq<T: PartialEq>(a: &[T], b: &[T]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let sleeper = spin_sleep::SpinSleeper::new(SubsecondNanoseconds::MAX)
            .with_spin_strategy(spin_sleep::SpinStrategy::SpinLoopHint);
        for (lhs, rhs) in a.iter().zip(b) {
            if lhs != rhs {
                return false;
            }
            sleeper.sleep(Duration::from_micros(500));
        }
        true
    }

    async fn route(Query(params): Query<RouteParams>) -> StatusCode {
        let expected_signature = sign_sha1_prefix(&KEY, params.file.as_bytes());
        let received_signature = hex::decode(params.signature).unwrap();
        if insecure_eq(&expected_signature, &received_signature) {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }

    #[tokio::test]
    async fn run() {
        let server = TestServer::new(Router::new().route("/test", get(route))).unwrap();
        let mut buf = [0_u8; 20];
        let r = sign_sha1_prefix(&KEY, b"foo");
        for idx in 0..buf.len() {
            let mut durations = [0; 256];
            for possible_value in u8::MIN..=u8::MAX {
                buf[idx] = possible_value;
                let begin = std::time::Instant::now();
                server
                    .get("/test")
                    .add_query_param("file", "foo")
                    .add_query_param("signature", hex::encode(buf.clone()))
                    .await;
                let end = std::time::Instant::now();
                durations[possible_value as usize] = end.duration_since(begin).as_micros();
            }
            buf[idx] = durations
                .iter()
                .enumerate()
                .max_by_key(|(_, v)| *v)
                .map(|(k, _)| k)
                .unwrap_or(0) as u8;
            assert_eq!(buf[idx], r[idx]);
        }
        assert!(server
            .get("/test")
            .add_query_param("file", "foo")
            .add_query_param("signature", hex::encode(buf))
            .await
            .status_code()
            .is_success());
    }
}
