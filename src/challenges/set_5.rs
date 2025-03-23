use crypto_bigint::{
    modular::{BoxedMontyForm, BoxedMontyParams},
    rand_core::OsRng,
    BoxedUint, NonZero, RandomMod,
};
use lib::{
    sha1_smol::Sha1,
    symmetric_crypto::{cbc_decrypt, cbc_encrypt},
};
use openssl::cipher::Cipher;
use rand::Rng;

static NIST_PRIME_HEX: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff";

fn modular_pow(base: u64, exp: u32, modulus: u64) -> u64 {
    if modulus == 1 {
        return 0;
    }
    let mut c = 1;
    for _ in 0..exp {
        c = (c * base) % modulus
    }
    c
}

#[test]
fn challenge_4_33() {
    // small case
    let prime: u64 = 37;
    let g: u64 = 5;
    let secret_a_small = rand::rng().random_range(0..prime as u32);
    let secret_b_small = rand::rng().random_range(0..prime as u32);
    // the naive version that doesn't use modular_pow can overflow,
    // and lead to an incorrect result, so we have to use modular_pow.
    let pub_key_a = modular_pow(g, secret_a_small, prime);
    let pub_key_b = modular_pow(g, secret_b_small, prime);
    let session_key_a = modular_pow(pub_key_b, secret_a_small, prime);
    let session_key_b = modular_pow(pub_key_a, secret_b_small, prime);
    assert_eq!(session_key_a, session_key_b);

    // same thing but with cryptosafe bigints
    let precision = NIST_PRIME_HEX.len() as u32 * 4;
    let prime = BoxedUint::from_be_hex(NIST_PRIME_HEX, precision).unwrap();
    let prime = NonZero::new(prime).unwrap();
    let g = BoxedMontyForm::new(
        BoxedUint::from_str_radix_with_precision_vartime("2", 10, precision).unwrap(),
        BoxedMontyParams::new(prime.clone().to_odd().unwrap()),
    );
    let secret_a = BoxedUint::random_mod(&mut OsRng, &prime);
    let secret_b = BoxedUint::random_mod(&mut OsRng, &prime);
    // the naive version that doesn't use modular_pow can overflow,
    // and lead to an incorrect result, so we have to use modular_pow.
    let pub_key_a = g.pow(&secret_a);
    let pub_key_b = g.pow(&secret_b);
    let session_key_big_a = pub_key_b.pow(&secret_a);
    let session_key_big_b = pub_key_a.pow(&secret_b);
    assert_eq!(session_key_big_a, session_key_big_b);

    // verify that the cryptosafe version is equivalent to the small version
    let prime = BoxedUint::from_str_radix_with_precision_vartime("37", 10, 64).unwrap();
    let prime = NonZero::new(prime).unwrap();
    let g = BoxedMontyForm::new(
        BoxedUint::from_str_radix_with_precision_vartime("5", 10, 64).unwrap(),
        BoxedMontyParams::new(prime.clone().to_odd().unwrap()),
    );
    let secret_a = BoxedUint::from(secret_a_small);
    let secret_b = BoxedUint::from(secret_b_small);
    // the naive version that doesn't use modular_pow can overflow,
    // and lead to an incorrect result, so we have to use modular_pow.
    let pub_key_b = g.pow(&secret_b);
    let session_key_small_a = pub_key_b.pow(&secret_a);
    let small_key_a = BoxedMontyForm::new(
        BoxedUint::from(session_key_a),
        BoxedMontyParams::new(prime.clone().to_odd().unwrap()),
    );
    assert_eq!(session_key_small_a, small_key_a);
}

#[test]
fn challenge_4_34() {
    let prime: u64 = 37;
    let g: u64 = 5;

    // base case
    let secret_a = rand::rng().random_range(0..prime as u32);
    let pub_key_a = modular_pow(g, secret_a, prime);

    let secret_b = rand::rng().random_range(0..prime as u32);
    let pub_key_b = modular_pow(g, secret_b, prime);
    let session_key_a = modular_pow(pub_key_b, secret_a, prime);
    let session_key_b = modular_pow(pub_key_a, secret_b, prime);

    let mut sha = Sha1::new();
    sha.update(&session_key_a.to_be_bytes());
    let key_a = &sha.digest().bytes()[0..16];

    let mut sha = Sha1::new();
    sha.update(&session_key_b.to_be_bytes());
    let key_b = &sha.digest().bytes()[0..16];
    let msg = b"YELLOW SUBMARINE";

    let mut iv = [0; 16];
    rand::rng().fill(&mut iv);
    let cipher1 = cbc_encrypt(msg, key_a, Cipher::aes_128_ecb(), &iv).unwrap();

    let decoded_1 = cbc_decrypt(&cipher1, &key_b, Cipher::aes_128_ecb(), &iv).unwrap();
    assert_eq!(&*decoded_1, msg.as_slice());

    // attack
    let secret_a = rand::rng().random_range(1..prime as u32);
    let _pub_key_a = modular_pow(g, secret_a, prime);

    // MITM sent prime instead of  pub_key_a
    let secret_b = rand::rng().random_range(1..prime as u32);
    let _pub_key_b = modular_pow(g, secret_b, prime);
    let session_key_b = modular_pow(prime, secret_b, prime);
    let session_key_a = modular_pow(prime, secret_a, prime);
    // session_key_a is: prime ** secret_a mod prime
    //   == 0 if secret_a != 0, else 1
    // same goes for session_key_b
    // the attack doesn't work if only one of the two values is equal to 0
    // this is unlikely with bignum parameters but not with our small values
    // that's why I changed secret_a and secret_b to avoid generating 0 values
    assert_eq!(session_key_a, 0);

    let mut sha = Sha1::new();
    sha.update(&0_u64.to_be_bytes());
    let key_mitm = &sha.digest().bytes()[0..16];

    let mut sha = Sha1::new();
    sha.update(&session_key_a.to_be_bytes());
    let key_a = &sha.digest().bytes()[0..16];

    let mut sha = Sha1::new();
    sha.update(&session_key_b.to_be_bytes());
    let key_b = &sha.digest().bytes()[0..16];
    let msg = b"YELLOW SUBMARINE";

    let mut iv = [0; 16];
    rand::rng().fill(&mut iv);
    let cipher1 = cbc_encrypt(msg, key_a, Cipher::aes_128_ecb(), &iv).unwrap();

    let decoded_1 = cbc_decrypt(&cipher1, &key_b, Cipher::aes_128_ecb(), &iv).unwrap();
    let decoded_mitm = cbc_decrypt(&cipher1, &key_mitm, Cipher::aes_128_ecb(), &iv).unwrap();
    assert_eq!(&*decoded_1, msg.as_slice());
    assert_eq!(&*decoded_mitm, msg.as_slice());
}

#[test]
fn challenge_4_35() {
    let prime: u64 = 37;

    // g = 1 case
    // session_key_a is ((1 ** secret_b) mod p) ** secret_a mod p
    // == 1
    let g: u64 = 1;
    let secret_a = rand::rng().random_range(0..prime as u32);
    let secret_b = rand::rng().random_range(0..prime as u32);
    let pub_key_a = modular_pow(g, secret_a, prime);
    let pub_key_b = modular_pow(g, secret_b, prime);
    let session_key_a = modular_pow(pub_key_b, secret_a, prime);
    let session_key_b = modular_pow(pub_key_a, secret_b, prime);
    assert_eq!(session_key_a, 1);
    assert_eq!(session_key_b, 1);

    // g = prime case is the same as challenge 34
    let g = prime;
    let secret_a = rand::rng().random_range(1..prime as u32);
    let secret_b = rand::rng().random_range(1..prime as u32);
    let pub_key_a = modular_pow(g, secret_a, prime);
    let pub_key_b = modular_pow(g, secret_b, prime);
    let session_key_a = modular_pow(pub_key_b, secret_a, prime);
    let session_key_b = modular_pow(pub_key_a, secret_b, prime);
    assert_eq!(session_key_a, 0);
    assert_eq!(session_key_b, 0);

    // g = p - 1 case
    // session_key_a is (((p - 1) ** secret_b) mod p) ** secret_a mod p
    // == (-1) ** secret_a * secret_b mod p
    let g = prime - 1;
    let secret_a = rand::rng().random_range(0..prime as u32);
    let secret_b = rand::rng().random_range(0..prime as u32);
    let pub_key_a = modular_pow(g, secret_a, prime);
    let pub_key_b = modular_pow(g, secret_b, prime);
    let session_key_a = modular_pow(pub_key_b, secret_a, prime);
    let session_key_b = modular_pow(pub_key_a, secret_b, prime);
    assert_eq!(session_key_a, session_key_b);
    assert!(session_key_a == 1 || session_key_a == g);
}
