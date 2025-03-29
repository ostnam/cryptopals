use std::sync::LazyLock;

use crypto_bigint::{
    modular::{BoxedMontyForm, BoxedMontyParams},
    rand_core::OsRng,
    BoxedUint, NonZero, RandomBits as _, RandomMod, WideningMul,
};
use lib::{
    rsa,
    sha1_smol::Sha1,
    symmetric_crypto::{cbc_decrypt, cbc_encrypt},
};
use openssl::{bn::BigNum, cipher::Cipher, sha::Sha256};
use rand::Rng;
use rayon::iter::{ParallelBridge, ParallelIterator};

static NIST_PRIME_HEX: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff";
const NIST_PRIME_PRECISION: usize = NIST_PRIME_HEX.len() * 4;
static NIST_PRIME: LazyLock<NonZero<BoxedUint>> = LazyLock::new(|| {
    let precision = NIST_PRIME_HEX.len() as u32 * 4;
    let prime = BoxedUint::from_be_hex(NIST_PRIME_HEX, precision).unwrap();
    NonZero::new(prime).unwrap()
});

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

fn nist_bmf_from_be_bytes(x: &[u8]) -> BoxedMontyForm {
    BoxedMontyForm::new(
        BoxedUint::from_be_slice(&x, NIST_PRIME_PRECISION as u32).unwrap(),
        BoxedMontyParams::new(NIST_PRIME.to_odd().unwrap()),
    )
}

#[test]
fn challenge_5_33() {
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
    let g = BoxedMontyForm::new(
        BoxedUint::from_str_radix_with_precision_vartime("2", 10, NIST_PRIME_PRECISION as u32)
            .unwrap(),
        BoxedMontyParams::new(NIST_PRIME.to_odd().unwrap()),
    );
    let secret_a = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let secret_b = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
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
fn challenge_5_34() {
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
fn challenge_5_35() {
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

#[test]
#[allow(non_snake_case)]
fn challenge_5_36() {
    let g = nist_bmf_from_be_bytes(&2_u64.to_be_bytes());
    let k = nist_bmf_from_be_bytes(&3_u64.to_be_bytes());
    let P = "hunter2";

    // server side
    let salt: u64 = rand::rng().random();
    let mut x_hasher = Sha256::new();
    x_hasher.update(&salt.to_be_bytes());
    x_hasher.update(P.as_bytes());
    let x = nist_bmf_from_be_bytes(&x_hasher.finish());
    let v = g.pow(&x.retrieve());

    // client side
    let a = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let A = g.pow(&a);

    // server side
    let b = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let B = k.clone() * v.clone() + g.pow(&b);

    // both sides
    let mut u_hasher = Sha256::new();
    u_hasher.update(&A.retrieve().to_be_bytes());
    u_hasher.update(&B.retrieve().to_be_bytes());
    let u = nist_bmf_from_be_bytes(&u_hasher.finish());

    // client side
    let client_S = (B - k * g.pow(&x.retrieve())).pow(&(a + u.retrieve() * x.retrieve()));
    let mut K_hasher = Sha256::new();
    K_hasher.update(&client_S.retrieve().to_be_bytes());
    let client_K = K_hasher.finish();

    // server side
    let server_S = (A * (v.pow(&u.retrieve()))).pow(&b);
    let mut K_hasher = Sha256::new();
    K_hasher.update(&server_S.retrieve().to_be_bytes());
    let server_K = K_hasher.finish();
    assert_eq!(client_S, server_S);
    assert_eq!(client_K, server_K);
}

#[test]
#[allow(non_snake_case)]
fn challenge_5_37() {
    // same thing as challenge 36
    let g = nist_bmf_from_be_bytes(&2_u64.to_be_bytes());
    let k = nist_bmf_from_be_bytes(&3_u64.to_be_bytes());
    let P = "hunter2";

    // server side
    let salt: u64 = rand::rng().random();
    let mut x_hasher = Sha256::new();
    x_hasher.update(&salt.to_be_bytes());
    x_hasher.update(P.as_bytes());
    let x = nist_bmf_from_be_bytes(&x_hasher.finish());
    let v = g.pow(&x.retrieve());

    // client side
    let A = nist_bmf_from_be_bytes(&0_u64.to_be_bytes()); // set A to 0

    // server side
    let b = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let B = k.clone() * v.clone() + g.pow(&b);

    // both sides
    let mut u_hasher = Sha256::new();
    u_hasher.update(&A.retrieve().to_be_bytes());
    u_hasher.update(&B.retrieve().to_be_bytes());
    let u = nist_bmf_from_be_bytes(&u_hasher.finish());

    // server side
    let server_S = (A.clone() * (v.pow(&u.retrieve()))).pow(&b);
    assert_eq!(A, server_S); // since A == 0, server_S == 0
                             // in the same manner, every other multiple of N will give a server_S equal to 0
}

#[test]
#[allow(non_snake_case)]
fn challenge_5_38() {
    // base case
    let g = nist_bmf_from_be_bytes(&2_u64.to_be_bytes());
    let k = nist_bmf_from_be_bytes(&3_u64.to_be_bytes());
    let P = "hunter2";

    // server side
    let salt: u64 = rand::rng().random();
    let mut x_hasher = Sha256::new();
    x_hasher.update(&salt.to_be_bytes());
    x_hasher.update(P.as_bytes());
    let x = nist_bmf_from_be_bytes(&x_hasher.finish());
    let v = g.pow(&x.retrieve());

    // client side
    let a = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let A = g.pow(&a);

    // server side
    let b = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let B = g.pow(&b);
    let u = BoxedUint::random_bits(&mut OsRng, 128);

    // client side
    let S_client = B.pow(&(a + u.clone() * x.retrieve()));
    let mut K_hasher = Sha256::new();
    K_hasher.update(&S_client.retrieve().to_be_bytes());
    let K_client = K_hasher.finish();

    // server side
    let S_server = (A * v.pow(&u)).pow(&b);
    assert_eq!(S_server, S_client);
    let mut K_hasher = Sha256::new();
    K_hasher.update(&S_server.retrieve().to_be_bytes());
    let K_server = K_hasher.finish();

    // the actual attack
    // thanks to orelbenr for the explanations:
    // https://github.com/Orelbenr/cryptopals-writeups/tree/main/Set5_Diffie-Hellman_and_friends#challenge-38---offline-dictionary-attack-on-simplified-srp
    let salt = 0_u64;
    let u = BoxedUint::from(1_u32);
    let B = g.clone();

    // client side
    let mut x_hasher = Sha256::new();
    x_hasher.update(&salt.to_be_bytes());
    x_hasher.update(P.as_bytes());
    let x = nist_bmf_from_be_bytes(&x_hasher.finish());
    let a = BoxedUint::random_mod(&mut OsRng, &NIST_PRIME);
    let A = g.pow(&a);
    let S_client = B.pow(&(a + u.clone() * x.retrieve()));
    let mut K_hasher = Sha256::new();
    K_hasher.update(&S_client.retrieve().to_be_bytes());
    let K_client = K_hasher.finish();

    // code to run the attack
    // (ignoring the HMAC step)
    let validate = |possible_pwd| {
        let mut hasher = Sha256::new();
        hasher.update(&salt.to_be_bytes());
        hasher.update(possible_pwd);
        let x = nist_bmf_from_be_bytes(&hasher.finish());
        let S_client = A.clone() * g.pow(&x.retrieve());

        let mut K_hasher = Sha256::new();
        K_hasher.update(&S_client.retrieve().to_be_bytes());
        let K = K_hasher.finish();
        K == K_client
    };
    assert!(validate(P.as_bytes()));

    // obviously in practice we'd have to iterate over every possible string to find it
}

#[test]
fn challenge_5_39() {
    let (public_key, secret_key) = rsa::gen_keys(2048);
    let msg = b"a secret message";
    assert_eq!(
        &*rsa::decrypt(&secret_key, rsa::encrypt(&public_key, msg)),
        msg,
    );
}

#[test]
fn challenge_5_40() {
    let (public_key1, _) = rsa::gen_keys(128);
    let (public_key2, _) = rsa::gen_keys(128);
    let (public_key3, _) = rsa::gen_keys(128);
    let msg = b"a secret message";
    let cipher1 = rsa::encrypt(&public_key1, msg);
    let cipher2 = rsa::encrypt(&public_key2, msg);
    let cipher3 = rsa::encrypt(&public_key3, msg);

    let n1 = public_key1.e.params().modulus();
    let n2 = public_key2.e.params().modulus();
    let n3 = public_key3.e.params().modulus();
    let n4 = n1
        .as_ref()
        .widening_mul(n2.as_ref())
        .widening_mul(n3.as_ref());

    let m_s_1 = n2.as_ref().widening_mul(n3.as_ref());
    let m_s_2 = n1.as_ref().widening_mul(n3.as_ref());
    let m_s_3 = n1.as_ref().widening_mul(n2.as_ref());

    let y1 = m_s_1.inv_mod(&n1.widen(m_s_1.bits_precision())).unwrap();
    let y2 = m_s_2.inv_mod(&n2.widen(m_s_2.bits_precision())).unwrap();
    let y3 = m_s_3.inv_mod(&n3.widen(m_s_3.bits_precision())).unwrap();

    let result = cipher1 * m_s_1 * y1 + cipher2 * m_s_2 * y2 + cipher3 * m_s_3 * y3;
    let n4 = NonZero::new(n4.widen(result.bits_precision())).unwrap();
    let result = result % n4;
    let result = rsa::cubic_root(&result).unwrap();
    let bits = result.bits();
    assert_eq!(&*result.shorten(bits).to_be_bytes(), msg.as_slice(),);
}
