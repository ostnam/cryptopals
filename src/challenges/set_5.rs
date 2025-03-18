use crypto_bigint::{
    modular::{BoxedMontyForm, BoxedMontyParams},
    rand_core::OsRng,
    BoxedUint, NonZero, RandomMod,
};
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
