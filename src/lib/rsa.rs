use std::cmp::Ordering;

use crypto_bigint::{
    modular::{BoxedMontyForm, BoxedMontyParams},
    BoxedUint, Odd, WideningMul,
};

pub struct PublicKey {
    pub e: BoxedMontyForm,
}

pub struct SecretKey {
    pub d: BoxedMontyForm,
}

/// This function, as well as `decrypt`, are inspired from rust-crypto's implementation
/// of RSA.
pub fn encrypt(key: &PublicKey, src: &[u8]) -> BoxedUint {
    // convert message to a number
    let msg = BoxedUint::from_be_slice(src, src.len() as u32 * 8).unwrap();

    let exp = &key.e.retrieve();
    let params = key.e.params();
    let precision = params.modulus().bits_precision();
    let modulus = params.modulus().as_nz_ref().clone();

    // set message precision to the key's
    let msg = match msg.bits_precision().cmp(&precision) {
        Ordering::Less => msg.widen(precision),
        Ordering::Equal => msg,
        Ordering::Greater => msg.shorten(precision),
    };

    // convert message to a BMF for efficient exponentiation
    let n_reduced = msg.rem_vartime(&modulus).widen(precision);

    // exponentiate
    BoxedMontyForm::new(n_reduced, params.clone())
        .pow(exp)
        .retrieve()
}

pub fn decrypt(key: &SecretKey, msg: BoxedUint) -> Box<[u8]> {
    let exp = &key.d.retrieve();
    let n_params = key.d.params();
    let precision = n_params.modulus().bits_precision();
    let modulus = n_params.modulus().as_nz_ref().clone();

    let msg = match msg.bits_precision().cmp(&precision) {
        Ordering::Less => msg.widen(precision),
        Ordering::Equal => msg,
        Ordering::Greater => msg.shorten(precision),
    };

    let msg = msg.rem_vartime(&modulus).widen(n_params.bits_precision());
    let msg = BoxedMontyForm::new(msg, n_params.clone())
        .pow(exp)
        .retrieve();

    msg.shorten(msg.bits()).to_be_bytes()
}

pub fn gen_keys(precision: u32) -> (PublicKey, SecretKey) {
    for _ in 0..100 {
        assert!(precision >= 64);

        let p = gen_prime(precision / 2);
        let q = gen_prime(precision / 2);

        let n = p.widening_mul(&q);
        let e_t = (&p - BoxedUint::one_with_precision(precision))
            * (&q - BoxedUint::one_with_precision(precision));
        let e_t = e_t.shorten(precision);
        let e = BoxedUint::from(3_u32).widen(precision);
        let Some(d) = e.inv_mod(&e_t).into_option() else {
            continue;
        };
        let params = BoxedMontyParams::new(Odd::new(n).unwrap());
        return (
            PublicKey {
                e: BoxedMontyForm::new(e, params.clone()),
            },
            SecretKey {
                d: BoxedMontyForm::new(d, params.clone()),
            },
        );
    }
    panic!("took too many attempts to generate keys");
}

fn gen_prime(precision: u32) -> BoxedUint {
    let mut bignum = openssl::bn::BigNum::new().unwrap();
    bignum
        .generate_prime(precision as i32, false, None, None)
        .unwrap();
    BoxedUint::from_be_hex(&bignum.to_hex_str().unwrap(), precision).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_encrypt_decrypt() {
        let (public_key, secret_key) = super::gen_keys(128);
        let msg = 42_u128;
        let ciphertext = encrypt(&public_key, &msg.to_be_bytes());
        let decrypted = decrypt(&secret_key, ciphertext);
        assert_eq!(&*decrypted, &msg.to_be_bytes());
    }
}
