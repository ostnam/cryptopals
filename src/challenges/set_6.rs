use crypto_bigint::{modular::BoxedMontyForm, BoxedUint, Integer as _};
use lib::rsa::{self, PublicKey};
use openssl::sha::sha256;

#[test]
fn challenge_6_41() {
    let precision = 2048;
    let (public_key, secret_key) = rsa::gen_keys(precision);
    let plaintext = b"some random message blabla not important";
    let ciphertext = rsa::encrypt(&public_key, plaintext);

    // multiply ciphertext by s, an arbitrary integer mod n
    let s = BoxedMontyForm::new(
        BoxedUint::from(42_u32).widen(precision),
        &public_key.e.params().clone(),
    );
    let ciphertext_bmf = BoxedMontyForm::new(ciphertext.clone(), &public_key.e.params().clone());
    let ciphertext2 = s.pow(&public_key.e.retrieve()) * ciphertext_bmf;

    // decrypt it
    let plaintext2 = rsa::decrypt(&secret_key, ciphertext2.retrieve());

    let plaintext2 = BoxedUint::from_be_slice(&plaintext2, 2048).unwrap();
    // divide the decrypted number by s
    let plaintext2 = plaintext2
        .checked_div(&s.retrieve())
        .unwrap()
        .rem_vartime(public_key.e.params().modulus().as_nz_ref());
    let plaintext2 = plaintext2.shorten(plaintext2.bits_vartime()).to_be_bytes();
    assert_eq!(&*plaintext2, plaintext);
}

mod challenge_6_42 {
    use std::{
        cmp::Ordering,
        ops::{Add as _, Div as _, Mul},
    };

    use crypto_bigint::{NonZero, WideningMul as _};

    use super::*;

    const BITS: usize = 1024;
    const BYTES: usize = BITS / 8;

    fn insecure_verify_sig(msg: &[u8], pub_key: &PublicKey, sig: &BoxedUint) -> bool {
        let msg_hash = sha256(msg);
        let decrypted_block = rsa::decrypt_sig(pub_key, sig);
        if decrypted_block[0] != 0x00 {
            return false;
        }
        if decrypted_block[1] != 0x01 {
            return false;
        }
        let mut idx = 2_usize;
        while decrypted_block[idx] == 0xff {
            idx += 1;
        }
        if decrypted_block[idx] != 0x00 {
            return false;
        }
        idx += 1;
        if msg_hash != decrypted_block[idx..idx + msg_hash.len()] {
            return false;
        }
        true
    }

    fn cubic_root(n: &NonZero<BoxedUint>) -> NonZero<BoxedUint> {
        let shift = n.bit_width_vartime().div_ceil(3);
        let mut x = NonZero::new(BoxedUint::one_with_precision(BITS as u32) << shift).unwrap();

        loop {
            let x_squared: NonZero<_> = x.clone() * x.clone();
            let quotient = n.div_rem(&x_squared).0;
            let next = ((&x.shl(1)) + quotient)
                .div_rem(&NonZero::new(BoxedUint::from(3_u32).widen(BITS as u32)).unwrap())
                .0;
            if next >= *x {
                break;
            }
            x = NonZero::new(next).unwrap();
        }

        while x.clone() * x.clone() * x.clone() > *n {
            x = NonZero::new(x.wrapping_sub(BoxedUint::one_with_precision(BITS as u32))).unwrap();
        }
        x
    }

    // forge a signature
    fn forge_signature_bleichenbacher_e3(msg: &[u8]) -> BoxedUint {
        let hash = sha256(msg);
        let mut forged_block = [255_u8; BYTES];
        forged_block[0] = 0x00;
        forged_block[1] = 0x01;
        forged_block[2] = 0xff;
        forged_block[3] = 0x00;
        forged_block[4..4 + hash.len()].copy_from_slice(&hash);
        let forged_n = BoxedUint::from_be_slice(&forged_block, BITS as u32).unwrap();
        cubic_root(&NonZero::new(forged_n.clone()).unwrap()).get()
    }

    #[test]
    fn run() {
        let src = b"hi mom";
        let (pub_key, _) = rsa::gen_keys(BITS as u32);
        let forged_sig = forge_signature_bleichenbacher_e3(src);
        assert!(insecure_verify_sig(src, &pub_key, &forged_sig));
    }
}
