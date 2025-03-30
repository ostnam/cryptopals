use crypto_bigint::{modular::BoxedMontyForm, BoxedUint};
use lib::rsa;

#[test]
fn challenge_6_41() {
    let precision = 2048;
    let (public_key, secret_key) = rsa::gen_keys(precision);
    let plaintext = b"some random message blabla not important";
    let ciphertext = rsa::encrypt(&public_key, plaintext);

    // multiply ciphertext by s, an arbitrary integer mod n
    let s = BoxedMontyForm::new(
        BoxedUint::from(42_u32).widen(precision),
        public_key.e.params().clone(),
    );
    let ciphertext_bmf = BoxedMontyForm::new(ciphertext.clone(), public_key.e.params().clone());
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
