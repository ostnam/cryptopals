use std::num::NonZero;

use lib::utils::pkcs::pkcs7_pad;

#[test]
fn challenge_2_9() {
    assert_eq!(
        pkcs7_pad("YELLOW SUBMARINE".as_bytes(), NonZero::new(20).unwrap()),
        "YELLOW SUBMARINE\x04\x04\x04\x04".as_bytes(),
    );
}
