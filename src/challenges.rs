use crate::utils::base_64;

#[test]
fn challenge_1_1() {
    let input = hex::decode(
        "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d"
    ).unwrap();
    assert_eq!(
       String::from_utf8(base_64::encode(&input)).unwrap(),
       "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t",
    );
}
