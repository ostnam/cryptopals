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
}
