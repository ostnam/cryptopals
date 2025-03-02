use base64::prelude::*;
use openssl::cipher::Cipher;

use lib::symmetric_crypto::run_ctr;

mod challenge_3_17 {
    use std::num::NonZero;

    use base64::prelude::*;
    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::pkcs::{pkcs7_pad, pkcs7_unpad};
    use lib::symmetric_crypto::{cbc_decrypt, cbc_encrypt};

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
    const PLAINTEXTS: [&str; 10] = [
        "MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=",
        "MDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhJ3MgYXJlIHB1bXBpbic=",
        "MDAwMDAyUXVpY2sgdG8gdGhlIHBvaW50LCB0byB0aGUgcG9pbnQsIG5vIGZha2luZw==",
        "MDAwMDAzQ29va2luZyBNQydzIGxpa2UgYSBwb3VuZCBvZiBiYWNvbg==",
        "MDAwMDA0QnVybmluZyAnZW0sIGlmIHlvdSBhaW4ndCBxdWljayBhbmQgbmltYmxl",
        "MDAwMDA1SSBnbyBjcmF6eSB3aGVuIEkgaGVhciBhIGN5bWJhbA==",
        "MDAwMDA2QW5kIGEgaGlnaCBoYXQgd2l0aCBhIHNvdXBlZCB1cCB0ZW1wbw==",
        "MDAwMDA3SSdtIG9uIGEgcm9sbCwgaXQncyB0aW1lIHRvIGdvIHNvbG8=",
        "MDAwMDA4b2xsaW4nIGluIG15IGZpdmUgcG9pbnQgb2g=",
        "MDAwMDA5aXRoIG15IHJhZy10b3AgZG93biBzbyBteSBoYWlyIGNhbiBibG93",
    ];

    fn encrypt(plaintext: &[u8]) -> (Box<[u8]>, [u8; 16]) {
        // let mut to_encrypt = [0_u8; 16];
        let to_encrypt = pkcs7_pad(&plaintext, NonZero::new(16).unwrap());
        let mut iv = [0_u8; 16];
        rand::fill(&mut iv);
        let cipher = cbc_encrypt(&to_encrypt, &KEY, Cipher::aes_128_ecb(), &iv).unwrap();
        (cipher, iv)
    }

    fn padding_is_valid(cipher: &[u8], iv: &[u8]) -> bool {
        let decrypted = cbc_decrypt(cipher, &KEY, Cipher::aes_128_ecb(), &iv).unwrap();
        pkcs7_unpad(&decrypted).is_some()
    }

    #[test]
    fn run() {
        for plaintext in PLAINTEXTS {
            run_case(&BASE64_STANDARD.decode(plaintext).unwrap());
        }
    }

    fn run_case(plaintext: &[u8]) {
        let block_size = Cipher::aes_128_ecb().block_size();
        let (cipher, iv) = encrypt(plaintext);
        let mut xor_buf = Vec::with_capacity(cipher.len());
        xor_buf.extend_from_slice(&iv);
        xor_buf.extend_from_slice(&cipher[..cipher.len()]);
        let og_xor_buf = xor_buf.clone();
        let mut decoded = vec![0_u8; cipher.len()];

        // iterate from the first block to the last,
        for block_idx in 0..cipher.len() / block_size {
            // and from the last byte of each block to the first
            for byte_idx_in_block in (0..block_size).rev() {
                let byte_idx = block_idx * block_size + byte_idx_in_block;

                // give the correct padding value for every following byte
                let tgt_padding = (block_size - byte_idx_in_block) as u8;
                for suffix_byte in (byte_idx_in_block + 1)..block_size {
                    let suffix_byte_idx = suffix_byte + block_idx * block_size;
                    let bits_to_flip = decoded[suffix_byte_idx] ^ tgt_padding;
                    xor_buf[suffix_byte_idx] ^= bits_to_flip;
                }

                // Principle of the attack:
                // with d the ECB decrypted buffer, and p the plaintext to decode:
                //   (1): d[i] ^ xor_buf[i] == p[i]  (CBC decoding)
                //   (2): d[i] ^ xor_buf[i] ^ byte == tgt_padding (oracle returns whether the equation holds)
                //        ~~~~~~~~~~~~~~~~~ <--- substitute p[i] using (1):
                //   (3):              p[i] ^ byte == tgt_padding <=> p[i] == byte ^ tgt_padding
                let mut found = None;
                for byte in u8::MIN..=u8::MAX {
                    xor_buf[byte_idx] = og_xor_buf[byte_idx] ^ byte;
                    let next_block_end_idx = (block_idx + 2) * block_size;
                    if padding_is_valid(
                        &xor_buf[block_size..next_block_end_idx],
                        &xor_buf[0..block_size],
                    ) {
                        found = Some(tgt_padding ^ byte);
                        if byte == 0 {
                            // handle the case where we might mistake an already padded block
                            // with a successful target padding, for instance the block
                            // [1, 2, 3, 4, 5, 6, 2, 2] is PKCS7-padded
                            // trying to decode the last byte will give 0 as a valid value for byte
                            // and we'll set decoded[byte_idx] to tgt_padding ^ byte = 1 ^ 0 = 1
                            // despite the actual value being 2
                            //
                            // In these cases, there are 2 values for byte that give a valid padding.
                            // The valid one is the one that's not zero
                            // One exception: blocks padded with 1 only have 0 as a working value
                            // for byte, which is correct.
                            continue;
                        }
                        break;
                    }
                }
                decoded[byte_idx] = found.unwrap();

                // reset the modified bytes to their original value
                for byte_idx in (byte_idx_in_block)..block_size {
                    let byte_idx_in_cipher = byte_idx + block_idx * block_size;
                    xor_buf[byte_idx_in_cipher] = og_xor_buf[byte_idx_in_cipher];
                }
            }
        }
        let decoded = pkcs7_unpad(&decoded).unwrap();
        assert_eq!(decoded, plaintext);
    }
}

#[test]
fn challenge_3_18() {
    let src = BASE64_STANDARD
        .decode("L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==")
        .unwrap();
    let plaintext = b"Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby ";
    assert_eq!(
        *run_ctr(&src, b"YELLOW SUBMARINE", &Cipher::aes_128_ecb(), 0).unwrap(),
        *plaintext,
    );

    assert_eq!(
        *run_ctr(plaintext, b"YELLOW SUBMARINE", &Cipher::aes_128_ecb(), 0).unwrap(),
        src,
    );
}
