use base64::prelude::*;
use openssl::cipher::Cipher;

use lib::{rng::MTCtx, symmetric_crypto::run_ctr};

mod challenge_3_17 {
    use std::num::NonZero;

    use base64::prelude::*;
    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::pkcs::{pkcs7_pad, pkcs7_unpad};
    use lib::symmetric_crypto::{cbc_decrypt, cbc_encrypt};
    use rand::RngExt as _;
    use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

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
        PLAINTEXTS
            .par_iter()
            .for_each(|x| run_case(&BASE64_STANDARD.decode(x).unwrap()));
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

mod challenge_3_19 {
    use base64::prelude::*;
    use const_random::const_random;
    use openssl::cipher::Cipher;

    use lib::freq_char::ENG_CHAR_FREQ_TBL;
    use lib::symmetric_crypto::run_ctr;
    use lib::xor::xor_bytes;
    use ordered_float::NotNan;
    use rayon::iter::{ParallelBridge, ParallelIterator};

    fn solve(ciphers: &[Box<[u8]>]) -> Vec<u8> {
        let max_len = ciphers.iter().map(|x| x.len()).max().unwrap_or(0);
        let mut inferred_keystream = vec![0; max_len];
        for idx in 0..max_len {
            let selected_byte = (u8::MIN..=u8::MAX)
                .par_bridge()
                .max_by_key(|byte| {
                    let mut tot_freq = NotNan::new(0.0).unwrap();
                    for cipher in ciphers.iter() {
                        let Some(cipher_byte) = cipher.get(idx) else {
                            continue;
                        };
                        let decoded = byte ^ cipher_byte;
                        let factor = if decoded.is_ascii_lowercase() {
                            NotNan::new(1.0).unwrap()
                        } else if decoded.is_ascii_uppercase() {
                            NotNan::new(0.5).unwrap()
                        } else {
                            NotNan::new(0.1).unwrap()
                        };
                        tot_freq += ENG_CHAR_FREQ_TBL
                            .get(&decoded.to_ascii_uppercase().into())
                            .map(|x| NotNan::new(*x).unwrap())
                            .unwrap_or(NotNan::new(0.0).unwrap())
                            * factor;
                    }
                    tot_freq
                })
                .unwrap();
            inferred_keystream[idx] = selected_byte;
        }

        inferred_keystream
    }

    #[test]
    fn run_19() {
        const PLAINTEXTS: [&str; 40] = [
            "SSBoYXZlIG1ldCB0aGVtIGF0IGNsb3NlIG9mIGRheQ==",
            "Q29taW5nIHdpdGggdml2aWQgZmFjZXM=",
            "RnJvbSBjb3VudGVyIG9yIGRlc2sgYW1vbmcgZ3JleQ==",
            "RWlnaHRlZW50aC1jZW50dXJ5IGhvdXNlcy4=",
            "SSBoYXZlIHBhc3NlZCB3aXRoIGEgbm9kIG9mIHRoZSBoZWFk",
            "T3IgcG9saXRlIG1lYW5pbmdsZXNzIHdvcmRzLA==",
            "T3IgaGF2ZSBsaW5nZXJlZCBhd2hpbGUgYW5kIHNhaWQ=",
            "UG9saXRlIG1lYW5pbmdsZXNzIHdvcmRzLA==",
            "QW5kIHRob3VnaHQgYmVmb3JlIEkgaGFkIGRvbmU=",
            "T2YgYSBtb2NraW5nIHRhbGUgb3IgYSBnaWJl",
            "VG8gcGxlYXNlIGEgY29tcGFuaW9u",
            "QXJvdW5kIHRoZSBmaXJlIGF0IHRoZSBjbHViLA==",
            "QmVpbmcgY2VydGFpbiB0aGF0IHRoZXkgYW5kIEk=",
            "QnV0IGxpdmVkIHdoZXJlIG1vdGxleSBpcyB3b3JuOg==",
            "QWxsIGNoYW5nZWQsIGNoYW5nZWQgdXR0ZXJseTo=",
            "QSB0ZXJyaWJsZSBiZWF1dHkgaXMgYm9ybi4=",
            "VGhhdCB3b21hbidzIGRheXMgd2VyZSBzcGVudA==",
            "SW4gaWdub3JhbnQgZ29vZCB3aWxsLA==",
            "SGVyIG5pZ2h0cyBpbiBhcmd1bWVudA==",
            "VW50aWwgaGVyIHZvaWNlIGdyZXcgc2hyaWxsLg==",
            "V2hhdCB2b2ljZSBtb3JlIHN3ZWV0IHRoYW4gaGVycw==",
            "V2hlbiB5b3VuZyBhbmQgYmVhdXRpZnVsLA==",
            "U2hlIHJvZGUgdG8gaGFycmllcnM/",
            "VGhpcyBtYW4gaGFkIGtlcHQgYSBzY2hvb2w=",
            "QW5kIHJvZGUgb3VyIHdpbmdlZCBob3JzZS4=",
            "VGhpcyBvdGhlciBoaXMgaGVscGVyIGFuZCBmcmllbmQ=",
            "V2FzIGNvbWluZyBpbnRvIGhpcyBmb3JjZTs=",
            "SGUgbWlnaHQgaGF2ZSB3b24gZmFtZSBpbiB0aGUgZW5kLA==",
            "U28gc2Vuc2l0aXZlIGhpcyBuYXR1cmUgc2VlbWVkLA==",
            "U28gZGFyaW5nIGFuZCBzd2VldCBoaXMgdGhvdWdodC4=",
            "VGhpcyBvdGhlciBtYW4gSSBoYWQgZHJlYW1lZA==",
            "QSBkcnVua2VuLCB2YWluLWdsb3Jpb3VzIGxvdXQu",
            "SGUgaGFkIGRvbmUgbW9zdCBiaXR0ZXIgd3Jvbmc=",
            "VG8gc29tZSB3aG8gYXJlIG5lYXIgbXkgaGVhcnQs",
            "WWV0IEkgbnVtYmVyIGhpbSBpbiB0aGUgc29uZzs=",
            "SGUsIHRvbywgaGFzIHJlc2lnbmVkIGhpcyBwYXJ0",
            "SW4gdGhlIGNhc3VhbCBjb21lZHk7",
            "SGUsIHRvbywgaGFzIGJlZW4gY2hhbmdlZCBpbiBoaXMgdHVybiw=",
            "VHJhbnNmb3JtZWQgdXR0ZXJseTo=",
            "QSB0ZXJyaWJsZSBiZWF1dHkgaXMgYm9ybi4=",
        ];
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
        let ciphers = PLAINTEXTS
            .into_iter()
            .map(|x| BASE64_STANDARD.decode(x).unwrap())
            .map(|x| run_ctr(x.as_slice(), &KEY, Cipher::aes_128_ecb(), 0).unwrap())
            .collect::<Vec<_>>();

        let inferred_keystream = solve(&ciphers);
        let cipher_1_decoded =
            xor_bytes(&*ciphers[0], &inferred_keystream[..ciphers[0].len()]).unwrap();
        assert_eq!(
            &String::from_utf8(cipher_1_decoded.to_vec()).unwrap()[..18],
            "i have met them at",
        );
    }

    #[test]
    fn run_20() {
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
        let ciphers = include_str!("../../data/data_3-20.txt")
            .lines()
            .map(|line| BASE64_STANDARD.decode(line).unwrap())
            .map(|x| run_ctr(&x, &KEY, Cipher::aes_128_ecb(), 0).unwrap())
            .collect::<Vec<_>>();

        let inferred_keystream = solve(&ciphers);
        let cipher_1_decoded =
            xor_bytes(&*ciphers[0], &inferred_keystream[..ciphers[0].len()]).unwrap();
        assert_eq!(
            &String::from_utf8(cipher_1_decoded.to_vec()).unwrap()[52..70],
            "Poets are paranoid",
        );
    }
}

#[test]
fn challenge_3_21() {
    // sample values courtesy of https://gist.github.com/mimoo/8e5d80a2e236b8b6f5ed
    let mut ctx = MTCtx::new(1131464071);
    assert_eq!(ctx.sample(), 3521569528);
    assert_eq!(ctx.sample(), 1101990581);
    assert_eq!(ctx.sample(), 1076301704);
    assert_eq!(ctx.sample(), 2948418163);
    assert_eq!(ctx.sample(), 3792022443);
    assert_eq!(ctx.sample(), 2697495705);
    assert_eq!(ctx.sample(), 2002445460);
}

mod challenge_3_22 {
    use lib::rng::MTCtx;
    use rand::{Rng as _, RngExt as _};

    #[test]
    fn run() {
        let mut rng = rand::rng();
        let mock_init_tstamp = rng.random();
        let first_sample = MTCtx::new(mock_init_tstamp).sample();
        let mock_rng_tstamp = mock_init_tstamp + rng.random_range(40..=1000);

        // run the attack by simply trying every possible timestamp
        let mut inferred_seed = None;
        for possible_init_tstamp in (mock_rng_tstamp - 1000)..=mock_rng_tstamp {
            if MTCtx::new(possible_init_tstamp).sample() == first_sample {
                inferred_seed = Some(possible_init_tstamp);
                break;
            }
        }
        assert_eq!(inferred_seed, Some(mock_init_tstamp));
    }
}

mod challenge_3_23 {
    use rand::{Rng as _, RngExt as _};

    use lib::rng::MTCtx;

    /// Reverses operations of the type `output` = x ^ (x >> `rshift`), returning x.
    ///
    /// To explain the logic, we pretend we're applying that operation
    /// to 10100101, with an rshift of 3:
    /// output = 10100101
    ///        ^ 00010100 <---- value above right-shifted by 3
    ///       == 10110001
    /// Since the first `rmask` bits of the output will always be XOR'd with 0,
    /// and A ^ 0 = A, they are the same in the output as in the original value.
    /// The next 3 bits to decode are the XOR of bits 3..6 of the output, with the
    /// first 3 bits of the source, that we just decoded! Again, we just have to
    /// XOR the appropriate bits of the output with the previously decoded bits.
    /// We can iterate on this until we decode the entire source.
    fn reverse_alpha(output: u32, rshift: u32) -> u32 {
        let mut res = 0x00000000;
        let mut mask = 0xffffffff << (32 - rshift); // rshift 1s followed by 0s
        while mask != 0x00000000 {
            let previously_decoded_bits = res & (mask << rshift);
            res |= (output & mask) ^ (previously_decoded_bits >> rshift);
            mask >>= rshift;
        }
        res
    }

    #[test]
    fn reverse_alpha_works() {
        let mut rng = rand::rng();
        for _ in 0..1000 {
            for rshift in 1..31 {
                let x = rng.random::<u32>();
                let result = x ^ (x >> rshift);
                assert_eq!(reverse_alpha(result, rshift), x);
            }
        }
    }

    /// Reverses operations of the type:
    ///   `output` = x ^ ((x << `lshift`) & `and_mask`, returning x.
    ///
    /// The principle is the same as `reverse_alpha`, except the direction
    /// in which we operate is reversed, and we have to & the previously_decoded_bits
    /// with the `and_mask`.
    fn reverse_beta(output: u32, lshift: u32, and_mask: u32) -> u32 {
        let mut res = 0x00000000;
        let mut mask = 0xffffffff >> (32 - lshift);
        while mask != 0x00000000 {
            let previously_decoded_bits = res & (mask >> lshift);
            res |= (output & mask) ^ ((previously_decoded_bits << lshift) & and_mask);
            mask <<= lshift;
        }
        res
    }

    #[test]
    fn reverse_beta_works() {
        let mut rng = rand::rng();
        for _ in 0..1000 {
            for lshift in 1..31 {
                let x = rng.random::<u32>();
                let and_mask = rng.random();
                let result = x ^ ((x << lshift) & and_mask);
                assert_eq!(reverse_beta(result, lshift, and_mask), x);
            }
        }
    }

    fn untamper(output: u32) -> u32 {
        // The MTCtx::sample is a long function but only the end
        // matters:
        //     self.buf[self.idx as usize] = x;
        //     self.idx = idx_next;
        //     let y1 = x ^ (x >> Self::U);
        //     let y2 = y1 ^ (y1 << Self::S) & Self::B;
        //     let y3 = y2 ^ (y2 << Self::T) & Self::C;
        //     let output = y3 ^ (y3 >> Self::L);
        //     output
        let y3 = reverse_alpha(output, MTCtx::L);
        let y2 = reverse_beta(y3, MTCtx::T, MTCtx::C);
        let y1 = reverse_beta(y2, MTCtx::S, MTCtx::B);
        reverse_alpha(y1, MTCtx::U)
    }

    #[test]
    fn run() {
        let seed = rand::rng().random();
        let mut ctx = MTCtx::new(seed);
        let mut samples = [0; 624];
        for i in 0..624 {
            samples[i] = ctx.sample();
        }

        let mut state = [0; 624];
        for i in 0..624 {
            state[i] = untamper(samples[i]);
        }
        let ctx_cloned = MTCtx::with_state(state, 0).unwrap();
        assert_eq!(ctx, ctx_cloned);
    }
}

mod challenge_3_24 {
    use lib::{rng::MTCtx, xor::xor_bytes};
    use rand::{Rng as _, RngExt as _};
    use rayon::iter::{IntoParallelIterator, ParallelIterator};

    fn mt_cipher_keystream(len: usize, key: u16) -> Box<[u8]> {
        let mut ctx = MTCtx::new(key as u32);
        let mut res = Vec::with_capacity(len);
        while res.len() < len {
            res.extend_from_slice(&ctx.sample().to_le_bytes());
        }
        res.truncate(len);
        res.into_boxed_slice()
    }

    fn run_mt_cipher(src: &[u8], key: u16) -> Box<[u8]> {
        let keystream = mt_cipher_keystream(src.len(), key);
        xor_bytes(src, &keystream).unwrap()
    }

    #[test]
    fn mt_cipher_works() {
        let mut rng = rand::rng();
        for i in 1..100 {
            let key = rng.random();
            let mut plaintext = vec![0; i];
            rng.fill_bytes(&mut plaintext);
            let encrypted = run_mt_cipher(&plaintext, key);
            assert_ne!(plaintext.as_slice(), &*encrypted);
            let decrypted = run_mt_cipher(&encrypted, key);
            assert_eq!(&*decrypted, plaintext.as_slice());
        }
    }

    #[test]
    fn run_1() {
        let mut rng = rand::rng();
        let key = rng.random();
        let mut plaintext = vec![0; 50];
        rng.fill_bytes(&mut plaintext);
        plaintext.extend_from_slice(&[b'A'; 14]);
        let encrypted = run_mt_cipher(&plaintext, key);

        let inferred_key = (u16::MIN..=u16::MAX)
            .into_par_iter()
            .find_first(|x| run_mt_cipher(&encrypted, *x).ends_with(&[b'A'; 14]));

        assert_eq!(inferred_key, Some(key));
    }

    #[test]
    fn run_2() {
        let mut rng = rand::rng();
        let current_time = std::time::SystemTime::elapsed(&std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let idx_time_seed_token = rng.random_range(0..100);

        // generate tokens
        let mut tokens = [[0_u8; 128]; 100];
        for (idx, token) in tokens.iter_mut().enumerate() {
            let key = if idx == idx_time_seed_token {
                current_time as u16
            } else {
                // use a range to avoid the very unlikely possibility
                // of accidentally using the current time as a token
                rng.random_range(0..current_time as u16)
            };
            // the token is simply the 128 first bytes output by the MT
            // we can get them by encrypting 0, XORing by 0 is a no-op.
            token.copy_from_slice(&*run_mt_cipher(&[0; 128], key));
        }

        // find the one seeded from the current time
        let mut found = None;
        for (idx, token) in tokens.iter().enumerate() {
            if &*run_mt_cipher(&[0; 128], current_time as u16) == token {
                found = Some(idx);
                break;
            }
        }

        assert_eq!(found, Some(idx_time_seed_token));
    }
}
