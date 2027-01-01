use aes::Aes128;
use cbc_mac::{CbcMac, KeyInit as _, Mac as _};
use lib::{
    symmetric_crypto::{cbc_decrypt, cbc_encrypt},
    xor::xor_bytes,
};

#[test]
fn challenge_49_a() {
    let key = rand::random::<[u8; 16]>();
    let og_msg = b"from=12&to=34&amount=56999999999";
    let og_nonce = rand::random::<[u8; 16]>();
    let og_signature = cbc_encrypt(
        og_msg,
        &key,
        openssl::cipher::Cipher::aes_128_ecb(),
        &og_nonce,
    )
    .unwrap();

    let fake_msg = b"from=34&to=12&amount=56999999999";
    let fake_nonce = xor_bytes(
        &xor_bytes(&og_msg[..16], &og_nonce).unwrap(),
        &fake_msg[..16],
    )
    .unwrap();
    assert_eq!(
        og_signature,
        cbc_encrypt(
            fake_msg,
            &key,
            openssl::cipher::Cipher::aes_128_ecb(),
            &fake_nonce,
        )
        .unwrap()
    );
}

#[test]
fn challenge_49_b() {
    let key = rand::random::<[u8; 16]>();
    let mut signer = CbcMac::<Aes128>::new_from_slice(&key).unwrap();
    let og_msg = b"from=12345&tx_list=6789:1000.00;";
    signer.update(og_msg);
    let og_signature = signer.finalize_reset();

    let appended_block = b";6781:1000000.00";
    // its not explicitly said in the challenge but I'm pretty sure we must
    // have access to a signing oracle.
    // If we do, the length extension is just CBC chaining, ie:
    // AES_ECB(appended_block XOR previous_signature)
    let new_signature = cbc_encrypt(
        appended_block,
        &key,
        openssl::cipher::Cipher::aes_128_ecb(),
        &og_signature.as_bytes(),
    )
    .unwrap();
    signer.update(og_msg);
    signer.update(appended_block);
    assert_eq!(
        &*new_signature,
        signer.finalize_reset().as_bytes().as_slice()
    );
}

#[test]
fn challenge_50() {
    let tgt_hash = hex::decode("296b8d7cb78a243dda4d0a61d33bbdd1").unwrap();
    let key = b"YELLOW SUBMARINE";

    // We're going to build a message with this format:
    // first 2 blocks:
    let first_2_blocks = b"alert(Ayo, the Wu is back!);  /*";
    let final_block = b"              */";
    // then 1 block of random stuff to match the targest hash
    // then 1 final block ending the comment
    let first_cbc = cbc_encrypt(
        first_2_blocks,
        key,
        openssl::cipher::Cipher::aes_128_ecb(),
        &[0_u8; 16],
    )
    .unwrap();
    // since we know the key, we can decrypt the hash to find out what the
    // last encrypted block (= last plaintext block ^ previous ciphertext block)
    let hash_decrypt = cbc_decrypt(
        &tgt_hash,
        key,
        openssl::cipher::Cipher::aes_128_ecb(),
        &[0_u8; 16],
    )
    .unwrap();
    // then, since we want the last plaintext block to be `final_block`:
    //   final_block ^ ? = hash_decrypt => ? = final_block ^ hash_decrypt
    let middle_block_encrypted = xor_bytes(final_block, &hash_decrypt).unwrap();

    // and then, again, we can decrypt, then XOR with the previous cipher block
    // to find the plaintext value to pass
    let middle_block = cbc_decrypt(
        &middle_block_encrypted,
        key,
        openssl::cipher::Cipher::aes_128_ecb(),
        &[0_u8; 16],
    )
    .unwrap();
    let middle_block = xor_bytes(&middle_block, &first_cbc[16..]).unwrap();

    let mut signer = CbcMac::<Aes128>::new_from_slice(key).unwrap();
    signer.update(first_2_blocks);
    signer.update(&middle_block);
    signer.update(final_block);
    assert_eq!(tgt_hash, signer.finalize_reset().as_bytes().as_slice());
}

mod challenge_56 {
    use rand::RngExt;
    use rc4::{KeyInit as _, Rc4, StreamCipher as _};
    static SECRET: &'static [u8] = b"QkUgU1VSRSBUTyBEUklOSyBZT1VSIE9WQUxUSU5F";

    #[test]
    fn run() {
        let mut res = Vec::new();
        for idx in 0..SECRET.len() {
            res.push(decrypt_byte(idx));
        }
        assert_eq!(res, SECRET);
    }

    fn decrypt_byte(idx: usize) -> u8 {
        // build plaintext that will be encrypted
        // the secret is 40 bytes long
        // on page 10 of https://cr.yp.to/streamciphers/rc4biases-20130708.pdf
        // we can see that byte 48 of the rc4 keystream is significantly biased
        // towards 256 - 48
        // we'll use that bias by adding a prefix to have the byte to decode be the 48th
        let mut to_encrypt = vec![b'A'; 47 - idx];
        to_encrypt.extend_from_slice(&SECRET[0..idx + 1]);

        let num_threads = std::thread::available_parallelism().unwrap();
        let results = std::thread::scope(|scope| {
            let mut threads = Vec::new();

            for _ in 0..num_threads.get() {
                threads.push(scope.spawn(|| {
                    // in my experience 2^25 iters was the smallest that worked
                    let num_iters = 2_usize.pow(25) / num_threads;
                    let mut rng = rand::rng();
                    let keys = Vec::<[u8; 16]>::from_fn(num_iters, |_| rng.random());
                    let mut res = [0_u32; 256];
                    for key in keys {
                        let mut buf = to_encrypt.clone();
                        encrypt(&key, &mut buf);
                        res[*buf.last().unwrap() as usize] += 1;
                    }
                    res
                }))
            }

            threads
                .into_iter()
                .map(|x| x.join().unwrap())
                .collect::<Vec<_>>()
        });

        // find most common byte
        let mut total = [0_u32; 256];
        for res in results {
            for i in 0..256 {
                total[i] += res[i];
            }
        }
        let most_common_byte = total
            .iter()
            .enumerate()
            .max_by_key(|(_, cnt)| *cnt)
            .map(|(idx, _)| idx)
            .unwrap() as u8;

        // xor it with the most common keystream byte to recover the plaintext
        (255 - 47) ^ most_common_byte
    }

    fn encrypt(key: &[u8; 16], buf: &mut [u8]) {
        Rc4::new_from_slice(key)
            .unwrap()
            .unchecked_apply_keystream(buf)
    }
}

mod challenge_51 {
    use std::{io::Write as _, num::NonZeroU8};

    use chacha20::{cipher::StreamCipher, ChaCha8, KeyIvInit as _};
    use flate2::{write::ZlibEncoder, Compression};
    use lib::{pkcs::pkcs7_pad, symmetric_crypto::cbc_encrypt};
    use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

    fn oracle_stream(plaintext: &str) -> usize {
        let request = format!(
            "
            POST / HTTP/1.1
            Host: hapless.com
            Cookie: sessionid=TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=
            Content-Length: {}
            {plaintext}
            ",
            plaintext.len()
        );
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(request.as_bytes()).unwrap();
        let mut compressed_bytes = zlib.finish().unwrap();
        let mut cipher =
            ChaCha8::new_from_slices(&rand::random::<[u8; 32]>(), &rand::random::<[u8; 12]>())
                .unwrap();
        cipher.apply_keystream(&mut compressed_bytes);
        compressed_bytes.len()
    }

    fn oracle_cbc(plaintext: &str) -> usize {
        let request = format!(
            "
            POST / HTTP/1.1
            Host: hapless.com
            Cookie: sessionid=TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=
            Content-Length: {}
            {plaintext}
            ",
            plaintext.len()
        );
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(request.as_bytes()).unwrap();
        let mut compressed_bytes = zlib.finish().unwrap();
        let mut padded = pkcs7_pad(&compressed_bytes, NonZeroU8::new(16).unwrap());
        cbc_encrypt(
            &padded,
            &rand::random::<[u8; 16]>(),
            openssl::cipher::Cipher::aes_128_ecb(),
            &rand::random::<[u8; 16]>(),
        )
        .unwrap()
        .len()
    }

    #[test]
    fn run_stream() {
        let mut bufs = vec![String::from("sessionid=")];
        let mut res = None;
        loop {
            // we don't have to use any parallelism for performance actually
            // before I added lines 231-239, the number of candidates would explode
            // at around byte 25
            // I tried to add some checks on incorrect B64, too many repeated chars, which didn't
            // work
            // the solution was adding line 231-239, after which the solution is almost instant
            let new_candidates = bufs
                .par_iter()
                .map(|s| extend_stream(s))
                .collect::<Vec<_>>();
            let mut min_size = usize::MAX;
            for (size, mut candidates) in new_candidates {
                if size < min_size {
                    bufs = candidates;
                    min_size = size;
                } else if size == min_size {
                    bufs.append(&mut candidates)
                }
            }
            if bufs.is_empty() {
                break;
            }
            if let Some(b) = bufs.iter().find(|x| x.as_bytes().last() == Some(&b'\n')) {
                res = Some(b.clone());
                break;
            }
        }
        assert_eq!(
            res.unwrap(),
            "sessionid=TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=\n",
        );
    }

    #[test]
    fn run_cbc() {
        // With CBC, the difference is that the oracle returns the length after PKCS7 padding
        // of the compressed message.
        // One solution is just to add random bytes (here b'!'), until we reach a block boundary.
        // At that point, if we replace the first random byte by the one to decrypt, we won't spill
        // to a new block, while every other byte would:
        // Finding the block boundary:
        //     n bytes of the cookie header || m times !
        // Replacing the first ! with the correct byte:
        //     n+1 bytes of the cookie header || m-1 times !
        // Every other byte:
        //     n bytes of the cookie header || random byte || m-1 times !
        let mut bufs = vec![String::from("sessionid=")];
        let mut res = None;
        let mut idx = 10; // byte after the =
        loop {
            for buf in &mut bufs {
                let og_length = oracle_cbc(&buf);
                loop {
                    buf.push('!');
                    if oracle_cbc(&buf) != og_length {
                        buf.pop();
                        break;
                    }
                }
            }
            let new_candidates = bufs
                .par_iter()
                .map(|s| extend_cbc(s, idx))
                .collect::<Vec<_>>();
            let mut min_size = usize::MAX;
            for (size, mut candidates) in new_candidates {
                if size < min_size {
                    bufs = candidates;
                    min_size = size;
                } else if size == min_size {
                    bufs.append(&mut candidates)
                }
            }
            if bufs.is_empty() {
                break;
            }
            if let Some(b) = bufs
                .iter()
                .find(|x| x.len() > 32 && x.as_bytes().last() == Some(&b'\n'))
            {
                res = Some(b.clone());
                break;
            }
            idx += 1;
        }
        assert_eq!(
            res.unwrap(),
            "sessionid=TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=\n",
        );
    }

    fn extend_stream(text: &str) -> (usize, Vec<String>) {
        if text.as_bytes().last() == Some(&b'\n') {
            return (usize::MAX, Vec::new());
        }
        let b64_alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n";
        let mut text = text.to_owned();
        let mut min_length = usize::MAX;
        let mut min_length_bytes = vec![];
        for byte in b64_alphabet.iter() {
            text.push((*byte).into());
            let length = oracle_stream(&text);
            text.pop();
            if length < min_length {
                min_length = length;
                min_length_bytes.clear();
                min_length_bytes.push(*byte);
            } else if length == min_length {
                min_length_bytes.push(*byte);
            }
        }
        (
            min_length,
            min_length_bytes
                .into_iter()
                .map(|b| {
                    let mut res = text.clone();
                    res.push(b.into());
                    res
                })
                .collect(),
        )
    }
    fn extend_cbc(text: &str, idx: usize) -> (usize, Vec<String>) {
        if text.as_bytes().last() == Some(&b'\n') {
            return (usize::MAX, Vec::new());
        }
        let b64_alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n";
        let mut text = text.to_owned();
        let mut min_length = usize::MAX;
        let mut min_length_bytes = vec![];
        for byte in b64_alphabet.iter() {
            text.insert(idx, (*byte).into());
            let length = oracle_stream(&text);
            text.remove(idx);
            if length < min_length {
                min_length = length;
                min_length_bytes.clear();
                min_length_bytes.push(*byte);
            } else if length == min_length {
                min_length_bytes.push(*byte);
            }
        }
        (
            min_length,
            min_length_bytes
                .into_iter()
                .map(|b| {
                    let mut res = text[0..idx].to_owned();
                    res.push(b.into());
                    res
                })
                .collect(),
        )
    }
}

mod challenge_52 {
    use std::collections::hash_map::Entry;

    use aes::{
        cipher::{self, Array, BlockCipherEncrypt, KeyInit},
        Aes128, Aes256,
    };
    use rustc_hash::{FxHashMap, FxHashSet};

    fn find_n_collisions(n: usize) -> Vec<(u128, u128)> {
        let mut x = 0_u128;
        let mut all = FxHashMap::<u16, u128>::default();
        let mut collisions = Vec::new();
        let mut h = None;
        while collisions.len() < n {
            let hash = hash1(&x.to_ne_bytes(), h);
            if let Some(other) = all.insert(hash, x) {
                collisions.push((other, x));
                all.clear();
                h = Some(hash);
                x = 0;
                continue;
            }
            x += 1;
        }
        collisions
    }

    fn hash1(text: &[u8], mut h: Option<u16>) -> u16 {
        let mut h2 = [0_u8; 16];
        match h {
            None => {
                h2[0] = 123;
                h2[1] = 234;
            }
            Some(x) => {
                h2[0] = x.to_ne_bytes()[0];
                h2[1] = x.to_ne_bytes()[1];
            }
        }
        let mut h: Array<_, _> = h2.try_into().unwrap();
        for block in text.chunks(16) {
            let cipher = Aes128::new_from_slice(&h).unwrap();
            if block.len() == 16 {
                cipher.encrypt_block_b2b(&block.try_into().unwrap(), &mut h);
            } else {
                let mut block2 = [0; 16];
                block2[0..block.len()].copy_from_slice(block);
                cipher.encrypt_block_b2b(&block2.try_into().unwrap(), &mut h);
            }
            for i in 2..16 {
                h[i] = 0;
            }
        }
        u16::from_ne_bytes([h[0], h[1]])
    }

    #[test]
    fn run_1() {
        let collisions = find_n_collisions(8);
        let mut previous = vec![vec![].into_boxed_slice()];
        for (lhs, rhs) in collisions {
            previous = previous
                .into_iter()
                .flat_map(|x| {
                    [
                        x.iter()
                            .chain(lhs.to_ne_bytes().iter())
                            .copied()
                            .collect::<Vec<u8>>()
                            .into_boxed_slice(),
                        x.iter()
                            .chain(rhs.to_ne_bytes().iter())
                            .copied()
                            .collect::<Vec<u8>>()
                            .into_boxed_slice(),
                    ]
                })
                .collect();
            for x in previous.iter().skip(1) {
                assert_eq!(hash1(x, None), hash1(&previous[0], None));
            }
        }
    }

    fn hash2(text: &[u8], mut h: Option<u32>) -> u32 {
        let mut h2 = [0_u8; 16];
        match h {
            None => {
                h2[0] = 010;
                h2[1] = 121;
                h2[2] = 232;
            }
            Some(x) => {
                h2[0] = x.to_ne_bytes()[0];
                h2[1] = x.to_ne_bytes()[1];
                h2[2] = x.to_ne_bytes()[2];
            }
        }
        let mut h: Array<u8, _> = h2.try_into().unwrap();
        for block in text.chunks(16) {
            let cipher = Aes128::new(&h);
            if block.len() == 16 {
                cipher.encrypt_block_b2b(&block.try_into().unwrap(), &mut h);
            } else {
                let mut block2 = [0; 16];
                block2[0..block.len()].copy_from_slice(block);
                cipher.encrypt_block_b2b(&block2.try_into().unwrap(), &mut h);
            }
            for i in 3..16 {
                h[i] = 0;
            }
        }
        u32::from_ne_bytes([h[0], h[1], h[2], 0])
    }

    fn combined_hash(text: &[u8]) -> u64 {
        let h1 = hash1(text, None);
        let h2 = hash2(text, None);
        u64::from_ne_bytes([
            h1.to_ne_bytes()[0],
            h1.to_ne_bytes()[1],
            0,
            0,
            h2.to_ne_bytes()[0],
            h2.to_ne_bytes()[1],
            h2.to_ne_bytes()[2],
            0,
        ])
    }

    #[test]
    fn run_2() {
        for _ in 0..10 {
            let collisions = find_n_collisions(12); // hash2 has 24 bits of safety
            let mut hashes = FxHashMap::<u64, Box<[u8]>>::default();
            let mut previous = vec![vec![].into_boxed_slice()];
            for (lhs, rhs) in collisions {
                previous = previous
                    .into_iter()
                    .flat_map(|x| {
                        [
                            x.iter()
                                .chain(lhs.to_ne_bytes().iter())
                                .copied()
                                .collect::<Vec<u8>>()
                                .into_boxed_slice(),
                            x.iter()
                                .chain(rhs.to_ne_bytes().iter())
                                .copied()
                                .collect::<Vec<u8>>()
                                .into_boxed_slice(),
                        ]
                    })
                    .collect();
                for x in &previous {
                    let h = combined_hash(x);
                    if let Some(prev) = hashes.insert(h, x.clone()) {
                        return;
                    }
                }
            }
        }
        assert!(false);
    }
}
