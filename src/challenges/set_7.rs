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
