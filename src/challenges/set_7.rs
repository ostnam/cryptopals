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
