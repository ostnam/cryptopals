use openssl::cipher::CipherRef;

use crate::xor::xor_bytes;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockMode {
    Cbc,
    Ecb,
}

/// Cipher should be an ECB cipher.
pub fn cbc_decrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
    iv: &[u8],
) -> Result<Box<[u8]>, &'static str> {
    // verify src length is correct
    if src.len() % cipher.block_size() != 0 {
        return Err("src is not a multiple of the cipher's block size");
    }

    // verify key length is correct
    if key.len() != cipher.key_length() {
        return Err("incorrect key length for selected cipher");
    }

    // init CBC
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.decrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);

    let mut output_buf = Vec::with_capacity(src.len());

    // run CBC
    ctx.cipher_update_vec(src, &mut output_buf).unwrap();

    let mut xor_buf = Vec::with_capacity(output_buf.len());
    xor_buf.extend_from_slice(iv);
    xor_buf.extend(&src[..src.len() - cipher.block_size()]);

    xor_bytes(&xor_buf, &output_buf).ok_or("error during XORing")
}

/// Cipher should be an ECB cipher.
/// src should be padded to cipher.block_size()
pub fn cbc_encrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
    iv: &[u8],
) -> Result<Box<[u8]>, &'static str> {
    // verify src length is correct
    if src.len() % cipher.block_size() != 0 {
        return Err("src is not a multiple of the cipher's block size");
    }

    // verify key length is correct
    if key.len() != cipher.key_length() {
        return Err("incorrect key length for selected cipher");
    }

    // init CBC
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.encrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);

    let mut res = Vec::with_capacity(src.len());
    let mut xor_block = iv.to_vec();
    let mut output_buf = Vec::new();

    // run CBC
    for plaintext_block in src.chunks_exact(cipher.block_size()) {
        let to_encrypt = xor_bytes(plaintext_block, &xor_block).unwrap();
        ctx.cipher_update_vec(&to_encrypt, &mut output_buf).unwrap();
        res.extend_from_slice(&output_buf);
        xor_block = output_buf.clone();
        output_buf.clear();
    }

    Ok(res.into_boxed_slice())
}

/// src should be padded to cipher.block_size()
pub fn ecb_decrypt(src: &[u8], key: &[u8], cipher: &'static CipherRef) -> Box<[u8]> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.decrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).unwrap();
    res.into_boxed_slice()
}

/// src should be padded to cipher.block_size()
pub fn ecb_encrypt(src: &[u8], key: &[u8], cipher: &'static CipherRef) -> Box<[u8]> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.encrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).unwrap();
    res.into_boxed_slice()
}

/// src should be padded to cipher.block_size()
pub fn try_ecb_encrypt(src: &[u8], key: &[u8], cipher: &'static CipherRef) -> Option<Box<[u8]>> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().ok()?;
    ctx.encrypt_init(Some(cipher), Some(key), None).ok()?;
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).ok()?;
    ctx.cipher_final_vec(&mut res).ok()?;
    Some(res.into_boxed_slice())
}

pub fn run_ctr(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
    nonce: u64,
) -> Option<Box<[u8]>> {
    let num_blocks = src.len() / cipher.block_size() + 1;

    // generate counter buffer
    let mut ctr_buf = Vec::new();
    for i in 0..num_blocks as u64 {
        ctr_buf.extend_from_slice(&nonce.to_le_bytes());
        ctr_buf.extend_from_slice(&i.to_le_bytes());
    }

    let mut ctx = openssl::cipher_ctx::CipherCtx::new().ok()?;
    ctx.encrypt_init(Some(cipher), Some(key), None).ok()?;
    ctx.set_padding(false);

    let mut keystream = Vec::with_capacity(ctr_buf.len());
    ctx.cipher_update_vec(&ctr_buf, &mut keystream).unwrap();

    keystream.truncate(src.len());
    xor_bytes(src, &keystream)
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use crate::pkcs::{pkcs7_pad, pkcs7_unpad};

    use super::*;
    use openssl::cipher::Cipher;

    fn openssl_cbc_encrypt(
        data: &[u8],
        key: &[u8],
        iv: &[u8],
        cipher: &'static CipherRef,
    ) -> Vec<u8> {
        let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
        ctx.encrypt_init(Some(cipher), Some(key), Some(iv)).unwrap();
        ctx.set_padding(false);
        let mut res = Vec::with_capacity(data.len());
        ctx.cipher_update_vec(&data, &mut res).unwrap();
        res
    }

    #[test]
    fn cbc_roundtrip() {
        for i in 1..=1000 {
            let mut data = vec![0_u8; i];
            rand::fill(data.as_mut_slice());
            let mut iv = [0_u8; 16];
            rand::fill(&mut iv);
            let mut key = [0_u8; 16];
            rand::fill(&mut key);
            let padded = pkcs7_pad(&data, NonZero::try_from(16).unwrap());

            let cipher = cbc_encrypt(&padded, &key, Cipher::aes_128_ecb(), &iv).unwrap();
            assert_eq!(
                *cipher,
                openssl_cbc_encrypt(&padded, &key, &iv, Cipher::aes_128_cbc())
            );

            let decrypted = cbc_decrypt(&cipher, &key, Cipher::aes_128_ecb(), &iv).unwrap();
            let unpadded = pkcs7_unpad(&decrypted).unwrap();
            assert_eq!(data, unpadded);
        }
    }
}
