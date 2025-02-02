use std::num::NonZero;

use openssl::{cipher::CipherRef, error::{Error, ErrorStack}};

use crate::utils::{pkcs::pkcs7_pad, xor::xor_bytes};

pub fn gen_iv(len: usize) -> Vec<u8> {
    todo!()
}

/// Cipher should be an ECB cipher
pub fn cbc_decrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
    iv: &[u8],
) -> Result<Vec<u8>, &'static str> {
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
    ctx.decrypt_init(Some(&cipher), Some(key), None).unwrap();
    ctx.set_padding(false);

    let mut res = Vec::with_capacity(src.len());
    let mut xor_block = iv.to_vec();
    let mut output_buf = Vec::new();

    // run CBC
    for cipher_block in src.chunks_exact(cipher.block_size()) {
        ctx.cipher_update_vec(&cipher_block, &mut output_buf).unwrap();
        let plaintext_block = xor_bytes(&xor_block, &output_buf).unwrap();
        res.extend_from_slice(&plaintext_block);
        xor_block = cipher_block.to_vec();
        output_buf.clear();
    }

    Ok(res)
}
