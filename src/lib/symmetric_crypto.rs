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
    ctx.decrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);

    let mut res = Vec::with_capacity(src.len());
    let mut xor_block = iv.to_vec();
    let mut output_buf = Vec::new();

    // run CBC
    for cipher_block in src.chunks_exact(cipher.block_size()) {
        ctx.cipher_update_vec(cipher_block, &mut output_buf).unwrap();
        let plaintext_block = xor_bytes(&xor_block, &output_buf).unwrap();
        res.extend_from_slice(&plaintext_block);
        xor_block = cipher_block.to_vec();
        output_buf.clear();
    }

    Ok(res)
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
    ctx.decrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);

    let mut res = Vec::with_capacity(src.len());
    let mut xor_block = iv.to_vec();

    // run CBC
    for plaintext_block in src.chunks_exact(cipher.block_size()) {
        let to_encrypt = xor_bytes(plaintext_block, &xor_block).unwrap();
        let mut output_buf = vec![0_u8; 32];
        ctx.cipher_update(&to_encrypt, Some(&mut output_buf)).unwrap();
        output_buf.truncate(cipher.block_size());
        res.extend_from_slice(&output_buf);
        xor_block = output_buf;
    }

    Ok(res.into_boxed_slice())
}

/// src should be padded to cipher.block_size()
pub fn ecb_decrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
) -> Box<[u8]> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.decrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).unwrap();
    res.into_boxed_slice()
}

/// src should be padded to cipher.block_size()
pub fn ecb_encrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
) -> Box<[u8]> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.encrypt_init(Some(cipher), Some(key), None).unwrap();
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).unwrap();
    res.into_boxed_slice()
}

/// src should be padded to cipher.block_size()
pub fn try_ecb_encrypt(
    src: &[u8],
    key: &[u8],
    cipher: &'static CipherRef,
) -> Option<Box<[u8]>> {
    let mut ctx = openssl::cipher_ctx::CipherCtx::new().ok()?;
    ctx.encrypt_init(Some(cipher), Some(key), None).ok()?;
    ctx.set_padding(false);
    let mut res = Vec::with_capacity(src.len());
    ctx.cipher_update_vec(src, &mut res).ok()?;
    ctx.cipher_final_vec(&mut res).ok()?;
    Some(res.into_boxed_slice())
}
