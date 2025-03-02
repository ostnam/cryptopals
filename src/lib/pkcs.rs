use std::num::NonZero;

pub fn pkcs7_pad(src: &[u8], block_size: NonZero<u8>) -> Vec<u8> {
    let block_size = block_size.get() as usize;
    let mut res = Vec::from(src);
    let to_add = block_size - src.len() % block_size;
    let to_add: u8 = to_add.try_into().unwrap();
    for _ in 0..to_add {
        res.push(to_add);
    }
    res
}

/// Returns None if src isn't correctly padded.
pub fn pkcs7_unpad(src: &[u8]) -> Option<&[u8]> {
    let last = src.last().copied()? as usize;
    if last > src.len() || last == 0 {
        return None;
    }
    for i in &src[src.len() - last..] {
        if *i as usize != last {
            return None;
        }
    }
    Some(&src[..src.len() - last])
}
