use crate::sha1_smol;

pub fn sign_sha1_prefix(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut m = sha1_smol::Sha1::new();
    m.update(key);
    m.update(message);
    m.digest().bytes()
}

pub fn sha1_smol_padding(src: &[u8]) -> [u8; 128] {
    let extra = (src.len() * 8).to_be_bytes();
    let mut last = [0_u8; 128];
    last[..src.len()].copy_from_slice(src);
    last[src.len()] = 128;

    if src.len() < 56 {
        last[56..64].copy_from_slice(&extra);
    } else {
        last[120..128].copy_from_slice(&extra);
    }
    last
}
