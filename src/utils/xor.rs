pub fn xor_bytes(a: &[u8], b: &[u8]) -> Option<Box<[u8]>> {
    if a.len() != b.len() {
        return None;
    }

    let mut res = Vec::with_capacity(a.len());
    for (i, j) in a.iter().zip(b.iter()) {
        res.push(i ^ j);
    }
    Some(res.into_boxed_slice())
}
