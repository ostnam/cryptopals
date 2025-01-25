/// Supposes that a.len() == b.len().
pub fn bitwise_hamming_distance(
    a: &[u8],
    b: &[u8],
) -> usize {
    let mut res = 0_usize;
    for (i, j) in a.iter().zip(b.iter()) {
        res += (i ^ j).count_ones() as usize;  // i ^ j == 1 implies i != j
    }
    res
}
