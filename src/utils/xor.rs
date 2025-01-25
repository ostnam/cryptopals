use rayon::prelude::*;

use crate::utils::xor;

use super::{freq_2mer, freq_char};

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

pub fn break_single_char_xor(src: &[u8]) -> Option<(String, f64)>  {
    (u8::MIN..=u8::MAX)
        .par_bridge()
        .map(|key| {
            let decoded = xor::xor_bytes(
                src,
                &std::iter::repeat(key).take(src.len()).collect::<Vec<u8>>(),
            )?;
            let decoded_str = std::str::from_utf8(&decoded).ok()?;
            let freq = freq_char::get_letter_freq(decoded_str);
            let err = freq_char::freq_mean_err(&freq_char::ENG_CHAR_FREQ_TBL, &freq);
            Some((decoded_str.to_string(), err))
        })
        .filter_map(|x| x)
        .min_by(|(_, err1), (_, err2)| err1.total_cmp(&err2))
}
