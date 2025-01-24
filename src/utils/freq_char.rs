use std::cell::LazyCell;
use std::collections::BTreeMap;

use maplit::btreemap;

pub const ENG_CHAR_FREQ_TBL: LazyCell<BTreeMap<char, f64>> = LazyCell::new(||
    btreemap!{
        'A' => 0.082,	
        'B' => 0.015,	
        'C' => 0.028,	
        'D' => 0.043,	
        'E' => 0.127,	
        'F' => 0.022,	
        'G' => 0.020,	
        'H' => 0.061,	
        'I' => 0.070,	
        'J' => 0.015,	
        'K' => 0.077,	
        'L' => 0.040,	
        'M' => 0.024,	
        'N' => 0.067,	
        'O' => 0.075,	
        'P' => 0.019,	
        'Q' => 0.00095,	
        'R' => 0.060,	
        'S' => 0.063,	
        'T' => 0.091,	
        'U' => 0.028,	
        'V' => 0.0098,	
        'W' => 0.0024,	
        'X' => 0.0015,	
        'Y' => 0.002,	
        'Z' => 0.00074,	
    }
);

pub fn freq_mean_err<T: Ord>(
    ref_tbl: &BTreeMap<T, f64>,
    obs_tbl: &BTreeMap<T, f64>,
) -> f64 {
    let mut err = 0.0;
    let mut num_cmp = 0;
    let all_keys = ref_tbl.keys().chain(obs_tbl.keys()).collect::<Vec<&T>>();
    for key in all_keys {
        let expected_freq = ref_tbl.get(key).copied().unwrap_or(0.0);
        let actual_freq = obs_tbl.get(key).copied().unwrap_or(0.0);
        if expected_freq != 0.0 && actual_freq != 0.0 {
            num_cmp += 1;
            err += (expected_freq - actual_freq).abs();
        }
    }
    err / num_cmp as f64
}

pub fn get_letter_freq(src: &str) -> BTreeMap<char, f64> {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut n_char = 0_usize;
    for c in src.chars() {
        if c.is_alphabetic() {
            for subchar in c.to_uppercase() {
                *counts.entry(subchar).or_default() += 1;
            }
            n_char += 1;
        }
    }

    counts
        .into_iter()
        .map(|(k, v)| (k, v as f64 / n_char as f64))
        .collect()
}
