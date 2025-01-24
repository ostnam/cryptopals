use std::cell::LazyCell;
use std::collections::BTreeMap;

static ENG_2MER_FREQ_TBL_RAW: &str = include_str!("../../data/eng_2mer_tbl.json");

pub const ENG_2MER_FREQ_TBL: LazyCell<BTreeMap<(char, char), f64>> = LazyCell::new(|| {
    let parsed: BTreeMap<&str, f64> = serde_json::from_str(ENG_2MER_FREQ_TBL_RAW).unwrap();
    parsed
        .into_iter()
        .map(|(a, b)| {
            let mut chars = a.chars();
            ((chars.next().unwrap(), chars.next().unwrap()), b)
        })
        .collect()
});

pub fn iters_2mers<'a>(src: &'a str) -> impl Iterator<Item = (char, char)> + 'a {
    src.split_whitespace()
       .filter(|word| word.chars().all(|c| c.is_ascii_alphabetic()))
        .flat_map(|word| word.chars().map_windows(|[a, b]| (a.to_ascii_uppercase(), b.to_ascii_uppercase())))
}

pub fn get_2mer_freq(src: &str) -> BTreeMap<(char, char), f64> {
    let mut table: BTreeMap<(char, char), usize> = BTreeMap::new();
    let mut num_pairs = 0;

    for pair in iters_2mers(&src) {
        *table.entry(pair).or_default() += 1;
        num_pairs += 1;
    }


    table.into_iter()
        .map(|(k, v)| (k, v as f64 / num_pairs as f64))
        .collect()
}
