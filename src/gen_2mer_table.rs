//! Run this from the project root with 'cargo run --bin gen_2mer_table'
#![feature(iter_map_windows)]
use serde_json;
use std::collections::BTreeMap;

use lib::utils::freq_2mer;

fn main() {
    let corpus = include_str!("../data/english_corpus.txt");
    // only maps with str keys serialize
    let table = freq_2mer::get_2mer_freq(corpus)
        .into_iter()
        .map(|(a, b)| (format!("{}{}", a.0, a.1), b))
        .collect::<BTreeMap<String, f64>>();
    std::fs::write(
        "./data/eng_2mer_tbl.json",
        serde_json::to_string(&table).unwrap(),
    )
    .unwrap();
}
