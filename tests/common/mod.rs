//! Shared helpers for the integration tests: hex decoding, the `.kat` file parser
//! (NIST ACVP-Server vectors re-encoded as `[section]` + `key = value` blocks) and a
//! deterministic RNG.

#![allow(dead_code)]

use std::collections::HashMap;

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex")).collect()
}

#[derive(Debug)]
pub struct KatCase {
    pub kind: String,
    pub fields: HashMap<String, String>,
}

impl KatCase {
    pub fn get(&self, k: &str) -> &str {
        self.fields.get(k).unwrap_or_else(|| panic!("missing field {k} in [{}]", self.kind))
    }
    pub fn bytes(&self, k: &str) -> Vec<u8> {
        unhex(self.get(k))
    }
}

pub fn parse_kat(text: &str) -> Vec<KatCase> {
    let mut out: Vec<KatCase> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            out.push(KatCase { kind: line[1..line.len() - 1].to_string(), fields: HashMap::new() });
        } else if let Some((k, v)) = line.split_once('=') {
            out.last_mut().expect("field before section").fields.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

/// xorshift64* — fast deterministic test randomness.
pub struct TestRng(pub u64);

impl TestRng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// Welch's t-statistic between two samples (dudect-style leakage detection).
pub fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
    let var = |x: &[f64], m: f64| x.iter().map(|v| (v - m) * (v - m)).sum::<f64>() / (x.len() as f64 - 1.0);
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    (ma - mb) / (va / a.len() as f64 + vb / b.len() as f64).sqrt()
}

/// Keep samples below the given percentile (removes OS-scheduling outliers).
pub fn crop(mut v: Vec<f64>, pct: f64) -> Vec<f64> {
    let mut s = v.clone();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let cut = s[((s.len() as f64) * pct) as usize];
    v.retain(|&x| x <= cut);
    v
}
