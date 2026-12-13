//! Tier-1 phishing-origin classifier. The model (`model/domain_phishing.onnx`) is a logistic
//! regression over hashed character n-grams of the host, trained by
//! `scripts/ml/train_domain_classifier.py` on MetaMask's eth-phishing-detect blacklist against
//! Tranco and DefiLlama hosts, and run here with tract (pure Rust ONNX inference, no network).
//! Feature extraction mirrors the Python trainer exactly; `tests/parity.json` pins it.
//!
//! A lexical model cannot tell a brand's real domain from its imitations, so the score is a risk
//! signal for unknown origins, never a block decision on its own.

use std::io::Cursor;

use serde::{Deserialize, Serialize};
use tract_onnx::prelude::*;

pub const BUCKETS: usize = 16384;
pub const NGRAMS: [usize; 3] = [3, 4, 5];
pub const NUMERIC: usize = 6;
pub const FEATURES: usize = BUCKETS + NUMERIC;
const MODEL: &[u8] = include_bytes!("../model/domain_phishing.onnx");
const META: &str = include_str!("../model/domain_phishing.meta.json");

/// Same rules as `normalize` in the trainer.
pub fn normalize(host: &str) -> String {
    let mut h = host.trim().to_lowercase();
    if let Some((_, rest)) = h.split_once("://") {
        h = rest.to_string();
    }
    for sep in ['/', '?', '#'] {
        if let Some((head, _)) = h.split_once(sep) {
            h = head.to_string();
        }
    }
    if let Some((_, tail)) = h.rsplit_once('@') {
        h = tail.to_string();
    }
    if !h.starts_with('[') && h.matches(':').count() == 1 {
        h = h.split(':').next().unwrap_or("").to_string();
    }
    let h = h.trim_end_matches('.');
    h.strip_prefix("www.").unwrap_or(h).to_string()
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Dense feature vector for one host.
pub fn featurize(host: &str) -> Vec<f32> {
    let h = normalize(host);
    let s = format!("^{h}$").into_bytes();
    let mut counts = vec![0f64; BUCKETS];
    for n in NGRAMS {
        if s.len() >= n {
            for i in 0..=s.len() - n {
                counts[fnv1a(&s[i..i + n]) as usize % BUCKETS] += 1.0;
            }
        }
    }
    let norm = counts.iter().map(|v| v * v).sum::<f64>().sqrt();
    let norm = if norm == 0.0 { 1.0 } else { norm };
    let mut x: Vec<f32> = counts.iter().map(|v| (v / norm) as f32).collect();
    let chars: Vec<char> = h.chars().collect();
    let len = chars.len() as f64;
    let digits = chars.iter().filter(|c| c.is_ascii_digit()).count() as f64;
    let mut freq = std::collections::BTreeMap::<char, f64>::new();
    for c in &chars {
        *freq.entry(*c).or_default() += 1.0;
    }
    let entropy = if len > 0.0 {
        -freq
            .values()
            .map(|v| (v / len) * (v / len).log2())
            .sum::<f64>()
    } else {
        0.0
    };
    let numeric = [
        len.min(64.0) / 64.0,
        if len > 0.0 { digits / len } else { 0.0 },
        (h.matches('-').count().min(5) as f64) / 5.0,
        (h.matches('.').count().min(5) as f64) / 5.0,
        if h.contains("xn--") { 1.0 } else { 0.0 },
        (entropy / 5.0).min(1.0),
    ];
    x.extend(numeric.iter().map(|v| *v as f32));
    x
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelMeta {
    pub buckets: usize,
    pub features: usize,
    pub threshold_default: f32,
    pub threshold_fpr_1pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginScore {
    pub host: String,
    pub phishing_probability: f32,
    /// At or above the threshold that gave at most about 1% false positives in training.
    pub high_risk: bool,
    pub model: &'static str,
}

pub struct DomainClassifier {
    plan: std::sync::Arc<TypedSimplePlan>,
    pub meta: ModelMeta,
}

impl DomainClassifier {
    /// The model compiled into this crate.
    pub fn embedded() -> TractResult<Self> {
        let meta: ModelMeta = serde_json::from_str(META).map_err(|e| anyhow::anyhow!(e))?;
        if meta.features != FEATURES || meta.buckets != BUCKETS {
            anyhow::bail!("model metadata does not match the feature extractor");
        }
        let plan = tract_onnx::onnx()
            .model_for_read(&mut Cursor::new(MODEL))?
            .with_input_fact(0, f32::fact([1, FEATURES]).into())?
            .into_optimized()?
            .into_runnable()?;
        Ok(Self { plan, meta })
    }

    pub fn probability(&self, host: &str) -> TractResult<f32> {
        let x = tract_ndarray::Array2::from_shape_vec((1, FEATURES), featurize(host))?;
        let out = self.plan.run(tvec!(Tensor::from(x).into()))?;
        Ok(out[0]
            .to_plain_array_view::<f32>()?
            .iter()
            .copied()
            .next()
            .unwrap_or(0.0))
    }

    pub fn score(&self, host: &str) -> TractResult<OriginScore> {
        let p = self.probability(host)?;
        Ok(OriginScore {
            host: normalize(host),
            phishing_probability: p,
            high_risk: p >= self.meta.threshold_fpr_1pct,
            model: "domain_phishing.onnx (tract)",
        })
    }
}
