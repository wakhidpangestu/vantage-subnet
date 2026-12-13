//! The Rust feature extractor + tract must reproduce the Python trainer's ONNX outputs.

use vantage_ml::{normalize, DomainClassifier};

#[test]
fn matches_python_onnx_reference_outputs() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("parity.json")).expect("parity.json");
    let clf = DomainClassifier::embedded().expect("model loads");
    let mut worst = 0f32;
    for c in &cases {
        let input = c["input"].as_str().unwrap();
        assert_eq!(
            normalize(input),
            c["normalized"].as_str().unwrap(),
            "{input}"
        );
        let p = clf.probability(input).unwrap();
        let want = c["p"].as_f64().unwrap() as f32;
        worst = worst.max((p - want).abs());
    }
    assert!(worst < 1e-5, "max |rust - python| = {worst}");
    assert!(cases.len() >= 50);
}

#[test]
fn obvious_lookalikes_score_higher_than_the_real_site() {
    let clf = DomainClassifier::embedded().unwrap();
    let real = clf.probability("etherscan.io").unwrap();
    for fake in [
        "etherscan-airdrop-claim.xyz",
        "metamask-wallet-restore.app",
        "claim-uniswap-rewards.top",
    ] {
        assert!(clf.probability(fake).unwrap() > real, "{fake}");
    }
}
