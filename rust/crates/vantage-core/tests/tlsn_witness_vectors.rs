//! Shared vectors with the Python validator (`subnet/tlsn_witness.py`): same verdicts, same errors.

use vantage_core::tlsn_witness::{check_witness, TlsnExpectation};

#[test]
fn rust_matches_the_shared_tlsn_witness_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/tlsn_witness_vectors.json"
    ))
    .unwrap();
    let now = v["now_unix"].as_u64().unwrap();
    let max_age = v["max_age_s"].as_u64().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for c in cases {
        let keys: Vec<String> = c["trusted_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_str().unwrap().to_string())
            .collect();
        let got = check_witness(
            &c["witness"],
            &TlsnExpectation {
                trusted_notary_keys: &keys,
                target_url: c["target_url"].as_str().unwrap(),
                nonce: c["nonce"].as_str().unwrap(),
                now_unix: now,
                max_age_s: max_age,
            },
        )
        .err();
        assert_eq!(
            got.as_deref(),
            c["expect_error"].as_str(),
            "case {}",
            c["name"]
        );
    }
}
