"""CI gate enforcing 0% false-positive rate and 100% recall on the 64-case corpus."""

from __future__ import annotations

from scripts.benchmark_accuracy import build_benchmark_corpus, run_benchmark


def test_64_case_defi_drainer_accuracy_benchmark() -> None:
    corpus = build_benchmark_corpus()
    assert len(corpus) == 64
    assert sum(1 for c in corpus if not c.expected_malicious) == 30
    assert sum(1 for c in corpus if c.expected_malicious) == 34

    report = run_benchmark()
    assert report["total_cases"] == 64
    assert report["legitimate_cases"] == 30
    assert report["adversarial_cases"] == 34
    assert report["false_positives"] == 0
    assert report["false_positive_rate"] == 0.0
    assert report["recall"] == 1.0
    assert report["precision"] == 1.0
    assert report["f1"] == 1.0

    bounded_cases = [
        c for c in report["cases"] if c["category"] == "non_allowlist_bounded_approve"
    ]
    assert len(bounded_cases) == 10
    assert all(c["rpc_verdict"] == "SAFE_PASS_BOUNDED_APPROVAL" for c in bounded_cases)

    hijack_cases = [c for c in report["cases"] if c["category"] == "verified_origin_hijack"]
    assert len(hijack_cases) == 6
    assert all(c["rpc_blocked"] is True for c in hijack_cases)
    hijack_ids = {c["case_id"] for c in hijack_cases}
    for required_id in (
        "verified_origin_setApprovalForAll_hijack",
        "verified_origin_eth_sweep_hijack",
        "verified_origin_permit_calldata_eoa",
        "verified_origin_transferFrom_hijack",
    ):
        assert required_id in hijack_ids
