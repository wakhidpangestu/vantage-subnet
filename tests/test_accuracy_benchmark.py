"""CI gate enforcing <= 1% false-positive rate and >= 96% recall on the 60-case corpus."""

from __future__ import annotations

from scripts.benchmark_accuracy import build_benchmark_corpus, run_benchmark


def test_60_case_defi_drainer_accuracy_benchmark() -> None:
    corpus = build_benchmark_corpus()
    assert len(corpus) == 60
    assert sum(1 for c in corpus if not c.expected_malicious) == 30
    assert sum(1 for c in corpus if c.expected_malicious) == 30

    report = run_benchmark()
    assert report["total_cases"] == 60
    assert report["legitimate_cases"] == 30
    assert report["adversarial_cases"] == 30
    assert report["false_positives"] == 0
    assert report["false_positive_rate"] < 0.01
    assert report["recall"] >= 0.96
    assert report["precision"] == 1.0
    assert report["f1"] >= 0.97

    bounded_cases = [
        c for c in report["cases"] if c["category"] == "non_allowlist_bounded_approve"
    ]
    assert len(bounded_cases) == 10
    assert all(c["rpc_verdict"] == "SAFE_PASS_BOUNDED_APPROVAL" for c in bounded_cases)

    hijack_cases = [c for c in report["cases"] if c["category"] == "verified_origin_hijack"]
    assert len(hijack_cases) == 2
    assert all(c["rpc_blocked"] is True for c in hijack_cases)
