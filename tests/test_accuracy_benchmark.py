"""CI gate enforcing <= 1% false-positive rate and >= 96% recall on the 50-case corpus."""

from __future__ import annotations

from scripts.benchmark_accuracy import build_benchmark_corpus, run_benchmark


def test_50_case_defi_drainer_accuracy_benchmark() -> None:
    corpus = build_benchmark_corpus()
    assert len(corpus) == 50
    assert sum(1 for c in corpus if not c.expected_malicious) == 25
    assert sum(1 for c in corpus if c.expected_malicious) == 25

    report = run_benchmark()
    assert report["total_cases"] == 50
    assert report["legitimate_cases"] == 25
    assert report["adversarial_cases"] == 25
    assert report["false_positives"] == 0
    assert report["false_positive_rate"] < 0.01
    assert report["recall"] >= 0.96
    assert report["precision"] == 1.0
    assert report["f1"] >= 0.97
