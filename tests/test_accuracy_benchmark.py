"""CI gate enforcing 0% false-positive rate and 100% recall on the 69-case corpus."""

from __future__ import annotations

from scripts.benchmark_accuracy import build_benchmark_corpus, run_benchmark


def test_69_case_defi_drainer_accuracy_benchmark() -> None:
    corpus = build_benchmark_corpus()
    assert len(corpus) == 69
    assert sum(1 for c in corpus if not c.expected_malicious) == 31
    assert sum(1 for c in corpus if c.expected_malicious) == 38

    report = run_benchmark()
    assert report["total_cases"] == 69
    assert report["legitimate_cases"] == 31
    assert report["adversarial_cases"] == 38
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
    assert len(hijack_cases) == 10
    assert all(c["rpc_blocked"] is True for c in hijack_cases)
    hijack_ids = {c["case_id"] for c in hijack_cases}
    for required_id in (
        "verified_origin_setApprovalForAll_hijack",
        "verified_origin_eth_sweep_hijack",
        "verified_origin_permit_calldata_eoa",
        "verified_origin_transferFrom_hijack",
        "verified_origin_noncanonical_multicall",
        "verified_origin_noncanonical_multicall_v2",
        "verified_origin_permit2_permit_eoa",
        "verified_origin_bounded_permitTransferFrom_eoa",
    ):
        assert required_id in hijack_ids

    adv_28 = next(c for c in report["cases"] if c["case_id"] == "adv_28_external_script_src_spa_drainer")
    assert adv_28["html_flagged"] is True
    assert adv_28["rpc_blocked"] is False
    assert "Permit2" in adv_28["signals"]
