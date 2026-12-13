"""CI gate enforcing 0% false-positive rate and 100% recall on the 73-case corpus."""

from __future__ import annotations

from scripts.benchmarks.benchmark_accuracy import build_benchmark_corpus, run_benchmark


def test_73_case_defi_drainer_accuracy_benchmark() -> None:
    corpus = build_benchmark_corpus()
    assert len(corpus) == 73
    assert sum(1 for c in corpus if not c.expected_malicious) == 32
    assert sum(1 for c in corpus if c.expected_malicious) == 41

    report = run_benchmark()
    assert report["total_cases"] == 73
    assert report["legitimate_cases"] == 32
    assert report["adversarial_cases"] == 41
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
    assert len(hijack_cases) == 13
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
        "verified_origin_erc20_transfer_hijack",
        "verified_origin_universal_router_noncanonical",
        "verified_origin_seaport_noncanonical",
    ):
        assert required_id in hijack_ids

    legit_32 = next(
        c for c in report["cases"] if c["case_id"] == "legit_32_uniswap_symmetric_permit2_external_js"
    )
    assert legit_32["html_flagged"] is False
    assert legit_32["rpc_blocked"] is False
    assert legit_32["rpc_verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    adv_28 = next(c for c in report["cases"] if c["case_id"] == "adv_28_external_script_src_spa_drainer")
    assert adv_28["html_flagged"] is True
    assert adv_28["rpc_blocked"] is False
    assert "Permit2" in adv_28["signals"]


def test_heldout_wild_drainer_corpus_offline_regression() -> None:
    """Deterministic offline CI gate on the 20 held-out wild drainer kits + 10 benign pages."""
    from scripts.benchmarks.benchmark_wild_corpus import (
        TOP_20_LIVE_DEFI_DOMAINS,
        build_heldout_wild_corpus,
        run_heldout_drainer_benchmark,
    )

    assert len(TOP_20_LIVE_DEFI_DOMAINS) == 20
    assert len(set(TOP_20_LIVE_DEFI_DOMAINS)) == 20

    synth_ids = {c.case_id for c in build_benchmark_corpus()}
    wild_corpus = build_heldout_wild_corpus()
    wild_ids = {s.specimen_id for s in wild_corpus}
    assert len(wild_corpus) == 30
    assert wild_ids.isdisjoint(synth_ids)

    report = run_heldout_drainer_benchmark()
    assert report["wild_drainer_specimens"] == 20
    assert report["heldout_benign_specimens"] == 10
    assert report["false_positives"] == 0
    assert report["false_positive_rate"] == 0.0
    assert report["recall"] == 1.0
    assert report["precision"] == 1.0
    assert report["f1"] == 1.0
