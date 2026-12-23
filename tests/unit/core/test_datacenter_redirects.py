"""Leads for sites that send a datacenter elsewhere but show miners a page."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from subnet.miner import BaseMiner
from subnet.reward import MinerObservation
from subnet.validator import BaseValidator, run_validator_step

URL = "https://prize-claim.example/start"
PAGE = "<html><body><h1>Claim your prize</h1></body></html>"


def _leads(
    miners: list[dict],
    *,
    datacenter_url: str | None = "https://www.google.com/",
    datacenter_status: int = 200,
    task_type: str = "live_probe",
) -> list[dict]:
    val = BaseValidator()
    payload = {"baseline_html": PAGE, "baseline_status": datacenter_status, "baseline_final_url": datacenter_url}
    responses, observations = [], {}
    for uid, spec in enumerate(miners, start=1):
        syn = val.build_challenge(URL, task_type=task_type, miner_uid=uid, payload=payload)
        assert "baseline_final_url" not in syn.payload
        result = {"status_code": spec.get("status", 200), "final_url": spec.get("final_url", URL)}
        responses.append(replace(syn, miner_uid=uid, status_class="clean", result=result))
        observations[syn.task_id] = MinerObservation(
            uid=uid,
            correctness=0.85,
            ip_prefix_hash=spec["prefix"],
            asn_tier=spec.get("tier", "residential"),
            evidence_valid=spec.get("valid", True),
        )
    val.evaluate_step(responses, scorer_fn=lambda r: observations[r.task_id], sync_sqlite=False)
    return val.runtime_metadata.get("datacenter_redirects") or []


def test_lead_needs_two_networks_that_stayed_on_the_site() -> None:
    a, b = {"prefix": "aa"}, {"prefix": "bb"}
    (lead,) = _leads([a, b])
    assert (lead["target_url"], lead["datacenter_landed_on"], lead["miner_prefixes"]) == (URL, "www.google.com", 2)
    assert _leads([a, {**b, "final_url": "https://app.prize-claim.example/home"}])

    assert not _leads([a])
    assert not _leads([a, a])
    assert not _leads([a, {**b, "valid": False}])
    assert not _leads([a, {**b, "tier": "datacenter"}])
    assert not _leads([a, {**b, "status": 403}])
    assert not _leads([a, {**b, "final_url": "https://www.google.com/"}])
    assert not _leads([a, {**b, "final_url": None}])
    assert not _leads([a, b], datacenter_url="https://www.prize-claim.example/")
    assert not _leads([a, b], datacenter_url=None)
    # Google answers datacenters with 429. That is a rate limit, not a decoy.
    assert not _leads([a, b], datacenter_status=429)
    assert not _leads([a, b], task_type="canary")


def test_real_probe_reports_where_each_side_ended(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    landed = {"validator": "https://www.google.com/", "miner": URL}
    side = {"now": "validator"}

    async def safe_fetch(url: str, timeout_s: float = 5.0, headers=None) -> SimpleNamespace:
        return SimpleNamespace(status_code=200, body_text=PAGE, dom_hash="", final_url=landed[side["now"]], error=None)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", safe_fetch)
    state = tmp_path / "state.json"
    val = BaseValidator(hmac_secret="s", state_path=state)
    miners = [BaseMiner(uid=uid, ip_prefix_hash=f"p{uid}", hmac_secret="s") for uid in (1, 2)]

    def deliver(validator: BaseValidator, endpoints, synapses, **kwargs):
        side["now"] = "miner"
        return [m.handle(syn) for m, syn in zip(miners, synapses)], [10.0] * len(synapses)

    monkeypatch.setattr("subnet.validator.query_http_miners", deliver)
    # A second round on the same site refreshes its lead and adds no copy.
    for _ in range(2):
        side["now"] = "validator"
        run_validator_step(
            val,
            URL,
            probe_tier="tier1_fast",
            mode="http",
            endpoints=["http://a", "http://b"],
            endpoint_bindings=[(1, None), (2, None)],
            force_probe=True,
        )
    (lead,) = json.loads(state.read_text())["runtime_metadata"]["datacenter_redirects"]
    assert lead["datacenter_landed_on"] == "www.google.com"
