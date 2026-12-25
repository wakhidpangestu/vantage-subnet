"""Public round logs: everything needed to recompute a validator's weights for one epoch.

``BaseValidator`` writes one JSON file per epoch when it has a ``round_log_dir``. Anyone can then
run ``python -m scripts.ops.recompute_round <file>`` and get the same weights from the same
observations, without trusting the validator's own arithmetic. The log does not prove the
observations themselves are honest; it proves the published weights follow from them.

Two fields are redacted before writing:

* IP prefixes become per-round labels (``p1``, ``p2``, ...). Sybil and collusion rules only compare
  prefixes for equality, so the score is unchanged while a miner's network is not published.
* Targets are logged as a SHA-256.

Do not publish a raw log: a known site can be hashed and compared, which names the canary rounds.
``scripts.ops.publish_rounds`` takes those hashes out.
"""

from __future__ import annotations

from dataclasses import asdict, fields
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from subnet import reward as reward_mod
from subnet.early_warning import apply_pool, apply_pool_v1
from subnet.reward import MinerObservation

ROUND_LOG_SCHEMA = "vantage-round-log/3"
# Version 2 has no ``known_truth`` per row: a graded real page was not visible in the public log.
ROUND_LOG_SCHEMA_V2 = "vantage-round-log/2"
# Version 1 has no ``skill`` field and burned the part of the early-warning pool nobody earned.
ROUND_LOG_SCHEMA_V1 = "vantage-round-log/1"
SUPPORTED_SCHEMAS = (ROUND_LOG_SCHEMA_V1, ROUND_LOG_SCHEMA_V2, ROUND_LOG_SCHEMA)
_OBSERVATION_FIELDS = tuple(f.name for f in fields(MinerObservation))


def _str_keys(values: Mapping[int, float]) -> Dict[str, float]:
    return {str(k): values[k] for k in sorted(values)}


def _int_keys(values: Mapping[str, Any]) -> Dict[int, float]:
    return {int(k): float(v) for k, v in values.items()}


def settle_round(
    observations: Sequence[MinerObservation],
    *,
    previous_ema: Mapping[int, float],
    ema_alpha: float,
    raw_overrides: Mapping[int, float],
    active_uids: Optional[Iterable[int]],
    reserve_burn_uid: Optional[int],
    quality_emission_target: float,
    skill: Optional[Mapping[int, float]] = None,
) -> tuple[Dict[int, float], reward_mod.ReserveBurnOutcome]:
    """Pure replay of the EMA, offline-miner, skill and reserve-burn steps of ``evaluate_step``."""
    ema = dict(previous_ema)
    step_ema = reward_mod.compute_epoch_ema(list(observations), previous_ema=ema, alpha=ema_alpha)
    for obs in observations:
        if obs.uid in raw_overrides and obs.canary_passed:
            raw = reward_mod._finite01(raw_overrides[obs.uid])
            prior = reward_mod._finite01(ema[obs.uid]) if obs.uid in ema else (0.0 if ema else raw)
            step_ema[obs.uid] = reward_mod._finite01(ema_alpha * raw + (1.0 - ema_alpha) * prior)

    responded = {obs.uid for obs in observations if obs.uid >= 0}
    active = None if active_uids is None else {int(u) for u in active_uids}
    if active is not None:
        ema = {uid: score for uid, score in ema.items() if uid in active}
        for missed in active - responded:
            ema[missed] = (1.0 - ema_alpha) * ema.get(missed, 0.0)
    ema.update(step_ema)

    eligible = {uid: ema.get(uid, 0.0) for uid in responded}
    if active is not None:
        eligible.update({uid: 0.0 for uid in active - responded})
        if reserve_burn_uid is not None and reserve_burn_uid in active:
            eligible.setdefault(reserve_burn_uid, 0.0)
    if skill is not None:
        eligible = {uid: score * skill.get(uid, reward_mod.UNPROVEN_SKILL) for uid, score in eligible.items()}
    burn = reward_mod.apply_reserve_burn(
        eligible,
        burn_uid=reserve_burn_uid,
        target=quality_emission_target,
        any_hard_gate_pass=any(
            reward_mod.passes_hard_gate(o) for o in observations if o.uid >= 0 and o.uid != reserve_burn_uid
        ),
    )
    return ema, burn


def build_round_log(
    *,
    epoch: int,
    netuid: Any,
    block: Any,
    observations: Sequence[MinerObservation],
    targets: Sequence[str],
    discovery: Sequence[str],
    known_truths: Optional[Sequence[Optional[str]]] = None,
    blocklist_sha256: Optional[str],
    previous_ema: Mapping[int, float],
    ema_alpha: float,
    raw_overrides: Mapping[int, float],
    active_uids: Optional[Iterable[int]],
    reserve_burn_uid: Optional[int],
    quality_emission_target: float,
    weights: Mapping[int, float],
    early_warning: Optional[Mapping[str, Any]] = None,
    skill: Optional[Mapping[int, float]] = None,
) -> Dict[str, Any]:
    labels: Dict[str, str] = {}
    rows: List[Dict[str, Any]] = []
    truths = list(known_truths) if known_truths is not None else [None] * len(observations)
    for obs, target, grade, truth in zip(observations, targets, discovery, truths):
        row = asdict(obs)
        prefix = obs.ip_prefix_hash
        if isinstance(prefix, str) and prefix.strip():
            row["ip_prefix_hash"] = labels.setdefault(prefix.strip(), f"p{len(labels) + 1}")
        row["target_sha256"] = hashlib.sha256(target.encode("utf-8")).hexdigest()
        row["discovery"] = grade
        # The answer the validator knows for a real page it could grade; None when it grades nothing.
        row["known_truth"] = truth if truth in ("phishing_risk", "clean") else None
        rows.append(row)
    return {
        "schema": ROUND_LOG_SCHEMA,
        "epoch": epoch,
        "netuid": netuid,
        "metagraph_block": block,
        "blocklist_sha256": blocklist_sha256,
        "params": {
            "ema_alpha": ema_alpha,
            "reserve_burn_uid": reserve_burn_uid,
            "quality_emission_target": quality_emission_target,
        },
        "active_uids": None if active_uids is None else sorted(int(u) for u in active_uids),
        "previous_ema": _str_keys(previous_ema),
        "raw_overrides": _str_keys(raw_overrides),
        "skill": None if skill is None else _str_keys(skill),
        "observations": rows,
        "weights": _str_keys(weights),
        "early_warning": None
        if early_warning is None
        else {**early_warning, "credit": {str(uid): n for uid, n in sorted(early_warning["credit"].items())}},
        "submission": None,
    }


def recompute_weights(log: Mapping[str, Any]) -> Dict[int, float]:
    """Recompute the weight vector from a round log alone."""
    if log.get("schema") not in SUPPORTED_SCHEMAS:
        raise ValueError(f"unsupported round log schema: {log.get('schema')!r}")
    observations = [MinerObservation(**{k: row[k] for k in _OBSERVATION_FIELDS}) for row in log["observations"]]
    params = log["params"]
    skill = log.get("skill")
    _, burn = settle_round(
        observations,
        previous_ema=_int_keys(log["previous_ema"]),
        ema_alpha=params["ema_alpha"],
        raw_overrides=_int_keys(log["raw_overrides"]),
        active_uids=log["active_uids"],
        reserve_burn_uid=params["reserve_burn_uid"],
        quality_emission_target=params["quality_emission_target"],
        skill=None if skill is None else _int_keys(skill),
    )
    early_warning = log.get("early_warning")
    if early_warning is None:
        return burn.weights
    credit = {int(uid): int(n) for uid, n in early_warning["credit"].items()}
    pool_rule = apply_pool_v1 if log["schema"] == ROUND_LOG_SCHEMA_V1 else apply_pool
    units = pool_rule(burn.units, credit, burn.burn_uid)
    return {uid: n / reward_mod.WEIGHT_UNITS for uid, n in units.items()}


def write_round_log(directory: Path, log: Mapping[str, Any]) -> Path:
    """Write ``epoch-<n>.json`` atomically and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"epoch-{int(log['epoch']):06d}.json"
    fd, tmp_name = tempfile.mkstemp(dir=str(directory), prefix=".round_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(log, fh, indent=2, sort_keys=True)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return path
