# Vantage Mechanism Specification (Track 1 Incentive & Security Proof)

This document is the formal mechanism specification for **Vantage** (Bittensor Track 1, Finney Testnet **NetUID 682**). Every symbol, constant, file path, line range, and test function cited below is verified directly against the current repository state. Every Stage B protocol-hardening item is now implemented in both Python and Rust and marked **`[VERIFIED]`** with its exact file:line and passing test names; on-chain NetUID 682 items that need the owner coldkey are listed separately as operator actions with their live chain state.

Cross-references: [README](../README.md) | [Incentive Design](incentive-design.md) | [Architecture](architecture.md) | [Operations Runbook](operations.md) | [Economics](economics.md)

---

## 1. Overview & Core Loop Diagram

![Vantage Physics-Bounded Quorum Consensus & Stage B Mechanism](./assets/readme/diagram_pbqc_consensus.png)

Vantage decouples **asynchronous multi-region geo-cloaking discovery** (5 to 12 seconds across residential and mobile ISPs) from **sub-millisecond pre-click wallet firewalling** (`GET /v1/check`, `POST /v1/rpc` `-32000` blocks). Validators challenge geographically distributed miners with authenticated, nonced `VantageProbeSynapse` envelopes (one challenge per `(round, miner_uid, hotkey)` with its own `task_id` and 128-bit nonce, signed for the receiving miner's hotkey, canary `task_type` masked as `"live_probe"` on the wire at `subnet/validator.py:1977-1978`), independently re-verify returned DOM/script/TLS/RTT evidence, score responses through a fail-closed Hard Gate and 5-factor formula, and commit quantized `u16` weights (`u16_sum == 65535`) to Bittensor Subtensor under **Yuma3 + Commit-Reveal v3 (CRv3) + Liquid Alpha ON** (`weights_version = 2010`, `commit_reveal_period = 1`, `immunity_period = 5000`).

---

## 2. Verifier-vs-Solver Asymmetric Cost Proof

A Bittensor incentive mechanism is secure against validator resource exhaustion only when **solver work >> verifier work** and every untrusted miner payload is bounded before parsing.

### Quantified Asymmetric Cost Ratio

| Stage | Miner (Solver) Work | Validator (Verifier) Work | Cost Ratio (Solver / Verifier) | Source / Measurement |
| :--- | :--- | :--- | :--- | :--- |
| **Payload & Signature Envelope** | Generate/serialize DOM + witness + sign Ed25519/sr25519 | Parse JSON (`1.80 us`) + SHA-256 `evidence_hash` + Ed25519 verify | `> 10x` | `vantage bench` (`README.md:43`) |
| **Static DOM & Drainer Re-Parse** | Full network round-trip + HTML/JS fetch (`240 ms - 2,610 ms` p50/p95 across 110 scripts) | Re-parse capped `evidence_html` (`37.97 us` Rust release, `<= 65,536` chars) | `~6,300x - 68,700x` | `vantage bench` (`README.md:52`) + `wild_corpus_benchmark.json` |
| **Tier-1 Script Sandbox** | Execute untrusted page scripts in QuickJS 2 MiB (`1.7 ms - 19 ms` p50) | Static pre-filter (`4.54 us`) + bounded signal check (`MAX_DRAINER_SIGNALS = 32`) | `~375x - 4,185x` | `tier1_quickjs_benchmark.json` (`README.md:49,51`) |
| **Tier-2 Browser + MPC-TLS Witness** | Playwright Chromium UID 10001 probe (`361 ms` pooled p50 to `5-12 s` full dApp) + `vantage-tlsn` MPC-TLS notarization (`1.3 s` at 16 KiB to `18.8 s` at 160 KiB) | `vantage-tlsn verify` (`2 ms` median) + PBQC RTT check (`235.79 us`) | `~650x - 9,400x` | `tier2_tlsnotary_witness.json` + `browser_pool_benchmark.json` (`README.md:54,55`) |
| **Epoch Consensus & Weight Commit** | Maintain residential ISP vantage + respond across full epoch | 4-epoch Yuma + CRv3 scoring (`110.28 us`) + Keccak report ID (`2.30 us`) | `> 10,000x` | `vantage bench` (`README.md:44,53`) |

### Bounded DoS Immunity on the Validator Path

Before executing HTML parsing, regex extraction, or scoring, `subnet/validator.py:63-87` and `_result_payload_within_bounds` (`subnet/validator.py:645-674`) enforce strict O(1) structural caps that fail closed (`evidence_valid = False`, score `0.0`):

- `MAX_MINER_HTTP_BODY_BYTES = 512 * 1024` (512 KiB streaming body cap in `query_http_miners`)
- `MAX_EVIDENCE_HTML_CHARS = 65536` (64 KiB HTML cap)
- `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS = 32768` / `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`
- `MAX_EXTERNAL_SCRIPT_URLS = 32`, `MAX_RPC_CALLS = 64`, `MAX_DRAINER_SIGNALS = 32`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`
- Bounded replay/state tables: `MAX_ISSUED_CHALLENGES = 512`, `MAX_UNVERIFIED_RPC_CLAIMS = 512`, `RttReplayCache(max_entries=4096)` (`subnet/validator.py:299`), LRU-bounded per-domain cooldown map `MAX_LAST_PROBED = 10_000` (`subnet/validator.py:81,1941-1954`; Rust `MAX_LAST_PROBED` + `can_probe_target`, `rust/crates/vantage-services/src/validator/mod.rs:1008`), and `CallerGuard` `MAX_CALLER_BUCKETS = 2048` / `MAX_SEEN_NONCES = 8192` (`subnet/auth.py:44-45`, fail-closed when full so attackers cannot flush the replay cache).

Because every miner response is bounded to `<= 512 KiB` and depth `<= 8`, validator CPU per response is strictly bounded to `< 5 ms` even with Tier-2 TLSNotary verification enabled (`2 ms`), preventing asymmetric memory or CPU exhaustion.

---

## 3. Hard Gate & Scoring Math

All scoring primitives are implemented identically in Python (`subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`) and Rust (`rust/crates/vantage-core/src/{reward.rs,asn_verifier.rs,asymmetric_consensus.rs}`), pinned by cross-language parity tests (`tests/unit/core/test_rust_parity.py`).

### 3.1 Non-Finite & Type Fail-Closed Guards (`subnet/reward.py:61-77`)

Python's `min(1.0, float("nan"))` evaluates to `1.0`. To eliminate the NaN-to-1 trap, every numeric input passes through `_finite01` / `_is_finite_number`:
- Booleans (`isinstance(v, bool)`), non-numeric types, `NaN`, `+Inf`, and `-Inf` fail closed to `0.0` (or `False` in `passes_hard_gate`).

### 3.2 Mandatory Hard Gate (`passes_hard_gate`, `subnet/reward.py:80-96`)

A `MinerObservation` immediately scores **`0.0`** unless ALL conditions hold:
1. `obs.evidence_valid is True` (cryptographic hotkey signature, immutable challenge binding, bounded payload, re-parsed `dom_hash` integrity, valid TLSN witness if provided).
2. `obs.canary_passed is True` (passing a failed canary also resets `EMA_i(t) = 0.0` in `compute_epoch_ema`, `subnet/reward.py:317-319`; a miner caught returning a signed, fabricated canary answer is additionally held at this reset for `CANARY_FABRICATION_PENALTY_EPOCHS = 50` epochs via `record_canary_failure`, `subnet/validator.py:1529-1576`).
3. `obs.status_class in ("ok", "waf_blocked")` (any `"error"` or unknown class fails closed).
4. `obs.geo_score >= GEO_GATE_THRESHOLD` (`0.70`, finite).
5. `0.0 <= obs.latency_ms <= obs.max_latency_ms` (`DEFAULT_MAX_LATENCY_MS = 12000.0`, finite, `max_latency_ms > 0.0`). Only validator-measured latency is used; a missing measurement is pinned to the challenge deadline (zero speed credit), never to the miner's self-reported `latency_ms` (`subnet/validator.py:2193-2197`).

### 3.3 5-Factor Weighted Score (`score_response`, `subnet/reward.py:234-264`)

For `status_class == "ok"` passing the Hard Gate:

```text
S_i = clamp01(
    (
      0.35 * C_detect
    + 0.25 * S_geo
    + 0.20 * (0.60 * S_consensus + 0.40 * N_discovery)
    + 0.10 * Q_evid
    + 0.10 * L_speed
    ) * M_tier * F_sybil
)
```

For verified `status_class == "waf_blocked"` (HTTP `403`/`429`/`503` + matching non-malicious `dom_hash`, `subnet/validator.py:2275-2307`):

```text
S_i = clamp01(0.30 * M_tier * F_sybil)   # WAF_PARTIAL_SCORE = 0.30
```

Each sub-term is defined as:

1. **Bounded Speed Score (`compute_speed_score`, `subnet/reward.py:99-118`):**
   - `LATENCY_FLOOR_MS = 800.0 ms` neutralizes datacenter ping advantage over home residential lines.
   - If `latency_ms <= 800.0`, `L_speed = 1.0`.
   - Otherwise `L_speed = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`.
2. **ASN / CIDR Tier Multiplier (`effective_tier_multiplier` at `subnet/reward.py:30-35` & `classify_miner_asn_tier` at `subnet/asn_verifier.py:358-406`):**
   - `residential` / `mobile` (verified via ASN DB / egress witness): **`M_tier = 1.0`**
   - `miner_claimed_unverified` (local/private/unmapped IP): capped at **`UNVERIFIED_CLAIM_MULTIPLIER = 0.50`**
   - `datacenter` (matched against 26 cloud/VPS ASNs in `DATACENTER_ASNS`, `DATACENTER_CIDRS`, bundled `subnet/data/datacenter_asns.json`, or `VANTAGE_ASN_DB_PATH`): overridden to **`M_tier = 0.25`** regardless of miner self-claim
   - Unknown or non-string tier: **`M_tier = 0.0` (fail closed)**
3. **Prefix-Level `/24` (IPv4) & `/48` (IPv6) Sybil Decay (`compute_sybil_factors`, `subnet/reward.py:121-137`):**
   - Every submission sharing the same `ip_prefix_hash` decays by **`F_sybil = 1 / k`** where `k` is the submission count from that prefix in the round, **regardless of `dom_hash`**.
   - Submissions omitting `ip_prefix_hash` share the `"__unverified_prefix__"` bucket and decay by `1 / k`.
   - Distinct prefixes agreeing on the same verdict incur zero Sybil penalty (`F_sybil = 1.0`).
4. **Cross-Prefix Structural DOM Consensus & Equivocation Rejection (`compute_consensus_scores`, `subnet/reward.py:196-231`):**
   - Uses `structural_dom_hash` (stripping volatile CSP nonces, Cloudflare Ray-IDs, CSRF tokens, and query timestamps) when present, falling back to `dom_hash`.
   - Same `(region, prefix)` submitting conflicting DOM hashes in one challenge is marked conflicted and receives **`S_consensus = 0.0`**.
   - Lone non-conflicted prefix in a region receives `UNCORROBORATED_MINORITY_CONSENSUS = 0.50`.
   - Regions with `>= 2` distinct non-conflicted prefixes score `agreed_prefixes / total_prefixes` (up to `1.0`).
5. **TLSNotary Evidence Quality (`tlsn_evidence_quality`, `subnet/validator.py:2121-2142`):**
   - When `VANTAGE_TLSN_NOTARY_KEYS` is configured and `target_url` is `https://`:
     - Valid `vantage-tlsn verify` presentation matching trusted notary key, host, path, challenge `nonce` (`X-Vantage-Nonce`), and `<= 600 s` (`TLSN_MAX_AGE_S`) age: **`Q_evid = 1.0`**.
     - Missing witness: **`Q_evid = 0.5`** (`TLSN_MISSING_EVIDENCE_QUALITY`).
     - Forged, corrupted, untrusted-notary, expired, or nonce/host-mismatched witness: returns `None` -> Hard Gate failure (`evidence_valid = False`, score **`0.0`**).
6. **Epoch EMA, Cold-Start Ramp-Up, Power Sharpening & Quantization (`subnet/reward.py:277-341`, `subnet/validator.py:371-404`):**
   - `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`.
   - On ongoing epochs (`previous_ema` non-empty), newly registered/rotated UIDs start from `prior = 0.0` (`EMA = 0.20 * S_i`), preventing post-slash UID churn. A new hotkey on an existing UID resets that UID's EMA, verified region, claim status, prefix, axon IP and witnesses before scoring (`observe_uid_hotkey`, `subnet/validator.py:1489-1510`; `uid_hotkeys` persisted in `validator_state.json`).
   - `normalize_weights(ema_scores, sharpen_power=WEIGHTS_POWER)` with `WEIGHTS_POWER = 2.0` (`subnet/reward.py:26`; Rust `vantage_core::reward::WEIGHTS_POWER`) applies `EMA_i ** 2` and distributes exact integer `WEIGHT_UNITS = 1_000_000` (all `0.0` if total `<= 0.0`). A Sybil operator splitting score `s` across `N` same-prefix hotkeys gets `N * (s/N)^2 = s^2 / N`: strictly below one honest miner for every `N >= 2`.
   - `_normalise_weight_vector(..., scale=65535)` quantizes to exact `u16_sum == 65535` without promoting near-zero weights to `1`.

### 3.4 Asymmetric Penalty Design: Consensus Liar EMA Decay (`0.80 * prior`) vs Canary Fabrication Reset (`0.0`)

The two penalties are deliberately different because they rest on different kinds of evidence.

| Signal | Who knows the truth | Per-round effect | Why |
| :--- | :--- | :--- | :--- |
| **Canary fabrication** (signed 2xx answer for a validator canary the miner never fetched, or a missing hotkey-bound beacon) | The validator itself: it owns the canary origin and the per-hotkey beacon, so the verdict has no false-positive path. | Hard Gate fails, `EMA_i = 0.0` immediately, and the `(uid, hotkey)` is held at `0.0` for `CANARY_FABRICATION_PENALTY_EPOCHS = 50` (`subnet/validator.py`, `subnet/reward.py:317-319`). | Provable dishonesty against ground truth. There is nothing to wait for, so the reset is total and instant. |
| **Consensus liar** (a same-region peer reports `clean` while a verified TLSNotary + signed-RTT whistleblower reports `cloaked_malicious` on the same target) | A third party: the conviction rests on another miner's attested evidence, not on validator ground truth. | Round score `S_i(t) = 0.0` via the `asym_raw_overrides` path, so `EMA_i(t) = 0.20 * 0.0 + 0.80 * EMA_i(t-1) = 0.80 * prior` (`subnet/validator.py`, Rust `validator/mod.rs` parity). | Honest disagreement is possible: cloakers legitimately serve different content per ISP, per time window, or per A/B bucket, CDN edges can be stale, and a compromised notary key or a colluding witness could try to frame an honest peer. A single conviction must not erase an honest miner. |

Why decay is still a strong penalty:

- **Repeated conviction compounds fast.** After `n` consecutive convictions `EMA = 0.80^n * prior`: `0.33x` after 5 rounds, `0.11x` after 10, `0.012x` after 20. With `WEIGHTS_POWER = 2.0` the emission share scales with `EMA^2 = 0.64^n`, so a persistent liar falls to `~1%` of its prior weight share within 10 rounds.
- **A framing attack has a bounded blast radius.** One false conviction costs an honest miner at most one round of score (`20%` of its EMA) and is recovered by later honest rounds, so a malicious whistleblower cannot zero a competitor with one forged-but-accepted report.
- **The whistleblower is paid immediately.** The verified witness earns full round credit while the liars decay, so telling the truth is strictly dominant in every round that convicts.
- **Canary and outlier capping still bound the tail.** A miner that lies only occasionally keeps most of its EMA from this path alone; that case is covered by masked canaries (instant `0.0`) and by the unattested-outlier correctness cap (`0.15`) in the same `evaluate_step`.

### 3.5 Two Different RTT Bounds: `25 ms` Redacted TLS Presentation Cap vs Geo-RTT Regional Ceiling (`+ 45 ms` Jitter)

Vantage uses two RTT numbers that answer different questions. They are not interchangeable, and the regional geo-RTT ceiling is never `25 ms`.

| Bound | Constant & Code | Formula | What it checks |
| :--- | :--- | :--- | :--- |
| **Redacted TLS presentation cap (`vantage-tlsn` 2PC-TLS)** | `PBQC_MAX_REGIONAL_RTT_MS = 25.0` (`subnet/zktls_bridge.py:27`, Rust `vantage_core::zktls`) | `delta_t_rtt_ms <= 25 ms`, and `d_max_km = delta_t_rtt_ms * 200 / 2` must match exactly (`<= 2,500 km`) | The MPC round recorded inside a presentation, between the miner and its regional notary anchor. Presentations above `25 ms` are rejected (`pbqc_rtt_exceeds_25ms_limit`). This is the figure in the `pbqc_redacted_tls_verify` benchmark. |
| **Geo-RTT regional ceiling (PBQC physics)** | `C_FIBER_KM_PER_MS = 200.0`, `FIBER_MEANDER_FACTOR = 1.35`, `RESIDENTIAL_JITTER_BUDGET_MS = 45.0` (`subnet/validator.py`, `evaluate_relativistic_rtt`; Rust `vantage_core::geo_rtt`) | floor `2 * max(0, d - r) / 200` (superluminal check, `0.95` tolerance); ceiling `2 * (d + r) * 1.35 / 200 + 45 ms` | The signed witness-to-miner probe RTT against the miner's claimed region (`d` = witness-to-region distance in km, `r` = region radius in km). The `45 ms` budget absorbs residential last-mile, Wi-Fi, and CGNAT jitter, so the ceiling is always `>= 45 ms`. Example: a witness at the region centre with `r = 500 km` allows up to `6.75 + 45 = 51.75 ms`. |

---

## 4. Complete 13-Row Attack -> Defense -> Test Evidence Matrix

Covers all 10 Track 1 red-team attack classes plus NaN/Inf bounds, validator Memory/CPU DoS, and organic-vs-canary indistinguishability.

| # | Attack Class | Current Defense (Code & File:Line) | Status | Verified Passing Tests (Current `main`) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Unauthenticated `/probe` & Cross-Receiver Relay** | `CallerGuard.authenticate` (`subnet/auth.py:207-295`) verifies sr25519/Ed25519 signatures over `canonical_request_payload` (`subnet/auth.py:77-119`), which now binds `receiver_hotkey` (`X-Vantage-Receiver-Hotkey`); a miner rejects any request signed for another hotkey (`subnet/auth.py:247`) plus nonce replay and per-caller budgets. Bittensor mode requires Bittensor v11 `btauth/1` (`bt.http_auth.verify`, raw path + body SHA-256 + receiver, `expected_crypto_type=bt.CRYPTO_SR25519`, `authenticate_btauth` at `subnet/auth.py:297-345`; `require_btauth=True` at `subnet/miner.py:1168`); sr25519 verification is scheme-pinned (`verify_sr25519_ss58`, `subnet/protocol.py:46-63`). Rust parity: `canonical_request_payload(..., receiver_hotkey)` (`rust/crates/vantage-core/src/protocol.rs:471`) and the miner receiver check (`rust/crates/vantage-services/src/miner.rs:311`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py:60` `test_wrong_receiver_rejected`; `:121` `test_validator_fanout_signs_each_request_for_its_own_miner`; `:178` `test_bittensor_v11_btauth_receiver_binding_and_sr25519_pinning` (real `bittensor==11.3.11`, CI `bittensor-v11` job, `0` skips); Rust `rust/crates/vantage-services/tests/stage_b_hardening_tests.rs:65` `test_wrong_receiver_rejected`; byte parity `tests/unit/core/test_rust_parity.py:441` `test_rust_parity_stage_b_receiver_beacon_spec_and_power`; baseline `tests/unit/security/test_p1_consensus_integrity.py:562`, `tests/unit/security/test_adversarial_matrix.py:192`. |
| **2** | **Cross-Miner Answer Copying / Nonce Theft** | One challenge per `(round, miner_uid, hotkey)`: own `task_id` + 128-bit nonce (`secrets.token_hex(16)`, `subnet/validator.py:1956-2011`), recorded with `miner_uid` / `receiver_hotkey` and enforced in `_challenge_constraints_match` (`subnet/validator.py:2045-2054`). All miners are queried concurrently with `httpx.AsyncClient` + `asyncio.gather` behind a bounded semaphore and no retries on signed posts (`query_http_miners`, `subnet/validator.py:3223-3363`; per-miner issue in `_issue_per_miner_challenges`, `subnet/validator.py:3466-3511`; gateway `/v1/scan` in `api/server.py`). Canary beacons are hotkey-bound: `sha256(f"{nonce}:{claimed}:{hotkey}:{beacon_secret}")` (`subnet/canary.py:31-39`, checked at `subnet/validator.py:1637`). Rust parity: `build_challenge_for` (`rust/crates/vantage-services/src/validator/mod.rs:820`), per-miner binding check (`mod.rs:903`), `query_http_miners_per_miner` (`rust/crates/vantage-services/src/validator/client.rs:94`), `canary_beacon_token` (`mod.rs:102`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py:215` `test_answer_from_other_miner_nonce_rejected` (verbatim forward, re-stamped answer, pasted `evidence_html`/`dom_hash`/`beacon_token`, pasted `evidence_hash` all rejected); Rust `stage_b_hardening_tests.rs:185` `test_answer_from_other_miner_nonce_rejected`; baseline `tests/unit/security/test_adversarial_matrix.py:163`, `tests/unit/security/test_p1_consensus_integrity.py:185`. |
| **3** | **Datacenter / VPS Spoofing as Residential** | `classify_miner_asn_tier` (`subnet/asn_verifier.py:358-406`) overrides 26 cloud/VPS ASNs (`DATACENTER_ASNS`), `DATACENTER_CIDRS`, bundled `datacenter_asns.json`, and `VANTAGE_ASN_DB_PATH` to `datacenter` (`0.25x`), capping unverified claims at `0.50x` (`subnet/reward.py:30-35`). PBQC relativistic RTT (`evaluate_relativistic_rtt`, `subnet/validator.py:159-247`) rejects superluminal and cross-continent relay spoofing. | `[VERIFIED]` | `tests/e2e/test_wave7_protocol_and_yuma.py:67` `test_asn_verifier_normalize_and_datacenter_asn_overrides`; `:95` `test_asn_verifier_public_datacenter_cidr_overrides`; `:144` `test_validator_default_scorer_and_evaluate_step_enforce_asn_tier`; `:1429` `test_wave4_python_validator_pbqc_rtt_parity`. |
| **4** | **Single-Prefix `/24` (IPv4) & `/48` (IPv6) Sybil Cloning** | `compute_sybil_factors` (`subnet/reward.py:121-137`) decays all UIDs sharing an `ip_prefix_hash` (or missing prefix under `"__unverified_prefix__"`) by `1/k` regardless of `dom_hash`. `normalize_weights(..., sharpen_power=WEIGHTS_POWER)` with `WEIGHTS_POWER = 2.0` (`subnet/reward.py:26,277-298`; Rust `rust/crates/vantage-core/src/reward.rs:371`) makes `N` Sybil splits earn `N^(1-2) = 1/N` of one honest miner. Parity vectors re-pinned at `2.0` (`tests/unit/core/test_rust_parity.py`, `12/12` passing). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py:373` `test_power_sharpens_against_sybils` (`N = 2, 3, 5, 8`); Rust `stage_b_hardening_tests.rs:383` `test_power_sharpens_against_sybils`; `tests/unit/core/test_incentive.py:27` `test_cross_slash24_consensus_beats_same_slash24_sybil_and_vps`; `tests/unit/core/test_reward_audit.py:267` `test_sybil_factors_exact_decay_and_prefix_dom_exemptions`; `:624`; `:824`. |
| **5** | **Same-Prefix Equivocation & Consensus Poisoning (1-vs-N Whistleblower)** | `_collect_regional_consensus` + `compute_consensus_scores` (`subnet/reward.py:152-231`) zero conflicted `(region, prefix)` pairs. `evaluate_asymmetric_consensus` (`subnet/asymmetric_consensus.py:76-165`) is wired into `BaseValidator.evaluate_step` (`subnet/validator.py:2887-2899` witness detection, `:2983-3032` per-target conviction, `:3034-3051` EMA override): a `cloaked_malicious` report with a verified TLSNotary witness (`tlsn_witness_verified`, `subnet/validator.py:2144-2161`) AND a passing signed RTT verdict convicts its region, earns full credit, and slashes contradicting same-region clean reports to `0.0`; other regions are untouched and the Hard Gate still applies. Rust parity in `ValidatorService` `evaluate_step` (`rust/crates/vantage-services/src/validator/mod.rs:1824` onward) via `vantage_core::asymmetric_consensus`. | **`[VERIFIED]`** | `tests/unit/core/test_asymmetric_consensus_integration.py:107` `test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers`; `:157` `test_unverified_tlsn_witness_cannot_trigger_slashing`; Rust `stage_b_hardening_tests.rs:552` `test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers`; `tests/unit/core/test_reward_audit.py:694`; `tests/unit/security/test_p1_consensus_integrity.py:808`. |
| **6** | **Fabricated Drainer Labels / Forged `rpc_calls` / Fake WAF** | `default_scorer` (`subnet/validator.py:2168-2473`) independently re-parses `evidence_html` with `drainer_parser`, checks SHA-256 `dom_hash`, ignores unattested `rpc_calls` unless `verify_runtime_witness` passes (`subnet/validator.py:2329-2349`), and requires HTTP `403`/`429`/`503` + clean `dom_hash` for `waf_blocked` (`0.30x`, `subnet/validator.py:2275-2307`). | `[VERIFIED]` | `tests/unit/security/test_adversarial_matrix.py:373` `test_fabricated_drainer_signals_on_benign_html_fails_closed`; `:398` `test_waf_spoofing_and_oversized_or_deeply_nested_payloads_fail_closed`; `tests/e2e/test_wave7_protocol_and_yuma.py:635` `test_validator_scores_attested_rpc_and_rejects_tampered_runtime_witness`. |
| **7** | **Canary Evasion & Cheater-Miner Honesty Drift** | Failing any canary fails the Hard Gate and resets `EMA_i(t) = 0.0` (`subnet/reward.py:317-319`). A signed canary answer that claims a 2xx fetch without the miner's own beacon latches its `(uid, hotkey)` at the canary reset for `50` epochs (`record_canary_failure`, `subnet/validator.py:1529-1576`; `fabrication_penalized_uids`, `:1522-1527`; Rust `mod.rs:969`). `--cheat-fraction <0.0..1.0>` / `VANTAGE_CHEAT_FRACTION` / `CHEAT_FRACTION` (default `0.0`) on the Python miner (`subnet/cli.py:107`, `resolve_cheat_fraction` + deterministic `cheat_schedule_hit` at `subnet/miner.py:122-159`) and Rust miner (`rust/crates/vantage-cli/src/main.rs`, `cheat_schedule_hit` at `rust/crates/vantage-services/src/miner.rs:121`). | **`[VERIFIED]`** | `tests/e2e/test_cheater_miner_e2e.py:78` `test_cheater_miner_fraction_05_gets_zero_and_decays` (real uvicorn canary + organic origin + 2 signed miners, honest weight `> 0.9`, cheater `0.000`, EMA non-increasing to `0.0`; run by `make e2e`); Rust `stage_b_hardening_tests.rs:451` `test_cheater_miner_fraction_05_gets_zero_with_headerless_canary`; `tests/unit/security/test_adversarial_matrix.py:458` `test_canary_failure_revokes_verified_region_and_resets_ema_to_zero`; `tests/unit/core/test_reward_audit.py:86`. |
| **8** | **Post-Slash UID Rotation / Hotkey Recycling** | `uid_hotkeys` (persisted in `validator_state.json`) is synced from the metagraph every step (`subnet/validator.py:3747`) and from evaluation bindings (`:2795`); `observe_uid_hotkey` (`subnet/validator.py:1489-1510`) resets `ema_scores`, `weights`, `_verified_regions`, `region_claim_status`, `_observed_prefixes`, `_axon_observed_ips`, `_network_witnesses`, telemetry and penalties (`_reset_uid_state`, `:1477-1487`) the moment a new hotkey takes the UID. Rust parity: `observe_uid_hotkey` (`rust/crates/vantage-services/src/validator/mod.rs:934`), `uid_hotkeys` persisted in `state.rs`. | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py:281` `test_new_hotkey_on_uid_resets_score` (EMA AND verified region reset, persisted across restart); Rust `stage_b_hardening_tests.rs:276` `test_new_hotkey_on_uid_resets_score`; `tests/unit/security/test_adversarial_matrix.py:313`; `tests/unit/core/test_reward_audit.py:513`. |
| **9** | **Fake Low Latency Self-Reporting** | `LATENCY_FLOOR_MS = 800.0` (`subnet/reward.py:15,99-118`) caps speed bonuses, and `default_scorer` uses only validator-measured `observed_latency_ms`; when it is missing the latency is pinned to the challenge deadline (zero speed credit), never the miner's `resp.latency_ms`, on every path including `expected_bindings is None` (`subnet/validator.py:2193-2197`; Rust `mod.rs:1398`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py:341` `test_fake_latency_ignored` (miner claims `1.0 ms`, validator observes `4500.0 ms`; `None` fails closed); Rust `stage_b_hardening_tests.rs:344` `test_fake_latency_ignored`; `tests/unit/core/test_incentive.py:101`. |
| **10** | **Validator Weight Copying & Minority Collusion** | Bittensor **Commit-Reveal v3 (`CRv3` / `bittensor-drand`)** + **Yuma3** on NetUID 682, modeled in `simulator/yuma_sim.py` (`kappa = 0.50` stake-weighted median clipping `W_bar_ij = min(W_ij, W_c_j)`). Weights go out as `client.execute(bt.SetWeights(..., version_key=SPEC_VERSION), wallet)` / `bt.CommitWeights` (`subnet/validator.py:456-517`, `SPEC_VERSION = 2010` at `subnet/protocol.py:43`); no private SDK client, no top-level helper, no `version_key=0`. | `[VERIFIED]` | `tests/e2e/test_wave7_protocol_and_yuma.py:688`; `:724`; `tests/unit/core/test_detector_and_chain.py` `test_bittensor_v11_validator_step_weights_and_serve_axon` (real `bt.SetWeights` intent, `version_key == SPEC_VERSION`) and `test_validator_plain_and_crv3_timelocked_weights_commit`. |
| **11** | **NaN / Inf / Negative / Bool Numeric Poisoning** | `_finite01` and `_is_finite_number` (`subnet/reward.py:61-77`) reject `NaN`, `+Inf`, `-Inf`, negative latencies, and Python `bool` subclasses in `passes_hard_gate`, `compute_speed_score`, `score_response`, `normalize_weights`, and `_normalise_weight_vector`. | `[VERIFIED]` | `tests/unit/core/test_reward_audit.py:33` `test_nan_and_inf_fail_closed_no_nan_to_one_trap`; `:468` `test_nan_inf_scoring_fields_and_tier_bounds`; `:57` `test_unknown_asn_tier_fails_closed_to_zero`. |
| **12** | **Validator Memory / CPU DoS via Oversized or Nested Payloads** | `_result_payload_within_bounds` (`subnet/validator.py:645-674`), streaming `MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_RESULT_DEPTH = 8`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`, `MAX_ISSUED_CHALLENGES = 512`, `MAX_SEEN_NONCES = 8192`, LRU `MAX_LAST_PROBED = 10_000` (`subnet/validator.py:81,1951-1953`). | `[VERIFIED]` | `tests/unit/security/test_adversarial_matrix.py:398`; `:559` `test_query_http_miners_streaming_body_cap_and_none_uid_binding_alignment`; `tests/unit/security/test_stage_b_protocol_hardening.py:395` `test_last_probed_is_lru_bounded`; Rust `stage_b_hardening_tests.rs:429` `test_last_probed_is_lru_bounded_and_cheat_schedule`. |
| **13** | **Organic-vs-Canary Traffic Fingerprinting** | Canary `task_type` is masked as `"live_probe"` (`subnet/validator.py:1977-1978`) and canary and organic probes use the same `VantageProbeSynapse` format and tier (`tier2_browser`: Rust `CLUSTER_PROBE_TIER`, `rust/crates/vantage-services/src/cluster.rs:30`, matching gateway `/v1/scan`). Miners no longer match hosts against `VANTAGE_CANARY_HOSTS` or add `X-Vantage-Region` / `X-Vantage-Nonce`: that legacy hook only runs under the explicit local-test flag `VANTAGE_CANARY_TEST_HOOK=1` / `MinerConfig.canary_test_hook` (`subnet/miner.py:112-119,165-184`; `rust/crates/vantage-services/src/miner.rs:147`). Each miner gets its own canary URL with an opaque slug whose hotkey-bound beacon the validator registers on its canary origin (`CanaryBeaconRegistry`, `subnet/canary.py:64-118`; Rust `CanaryRegistry` + `canary_router_with_registry`, `rust/crates/vantage-services/src/canary.rs:40,503`). | **`[VERIFIED]`** | `tests/unit/security/test_p1_consensus_integrity.py:562` `test_python_caller_guard_ed25519_parity_and_probe_header_hygiene` (canary request headers identical to organic by default); `tests/unit/core/test_hydrogen_audit_fixes.py` `test_run_validator_step_external_egress_witness_url_and_embedded_attestation` (header-less registry canary, no `x-vantage-*` headers sent); `tests/e2e/test_cheater_miner_e2e.py:78`; Rust `stage_b_hardening_tests.rs:451`; `tests/e2e/test_wave7_protocol_and_yuma.py:1096`. |

---

## 5. `18% / 41% / 41%` Emission Split Rationale & Yuma Consensus Collusion Proof

Under Bittensor Dynamic TAO (dTAO), subnet emissions split **`18%` Subnet Owner / `41%` Validators / `41%` Miners**. This split matches Vantage's operational cost structure and adversarial security requirements:

1. **Miners (`41%`):** Compensates globally distributed residential and mobile home-lab operators (`$5 - $15/mo` incremental power/bandwidth, zero GPU required) across APAC, LATAM, and EU. Because `VANTAGE_TIER_MULTIPLIERS` pays `1.0x` for verified residential/mobile ASNs vs `0.25x` for datacenter VPS farms (`subnet/reward.py:9-13`) and `/24` (`IPv4`) + `/48` (`IPv6`) Sybil clones decay by `1/k` prior to `^2` sharpening (`WEIGHTS_POWER = 2.0`), honest single-prefix residential miners capture dominant miner-pool share at positive ROI even under conservative Alpha pricing (see sensitivity table in [`docs/economics.md`](economics.md)).
2. **Validators (`41%`):** Funds validator infrastructure (`$80 - $180/mo` baseline US-DC probe host + regional egress witness endpoints + `vantage-tlsn` notary service + Rust/Python consensus gateway) and creates strong economic incentive to run independent, honest scoring rather than weight-copying.
3. **Subnet Owner (`18%`):** Sustains core protocol engineering, continuous drainer-signature updates (EVM `Permit2` / `Seaport` / `EIP-7702` + Solana SPL), canary corpus rotation, independent smart-contract audits, and public `Open Feed` gateway uptime before commercial B2B API MRR exceeds `$15,000 - $25,000/mo`.

### Yuma Consensus Collusion Proof (`kappa = 0.50` Clipping + CRv3)

In Bittensor Yuma Consensus (`simulator/yuma_sim.py`), let `S_i` be validator `i`'s normalized stake and `W_ij` be validator `i`'s weight on miner `j`. For consensus threshold `kappa = 0.50`:
- The consensus weight `W_c_j` for miner `j` is the stake-weighted `kappa`-quantile (median) weight across validators.
- Every validator's effective weight is clipped from above at `W_bar_ij = min(W_ij, W_c_j)`.
- Therefore, if a colluding minority validator coalition controls total stake `S_collude < kappa` (e.g., `20%` stake in `test_yuma_consensus_clips_colluding_minority_validator`) and assigns `1.0` weight to a sybil/adversary miner while honest validators (`S_honest >= 0.50`) assign `0.0`:
  - `W_c_adversary = 0.0`
  - `W_bar_collude,adversary = min(1.0, 0.0) = 0.0`
  - The adversary miner receives **`0.0`** emission, and the colluding validator's bond/dividend efficiency is slashed because its weights diverge from consensus.
- **Weight-Copying Defense (CRv3):** Because **Commit-Reveal v3 (`commit_reveal_weights_enabled: true`, `bittensor-drand` timelock encryption)** is enabled on NetUID 682 (`artifacts/phase3/testnet_proof.json:122-125`), validators cannot inspect peer weights before committing their own epoch matrix. Verified in:
  - `tests/e2e/test_wave7_protocol_and_yuma.py:724` (`test_yuma_consensus_clips_colluding_minority_validator`)
  - `tests/e2e/test_wave7_protocol_and_yuma.py:688` (`test_yuma_consensus_simulation_and_crv3_penalizes_weight_copier`)

---

## 6. Honest Limitations & Threat Model

Vantage explicitly documents residual risks and implementation boundaries rather than claiming solved problems:

1. **Commercial Residential Proxy Pools (Residual Threat):** A well-funded adversary purchasing access to commercial residential proxy networks routing through real consumer ISPs can bypass static ASN/CIDR datacenter lists (`DATACENTER_ASNS` / `DATACENTER_CIDRS`). Vantage compresses proxy-farm ROI via `/24` IPv4 + `/48` IPv6 `1/k` decay, `^2` sharpening, `800 ms` latency floor, PBQC relativistic RTT bounds (`200 km/ms` fiber speed + `1.35` meander), cold-start EMA ramp-up (`prior = 0.0` on epoch 2+), and canary resets, but physical hardware residency proofs remain a Phase 4 research problem.
2. **MPC-TLS Provenance vs. Zero-Knowledge IP Hiding:** `vantage-tlsn` (`rust/tlsn-witness`, `tlsn v0.1.0-beta.1`) proves **cryptographic HTTP response provenance and integrity** (the target TLS 1.2 server actually returned the exact bytes bound to `X-Vantage-Nonce` and attested by the validator's notary key, with selective redaction of sensitive headers like `User-Agent` and `Set-Cookie`). It is **not** a zero-knowledge proof of physical IP geolocation, and it currently supports TLS 1.2 servers (requiring `--max-recv` sized to response length, ~`1.3 s` at 16 KiB / ~`18.8 s` at 160 KiB).
3. **Rust vs. Python TLSN Prover Scope:** Rust miners (`vantage-services`) produce `vantage-tlsn` witnesses on `https://` targets when `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` are configured, and **both Rust and Python validators** verify and score them identically against the 20-vector test fixture (`tests/fixtures/tlsn_witness_vectors.json`). The Python miner (`subnet/miner.py`) does not yet produce TLSNotary witnesses directly (planned for Phase 4; missing witnesses score `Q_evid = 0.5` when notary keys are configured).
4. **Canary Origin Rotation Requirement:** Miners no longer see any canary marker (no host list, no canary-only headers, same tier, per-miner opaque URLs). A miner can still learn a canary origin's hostname over time, so production validators must keep rotating validator-controlled canary origins across neutral public hosts; this is an operational requirement, not something code alone can guarantee.
5. **External Testnet & Egress Operational Gates:** On NetUID 682, live dual-validator CRv3 commits, Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`), and all Track 1 on-chain hyperparameters (`commit_reveal_weights_enabled=True`, `commit_reveal_period=1`, `yuma3_enabled=True`, `liquid_alpha_enabled=True`, `weights_version=2010`, `immunity_period=5000`) are **LIVE** (`scripts/ops/testnet_ops.py configure-crv3`). Remaining operational items before final judging: re-registering UID 2/3 onto independent coldkeys, keeping `bt.ServeAxon` miners live on a routable public IP, and provisioning Gate 3 multi-region egress hosts.
