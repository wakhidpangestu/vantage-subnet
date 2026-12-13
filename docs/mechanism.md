# Vantage Mechanism Specification (Track 1 Incentive & Security Proof)

This document is the formal mechanism specification for **Vantage** (Bittensor Track 1, Finney Testnet **NetUID 682**). Every symbol, constant, file path, line range, and test function cited below is verified directly against the current repository state. Items explicitly scheduled for the next protocol-hardening pass are marked **`[Stage B Target - Pending Code Patch]`** alongside the active baseline defense.

Cross-references: [README](../README.md) | [Incentive Design](incentive-design.md) | [Architecture](architecture.md) | [Operations Runbook](operations.md) | [Economics](economics.md)

---

## 1. Overview & Core Loop Diagram

Vantage decouples **asynchronous multi-region geo-cloaking discovery** (5 to 12 seconds across residential and mobile ISPs) from **sub-millisecond pre-click wallet firewalling** (`GET /v1/check`, `POST /v1/rpc` `-32000` blocks). Validators challenge geographically distributed miners with authenticated, nonced `VantageProbeSynapse` envelopes (masking canary `task_type` as `"live_probe"` on the wire at `subnet/validator.py:1811-1812`), independently re-verify returned DOM/script/TLS/RTT evidence, score responses through a fail-closed Hard Gate and 5-factor formula, and commit quantized `u16` weights (`u16_sum == 65535`) to Bittensor Subtensor under **Yuma3 + Commit-Reveal v3 (CRv3)**.

```mermaid
flowchart TD
    V["Validator Loop<br/>(subnet/validator.py + vantage-services)<br/>Profile A US-DC Baseline + Nonced Challenge"]
    V -->|"Signed VantageProbeSynapse<br/>(direct HTTPS or CGNAT Pull Relay)"| M["Residential Edge Miner / CGNAT Relay<br/>(8 Canonical Regions: APAC / EU / US / LATAM)"]

    subgraph MinerStack["3-Tier Miner & Pre-Click Analysis Stack"]
        T0["Tier-0 Execution & Prefilter<br/>revm 43 (vantage-sim) + LiteSVM 0.18 (vantage-svm)<br/>+ tier0_sim.rs calldata/SPL prefilter"]
        T1["Tier-1 Script & Origin Sandbox<br/>QuickJS 2 MiB honey wallet (vantage-jsbox)<br/>+ tract-onnx domain scorer (vantage-ml)"]
        T2["Tier-2 Hardened Browser & Witness<br/>Playwright UID 10001 iptables/ip6tables sandbox<br/>+ vantage-tlsn MPC-TLS witness + PBQC RTT"]
        M --> T0
        M --> T1
        M --> T2
    end

    T2 -->|"Signed evidence_hash + evidence_html +<br/>dom_hash + network/tlsn/runtime witness"| VER["Validator Independent Verification<br/>(drainer_parser re-parse, ASN/CIDR override,<br/>vantage-tlsn verify, PBQC RTT bounds)"]
    VER --> HG["Hard Gate + 5-Factor Scoring +<br/>/24 & /48 Sybil 1/k + EMA (alpha=0.20) + ^1.5"]
    HG --> YUMA["Bittensor NetUID 682<br/>Yuma3 + Commit-Reveal v3 (bittensor-drand)<br/>u16_sum == 65535"]
    HG -->|"Verified non-simulated scans"| MERKLE["Subtensor EVM Chain 945<br/>VantageThreatRegistry v3 (OZ StandardMerkleTree)<br/>0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F"]
    HG -->|"SQLite WAL BEGIN IMMEDIATE"| GUARD["Pre-Click Firewall & Chrome MV3 Guard<br/>GET /v1/check & POST /v1/rpc (-32000)"]
```

---

## 2. Verifier-vs-Solver Asymmetric Cost Proof

A Bittensor incentive mechanism is secure against validator resource exhaustion only when **solver work >> verifier work** and every untrusted miner payload is bounded before parsing.

### Quantified Asymmetric Cost Ratio

| Stage | Miner (Solver) Work | Validator (Verifier) Work | Cost Ratio (Solver / Verifier) | Source / Measurement |
| :--- | :--- | :--- | :--- | :--- |
| **Payload & Signature Envelope** | Generate/serialize DOM + witness + sign Ed25519/sr25519 | Parse JSON (`1.80 us`) + SHA-256 `evidence_hash` + Ed25519 verify | `> 10x` | `vantage bench` (`README.md:43`) |
| **Static DOM & Drainer Re-Parse** | Full network round-trip + HTML/JS fetch (`240 ms - 2,610 ms` p50/p95 across 110 scripts) | Re-parse capped `evidence_html` (`37.97 us` Rust release, `<= 65,536` chars) | `~6,300x - 68,700x` | `vantage bench` (`README.md:52`) + `wild_corpus_benchmark.json` |
| **Tier-1 Script Sandbox** | Execute untrusted page scripts in QuickJS 2 MiB (`1.7 ms - 19 ms` p50) | Static pre-filter (`4.54 us`) + bounded signal check (`MAX_DRAINER_SIGNALS = 32`) | `~375x - 4,185x` | `tier1_quickjs_benchmark.json` (`README.md:49,51`) |
| **Tier-2 Browser + MPC-TLS Witness** | Playwright Chromium UID 10001 probe (`361 ms` pooled p50 to `5-12 s` full dApp) + `vantage-tlsn` MPC-TLS notarization (`1.3 s` at 16 KiB to `18.8 s` at 160 KiB) | `vantage-tlsn verify` (`2 ms` median) + `zktls.rs` PBQC RTT check (`235.79 us`) | `~650x - 9,400x` | `tier2_tlsnotary_witness.json` + `browser_pool_benchmark.json` (`README.md:54,55`) |
| **Epoch Consensus & Weight Commit** | Maintain residential ISP vantage + respond across full epoch | 4-epoch Yuma + CRv3 scoring (`110.28 us`) + Keccak report ID (`2.30 us`) | `> 10,000x` | `vantage bench` (`README.md:44,53`) |

### Bounded DoS Immunity on the Validator Path

Before executing HTML parsing, regex extraction, or scoring, `subnet/validator.py:62-76` and `_result_payload_within_bounds` (`subnet/validator.py:616-645`) enforce strict O(1) structural caps that fail closed (`evidence_valid = False`, score `0.0`):

- `MAX_MINER_HTTP_BODY_BYTES = 512 * 1024` (512 KiB streaming body cap in `query_http_miners`)
- `MAX_EVIDENCE_HTML_CHARS = 65536` (64 KiB HTML cap)
- `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS = 32768` / `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`
- `MAX_EXTERNAL_SCRIPT_URLS = 32`, `MAX_RPC_CALLS = 64`, `MAX_DRAINER_SIGNALS = 32`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`
- Bounded replay/state tables: `MAX_ISSUED_CHALLENGES = 512`, `MAX_UNVERIFIED_RPC_CLAIMS = 512`, `RttReplayCache(max_entries=4096)` (`subnet/validator.py:291`), and `CallerGuard` `MAX_CALLER_BUCKETS = 2048` / `MAX_SEEN_NONCES = 8192` (`subnet/auth.py:35-36`, fail-closed when full so attackers cannot flush the replay cache).

Because every miner response is bounded to `<= 512 KiB` and depth `<= 8`, validator CPU per response is strictly bounded to `< 5 ms` even with Tier-2 TLSNotary verification enabled (`2 ms`), preventing asymmetric memory or CPU exhaustion.

---

## 3. Hard Gate & Scoring Math

All scoring primitives are implemented identically in Python (`subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`) and Rust (`rust/crates/vantage-core/src/{reward.rs,asn_verifier.rs,asymmetric_consensus.rs}`), pinned by cross-language parity tests (`tests/unit/core/test_rust_parity.py`).

### 3.1 Non-Finite & Type Fail-Closed Guards (`subnet/reward.py:56-72`)

Python's `min(1.0, float("nan"))` evaluates to `1.0`. To eliminate the NaN-to-1 trap, every numeric input passes through `_finite01` / `_is_finite_number`:
- Booleans (`isinstance(v, bool)`), non-numeric types, `NaN`, `+Inf`, and `-Inf` fail closed to `0.0` (or `False` in `passes_hard_gate`).

### 3.2 Mandatory Hard Gate (`passes_hard_gate`, `subnet/reward.py:75-91`)

A `MinerObservation` immediately scores **`0.0`** unless ALL conditions hold:
1. `obs.evidence_valid is True` (cryptographic hotkey signature, immutable challenge binding, bounded payload, re-parsed `dom_hash` integrity, valid TLSN witness if provided).
2. `obs.canary_passed is True` (passing a failed canary also resets `EMA_i(t) = 0.0` in `compute_epoch_ema`, `subnet/reward.py:312-314`).
3. `obs.status_class in ("ok", "waf_blocked")` (any `"error"` or unknown class fails closed).
4. `obs.geo_score >= GEO_GATE_THRESHOLD` (`0.70`, finite).
5. `0.0 <= obs.latency_ms <= obs.max_latency_ms` (`DEFAULT_MAX_LATENCY_MS = 12000.0`, finite, `max_latency_ms > 0.0`).

### 3.3 5-Factor Weighted Score (`score_response`, `subnet/reward.py:229-259`)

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

For verified `status_class == "waf_blocked"` (HTTP `403`/`429`/`503` + matching non-malicious `dom_hash`, `subnet/validator.py:2065-2097`):

```text
S_i = clamp01(0.30 * M_tier * F_sybil)   # WAF_PARTIAL_SCORE = 0.30
```

Each sub-term is defined as:

1. **Bounded Speed Score (`compute_speed_score`, `subnet/reward.py:94-113`):**
   - `LATENCY_FLOOR_MS = 800.0 ms` neutralizes datacenter ping advantage over home residential lines.
   - If `latency_ms <= 800.0`, `L_speed = 1.0`.
   - Otherwise `L_speed = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`.
2. **ASN / CIDR Tier Multiplier (`effective_tier_multiplier` at `subnet/reward.py:25-30` & `classify_miner_asn_tier` at `subnet/asn_verifier.py:358-406`):**
   - `residential` / `mobile` (verified via ASN DB / egress witness): **`M_tier = 1.0`**
   - `miner_claimed_unverified` (local/private/unmapped IP): capped at **`UNVERIFIED_CLAIM_MULTIPLIER = 0.50`**
   - `datacenter` (matched against 26 cloud/VPS ASNs in `DATACENTER_ASNS`, `DATACENTER_CIDRS`, bundled `subnet/data/datacenter_asns.json`, or `VANTAGE_ASN_DB_PATH`): overridden to **`M_tier = 0.25`** regardless of miner self-claim
   - Unknown or non-string tier: **`M_tier = 0.0` (fail closed)**
3. **Prefix-Level `/24` (IPv4) & `/48` (IPv6) Sybil Decay (`compute_sybil_factors`, `subnet/reward.py:116-132`):**
   - Every submission sharing the same `ip_prefix_hash` decays by **`F_sybil = 1 / k`** where `k` is the submission count from that prefix in the round, **regardless of `dom_hash`**.
   - Submissions omitting `ip_prefix_hash` share the `"__unverified_prefix__"` bucket and decay by `1 / k`.
   - Distinct prefixes agreeing on the same verdict incur zero Sybil penalty (`F_sybil = 1.0`).
4. **Cross-Prefix Structural DOM Consensus & Equivocation Rejection (`compute_consensus_scores`, `subnet/reward.py:191-226`):**
   - Uses `structural_dom_hash` (stripping volatile CSP nonces, Cloudflare Ray-IDs, CSRF tokens, and query timestamps) when present, falling back to `dom_hash`.
   - Same `(region, prefix)` submitting conflicting DOM hashes in one challenge is marked conflicted and receives **`S_consensus = 0.0`**.
   - Lone non-conflicted prefix in a region receives `UNCORROBORATED_MINORITY_CONSENSUS = 0.50`.
   - Regions with `>= 2` distinct non-conflicted prefixes score `agreed_prefixes / total_prefixes` (up to `1.0`).
5. **TLSNotary Evidence Quality (`tlsn_evidence_quality`, `subnet/validator.py:1942-1963`):**
   - When `VANTAGE_TLSN_NOTARY_KEYS` is configured and `target_url` is `https://`:
     - Valid `vantage-tlsn verify` presentation matching trusted notary key, host, path, challenge `nonce` (`X-Vantage-Nonce`), and `<= 600 s` (`TLSN_MAX_AGE_S`) age: **`Q_evid = 1.0`**.
     - Missing witness: **`Q_evid = 0.5`** (`TLSN_MISSING_EVIDENCE_QUALITY`).
     - Forged, corrupted, untrusted-notary, expired, or nonce/host-mismatched witness: returns `None` -> Hard Gate failure (`evidence_valid = False`, score **`0.0`**).
6. **Epoch EMA, Cold-Start Ramp-Up, Power Sharpening & Quantization (`subnet/reward.py:272-336`, `subnet/validator.py:360-393`):**
   - `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`.
   - On ongoing epochs (`previous_ema` non-empty), newly registered/rotated UIDs start from `prior = 0.0` (`EMA = 0.20 * S_i`), preventing post-slash UID churn.
   - `normalize_weights(ema_scores, sharpen_power=1.5)` applies `EMA_i ** 1.5` and distributes exact integer `WEIGHT_UNITS = 1_000_000` (all `0.0` if total `<= 0.0`).
   - `_normalise_weight_vector(..., scale=65535)` quantizes to exact `u16_sum == 65535` without promoting near-zero weights to `1`.

---

## 4. Complete 13-Row Attack -> Defense -> Test Evidence Matrix

Covers all 10 Track 1 red-team attack classes plus NaN/Inf bounds, validator Memory/CPU DoS, and organic-vs-canary indistinguishability.

| # | Attack Class | Current Defense (Code & File:Line) | Status | Verified Passing Tests (Current `main`) & Stage B Target Tests |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Unauthenticated `/probe` & Cross-Receiver Replay** | `CallerGuard.authenticate` (`subnet/auth.py:189-260`) enforces sr25519/Ed25519 signatures over `canonical_request_payload` (`payload_digest`, `nonce`, `60s` clock skew), consumed-nonce replay cache (`MAX_SEEN_NONCES = 8192`), and per-caller budgets (`429`). Receiver-hotkey binding (`btauth/1`) is scheduled in Stage B. | Baseline `[Verified]`; Receiver binding `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/security/test_p1_consensus_integrity.py:562` `test_python_caller_guard_ed25519_parity_and_probe_header_hygiene`; `tests/unit/security/test_adversarial_matrix.py:191` `test_shared_hmac_rejected_when_allow_hmac_false`. **Stage B Target:** `test_wrong_receiver_rejected`. |
| **2** | **Cross-Miner Answer Copying / Nonce Theft** | `BaseValidator._challenge_constraints_match` and `verify_response` bind `task_id`, `nonce`, `expected_uid`, and `expected_hotkey` (`subnet/validator.py:2006-2021`). Per-miner distinct `(task_id, nonce)` fan-out inside parallel `query_http_miners` is scheduled in Stage B. | Baseline `[Verified]`; Per-miner nonce fan-out `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/security/test_adversarial_matrix.py:162` `test_miner_mutated_challenge_constraints_rejected`; `tests/unit/security/test_p1_consensus_integrity.py:185` `test_p1b_unbound_uid_spoofed_hotkey_and_hmac_impersonation_rejected`. **Stage B Target:** `test_answer_from_other_miner_nonce_rejected`. |
| **3** | **Datacenter / VPS Spoofing as Residential** | `classify_miner_asn_tier` (`subnet/asn_verifier.py:358-406`) overrides 26 cloud/VPS ASNs (`DATACENTER_ASNS`), `DATACENTER_CIDRS`, bundled `datacenter_asns.json`, and `VANTAGE_ASN_DB_PATH` to `datacenter` (`0.25x`), capping unverified claims at `0.50x` (`subnet/reward.py:25-30`). PBQC relativistic RTT (`evaluate_relativistic_rtt`, `subnet/validator.py:148-236`) rejects superluminal and cross-continent relay spoofing. | `[Verified]` | `tests/e2e/test_wave7_protocol_and_yuma.py:67` `test_asn_verifier_normalize_and_datacenter_asn_overrides`; `:95` `test_asn_verifier_public_datacenter_cidr_overrides`; `:144` `test_validator_default_scorer_and_evaluate_step_enforce_asn_tier`; `:1391` `test_wave4_python_validator_pbqc_rtt_parity`. |
| **4** | **Single-Prefix `/24` (IPv4) & `/48` (IPv6) Sybil Cloning** | `compute_sybil_factors` (`subnet/reward.py:116-132`) decays all UIDs sharing an `ip_prefix_hash` (or missing prefix under `"__unverified_prefix__"`) by `1/k` regardless of `dom_hash`. `normalize_weights(..., sharpen_power=1.5)` (`subnet/reward.py:272-293`) sharpens honest single-prefix advantage over Sybil splits. | `[Verified]` (additional explicit sharpening regression test `[Stage B Target - Pending Code Patch]`) | **Verified:** `tests/unit/core/test_incentive.py:27` `test_cross_slash24_consensus_beats_same_slash24_sybil_and_vps`; `tests/unit/core/test_reward_audit.py:267` `test_sybil_factors_exact_decay_and_prefix_dom_exemptions`; `:624` `test_anti_sybil_prefix_collision_ignores_distinct_miner_labels`; `:824` `test_anti_gaming_unverified_asn_missing_prefix_and_cold_start_ema`. **Stage B Target:** `test_power_sharpens_against_sybils`. |
| **5** | **Same-Prefix Equivocation & Consensus Poisoning** | `_collect_regional_consensus` + `compute_consensus_scores` (`subnet/reward.py:147-226`) assign `0.0` consensus score to any `(region, prefix)` submitting conflicting DOM hashes, while `asymmetric_consensus.py:75-164` (`evaluate_asymmetric_consensus`) implements 1-vs-7 redacted-TLS+PBQC witness conviction + same-region liar slashing (`0.0`). Wiring `evaluate_asymmetric_consensus` directly into `BaseValidator.evaluate_step` is scheduled in Stage B. | Core consensus `[Verified]`; `evaluate_step` asymmetric wiring `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/core/test_reward_audit.py:694` `test_same_prefix_conflicting_doms_equivocation_rejected`; `tests/unit/security/test_p1_consensus_integrity.py:791` `test_wave3a_anti_poisoning_tie_breaker_and_outlier_defense`; `tests/unit/core/test_frontier_systems.py` (asymmetric consensus unit suite). **Stage B Target:** `evaluate_asymmetric_consensus` wired inside `BaseValidator.evaluate_step`. |
| **6** | **Fabricated Drainer Labels / Forged `rpc_calls` / Fake WAF** | `default_scorer` (`subnet/validator.py:2065-2246`) independently re-parses `evidence_html` with `drainer_parser`, checks SHA-256 `dom_hash`, ignores unattested `rpc_calls` unless `verify_runtime_witness` passes (`subnet/validator.py:2119-2139`), and requires HTTP `403`/`429`/`503` + clean `dom_hash` for `waf_blocked` (`0.30x`). | `[Verified]` | `tests/unit/security/test_adversarial_matrix.py:368` `test_fabricated_drainer_signals_on_benign_html_fails_closed`; `:393` `test_waf_spoofing_and_oversized_or_deeply_nested_payloads_fail_closed`; `tests/e2e/test_wave7_protocol_and_yuma.py:635` `test_validator_scores_attested_rpc_and_rejects_tampered_runtime_witness`. |
| **7** | **Canary Evasion & Cheater-Miner Honesty Drift** | Failing any canary trap fails the Hard Gate (`0.0`) and resets `EMA_i(t) = 0.0` (`subnet/reward.py:312-314`; `subnet/validator.py:2576-2603`). On-wire `task_type` masks `"canary"` as `"live_probe"` (`subnet/validator.py:1811-1812`). Dedicated `--cheat-fraction` CLI flag and automated cheater-fraction E2E harness are scheduled in Stage B. | Hard Gate + EMA reset `[Verified]`; `--cheat-fraction` E2E `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/core/test_incentive.py:10` `test_hard_gate_rejects_invalid_canary_and_low_geo`; `tests/unit/core/test_reward_audit.py:86` `test_ema_multi_epoch_persistence_and_canary_reset`; `tests/unit/security/test_adversarial_matrix.py:453` `test_canary_failure_revokes_verified_region_and_resets_ema_to_zero`. **Stage B Target:** planned `test_cheater_miner_fraction_05_gets_zero_and_decays` E2E suite (not yet created on disk). |
| **8** | **Post-Slash UID Rotation / Hotkey Recycling** | `compute_epoch_ema` (`subnet/reward.py:317-324`) starts newly arrived UIDs at `prior = 0.0` on epoch 2+, and `BaseValidator` prunes departed UIDs (`subnet/validator.py:2796`). Explicitly keying EMA state by `(uid, hotkey)` so a recycled UID with a new hotkey resets its prior EMA to `0.0` is scheduled in Stage B. | Cold-start + prune `[Verified]`; `(uid, hotkey)` EMA reset `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/security/test_adversarial_matrix.py:308` `test_departed_uid_pruned_and_offline_uid_zeroed`; `tests/unit/core/test_reward_audit.py:513` `test_ema_alpha_020_hard_gate_decay_recovery_and_validator_pruning`. **Stage B Target:** `test_new_hotkey_on_uid_resets_score`. |
| **9** | **Fake Low Latency Self-Reporting** | `LATENCY_FLOOR_MS = 800.0` (`subnet/reward.py:15,94-113`) caps speed bonuses below 800 ms, and `default_scorer` prefers validator-measured `observed_latency_ms` when provided (`subnet/validator.py:1987`). Hardening `default_scorer` to fail closed (never falling back to miner-claimed `resp.latency_ms` on production paths) is scheduled in Stage B. | Latency floor + validator RTT `[Verified]`; Fail-closed `observed_latency_ms` `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/unit/core/test_incentive.py:100` `test_waf_blocked_gets_partial_credit_and_latency_floor_holds`. **Stage B Target:** `test_fake_latency_ignored`. |
| **10** | **Validator Weight Copying & Minority Collusion** | Bittensor **Commit-Reveal v3 (`CRv3` / `bittensor-drand`)** + **Yuma3** are active on live NetUID 682 (`artifacts/phase3/testnet_proof.json:122,196-197`) and modeled in `simulator/yuma_sim.py` (`kappa = 0.50` stake-weighted median clipping `W_bar_ij = min(W_ij, W_c_j)`). | `[Verified]` | `tests/e2e/test_wave7_protocol_and_yuma.py:688` `test_yuma_consensus_simulation_and_crv3_penalizes_weight_copier`; `:724` `test_yuma_consensus_clips_colluding_minority_validator`. |
| **11** | **NaN / Inf / Negative / Bool Numeric Poisoning** | `_finite01` and `_is_finite_number` (`subnet/reward.py:56-72`) reject `NaN`, `+Inf`, `-Inf`, negative latencies, and Python `bool` subclasses in `passes_hard_gate`, `compute_speed_score`, `score_response`, `normalize_weights`, and `_normalise_weight_vector`. | `[Verified]` | `tests/unit/core/test_reward_audit.py:33` `test_nan_and_inf_fail_closed_no_nan_to_one_trap`; `:468` `test_nan_inf_scoring_fields_and_tier_bounds`; `:57` `test_unknown_asn_tier_fails_closed_to_zero`. |
| **12** | **Validator Memory / CPU DoS via Oversized or Nested Payloads** | `_result_payload_within_bounds` (`subnet/validator.py:616-645`), streaming `MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_RESULT_DEPTH = 8`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`, `MAX_ISSUED_CHALLENGES = 512`, `MAX_SEEN_NONCES = 8192`. | `[Verified]` | `tests/unit/security/test_adversarial_matrix.py:393` `test_waf_spoofing_and_oversized_or_deeply_nested_payloads_fail_closed`; `:551` `test_query_http_miners_streaming_body_cap_and_none_uid_binding_alignment`. |
| **13** | **Organic-vs-Canary Traffic Fingerprinting** | `subnet/validator.py:1811-1812` masks canary `task_type` as `"live_probe"` on the wire and never transmits the `<meta name="vantage-beacon">` secret in challenges. Ensuring `probe_tier` parity and configurable neutral-origin `VANTAGE_CANARY_HOSTS` production rotation is scheduled in Stage B. | Wire masking `[Verified]`; `probe_tier` / `VANTAGE_CANARY_HOSTS` production parity `[Stage B Target - Pending Code Patch]` | **Verified:** `tests/e2e/test_wave7_protocol_and_yuma.py:1058` `test_stage1_replay_fail_closed_canary_silence_and_permit_default`; `tests/e2e/test_local_canary_e2e.py`. **Stage B Target:** `probe_tier` & `VANTAGE_CANARY_HOSTS` production parity checks. |

---

## 5. `18% / 41% / 41%` Emission Split Rationale & Yuma Consensus Collusion Proof

Under Bittensor Dynamic TAO (dTAO), subnet emissions split **`18%` Subnet Owner / `41%` Validators / `41%` Miners**. This split matches Vantage's operational cost structure and adversarial security requirements:

1. **Miners (`41%`):** Compensates globally distributed residential and mobile home-lab operators (`$5 - $15/mo` incremental power/bandwidth, zero GPU required) across APAC, LATAM, and EU. Because `VANTAGE_TIER_MULTIPLIERS` pays `1.0x` for verified residential/mobile ASNs vs `0.25x` for datacenter VPS farms (`subnet/reward.py:9-13`) and `/24` (`IPv4`) + `/48` (`IPv6`) Sybil clones decay by `1/k` prior to `^1.5` sharpening, honest single-prefix residential miners capture dominant miner-pool share at positive ROI even under conservative Alpha pricing (see sensitivity table in [`docs/economics.md`](economics.md)).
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

1. **Commercial Residential Proxy Pools (Residual Threat):** A well-funded adversary purchasing access to commercial residential proxy networks routing through real consumer ISPs can bypass static ASN/CIDR datacenter lists (`DATACENTER_ASNS` / `DATACENTER_CIDRS`). Vantage compresses proxy-farm ROI via `/24` IPv4 + `/48` IPv6 `1/k` decay, `^1.5` sharpening, `800 ms` latency floor, PBQC relativistic RTT bounds (`200 km/ms` fiber speed + `1.35` meander), cold-start EMA ramp-up (`prior = 0.0` on epoch 2+), and canary resets, but physical hardware residency proofs remain a Phase 4 research problem.
2. **MPC-TLS Provenance vs. Zero-Knowledge IP Hiding:** `vantage-tlsn` (`rust/tlsn-witness`, `tlsn v0.1.0-beta.1`) proves **cryptographic HTTP response provenance and integrity** (the target TLS 1.2 server actually returned the exact bytes bound to `X-Vantage-Nonce` and attested by the validator's notary key, with selective redaction of sensitive headers like `User-Agent` and `Set-Cookie`). It is **not** a zero-knowledge proof of physical IP geolocation, and it currently supports TLS 1.2 servers (requiring `--max-recv` sized to response length, ~`1.3 s` at 16 KiB / ~`18.8 s` at 160 KiB).
3. **Rust vs. Python TLSN Prover Scope:** Rust miners (`vantage-services`) produce `vantage-tlsn` witnesses on `https://` targets when `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` are configured, and **both Rust and Python validators** verify and score them identically against the 20-vector test fixture (`tests/fixtures/tlsn_witness_vectors.json`). The Python miner (`subnet/miner.py`) does not yet produce TLSNotary witnesses directly (planned for Phase 4; missing witnesses score `Q_evid = 0.5` when notary keys are configured).
4. **Unannounced Canary Rotation Requirement:** In production Mainnet operation, validators must continuously rotate canary target URLs across neutral public hosts (`VANTAGE_CANARY_HOSTS`) and keep canary `probe_tier` indistinguishable from organic B2B traffic so miners cannot build a static canary allowlist.
5. **External Testnet & Egress Operational Gates:** On NetUID 682, live dual-validator CRv3 commits and Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`) are verified; enabling `liquid_alpha_enabled=True`, rotating `UID 2`/`UID 3` onto independent coldkeys, running continuous `bt.ServeAxon` + weight-setting liveness through judging, and provisioning Gate 3 physically separate multi-region egress hosts remain explicit operational milestones prior to final judging.
