# Vantage Mechanism Specification (Track 1 Incentive & Security Proof)

This document is the formal mechanism specification for **Vantage** (Bittensor Track 1, Finney Testnet **NetUID 682**). Every symbol, constant, file path and test function cited below exists in the current repository; search by name, because line numbers move. Every Stage B protocol-hardening item is now implemented in both Python and Rust and marked **`[VERIFIED]`** with its file and passing test names; on-chain NetUID 682 items that need the owner coldkey are listed separately as operator actions with their live chain state.

Cross-references: [README](../README.md) | [Incentive Design](incentive-design.md) | [Architecture](architecture.md) | [Operations Runbook](operations.md) | [Economics](economics.md)

---

## 1. Overview & Core Loop Diagram

Vantage decouples **asynchronous multi-region geo-cloaking discovery** (5 to 12 seconds across residential and mobile ISPs) from **sub-millisecond pre-click wallet firewalling** (`GET /v1/check`, `POST /v1/rpc` `-32000` blocks). Validators challenge geographically distributed miners with authenticated, nonced `VantageProbeSynapse` envelopes (one challenge per `(round, miner_uid, hotkey)` with its own `task_id` and 128-bit nonce, signed for the receiving miner's hotkey, canary `task_type` masked as `"live_probe"` on the wire at `subnet/validator.py`), independently re-verify returned DOM/script/TLS/RTT evidence, score responses through a fail-closed Hard Gate and 5-factor formula, and commit quantized `u16` weights (`u16_sum == 65535`) to Bittensor Subtensor under **Yuma3 + Commit-Reveal v3 (CRv3) + Liquid Alpha ON** (`weights_version = 2010`, `commit_reveal_period = 1`, `immunity_period = 5000`).

---

## 2. Verifier-vs-Solver Asymmetric Cost Proof

A Bittensor incentive mechanism is secure against validator resource exhaustion only when **solver work >> verifier work** and every untrusted miner payload is bounded before parsing.

### Quantified Asymmetric Cost Ratio

| Stage | Miner (Solver) Work | Validator (Verifier) Work | Cost Ratio (Solver / Verifier) | Source / Measurement |
| :--- | :--- | :--- | :--- | :--- |
| **Payload & Signature Envelope** | Generate/serialize DOM + witness + sign Ed25519/sr25519 | Parse JSON (`1.80 us`) + SHA-256 `evidence_hash` + Ed25519 verify | `> 10x` | `vantage bench` ([benchmarks](evidence.md#verification--benchmarks)) |
| **Static DOM & Drainer Re-Parse** | Full network round-trip + HTML/JS fetch (`240 ms - 2,610 ms` p50/p95 across 110 scripts) | Re-parse capped `evidence_html` (`37.97 us` Rust release, `<= 65,536` chars) | `~6,300x - 68,700x` | `vantage bench` ([benchmarks](evidence.md#verification--benchmarks)) + `wild_corpus_benchmark.json` |
| **Tier-1 Script Sandbox** | Execute untrusted page scripts in QuickJS 2 MiB (`1.7 ms - 19 ms` p50) | Static pre-filter (`4.54 us`) + bounded signal check (`MAX_DRAINER_SIGNALS = 32`) | `~375x - 4,185x` | `tier1_quickjs_benchmark.json` ([benchmarks](evidence.md#verification--benchmarks)) |
| **Tier-2 Browser + MPC-TLS Witness** | Playwright Chromium UID 10001 probe (`361 ms` pooled p50 to `5-12 s` full dApp) + `vantage-tlsn` MPC-TLS notarization (`1.3 s` at 16 KiB to `18.8 s` at 160 KiB) | `vantage-tlsn verify` (`2 ms` median) + PBQC RTT check (`235.79 us`) | `~650x - 9,400x` | `tier2_tlsnotary_witness.json` + `browser_pool_benchmark.json` ([benchmarks](evidence.md#verification--benchmarks)) |
| **Epoch Consensus & Weight Commit** | Maintain residential ISP vantage + respond across full epoch | 4-epoch Yuma + CRv3 scoring (`110.28 us`) + Keccak report ID (`2.30 us`) | `> 10,000x` | `vantage bench` ([benchmarks](evidence.md#verification--benchmarks)) |

### Bounded DoS Immunity on the Validator Path

Before executing HTML parsing, regex extraction, or scoring, `subnet/validator.py` and `_result_payload_within_bounds` (`subnet/validator.py`) enforce strict O(1) structural caps that fail closed (`evidence_valid = False`, score `0.0`):

- `MAX_MINER_HTTP_BODY_BYTES = 512 * 1024` (512 KiB streaming body cap in `query_http_miners`)
- `MAX_EVIDENCE_HTML_CHARS = 65536` (64 KiB HTML cap)
- `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS = 32768` / `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`
- `MAX_EXTERNAL_SCRIPT_URLS = 32`, `MAX_RPC_CALLS = 64`, `MAX_DRAINER_SIGNALS = 32`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`
- Bounded replay/state tables: `MAX_ISSUED_CHALLENGES = 512`, `MAX_UNVERIFIED_RPC_CLAIMS = 512`, `RttReplayCache(max_entries=4096)` (`subnet/validator.py`), LRU-bounded per-domain cooldown map `MAX_LAST_PROBED = 10_000` (`subnet/validator.py`; Rust `MAX_LAST_PROBED` + `can_probe_target`, `rust/crates/vantage-services/src/validator/mod.rs`), and `CallerGuard` `MAX_CALLER_BUCKETS = 2048` / `MAX_SEEN_NONCES = 8192` (`subnet/auth.py`, fail-closed when full so attackers cannot flush the replay cache).

Because every miner response is bounded to `<= 512 KiB` and depth `<= 8`, validator CPU per response is strictly bounded to `< 5 ms` even with Tier-2 TLSNotary verification enabled (`2 ms`), preventing asymmetric memory or CPU exhaustion.

---

## 3. Hard Gate & Scoring Math

All scoring primitives are implemented identically in Python (`subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`) and Rust (`rust/crates/vantage-core/src/{reward.rs,asn_verifier.rs,asymmetric_consensus.rs}`), pinned by cross-language parity tests (`tests/unit/core/test_rust_parity.py`).

### 3.1 Non-Finite & Type Fail-Closed Guards (`subnet/reward.py`)

Python's `min(1.0, float("nan"))` evaluates to `1.0`. To eliminate the NaN-to-1 trap, every numeric input passes through `_finite01` / `_is_finite_number`:
- Booleans (`isinstance(v, bool)`), non-numeric types, `NaN`, `+Inf`, and `-Inf` fail closed to `0.0` (or `False` in `passes_hard_gate`).

### 3.2 Mandatory Hard Gate (`passes_hard_gate`, `subnet/reward.py`)

A `MinerObservation` immediately scores **`0.0`** unless ALL conditions hold:
1. `obs.evidence_valid is True` (cryptographic hotkey signature, immutable challenge binding, bounded payload, re-parsed `dom_hash` integrity, valid TLSN witness if provided).
2. `obs.canary_passed is True` (passing a failed canary also resets `EMA_i(t) = 0.0` in `compute_epoch_ema`, `subnet/reward.py`; a miner caught returning a signed, fabricated canary answer is additionally held at this reset for `CANARY_FABRICATION_PENALTY_EPOCHS = 50` epochs via `record_canary_failure`, `subnet/validator.py`).
3. `obs.status_class in ("ok", "waf_blocked")` (any `"error"` or unknown class fails closed).
4. `obs.geo_score >= GEO_GATE_THRESHOLD` (`0.70`, finite).
5. `0.0 <= obs.latency_ms <= obs.max_latency_ms` (`DEFAULT_MAX_LATENCY_MS = 12000.0`, finite, `max_latency_ms > 0.0`). Only validator-measured latency is used; a missing measurement is pinned to the challenge deadline (zero speed credit), never to the miner's self-reported `latency_ms` (`subnet/validator.py`).

Each miner is asked about the region it claimed in its last answer, so miners in different regions can pass the same round. A claimed region counts only after a canary for that region confirms it. Before 25 December 2026 every round named one region for everybody, and miners in the other regions scored `0.50` and failed this gate. In the 88 public rounds from epoch 48 to 135 that hit at least one of the live miners every time. Replayed with each miner asked about its own region, the average burn falls from 47% to 32% (early-warning pool left out).

### 3.3 5-Factor Weighted Score (`score_response`, `subnet/reward.py`)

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

For verified `status_class == "waf_blocked"` (HTTP `403`/`429`/`503` + matching non-malicious `dom_hash`, `subnet/validator.py`):

```text
S_i = clamp01(0.30 * M_tier * F_sybil)   # WAF_PARTIAL_SCORE = 0.30
```

Each sub-term is defined as:

1. **Bounded Speed Score (`compute_speed_score`, `subnet/reward.py`):**
   - `LATENCY_FLOOR_MS = 800.0 ms` neutralizes datacenter ping advantage over home residential lines.
   - If `latency_ms <= 800.0`, `L_speed = 1.0`.
   - Otherwise `L_speed = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`.
2. **ASN / CIDR Tier Multiplier (`effective_tier_multiplier` at `subnet/reward.py` & `classify_miner_asn_tier` at `subnet/asn_verifier.py`):**
   - `residential` / `mobile` (verified via ASN DB / egress witness): **`M_tier = 1.0`**
   - `miner_claimed_unverified` (local/private/unmapped IP): capped at **`UNVERIFIED_CLAIM_MULTIPLIER = 0.50`**
   - `datacenter` (matched against 26 cloud/VPS ASNs in `DATACENTER_ASNS`, `DATACENTER_CIDRS`, bundled `subnet/data/datacenter_asns.json`, or `VANTAGE_ASN_DB_PATH`): overridden to **`M_tier = 0.25`** regardless of miner self-claim
   - Unknown or non-string tier: **`M_tier = 0.0` (fail closed)**
3. **Prefix-Level `/24` (IPv4) & `/48` (IPv6) Sybil Decay (`compute_sybil_factors`, `subnet/reward.py`):**
   - Every submission sharing the same `ip_prefix_hash` decays by **`F_sybil = 1 / k`** where `k` is the submission count from that prefix in the round, **regardless of `dom_hash`**.
   - Submissions omitting `ip_prefix_hash` share the `"__unverified_prefix__"` bucket and decay by `1 / k`.
   - Distinct prefixes agreeing on the same verdict incur zero Sybil penalty (`F_sybil = 1.0`).
4. **Cross-Prefix Structural DOM Consensus & Equivocation Rejection (`compute_consensus_scores`, `subnet/reward.py`):**
   - Uses `structural_dom_hash` (stripping volatile CSP nonces, Cloudflare Ray-IDs, CSRF tokens, and query timestamps) when present, falling back to `dom_hash`.
   - Same `(region, prefix)` submitting conflicting DOM hashes in one challenge is marked conflicted and receives **`S_consensus = 0.0`**.
   - Lone non-conflicted prefix in a region receives `UNCORROBORATED_MINORITY_CONSENSUS = 0.50`.
   - Regions with `>= 2` distinct non-conflicted prefixes score `agreed_prefixes / total_prefixes` (up to `1.0`).
   - **Discovery novelty (`N_discovery`, `subnet/discovery_baseline.py`, `BaseValidator._grade_discoveries`):** the validator loads a dated snapshot of public blocklists (MetaMask `eth-phishing-detect` and Scam Sniffer) with `--discovery-blocklist`. A credited malicious finding on a live probe that another prefix or a verified TLSNotary witness confirms is graded:

     | Grade | Condition | `N_discovery` |
     | :--- | :--- | :-: |
     | `exclusive` | Not on the snapshot, and the validator's own datacenter fetch did not show the threat | `1.00` |
     | `novel` | Not on the snapshot, but the datacenter fetch saw it too or failed | `0.75` |
     | `listed`, `uncorroborated`, `none` | Already public, not confirmed, or not a finding | `0.50` |

     This grade alone hardly rewards finding threats. The [detection-skill factor](#38-detection-skill-looking-is-the-job) and the [early-warning pool](early-warning.md) do.

     Grades only add. The largest gain is `0.20 * 0.40 * 0.50 = 0.04` of a round score before the tier multiplier, so a miner cannot live on novelty alone. Canaries are never graded. Without a snapshot every finding stays at `0.50`.
5. **TLSNotary Evidence Quality (`tlsn_evidence_quality`, `subnet/validator.py`):**
   - When `VANTAGE_TLSN_NOTARY_KEYS` is configured and `target_url` is `https://`:
     - Valid `vantage-tlsn verify` presentation matching trusted notary key, host, path, challenge `nonce` (`X-Vantage-Nonce`), and `<= 600 s` (`TLSN_MAX_AGE_S`) age: **`Q_evid = 1.0`**.
     - Missing witness: **`Q_evid = 0.5`** (`TLSN_MISSING_EVIDENCE_QUALITY`).
     - Forged, corrupted, untrusted-notary, expired, or nonce/host-mismatched witness: returns `None` -> Hard Gate failure (`evidence_valid = False`, score **`0.0`**).
6. **Epoch EMA, Cold-Start Ramp-Up, Power Sharpening & Quantization (`subnet/reward.py`, `subnet/validator.py`):**
   - `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`.
   - On ongoing epochs (`previous_ema` non-empty), newly registered/rotated UIDs start from `prior = 0.0` (`EMA = 0.20 * S_i`), preventing post-slash UID churn. A new hotkey on an existing UID resets that UID's EMA, verified region, claim status, prefix, axon IP and witnesses before scoring (`observe_uid_hotkey`, `subnet/validator.py`; `uid_hotkeys` persisted in `validator_state.json`).
   - `normalize_weights(ema_scores, sharpen_power=WEIGHTS_POWER)` with `WEIGHTS_POWER = 2.0` (`subnet/reward.py`; Rust `vantage_core::reward::WEIGHTS_POWER`) applies `EMA_i ** 2` and distributes exact integer `WEIGHT_UNITS = 1_000_000` (all `0.0` if total `<= 0.0`). A Sybil operator splitting score `s` across `N` same-prefix hotkeys gets `N * (s/N)^2 = s^2 / N`: strictly below one honest miner for every `N >= 2`.
   - `_normalise_weight_vector(..., scale=65535)` quantizes to exact `u16_sum == 65535` without promoting near-zero weights to `1`.

### 3.4 Asymmetric Penalty Design: Consensus Liar EMA Decay (`0.80 * prior`) vs Canary Fabrication Reset (`0.0`)

The two penalties are deliberately different because they rest on different kinds of evidence.

| Signal | Who knows the truth | Per-round effect | Why |
| :--- | :--- | :--- | :--- |
| **Canary fabrication** (signed 2xx answer for a validator canary the miner never fetched, or a missing hotkey-bound beacon) | The validator itself: it owns the canary origin and the per-hotkey beacon, so the verdict has no false-positive path. | Hard Gate fails, `EMA_i = 0.0` immediately, and the `(uid, hotkey)` is held at `0.0` for `CANARY_FABRICATION_PENALTY_EPOCHS = 50` (`subnet/validator.py`, `subnet/reward.py`). | Provable dishonesty against ground truth. There is nothing to wait for, so the reset is total and instant. |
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
| **Redacted TLS presentation cap (`vantage-tlsn` 2PC-TLS)** | `PBQC_MAX_REGIONAL_RTT_MS = 25.0` (`subnet/zktls_bridge.py`, Rust `vantage_core::zktls`) | `delta_t_rtt_ms <= 25 ms`, and `d_max_km = delta_t_rtt_ms * 200 / 2` must match exactly (`<= 2,500 km`) | The MPC round recorded inside a presentation, between the miner and its regional notary anchor. Presentations above `25 ms` are rejected (`pbqc_rtt_exceeds_25ms_limit`). This is the figure in the `pbqc_redacted_tls_verify` benchmark. |
| **Geo-RTT regional ceiling (PBQC physics)** | `C_FIBER_KM_PER_MS = 200.0`, `FIBER_MEANDER_FACTOR = 1.35`, `RESIDENTIAL_JITTER_BUDGET_MS = 45.0` (`subnet/validator.py`, `evaluate_relativistic_rtt`; Rust `vantage_core::geo_rtt`) | floor `2 * max(0, d - r) / 200` (superluminal check, `0.95` tolerance); ceiling `2 * (d + r) * 1.35 / 200 + 45 ms` | The signed witness-to-miner probe RTT against the miner's claimed region (`d` = witness-to-region distance in km, `r` = region radius in km). The `45 ms` budget absorbs residential last-mile, Wi-Fi, and CGNAT jitter, so the ceiling is always `>= 45 ms`. Example: a witness at the region centre with `r = 500 km` allows up to `6.75 + 45 = 51.75 ms`. |


### 3.6 Mechanism v2: Zero-Dilution Economics, Blind Canaries, Anti-Collusion, False-Positive Penalty

Five upgrades, each implemented in Python, Rust and the TypeScript Yuma mirror and pinned bit-for-bit by one shared fixture (`tests/fixtures/mechanism_parity_inputs.json`, compiled into the Rust binary with `include_str!`; golden output `tests/fixtures/mechanism_parity_expected.json`). `tests/unit/core/test_mechanism_v2_parity.py` compares every unit, EMA and cluster with `==`, so any rounding drift fails CI; `web/tests/yuma-mirror-mechanism-v2.test.mjs` checks the TypeScript mirror against the same golden file.

**1. Quality-floored reserve burn to UID 0 (`apply_reserve_burn`, `subnet/reward.py`; Rust `rust/crates/vantage-core/src/reward.rs`; TS `applyReserveBurn`).** Plain normalization turns any cohort into `100%` of miner emissions: two datacenter or unverified miners with raw EMA `[0.11, 0.08]` become weights `[0.65, 0.35]`. The validator now caps the miner pool at

```text
miner_units = trunc(clamp(top_ema / QUALITY_EMISSION_TARGET, 0, 1) * WEIGHT_UNITS)   # QUALITY_EMISSION_TARGET = 0.60
burn_units  = WEIGHT_UNITS - miner_units  -> RESERVE_BURN_UID (UID 0)                 # 100% when no miner passes the Hard Gate
```

Miners split `miner_units` in proportion to their own fixed-point units (integer `floor`, remainder one unit at a time by descending units then ascending UID), so the result always sums to exactly `1_000_000` units and `65535` in `u16`. The example cohort above becomes `UID 0 = 816,667` units (`81.67%` burned), miners `18.33%`. A verified residential miner with full correctness scores about `0.90` and never triggers the burn; unverified claims cap near `0.45` and datacenter nodes near `0.225`, so they can no longer absorb the full pool. The live CLI burns to UID 0 by default in Bittensor mode (`--reserve-burn-uid`, `--quality-emission-target`, env `VANTAGE_RESERVE_BURN_UID` / `VANTAGE_QUALITY_EMISSION_TARGET`; `subnet/cli.py`), and every step publishes `reserve_burn_share`, `miner_emission_share`, `top_miner_score` and `reserve_burn_triggered` (`subnet/validator.py`, Rust `rust/crates/vantage-services/src/validator/mod.rs`), surfaced as the `mechanism` block of `/v1/telemetry` (`mechanism_telemetry`, `api/server.py`; Rust `rust/crates/vantage-services/src/gateway/telemetry.rs`) and in the Yuma Simulator panel.

**2. Always-on blind canary rotation (`CANARY_KIT_ROTATION`, `subnet/canary.py`; Rust `rust/crates/vantage-services/src/canary.rs`).** A looping validator with no `--canary-url` and a routable public URL now serves its own canary origin in-process (`start_embedded_canary_origin`, `subnet/canary_origin.py`, started at `subnet/cli.py`) and dispatches `DEFAULT_CANARY_RATIO = 0.25` of rounds (always `>= 10%`) as canaries, so `canary_challenges_total` and `canary_ratio_pct` rise on their own. Each canary round draws one of five kits at random: geo-cloaked Permit2 drainer, Permit2 sweep kit, non-cloaked MetaMask airdrop phishing lure, clean decoy, and a nonce-seeded freshness trap. Until 25 December 2026 the kit name was in the URL and the page said `SAFE SIMULATION`, so a miner could read the right answer without looking. The embedded origin now serves every kit at one opaque address, with names, wording and layout that change each round (`render_blind_page`, `subnet/canary_pages.py`). Until then the kits also came in a fixed order that started over with the validator, so a miner could count its way to the next answer (`draw_canary_kit`). The page does not name the beacon either; the validator finds it in the copy of the page the miner signed. A canary origin in another process and the Rust origin, used for local runs, still put the kit in the URL. Every canary is masked as `"live_probe"` and served from an opaque per-miner slug; the ground-truth verdict (`canary_expected_verdict`, `subnet/canary.py`) is written only into the validator's issued-challenge record (`subnet/validator.py`, Rust `tag_canary_kit`, `rust/crates/vantage-services/src/validator/mod.rs`) and scored as precision and recall. Remote miners reach the embedded origin at `--canary-public-url` / `VANTAGE_CANARY_PUBLIC_URL` (or `http://$VANTAGE_EXTERNAL_IP:8090`). Without a routable URL, or if the port cannot be bound, the validator logs `embedded_canary_disabled` and runs without it rather than failing honest miners on an unreachable canary. The Rust cluster rotates the same kits every epoch.

**3. Cross-prefix mirror / proxy-relay collusion penalty (`compute_collusion_clusters`, `subnet/reward.py`; `compute_collusion_factors`, `subnet/reward.py`; Rust `rust/crates/vantage-core/src/reward.rs`).** `WEIGHTS_POWER = 2.0` already crushes same-`/24` Sybils. Two operators on different `/24` prefixes can instead relay one backend fetch. Two miners on different prefixes are linked when (a) they return byte-identical raw HTML for a page that carries per-request markup (`has_volatile_markup`: CSP nonce, Ray-ID, CSRF token, `ts`/`nonce`/`cb` query; `subnet/detector/drainer_parser.py`, Rust `rust/crates/vantage-core/src/drainer.rs`) while the validator's own baseline fetch produced different bytes, or (b) they present the same nonce-bound witness artifact (TLSNotary presentation digest). Each connected cluster of size `N` gets `collusion_factor = 1/N`, multiplied with the Sybil factor before `^2` sharpening, so a relay ring earns `N * (s/N)^2 = s^2/N`. Honest miners that agree only on `structural_dom_hash` (for example `app.uniswap.org`) and static pages that match the validator baseline are never linked. Clusters appear in `collusion_clusters_last_step`, `collusion_clusters_total`, a bounded `collusion_clusters` history and per-miner `collusion_factor` telemetry.

**4. Asymmetric false-positive penalty and fixed-point determinism (`FALSE_POSITIVE_TRUST_PENALTY = 0.50`, `subnet/reward.py`).** A miner that flags a verified benign or decoy target as `cloaked_malicious` or `phishing_risk` gets `C_detect = 0.0` on that target and its round score multiplied by `1 - 0.50`. Ground truth is the canary verdict, a verified DeFi origin whose evidence is a symmetric static Web3 surface, or, for `phishing_risk` (a new verdict class), the validator re-running the same deterministic phishing analyzer on the same URL and HTML (`subnet/validator.py`, Rust `rust/crates/vantage-services/src/validator/mod.rs`). A verified TLSNotary whistleblower is exempt. Missing a validator-reproducible lure or a malicious canary scores `C_detect = 0.0` (recall). Python and Rust miners now report `phishing_risk` for non-cloaked brand, free-host and typosquat lures (`_clean_or_phishing`, `subnet/miner.py`; Rust `rust/crates/vantage-services/src/miner.rs`). Weights go through `normalize_weight_units` (`subnet/reward.py`, Rust `rust/crates/vantage-core/src/reward.rs`): integer `trunc` units, UID-ordered summation, remainder to the top scorers in ascending UID order, and `u16` quantization to exactly `65535`.

**5. Periodic `ServeAxon` refresh (`AXON_REFRESH_INTERVAL_BLOCKS = 3600`, `subnet/miner.py`; `start_axon_refresh_thread`, `subnet/miner.py`; Rust `axon_refresh_due`, `rust/crates/vantage-services/src/miner.rs`).** The idempotency guard still skips a redundant `ServeAxon` on restart, but a daemon thread now re-announces the axon every `3600` blocks (inside the default `activity_cutoff = 5000`), even when the endpoint already matches. This keeps the on-chain axon record fresh. It does not by itself change the metagraph `active` flag: Subtensor derives `active` from `LastUpdate`, which `set_weights` / commit advances, so a miner UID that never sets weights can still show `active = False` (see Section 6).

### 3.7 Single-Mechanism + Liquid Alpha Design Decision & 3-Language Parity

Vantage intentionally operates all `256` UID slots inside a **single cohesive incentive mechanism** (Mechanism 0) paired with **Reserve Burn (`UID 0`)** and **Liquid Alpha ON** (`liquid_alpha_enabled = True`, NetUID 682 extrinsic `8652966-0009`) rather than splitting emissions across a dual-mechanism (`2 x 128` UID) layout:

1. **Quorum density across 8 canonical regions:** Differential geo-cloaking detection requires multiple independent `/24` residential prefixes per region (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`). Splitting the 256-UID cap into two 128-UID sub-mechanisms (for example, separating static phishing probing from browser cloaking) would halve miner density per region, weaken cross-prefix corroboration, and create cross-mechanism arbitrage where an operator optimizes for whichever mechanism currently has cheaper emission competition.
2. **Quality floor without mechanism fragmentation:** Quality-floored reserve burn (`apply_reserve_burn`, `QUALITY_EMISSION_TARGET = 0.60`) solves mediocrity capture inside the single mechanism: when datacenter or low-quality cohorts fail to reach `0.60`, the unused emission pool routes deterministically to `RESERVE_BURN_UID` (`UID 0`) without splitting the subnet metagraph.
3. **Fast bond convergence via Liquid Alpha:** With `liquid_alpha_enabled = True` under Yuma3 + CRv3 (`commit_reveal_period = 1`, `weights_version = 2010`, `immunity_period = 5000`), honest validators converge rapidly onto newly verified residential miners that pass blind canaries and shed bonds quickly when a miner fails a canary (`EMA -> 0.0`) or triggers the cross-prefix collusion penalty (`1/N` before `^2` sharpening).
4. **3-Language Fixed-Point Parity:** Every mechanism v2 rule (`normalize_weight_units`, `apply_reserve_burn`, `compute_collusion_clusters`, `FALSE_POSITIVE_TRUST_PENALTY = 0.50`, `WEIGHTS_POWER = 2.0`, `u16_sum == 65535`) is implemented identically in Python (`subnet/reward.py`), Rust (`rust/crates/vantage-core/src/reward.rs`), and the browser TypeScript Yuma mirror (`web/src/lib/yuma-mirror.ts`), verified to `0 / 1,000,000` fixed-point unit drift on `tests/fixtures/mechanism_parity_inputs.json` via `make prove-mechanism`, `tests/unit/core/test_mechanism_v2_parity.py`, and `web/tests/yuma-mirror-mechanism-v2.test.mjs`.

### 3.8 Detection Skill: Looking Is the Job

A miner that opens every page but always answers "clean" used to earn `69.7%` of what an honest miner earns. It passes every gate, and most live pages are clean, so only the canaries it misses cost it anything. Since 25 December 2026 a skill factor multiplies the EMA before weights are squared:

```text
skill = max(0, recall on threat canaries + pass rate on clean canaries - 1)
pay   = (EMA * skill) ^ 2
```

A verdict that ignores the page raises one of the two rates by exactly what it costs the other, so its expected skill is zero. Pay next to an honest miner, 20,000 rounds through the scoring code:

| Strategy | Without skill | With skill |
| :--- | ---: | ---: |
| Always "clean" | `69.7%` | `0.0%` |
| Always "malicious" | `5.8%` | `0.0%` |
| Coin flip | `28.9%` | `0.7%` |
| Wrong on 10% of pages | `82.0%` | `51.6%` |
| Wrong on 5% of pages | `90.6%` | `72.4%` |

Reproduce it with `python -m scripts.ops.skill_economics`. Over real HTTP: `tests/e2e/test_detection_skill_e2e.py`.

**Tried on the live testnet, 25 December 2026.** We ran the attack on NetUID 682 with our own spare hotkey, `UID 5` (`python -m scripts.ops.attack_fixed_verdict`). It opened every page, signed real evidence and always answered "clean".

| Epoch | Round | `UID 5` gates | `UID 5` skill | Weight of `UID 5` | Weights of `UID 4` / `6` / `7` |
| :---: | :--- | :---: | :---: | ---: | :---: |
| 147 | ordinary page | passed | `0.5` | `0.009` | `0.348` / `0.046` / `0.024` |
| 148 | threat canary | failed | `0` | `0` | `0.335` / `0.051` / `0.031` |
| 149 to 152 | ordinary pages | passed | `0` | `0` | `0.277` / `0.056` / `0.048` in 152 |
| 153 | threat canary | failed | `0` | `0` | `0.272` / `0.057` / `0.051` |
| 154 | ordinary page | passed | `0` | `0` | `0.266` / `0.057` / `0.053` |

On the ordinary pages it passed every gate and its EMA climbed to `0.264`, yet it was paid nothing: only the skill factor held it at zero. The three honest miners passed every round. The rest of the weight is the reserve burn. The rounds are in the [public logs](https://vantage-subnet.vercel.app/verify) from three hours after each round, except epoch 147, whose log is missing there, and the weights of epochs 147, 151 and 154 were committed in extrinsics `8735154-0007`, `8735580-0006` and `8735900-0008`.

What this test does not show: attacker and miners are all ours, it ran for eight rounds with two threat canaries, and the honest miners were still at the unproven factor of `0.5` because no clean canary had been graded yet. `UID 5` shared an internet connection with `UID 4`, so the Sybil rule halved the score of both from epoch 148 to 154.

- **What is graded.** Every canary the miner fetched, over its last `SKILL_WINDOW = 20` threat pages and 20 clean pages. The exact verdict class has to match. A miner that stays silent or fails the beacon is not graded; it loses that round anyway.
- **New miners.** Until a miner has seen `3` threat pages and `1` clean page its skill is at most `UNPROVEN_SKILL = 0.50`. A new hotkey starts over, so a bad record cannot be washed off for free.
- **Where it runs.** `detection_skill` is identical in Python, Rust and TypeScript on the shared fixture. The Python chain validator applies it and writes each miner's factor into the round log. The Rust `vantage validator`, which is for local runs, does not apply it.
- **What it does not measure.** Canary pages are ones the reference detector can read. The factor separates miners that look from miners that do not. It does not show who finds threats the reference detector misses; the [early-warning pool](early-warning.md) pays for that.
- **Real sites are graded too, when the answer is certain.** With `--target-feed` an ordinary round opens a new site: half the time one of the newest entries on the MetaMask or Scam Sniffer list, otherwise a real crypto project (`subnet/target_feed.py`). A listed page on which the validator's own analyzer also finds the phishing counts as a threat, and a real project's page that is on no list and trips nothing counts as clean. The validator looks through up to 48 listed pages for one it recognises before it settles for a page nobody can be graded on. An answer is graded only if the page copy the miner signed shows the same thing. Until 25 December 2026 ordinary rounds on NetUID 682 rotated three clean sites (`example.com`, `ethereum.org`, `ietf.org`), so any other address was a canary.
- **It is only as blind as the canaries.** A miner that learns the canary host can be honest there and lazy elsewhere. Graded real sites close much of that gap, because each one sits on its own address. They are only pages the analyzer recognises, about one in eight ([measured](real-world-evidence.md#5-how-many-real-phishing-pages-the-page-detector-recognises)), so they show that a miner looks everywhere, not that it finds what the analyzer misses. The public canary counter therefore moves once in `24` rounds instead of on the canary round itself, and production needs rotating neutral canary hosts (Section 6, item 4).

---

## 4. Complete 16-Row Attack -> Defense -> Test Evidence Matrix

Covers all 10 Track 1 red-team attack classes plus NaN/Inf bounds, validator Memory/CPU DoS, organic-vs-canary indistinguishability, cross-prefix relay collusion, and false-positive spam. The deterministic simulation suite `tests/unit/security/test_mechanism_v2_red_team.py` (`test_attack_01` to `test_attack_15`, plus the variant `test_attack_02b`) runs its scenarios through the real scoring engine and asserts `u16_sum == 65535` with the honest miner ahead in each scenario.

| # | Attack Class | Current Defense (Code & File:Line) | Status | Verified Passing Tests (Current `main`) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Unauthenticated `/probe` & Cross-Receiver Relay** | `CallerGuard.authenticate` (`subnet/auth.py`) verifies sr25519/Ed25519 signatures over `canonical_request_payload` (`subnet/auth.py`), which now binds `receiver_hotkey` (`X-Vantage-Receiver-Hotkey`); a miner rejects any request signed for another hotkey (`subnet/auth.py`) plus nonce replay and per-caller budgets. Bittensor mode requires Bittensor v11 `btauth/1` (`bt.http_auth.verify`, raw path + body SHA-256 + receiver, `expected_crypto_type=bt.CRYPTO_SR25519`, `authenticate_btauth` at `subnet/auth.py`; `require_btauth=True` at `subnet/miner.py`); sr25519 verification is scheme-pinned (`verify_sr25519_ss58`, `subnet/protocol.py`). Rust parity: `canonical_request_payload(..., receiver_hotkey)` (`rust/crates/vantage-core/src/protocol.rs`) and the miner receiver check (`rust/crates/vantage-services/src/miner.rs`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py` `test_wrong_receiver_rejected`; `test_validator_fanout_signs_each_request_for_its_own_miner`; `test_bittensor_v11_btauth_receiver_binding_and_sr25519_pinning` (real `bittensor==11.3.11`, CI `bittensor-v11` job, `0` skips); Rust `rust/crates/vantage-services/tests/stage_b_hardening_tests.rs` `test_wrong_receiver_rejected`; byte parity `tests/unit/core/test_rust_parity.py` `test_rust_parity_stage_b_receiver_beacon_spec_and_power`; baseline `tests/unit/security/test_p1_consensus_integrity.py`, `tests/unit/security/test_adversarial_matrix.py`. |
| **2** | **Cross-Miner Answer Copying / Nonce Theft** | One challenge per `(round, miner_uid, hotkey)`: own `task_id` + 128-bit nonce (`secrets.token_hex(16)`, `subnet/validator.py`), recorded with `miner_uid` / `receiver_hotkey` and enforced in `_challenge_constraints_match` (`subnet/validator.py`). All miners are queried concurrently with `httpx.AsyncClient` + `asyncio.gather` behind a bounded semaphore and no retries on signed posts (`query_http_miners`, `subnet/validator.py`; per-miner issue in `_issue_per_miner_challenges`, `subnet/validator.py`; gateway `/v1/scan` in `api/server.py`). Canary beacons are hotkey-bound: `sha256(f"{nonce}:{claimed}:{hotkey}:{beacon_secret}")` (`subnet/canary.py`, checked at `subnet/validator.py`). Rust parity: `build_challenge_for` (`rust/crates/vantage-services/src/validator/mod.rs`), per-miner binding check (`rust/crates/vantage-services/src/validator/mod.rs`), `query_http_miners_per_miner` (`rust/crates/vantage-services/src/validator/client.rs`), `canary_beacon_token` (`rust/crates/vantage-services/src/validator/mod.rs`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py` `test_answer_from_other_miner_nonce_rejected` (verbatim forward, re-stamped answer, pasted `evidence_html`/`dom_hash`/`beacon_token`, pasted `evidence_hash` all rejected); Rust `stage_b_hardening_tests.rs` `test_answer_from_other_miner_nonce_rejected`; baseline `tests/unit/security/test_adversarial_matrix.py`, `tests/unit/security/test_p1_consensus_integrity.py`. |
| **3** | **Datacenter / VPS Spoofing as Residential** | `classify_miner_asn_tier` (`subnet/asn_verifier.py`) overrides 26 cloud/VPS ASNs (`DATACENTER_ASNS`), `DATACENTER_CIDRS`, bundled `datacenter_asns.json`, and `VANTAGE_ASN_DB_PATH` to `datacenter` (`0.25x`), capping unverified claims at `0.50x` (`subnet/reward.py`). PBQC relativistic RTT (`evaluate_relativistic_rtt`, `subnet/validator.py`) rejects superluminal and cross-continent relay spoofing. | `[VERIFIED]` | `tests/e2e/test_wave7_protocol_and_yuma.py` `test_asn_verifier_normalize_and_datacenter_asn_overrides`; `test_asn_verifier_public_datacenter_cidr_overrides`; `test_validator_default_scorer_and_evaluate_step_enforce_asn_tier`; `test_wave4_python_validator_pbqc_rtt_parity`. |
| **4** | **Single-Prefix `/24` (IPv4) & `/48` (IPv6) Sybil Cloning** | `compute_sybil_factors` (`subnet/reward.py`) decays all UIDs sharing an `ip_prefix_hash` (or missing prefix under `"__unverified_prefix__"`) by `1/k` regardless of `dom_hash`. `normalize_weights(..., sharpen_power=WEIGHTS_POWER)` with `WEIGHTS_POWER = 2.0` (`subnet/reward.py`; Rust `rust/crates/vantage-core/src/reward.rs`) makes `N` Sybil splits earn `N^(1-2) = 1/N` of one honest miner. Parity vectors re-pinned at `2.0` (`tests/unit/core/test_rust_parity.py`, `12/12` passing). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py` `test_power_sharpens_against_sybils` (`N = 2, 3, 5, 8`); Rust `stage_b_hardening_tests.rs` `test_power_sharpens_against_sybils`; `tests/unit/core/test_incentive.py` `test_cross_slash24_consensus_beats_same_slash24_sybil_and_vps`; `tests/unit/core/test_reward_audit.py` `test_sybil_factors_exact_decay_and_prefix_dom_exemptions`. |
| **5** | **Same-Prefix Equivocation & Consensus Poisoning (1-vs-N Whistleblower)** | `_collect_regional_consensus` + `compute_consensus_scores` (`subnet/reward.py`) zero conflicted `(region, prefix)` pairs. `evaluate_asymmetric_consensus` (`subnet/asymmetric_consensus.py`) is wired into `BaseValidator.evaluate_step` (`subnet/validator.py` onward: witness detection per-target conviction EMA override): a `cloaked_malicious` report with a verified TLSNotary witness (`tlsn_witness_verified`, `subnet/validator.py`) AND a passing signed RTT verdict convicts its region, earns full credit, and slashes contradicting same-region clean reports to `0.0`; other regions are untouched and the Hard Gate still applies. Rust parity in `ValidatorService` `evaluate_step` (`rust/crates/vantage-services/src/validator/mod.rs` onward) via `vantage_core::asymmetric_consensus`. | **`[VERIFIED]`** | `tests/unit/core/test_asymmetric_consensus_integration.py` `test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers`; `test_unverified_tlsn_witness_cannot_trigger_slashing`; Rust `stage_b_hardening_tests.rs` `test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers`; `tests/unit/core/test_reward_audit.py`; `tests/unit/security/test_p1_consensus_integrity.py`. |
| **6** | **Fabricated Drainer Labels / Forged `rpc_calls` / Fake WAF** | `default_scorer` (`subnet/validator.py`) independently re-parses `evidence_html` with `drainer_parser`, checks SHA-256 `dom_hash`, ignores unattested `rpc_calls` unless `verify_runtime_witness` passes (`subnet/validator.py`), and requires HTTP `403`/`429`/`503` + clean `dom_hash` for `waf_blocked` (`0.30x`, `subnet/validator.py`). | `[VERIFIED]` | `tests/unit/security/test_adversarial_matrix.py` `test_fabricated_drainer_signals_on_benign_html_fails_closed`; `test_waf_spoofing_and_oversized_or_deeply_nested_payloads_fail_closed`; `tests/e2e/test_wave7_protocol_and_yuma.py` `test_validator_scores_attested_rpc_and_rejects_tampered_runtime_witness`. |
| **7** | **Canary Evasion & Cheater-Miner Honesty Drift** | Failing any canary fails the Hard Gate and resets `EMA_i(t) = 0.0` (`subnet/reward.py`). A signed canary answer that claims a 2xx fetch without the miner's own beacon latches its `(uid, hotkey)` at the canary reset for `50` epochs (`record_canary_failure`, `subnet/validator.py`; `fabrication_penalized_uids`; Rust `rust/crates/vantage-services/src/validator/mod.rs`). `--cheat-fraction <0.0..1.0>` / `VANTAGE_CHEAT_FRACTION` / `CHEAT_FRACTION` (default `0.0`) on the Python miner (`subnet/cli.py`, `resolve_cheat_fraction` + deterministic `cheat_schedule_hit` at `subnet/miner.py`) and Rust miner (`rust/crates/vantage-cli/src/main.rs`, `cheat_schedule_hit` at `rust/crates/vantage-services/src/miner.rs`). | **`[VERIFIED]`** | `tests/e2e/test_cheater_miner_e2e.py` `test_cheater_miner_fraction_05_gets_zero_and_decays` (real uvicorn canary + organic origin + 2 signed miners, honest weight `> 0.9`, cheater `0.000`, EMA non-increasing to `0.0`; run by `make e2e`); Rust `stage_b_hardening_tests.rs` `test_cheater_miner_fraction_05_gets_zero_with_headerless_canary`; `tests/unit/security/test_adversarial_matrix.py` `test_canary_failure_revokes_verified_region_and_resets_ema_to_zero`; `tests/unit/core/test_reward_audit.py`. |
| **8** | **Post-Slash UID Rotation / Hotkey Recycling** | `uid_hotkeys` (persisted in `validator_state.json`) is synced from the metagraph every step (`subnet/validator.py`) and from evaluation bindings; `observe_uid_hotkey` (`subnet/validator.py`) resets `ema_scores`, `weights`, `_verified_regions`, `region_claim_status`, `_observed_prefixes`, `_axon_observed_ips`, `_network_witnesses`, telemetry and penalties (`_reset_uid_state`) the moment a new hotkey takes the UID. Rust parity: `observe_uid_hotkey` (`rust/crates/vantage-services/src/validator/mod.rs`), `uid_hotkeys` persisted in `state.rs`. | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py` `test_new_hotkey_on_uid_resets_score` (EMA AND verified region reset, persisted across restart); Rust `stage_b_hardening_tests.rs` `test_new_hotkey_on_uid_resets_score`; `tests/unit/security/test_adversarial_matrix.py`; `tests/unit/core/test_reward_audit.py`. |
| **9** | **Fake Low Latency Self-Reporting** | `LATENCY_FLOOR_MS = 800.0` (`subnet/reward.py`) caps speed bonuses, and `default_scorer` uses only validator-measured `observed_latency_ms`; when it is missing the latency is pinned to the challenge deadline (zero speed credit), never the miner's `resp.latency_ms`, on every path including `expected_bindings is None` (`subnet/validator.py`; Rust `rust/crates/vantage-services/src/validator/mod.rs`). | **`[VERIFIED]`** | `tests/unit/security/test_stage_b_protocol_hardening.py` `test_fake_latency_ignored` (miner claims `1.0 ms`, validator observes `4500.0 ms`; `None` fails closed); Rust `stage_b_hardening_tests.rs` `test_fake_latency_ignored`; `tests/unit/core/test_incentive.py`. |
| **10** | **Validator Weight Copying & Minority Collusion** | Bittensor **Commit-Reveal v3 (`CRv3` / `bittensor-drand`)** + **Yuma3** on NetUID 682, modeled in `simulator/yuma_sim.py` (`kappa = 0.50` stake-weighted median clipping `W_bar_ij = min(W_ij, W_c_j)`). Weights go out as `client.execute(bt.SetWeights(..., version_key=SPEC_VERSION), wallet)` / `bt.CommitWeights` (`subnet/validator.py`, `SPEC_VERSION = 2010` at `subnet/protocol.py`); no private SDK client, no top-level helper, no `version_key=0`. | `[VERIFIED]` | `tests/e2e/test_wave7_protocol_and_yuma.py`; `tests/unit/core/test_detector_and_chain.py` `test_bittensor_v11_validator_step_weights_and_serve_axon` (real `bt.SetWeights` intent, `version_key == SPEC_VERSION`) and `test_validator_plain_and_crv3_timelocked_weights_commit`. |
| **11** | **NaN / Inf / Negative / Bool Numeric Poisoning** | `_finite01` and `_is_finite_number` (`subnet/reward.py`) reject `NaN`, `+Inf`, `-Inf`, negative latencies, and Python `bool` subclasses in `passes_hard_gate`, `compute_speed_score`, `score_response`, `normalize_weights`, and `_normalise_weight_vector`. | `[VERIFIED]` | `tests/unit/core/test_reward_audit.py` `test_nan_and_inf_fail_closed_no_nan_to_one_trap`; `test_nan_inf_scoring_fields_and_tier_bounds`; `test_unknown_asn_tier_fails_closed_to_zero`. |
| **12** | **Validator Memory / CPU DoS via Oversized or Nested Payloads** | `_result_payload_within_bounds` (`subnet/validator.py`), streaming `MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_RESULT_DEPTH = 8`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072`, `MAX_ISSUED_CHALLENGES = 512`, `MAX_SEEN_NONCES = 8192`, LRU `MAX_LAST_PROBED = 10_000` (`subnet/validator.py`). | `[VERIFIED]` | `tests/unit/security/test_adversarial_matrix.py`; `test_query_http_miners_streaming_body_cap_and_none_uid_binding_alignment`; `tests/unit/security/test_stage_b_protocol_hardening.py` `test_last_probed_is_lru_bounded`; Rust `stage_b_hardening_tests.rs` `test_last_probed_is_lru_bounded_and_cheat_schedule`. |
| **13** | **Organic-vs-Canary Traffic Fingerprinting** | Canary `task_type` is masked as `"live_probe"` (`subnet/validator.py`) and canary and organic probes use the same `VantageProbeSynapse` format and tier (`tier2_browser`: Rust `CLUSTER_PROBE_TIER`, `rust/crates/vantage-services/src/cluster.rs`, matching gateway `/v1/scan`). Miners no longer match hosts against `VANTAGE_CANARY_HOSTS` or add `X-Vantage-Region` / `X-Vantage-Nonce`: that legacy hook only runs under the explicit local-test flag `VANTAGE_CANARY_TEST_HOOK=1` / `MinerConfig.canary_test_hook` (`subnet/miner.py`; `rust/crates/vantage-services/src/miner.rs`). Each miner gets its own canary URL with an opaque slug whose hotkey-bound beacon the validator registers on its canary origin (`CanaryBeaconRegistry`, `subnet/canary.py`; Rust `CanaryRegistry` + `canary_router_with_registry`, `rust/crates/vantage-services/src/canary.rs`). | **`[VERIFIED]`** | `tests/unit/security/test_p1_consensus_integrity.py` `test_python_caller_guard_ed25519_parity_and_probe_header_hygiene` (canary request headers identical to organic by default); `tests/unit/core/test_hydrogen_audit_fixes.py` `test_run_validator_step_external_egress_witness_url_and_embedded_attestation` (header-less registry canary, no `x-vantage-*` headers sent); `tests/e2e/test_cheater_miner_e2e.py`; Rust `stage_b_hardening_tests.rs`; `tests/e2e/test_wave7_protocol_and_yuma.py`. |
| **14** | **Cross-`/24` Relay Mirror / Shared Witness Collusion** | `compute_collusion_clusters` + `compute_collusion_factors` (`subnet/reward.py`; Rust `rust/crates/vantage-core/src/reward.rs`) link distinct-prefix miners that return byte-identical volatile HTML which differs from the validator baseline, or that share one witness artifact, and apply `1/N` before `^2` sharpening; honest structural consensus and baseline-matching static pages are exempt. Telemetry: `collusion_clusters_last_step`, `collusion_clusters_total`, per-miner `collusion_factor`. | **`[VERIFIED]`** | `tests/unit/security/test_mechanism_v2_red_team.py` `test_attack_02_cross_prefix_relay_mirror_crushed`; `test_attack_03_duplicate_witness_artifact`; `test_attack_04_honest_structural_consensus_zero_false_penalty`; `test_evaluate_step_reports_reserve_burn_collusion_and_fp_telemetry`; Rust `rust/crates/vantage-core/tests/core_parity_tests.rs`; parity `tests/unit/core/test_mechanism_v2_parity.py`. |
| **15** | **False-Positive Spam & Mediocrity Scaling** | `FALSE_POSITIVE_TRUST_PENALTY = 0.50` with `C_detect = 0.0` (`subnet/reward.py`, `score_response`); validator ground truth from canary verdicts, verified DeFi origins and reproducible `phishing_risk` analysis (`subnet/validator.py`); quality-floored reserve burn to UID 0 so mediocre or unverified cohorts cannot be normalized up to `100%` (`apply_reserve_burn`, `subnet/reward.py`). | **`[VERIFIED]`** | `tests/unit/security/test_mechanism_v2_red_team.py` `test_attack_09_false_positive_spam_loses_to_honest_clean`; `test_attack_15_phishing_spam_on_benign_docs_is_false_positive`; `test_decoy_canary_flagged_malicious_is_false_positive_and_truth_stays_validator_side`; `test_attack_05_datacenter_farm_cannot_absorb_full_emissions`; `test_attack_07_zero_hard_gate_pass_burns_everything`; Rust `rust/crates/vantage-core/tests/core_parity_tests.rs`; TS `web/tests/yuma-mirror-mechanism-v2.test.mjs`. |
| **16** | **Fixed Verdict Without Looking** | `detection_skill` (`subnet/reward.py`; Rust `rust/crates/vantage-core/src/reward.rs`; TS `detectionSkill`) multiplies pay by recall plus specificity minus one on blind canaries, so always "clean", always "malicious" and a coin flip have an expected factor of zero (Section 3.8). | `[VERIFIED]` | `tests/e2e/test_detection_skill_e2e.py` `test_a_fixed_verdict_earns_nothing_and_an_honest_one_keeps_full_skill`; `tests/unit/core/test_mechanism_v2_parity.py` `test_detection_skill_zero_drift`. |

---

## 5. `18% / 41% / 41%` Emission Split Rationale & Yuma Consensus Collusion Proof

Under Bittensor Dynamic TAO (dTAO), subnet emissions split **`18%` Subnet Owner / `41%` Validators / `41%` Miners**. This split matches Vantage's operational cost structure and adversarial security requirements:

1. **Miners (`41%`):** Compensates globally distributed residential and mobile home-lab operators (`$5 - $15/mo` incremental power/bandwidth, zero GPU required) across APAC, LATAM, and EU. Because `VANTAGE_TIER_MULTIPLIERS` pays `1.0x` for verified residential/mobile ASNs vs `0.25x` for datacenter VPS farms (`subnet/reward.py`) and `/24` (`IPv4`) + `/48` (`IPv6`) Sybil clones decay by `1/k` prior to `^2` sharpening (`WEIGHTS_POWER = 2.0`), honest single-prefix residential miners capture dominant miner-pool share at positive ROI even under conservative Alpha pricing (see sensitivity table in [`docs/economics.md`](economics.md)).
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
  - `tests/e2e/test_wave7_protocol_and_yuma.py` (`test_yuma_consensus_clips_colluding_minority_validator`)
  - `tests/e2e/test_wave7_protocol_and_yuma.py` (`test_yuma_consensus_simulation_and_crv3_penalizes_weight_copier`)

---

## 6. Honest Limitations & Threat Model

Vantage explicitly documents residual risks and implementation boundaries rather than claiming solved problems:

1. **Commercial Residential Proxy Pools (Residual Threat):** A well-funded adversary purchasing access to commercial residential proxy networks routing through real consumer ISPs can bypass static ASN/CIDR datacenter lists (`DATACENTER_ASNS` / `DATACENTER_CIDRS`). Vantage compresses proxy-farm ROI via `/24` IPv4 + `/48` IPv6 `1/k` decay, `^2` sharpening, `800 ms` latency floor, PBQC relativistic RTT bounds (`200 km/ms` fiber speed + `1.35` meander), cold-start EMA ramp-up (`prior = 0.0` on epoch 2+), and canary resets, but physical hardware residency proofs remain a Phase 4 research problem.
2. **MPC-TLS Provenance vs. Zero-Knowledge IP Hiding:** `vantage-tlsn` (`rust/tlsn-witness`, `tlsn v0.1.0-beta.1`) proves **cryptographic HTTP response provenance and integrity** (the target TLS 1.2 server actually returned the exact bytes bound to `X-Vantage-Nonce` and attested by the validator's notary key, with selective redaction of sensitive headers like `User-Agent` and `Set-Cookie`). It is **not** a zero-knowledge proof of physical IP geolocation, and it currently supports TLS 1.2 servers (requiring `--max-recv` sized to response length, ~`1.3 s` at 16 KiB / ~`18.8 s` at 160 KiB).
3. **Rust vs. Python TLSN Prover Scope:** Rust miners (`vantage-services`) produce `vantage-tlsn` witnesses on `https://` targets when `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` are configured, and **both Rust and Python validators** verify and score them identically against the 20-vector test fixture (`tests/fixtures/tlsn_witness_vectors.json`). The Python miner (`subnet/miner.py`) does not yet produce TLSNotary witnesses directly (planned for Phase 4; missing witnesses score `Q_evid = 0.5` when notary keys are configured).
4. **Canary Origin Rotation Requirement:** The embedded origin sends no canary marker (no host list, no canary-only headers, same tier, opaque URLs, no telltale text). A miner can still learn a canary origin's hostname over time, so production validators must keep rotating validator-controlled canary origins across neutral public hosts; this is an operational requirement, not something code alone can guarantee.
5. **External Testnet & Egress Operational Gates:** On NetUID 682, live dual-validator CRv3 commits, Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`), and all Track 1 on-chain hyperparameters (`commit_reveal_weights_enabled=True`, `commit_reveal_period=1`, `yuma3_enabled=True`, `liquid_alpha_enabled=True`, `weights_version=2010`, `immunity_period=5000`) are **LIVE** (`scripts/ops/testnet_ops.py configure-crv3`). Remaining operational items before final judging: re-registering UID 2/3 onto independent coldkeys, keeping `bt.ServeAxon` miners live on a routable public IP, and provisioning Gate 3 multi-region egress hosts.
6. **Miner `active` Flag vs `ServeAxon`:** The periodic axon refresh keeps each miner's on-chain axon record fresh, but Subtensor computes the metagraph `active` flag from `LastUpdate`, which only `set_weights` / commit-reveal advances. Miner UIDs that never set weights (UID 6 and UID 7 included) can therefore show `active = False` after `activity_cutoff` blocks. In Yuma this mask applies to stake, so it affects validator consensus and dividends; miner incentive comes from validator weights and does not depend on the miner's own `active` flag.
7. **Embedded Canary Reachability and Relay Re-Fetch:** The embedded canary origin is only useful when miners can reach it, so production validators must expose `--canary-bind` (default `0.0.0.0:8090`) and set `--canary-public-url` or `VANTAGE_EXTERNAL_IP`; without either the embedded origin stays off (`embedded_canary_disabled`), because an unreachable canary would fail every honest miner. The live NetUID 682 telemetry therefore only shows rising `canary_challenges_total` once a validator runs with one of these set and port `8090` open. The mirror detector targets relays that share one fetch. A relay that re-fetches the page separately for every miner pays the per-region fetch cost and is then bounded by the Sybil, ASN, geo-RTT and canary defenses instead.
