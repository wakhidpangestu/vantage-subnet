# Incentive Mechanism Design (30% Judging Weight)

This specification documents the exact reward, consensus, ASN verification, anti-Sybil, and Yuma CRv3 rules implemented identically across the Rust core (`rust/crates/vantage-core`) and the Python bridge (`subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`, `simulator/yuma_sim.py`), followed by an explicit threat model separating implemented defenses from Phase 3/4 external infrastructure.

---

## 1. Hard Gate (`passes_hard_gate` in `vantage-core` & `subnet/reward.py`)

Every miner observation must pass four mandatory, fail-closed checks or immediately score **`0.0`** (non-finite inputs such as `NaN`, `Inf`, or boolean values also fail closed to `0.0`):

1. **Cryptographic & Evidence Integrity (`evidence_valid == True`):**
   - Valid sr25519 hotkey signature (`allow_hmac=False` strictly enforced in Bittensor mode; `subtle::ConstantTimeEq` for HMAC local gateway verification) bound to `expected_hotkey` and canonical SHA-256 `evidence_hash` covering immutable challenge fields (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
   - Payload passes structural bounds (`MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_DRAINER_SIGNALS = 32`, `MAX_RPC_CALLS = 64`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`).
   - Validator independently re-parses `evidence_html` via `drainer_parser` and verifies `dom_hash` matches the HTML rather than trusting miner-reported verdicts.
2. **Canary Integrity (`canary_passed == True`):**
   - Miner passes rotating validator canary challenges (server-side `<meta name="vantage-beacon">` tag, with zero beacon secret sent in the challenge payload). Failing a canary trap also resets the miner's EMA to `0.0`.
3. **Geographic Gate (`geo_score >= 0.70`):**
   - Controlled by `GEO_GATE_THRESHOLD = 0.70`. Verified region match scores `1.0`; explicit dev-only `--allow-unverified-geo` scores `0.75`; unverified or mismatched region scores `0.50` and fails the Hard Gate.
4. **Bounded Latency (`0.0 <= latency_ms <= max_latency_ms`):**
   - Tier-1 fast HTTP probe bound: `5000 ms`.
   - Tier-2 / `playwright_readonly` browser probe bound (`DEFAULT_MAX_LATENCY_MS`): `12000 ms`.
   - Validator measures end-to-end RTT on the validator side so miners cannot self-report fake low latencies.

---

## 2. 5-Factor Weighted Score, Vantage Tier Multiplier & ASN Verifier

For observations passing `passes_hard_gate`:

```text
S_i = (
    0.35 * correctness
  + 0.25 * geo_score
  + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
  + 0.10 * evidence_quality
  + 0.10 * speed_score
) * tier_multiplier * sybil_factor
```

Each numeric factor is clamped cleanly to `[0.0, 1.0]`, and the final score is bounded to `[0.0, 1.0]` rounded to 6 decimal places.

### Vantage Tier Multipliers (`VANTAGE_TIER_MULTIPLIERS`) & Validator ASN Verifier (`subnet/asn_verifier.py`)
- `residential`: **`1.0`**
- `mobile`: **`1.0`**
- `datacenter`: **`0.25`**
- Any unknown, empty, or non-string `asn_tier`: **`0.0` (fail closed)**
- **Automated Datacenter Override (`classify_miner_asn_tier` in `subnet/asn_verifier.py`):**
  - `BaseValidator.default_scorer` and `evaluate_step` resolve the miner's observed IP (from external egress witness or metagraph Axon) and claimed ASN against `DATACENTER_ASNS` (AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle), `DATACENTER_CIDRS`, and optional `VANTAGE_ASN_DB_PATH` JSON overrides.
  - Any datacenter IP or cloud ASN is automatically overridden to `"datacenter"` (`0.25x`) regardless of whether the miner self-reported `"residential"` or `"mobile"`.

### Bounded Latency Score (`compute_speed_score`)
- Latency floor `LATENCY_FLOOR_MS = 800.0 ms`.
- Any probe completing in `<= 800.0 ms` receives `speed_score = 1.0`.
- Above `800.0 ms`, `speed_score` decays linearly to `0.0` at `max_latency_ms`:
  `speed_score = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`

---

## 3. Anti-Sybil, Equivocation, Consensus & WAF Controls

### Prefix-Level `/24` Sybil Decay (`compute_sybil_factors`)
- All submissions sharing the same `ip_prefix_hash` decay by **`1 / k`**, where `k` is the total count of submissions from that `/24` prefix in the challenge round, **regardless of `dom_hash`**.
- Distinct `/24` prefixes reaching the same verdict incur **zero Sybil penalty** (`sybil_factor = 1.0`).

### Cross-`/24` Regional Consensus & Equivocation Rejection (`compute_consensus_scores`)
Within each `(region_key, prefix_key)` per challenge:
- **Prefix Equivocation Rejection (`0.0`):** Conflicting `dom_hash` values from the same `(region, prefix)` in one challenge receive **`consensus_score = 0.0`**.
- **Uncorroborated Minority Cap (`0.50`):** A lone non-conflicted `/24` prefix in a region is capped at `0.50`.
- **Corroborated Multi-`/24` Consensus (up to `1.0`):** When `>= 2` distinct non-conflicted `/24` prefixes respond, each receives the fraction of distinct prefixes agreeing with its `dom_hash`.

### Verified WAF Partial Credit (`status_class == "waf_blocked"`)
- Verified `waf_blocked` responses (`HTTP 403/429/503` + matching `dom_hash` on non-malicious HTML) earn `0.30 * tier_multiplier * sybil_factor`, preventing unfair slashing behind Cloudflare while preventing `403` farming.

---

## 4. Epoch Aggregation, Canary Reset, Weight Quantization & Yuma CRv3

1. **Exponential Moving Average (`compute_epoch_ema`):** `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`. Failing a canary immediately resets `EMA_i(t) = 0.0`.
2. **Power Sharpening & Zero-Total Safety (`normalize_weights`):** Positive EMA scores are sharpened by `score ** 1.5` and normalized over `1_000_000` integer units; if all miners fail, all weights return `0.0`.
3. **Normalized `u16` Chain Quantization (`_normalise_weight_vector`):** Float weights map to integer `u16` (`0..65535`, summing to `65535`) via largest-remainder rounding without promoting zero-score miners to `1`.
4. **Multi-Validator Yuma & Commit-Reveal v3 (`simulator/yuma_sim.py`):**
   - `run_yuma_consensus_simulation` models stake-weighted median clipping against colluding minority validators, and `compare_crv3_weight_copying` verifies that Commit-Reveal v3 (`CRv3` / `bittensor-drand`) eliminates copy-validator alpha capture (`scripts/testnet_ops.py configure-crv3` configures CRv3 on chain).

---

## 5. Threat Model & Operational Status

| Attack Vector | Defense Implemented in Rust & Python | External Infra Needed in Phase 3/4 |
| :--- | :--- | :--- |
| **Forged `rpc_calls` / Fake Labels** | Validator re-parses `evidence_html` with prose-safe `drainer_parser`; unattested `rpc_calls` are never scored unless signed via `sign_runtime_witness` / `verify_runtime_witness`. | Live container runtime attestation on distributed hosts. |
| **Canary Detection & Selective Honesty** | Rotating canary kits (`/`, `/permit2-kit`, `/seaport-kit`) embed `<meta name="vantage-beacon">` without leaking secrets; failing any canary resets `EMA_i(t) = 0.0`. | Deploy neutral public canary origins blended into B2B traffic. |
| **Self-Reported ASN / Datacenter Spoofing** | `subnet/asn_verifier.py` automatically overrides `DATACENTER_ASNS`, `DATACENTER_CIDRS`, and `VANTAGE_ASN_DB_PATH` entries to `datacenter` (`0.25x`); `egress_verified` is kept strictly separate from `canary_beacon_passed`. | Deploy `scripts/egress_witness_server.py` on 2-3 physical hosts so `external_witness_egress_ip` is verified on live public traffic. |
| **Commercial Proxy-Pool Arbitrage** | Prefix-level `/24` Sybil `1/k` decay, cross-`/24` consensus requirement (`>= 2` prefixes for `1.0`), and `800ms` latency floor reduce proxy-farm ROI. | Enforce `axon_matches_egress` and multi-region physical witness corroboration on Testnet. |
| **Validator Weight Copying** | `simulator/yuma_sim.py` models Yuma clipping + CRv3 weight-copying penalty; `scripts/testnet_ops.py configure-crv3` prepares CRv3 (`bittensor-drand`) hyperparameters. | Enable CRv3 on the live funded Bittensor Testnet NetUID. |
| **Unauthorized `/probe` Abuse & Replay** | `CallerGuard` (`subnet/auth.py`) enforces sr25519 hotkey signatures, `payload_digest`, `60s` clock skew, nonce replay defense, and caller budgets (`429`); Rust uses `subtle::ConstantTimeEq`. | Wire live Testnet metagraph validator permits on public NetUID. |
