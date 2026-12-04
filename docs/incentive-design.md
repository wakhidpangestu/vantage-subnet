# Incentive Mechanism Design (30% Judging Weight)

This specification documents the exact reward, consensus, anti-Sybil, and anti-gaming rules implemented in `subnet/reward.py` and `subnet/validator.py`, followed by an explicit threat model separating implemented defenses from Phase 3/4 operational hardening.

---

## 1. Hard Gate (`passes_hard_gate` in `subnet/reward.py`)

Every miner observation must pass four mandatory, fail-closed checks or immediately score **`0.0`** (non-finite inputs such as `NaN`, `Inf`, or boolean values also fail closed to `0.0`):

1. **Cryptographic & Evidence Integrity (`evidence_valid == True`):**
   - Valid sr25519 hotkey signature (`allow_hmac=False` strictly enforced in Bittensor mode) bound to `expected_hotkey` and canonical SHA-256 `evidence_hash` covering immutable challenge fields (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
   - Payload passes structural bounds (`MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_DRAINER_SIGNALS = 32`, `MAX_RPC_CALLS = 64`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`).
   - Validator independently re-parses `evidence_html` via `drainer_parser.analyze_html()` and verifies `dom_hash` matches the HTML rather than trusting miner-reported verdicts.
2. **Canary Integrity (`canary_passed == True`):**
   - Miner passes rotating validator canary challenges (server-side `<meta name="vantage-beacon">` tag, with zero beacon secret sent in the challenge payload). Failing a canary trap also resets the miner's EMA to `0.0`.
3. **Geographic Gate (`geo_score >= 0.70`):**
   - Controlled by `GEO_GATE_THRESHOLD = 0.70`. Verified region match scores `1.0`; explicit dev-only `--allow-unverified-geo` scores `0.75`; unverified or mismatched region scores `0.50` and fails the Hard Gate.
4. **Bounded Latency (`0.0 <= latency_ms <= max_latency_ms`):**
   - Tier-1 fast HTTP probe bound: `5000 ms`.
   - Tier-2 / `playwright_readonly` browser probe bound (`DEFAULT_MAX_LATENCY_MS`): `12000 ms`.
   - Validator measures end-to-end RTT on the validator side so miners cannot self-report fake low latencies.

---

## 2. 5-Factor Weighted Score & Vantage Tier Multiplier (`score_response`)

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

Each numeric factor is clamped cleanly to `[0.0, 1.0]` via `_finite01()` (immune to Python's `min(1.0, NaN) == 1.0` pitfall), and the final score is bounded to `[0.0, 1.0]` rounded to 6 decimal places.

### Vantage Tier Multipliers (`VANTAGE_TIER_MULTIPLIERS`)
- `residential`: **`1.0`**
- `mobile`: **`1.0`**
- `datacenter`: **`0.25`**
- Any unknown, empty, or non-string `asn_tier`: **`0.0` (fail closed)**

Genuine residential and mobile vantage points earn a **4x reward advantage** over datacenter/VPS nodes while allowing transparent VPS miners to participate cleanly on testnet without falsifying their ASN class.

### Bounded Latency Score (`compute_speed_score`)
- Latency floor `LATENCY_FLOOR_MS = 800.0 ms`.
- Any probe completing in `<= 800.0 ms` receives `speed_score = 1.0`.
- Above `800.0 ms`, `speed_score` decays linearly to `0.0` at `max_latency_ms`:
  `speed_score = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`
- **Design rationale:** An ultra-low-ping datacenter proxy (`150 ms`) gets zero speed advantage over an authentic residential ISP connection (`750 ms`).

---

## 3. Anti-Sybil, Equivocation, Consensus & WAF Controls

### Prefix-Level `/24` Sybil Decay (`compute_sybil_factors`)
- All submissions sharing the same `ip_prefix_hash` (when both `ip_prefix_hash` and `dom_hash` are present) decay by **`1 / k`**, where `k` is the total count of submissions from that `/24` prefix in the challenge round.
- Crucially, decay applies **by `ip_prefix_hash` regardless of `dom_hash`**: an attacker operating `k` miner UIDs inside one `/24` block cannot evade Sybil decay by mutating or varying `dom_hash` across clones.
- Distinct `/24` prefixes reaching the same verdict incur **zero Sybil penalty** (`sybil_factor = 1.0`) and are rewarded via cross-`/24` consensus.

### Cross-`/24` Regional Consensus & Equivocation Rejection (`compute_consensus_scores`)
Within each `(region_key, prefix_key)` per challenge:
- **Prefix Equivocation Rejection (`0.0`):** If multiple UIDs (or submissions) from the same `(region, prefix)` report conflicting `dom_hash` values for the same challenge, that prefix is marked conflicted and every submission from that `(region, prefix)` receives **`consensus_score = 0.0`**.
- **Uncorroborated Minority Cap (`0.50`):** If only **1** distinct non-conflicted `/24` prefix responds in a region, `consensus_score` is capped at `UNCORROBORATED_MINORITY_CONSENSUS = 0.50`. This rewards legitimate lone zero-day regional sightings without allowing a single unverified prefix to claim full consensus weight.
- **Corroborated Multi-`/24` Consensus (`agreed / total_prefixes`, up to `1.0`):** When `>= 2` distinct non-conflicted `/24` prefixes respond in a region, each non-conflicted prefix receives the fraction of distinct prefixes agreeing with its `dom_hash` (`1.0` on unanimous agreement).

### Verified WAF Partial Credit (`status_class == "waf_blocked"`)
- Real drainer infrastructure frequently sits behind Cloudflare or regional WAFs. Rather than forcing miners to attempt prohibited WAF bypasses or slashing them unfairly, `score_response` grants a bounded partial score:
  `S_waf = WAF_PARTIAL_SCORE * tier_multiplier * sybil_factor` (`0.30 * tier_multiplier * sybil_factor`).
- **Anti-403-Farming Guardrails (`subnet/validator.py`):** A `waf_blocked` claim is accepted *only* if:
  1. HTTP status code is in `VALID_WAF_HTTP_STATUS = {403, 429, 503}`.
  2. `evidence_html` is present (when `require_verifiable_evidence=True`), its `dom_hash` matches, and `analyze_html(evidence_html).is_malicious` is `False`.
  3. The bounded `0.30` ceiling ensures honest detection (`0.80 - 1.00`) strictly dominates passive WAF-block farming, while `sybil_factor` still decays same-`/24` clusters.

---

## 4. Epoch Aggregation, Canary Reset & Weight Quantization

1. **Exponential Moving Average (`compute_epoch_ema`):**
   - `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)` (`alpha = 0.20`).
   - **Canary Failure Reset:** If `canary_passed == False`, the miner's EMA is reset immediately to **`EMA_i(t) = 0.0`** (wiping accumulated reputation).
   - Off-metagraph UIDs are pruned and missed active UIDs decay in `BaseValidator`.
2. **Power Sharpening & Zero-Total Safety (`normalize_weights`):**
   - Positive EMA scores are sharpened by `score ** 1.5` (`sharpen_power = 1.5`) and normalized over `WEIGHT_UNITS = 1_000_000` integer units so weights sum to `1.0` without floating-point drift.
   - **Zero-Total Guard:** If every miner fails (`total <= 0.0` or non-finite), `normalize_weights` returns **`0.0` across all UIDs** rather than distributing uniform weights to bad actors.
3. **Normalized `u16` Chain Quantization (`_normalise_weight_vector` in `subnet/validator.py`):**
   - Float weights are mapped to integer `u16` scale (`0..65535`) using largest-remainder rounding so weights sum cleanly to `65535` without promoting zero-score miners to non-zero weight `1`.
   - `bt.set_weights` results explicitly separate `submitted`, `included` (block hash present), and `finalized` states.

---

## 5. Threat Model & Hardening Roadmap

Every anti-gaming mechanism has boundaries. The table below states clearly what is enforced in code today versus what requires Phase 3/4 operational infrastructure.

| Attack Vector | Current Defense (Implemented in Wave 6) | Residual Risk & Phase 3/4 Hardening Roadmap |
| :--- | :--- | :--- |
| **Forged `rpc_calls` / Fake Drainer Labels** | Validator re-parses `evidence_html` with prose-safe `drainer_parser`; unattested `rpc_calls` are ignored for scoring and stored only as unverified metadata unless signed by `sign_runtime_witness` / `verify_runtime_witness`. | External `<script src>` fetches are not yet re-fetched by the static parser; Phase 3/4 extends trusted runtime witness signing inside attested sandbox workers. |
| **Canary Detection & Selective Honesty** | Rotating validator canary URLs embed a server-side `<meta name="vantage-beacon">` tag; no beacon secret is sent in `VantageProbeSynapse`. Failing any canary resets `EMA_i(t) = 0.0`. | A single-host local canary (`127.0.0.1:8090`) is distinguishable by URL/IP during local demos. Phase 3/4 deploys rotating canary domains on neutral CDN/VPS origins blended into normal B2B scan traffic so miners cannot fingerprint canary requests, while isolating baseline fetches from canary origin signaling. |
| **Self-Reported ASN / Datacenter Masquerading as Residential** | `VANTAGE_TIER_MULTIPLIERS` fails closed (`0.0`) on unknown tiers; `network_witness` records `axon_observed_ip`, `external_witness_egress_ip`, and `axon_matches_egress`; `verify_egress_witness` validates cryptographic attestations; `canary_beacon_passed` is kept strictly separate from `egress_verified`. | Currently `asn_tier` in `VantageProbeSynapse` is miner-declared until validator-side ASN resolution is bound to verified egress IPs. Phase 3/4 adds validator-side MaxMind/IPinfo/BGP ASN lookup against externally witnessed egress IPs, automatically overriding `asn_tier` to `datacenter` (`0.25x`) whenever observed egress belongs to a hosting/cloud ASN. |
| **Commercial Residential Proxy-Pool Arbitrage** | Prefix-level `/24` Sybil decay (`1/k` regardless of `dom_hash`), cross-`/24` consensus requirement (`>= 2` prefixes for `1.0`), and `800ms` latency floor reduce proxy-farm ROI. | Without external witness infrastructure, a miner on a VPS could route probes through rented residential proxy pools while keeping its Axon on a datacenter IP. Phase 3/4 enforces `axon_matches_egress` scoring penalties, RTT/TCP-fingerprint consistency checks against validator-side external egress witnesses, and long-horizon ASN stability bonuses. |
| **Runtime Witness Attestation Forgery** | `verify_runtime_witness` and `verify_egress_witness` verify HMAC or sr25519 keypair signatures with `MAX_WITNESS_AGE_S = 300s`, bound to `(uid, hotkey, nonce)`. | Operational deployment requires validator-controlled external witness endpoints across APAC/EU/LATAM and hardened container key management (or TEE/Nitro Enclave attestation post-mainnet). |
| **Validator Weight Copying** | Independent validator canary sets and per-validator challenge nonces create divergent epoch score vectors when validators run active probes. | Without on-chain commit-reveal, lazy validators could copy weights from honest validators after `set_weights`. Phase 3 enables Bittensor **Commit-Reveal Weights (CRv3)** subnet hyperparameters on the live Testnet NetUID so weight vectors remain concealed until the reveal interval. |
| **Unauthorized `/probe` Abuse & Replay** | `CallerGuard` (`subnet/auth.py`) enforces fail-closed sr25519 validator request signatures, `payload_digest` binding, `60s` clock skew, consumed-nonce replay rejection, and per-caller rate/target budgets (`429`). | Phase 3/4 wires live Subtensor metagraph validator-permit + stake refresh into `CallerPolicy` so miners automatically track validator set rotations without manual allowlist updates. |
