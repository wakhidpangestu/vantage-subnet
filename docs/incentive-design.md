# Incentive Mechanism Design (30% Judging Weight)

This specification documents the exact reward, consensus, ASN verification, anti-Sybil, and Yuma CRv3 rules implemented identically across the Rust core (`rust/crates/vantage-core`) and the Python bridge (`subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`, `simulator/yuma_sim.py`), followed by an explicit threat model separating implemented defenses from Phase 3/4 external infrastructure. For the formal verifier-vs-solver asymmetric cost proof, full 16-row Attack -> Defense -> Test matrix, mechanism v2 (reserve burn, blind canary rotation, anti-collusion, false-positive penalty), and `18% / 41% / 41%` dTAO emission rationale, see [`docs/mechanism.md`](mechanism.md).

---

## 1. Hard Gate (`passes_hard_gate` in `vantage-core` & `subnet/reward.py`)

Every miner observation must pass five mandatory, fail-closed checks or immediately score **`0.0`** (non-finite inputs such as `NaN`, `Inf`, or boolean values also fail closed to `0.0`):

1. **Cryptographic & Evidence Integrity (`evidence_valid == True`):**
   - Valid sr25519 hotkey signature (`allow_hmac=False` strictly enforced in Bittensor mode; `subtle::ConstantTimeEq` for HMAC local gateway verification) bound to `expected_hotkey` and canonical SHA-256 `evidence_hash` covering immutable challenge fields (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
   - Payload passes structural bounds (`MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_DRAINER_SIGNALS = 32`, `MAX_RPC_CALLS = 64`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`).
   - Validator independently re-parses `evidence_html` via `drainer_parser` and verifies `dom_hash` matches the HTML rather than trusting miner-reported verdicts.
2. **Canary Integrity (`canary_passed == True`):**
   - Miner passes rotating validator canary challenges (a per-miner beacon in the page, which its signed copy must contain, with zero beacon secret sent in the challenge payload). Failing a canary trap also resets the miner's EMA to `0.0`.
3. **Geographic Gate (`geo_score >= 0.70`):**
   - Controlled by `GEO_GATE_THRESHOLD = 0.70`. Verified region match scores `1.0`; explicit dev-only `--allow-unverified-geo` scores `0.75`; unverified or mismatched region scores `0.50` and fails the Hard Gate.
4. **Bounded Latency (`0.0 <= latency_ms <= max_latency_ms`):**
   - Tier-1 fast HTTP probe bound: `5000 ms`.
   - Tier-2 / `playwright_readonly` browser probe bound (`DEFAULT_MAX_LATENCY_MS`): `12000 ms`.
   - Validator measures end-to-end RTT on the validator side so miners cannot self-report fake low latencies.
5. **Usable Status (`status_class in ("ok", "waf_blocked")`):**
   - Any other status, such as an error or a timeout, scores `0.0`.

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

Before weights are squared, the EMA of `S_i` is multiplied by the miner's **detection skill** on blind canaries: recall on threats plus pass rate on clean pages, minus one, never below zero. A fixed verdict or a coin flip is worth nothing ([`mechanism.md` section 3.8](mechanism.md#38-detection-skill-looking-is-the-job)).

`discovery_novelty` is `0.5` by default. A validator that loads a public blocklist snapshot raises it to `0.75` for a confirmed finding no public list has, and to `1.0` when its own datacenter fetch missed the threat as well ([`mechanism.md` section 3.3](mechanism.md)).

Each numeric factor is clamped cleanly to `[0.0, 1.0]`, and the final score is bounded to `[0.0, 1.0]` rounded to 6 decimal places.

### Vantage Tier Multipliers (`VANTAGE_TIER_MULTIPLIERS`) & Validator ASN Verifier (`subnet/asn_verifier.py`)
- `residential`: **`1.0`** (when ASN/egress is verified; unverified `miner_claimed_unverified` residential/mobile claims are capped at `UNVERIFIED_CLAIM_MULTIPLIER = 0.50`)
- `mobile`: **`1.0`** (capped at `0.50` when `miner_claimed_unverified`)
- `datacenter`: **`0.25`**
- Any unknown, empty, or non-string `asn_tier`: **`0.0` (fail closed)**
- **Automated Datacenter Override (`classify_miner_asn_tier` in `vantage-core` & `subnet/asn_verifier.py`):**
  - `BaseValidator.default_scorer` and `evaluate_step` resolve the miner's observed IP (from external egress witness or metagraph Axon) and claimed ASN against `DATACENTER_ASNS` (26 major cloud/VPS/hosting ASNs across AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle, Contabo, LeaseWeb, M247, Scaleway, Alibaba/Aliyun, ColoCrossing/RackNerd, Kamatera, Hostinger, Cogent, myLoc, netcup, Datacamp/CDN77), `DATACENTER_CIDRS`, and optional `VANTAGE_ASN_DB_PATH` JSON overrides.
  - Any datacenter IP or cloud/VPS ASN is automatically overridden to `"datacenter"` (`0.25x`) regardless of whether the miner self-reported `"residential"` or `"mobile"`, and unverified claims (`miner_claimed_unverified`) are capped at `0.50x`.

### Bounded Latency Score (`compute_speed_score`)
- Latency floor `LATENCY_FLOOR_MS = 800.0 ms`.
- Any probe completing in `<= 800.0 ms` receives `speed_score = 1.0`.
- Above `800.0 ms`, `speed_score` decays linearly to `0.0` at `max_latency_ms`:
  `speed_score = clamp01(1.0 - (latency_ms - 800.0) / max(1.0, max_latency_ms - 800.0))`

---

## 3. Anti-Sybil, Equivocation, Consensus & WAF Controls

### Prefix-Level `/24` (IPv4) & `/48` (IPv6) Sybil Decay (`compute_sybil_factors`)
- `compute_ip_prefix_hash` buckets IPv4 addresses by `/24` and IPv6 addresses by **`/48`** (matching `ip_to_prefix_cidr`), preventing a cheap `/48` IPv6 VPS allocation from splitting into 65,536 `/64` Sybil identities.
- All submissions sharing the same `ip_prefix_hash` decay by **`1 / k`**, where `k` is the total count of submissions from that prefix in the challenge round, **regardless of `dom_hash`**.
- Submissions omitting `ip_prefix_hash` (`None` or blank) share the `"__unverified_prefix__"` bucket and decay by `1 / k` so multi-UID missing-prefix evasion cannot obtain a free `1.0` factor.
- Distinct prefixes reaching the same verdict incur **zero Sybil penalty** (`sybil_factor = 1.0`).

### Structural Dynamic DOM Consensus & Equivocation Rejection (`compute_consensus_scores`)
- **`structural_dom_hash` Dynamic-Page Consensus (`drainer.rs` & `drainer_parser.py`):** Strips HTML comments, volatile attributes (`nonce`, `data-nonce`, `data-request-id`, `data-ray-id`, `csrf[-_]?token`, `integrity`), dynamic query params (`?v=`, `?t=`, `?ts=`, `?nonce=`, `?cb=`), and 24+ hex/UUID tokens (`<TOK>`), normalizes whitespace/tags, and hashes with sorted `drainer_signals` + `is_malicious` so honest miners seeing different per-request CSP nonces or Cloudflare Ray-IDs cluster together cleanly instead of splitting consensus.
Within each `(region_key, prefix_key)` per challenge:
- **Prefix Equivocation Rejection (`0.0`):** Conflicting DOM hashes from the same `(region, prefix)` in one challenge receive **`consensus_score = 0.0`**.
- **Uncorroborated Minority Cap (`0.50`):** A lone non-conflicted prefix in a region is capped at `0.50`.
- **Corroborated Multi-Prefix Consensus (up to `1.0`):** When `>= 2` distinct non-conflicted prefixes respond, each receives the fraction of distinct prefixes agreeing with its `structural_dom_hash` / `dom_hash`.

### Verified WAF Partial Credit (`status_class == "waf_blocked"`)
- Verified `waf_blocked` responses (`HTTP 403/429/503` + matching `dom_hash` on non-malicious HTML) earn `0.30 * tier_multiplier * sybil_factor`, preventing unfair slashing behind Cloudflare while preventing `403` farming.

---

## 4. Epoch Aggregation, Canary Reset, Weight Quantization & Yuma CRv3

1. **Exponential Moving Average & Cold-Start Ramp-Up (`compute_epoch_ema`):** `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`. Failing a canary immediately resets `EMA_i(t) = 0.0`. On ongoing epochs (`previous_ema` non-empty, epoch 2+), brand-new or rotated UIDs not in `previous_ema` start from **`prior = 0.0`** (`new_ema = 0.20 * raw`), making post-slash UID rotation unprofitable.
2. **Power Sharpening & Zero-Total Safety (`normalize_weights`):** Positive EMA scores are sharpened by `score ** WEIGHTS_POWER` (`WEIGHTS_POWER = 2.0`, `subnet/reward.py`) and normalized over `1_000_000` integer units; if all miners fail, all weights return `0.0`.
3. **Normalized `u16` Chain Quantization (`_normalise_weight_vector`):** Float weights map to integer `u16` (`0..65535`, summing to `65535`) via largest-remainder rounding without promoting zero-score miners to `1`.
4. **Multi-Validator Yuma & Commit-Reveal v3 (`simulator/yuma_sim.py`):**
   - `run_yuma_consensus_simulation` models stake-weighted median clipping against colluding minority validators, and `compare_crv3_weight_copying` verifies that Commit-Reveal v3 (`CRv3` / `bittensor-drand`) eliminates copy-validator alpha capture (`scripts/ops/testnet_ops.py configure-crv3` configures CRv3 on chain).

---

## 5. Threat Model & Operational Status

| Attack Vector | Defense Implemented in Rust & Python | External Infra Needed in Phase 3/4 |
| :--- | :--- | :--- |
| **Forged `rpc_calls` / Fake Labels** | Validator re-parses `evidence_html` with prose-safe `drainer_parser`; unattested `rpc_calls` are never scored unless signed via `sign_runtime_witness` / `verify_runtime_witness`. | Live container runtime attestation on distributed hosts. |
| **Canary Detection & Selective Honesty** | The canary origin embedded in the Python validator (the one NetUID 682 uses) serves pages at unmarked `/<slug>` URLs, with the per-miner beacon in an ordinary `csrf-token` meta tag and no kit name. The Rust and standalone origins, for local runs, still use `/<kit>/<slug>` and a `vantage-beacon` tag; failing any canary resets `EMA_i(t) = 0.0`. | Deploy neutral public canary origins blended into B2B traffic. |
| **Self-Reported ASN / Datacenter Spoofing** | `vantage-core` & `subnet/asn_verifier.py` automatically override 26 cloud/VPS ASNs (`DATACENTER_ASNS`), `DATACENTER_CIDRS`, and `VANTAGE_ASN_DB_PATH` entries to `datacenter` (`0.25x`), cap `miner_claimed_unverified` claims at `0.50x`, and keep `egress_verified` separate from `canary_beacon_passed`. | Deploy `scripts/servers/egress_witness_server.py` on 2-3 physical hosts so `external_witness_egress_ip` is verified on live public traffic. |
| **Commercial Residential Proxy Farms (Residual Threat)** | IPv4 `/24` + IPv6 `/48` Sybil `1/k` decay, shared `__unverified_prefix__` bucketing, cross-prefix consensus (`>= 2` prefixes), `800ms` latency floor, cold-start EMA ramp-up (`prior = 0.0` on epoch 2+), PBQC relativistic RTT bounds, and behavioral/canary variance compress proxy-farm ROI. | Commercial residential proxy pools routing through genuine home IPs remain an honest residual threat; full physical residency hardware / 2PC-TLS (`vantage-tlsn` + Phase 4 `TranscriptCommitment`) attestation is documented in [`mechanism.md`](mechanism.md). |
| **Validator Weight Copying** | `simulator/yuma_sim.py` models Yuma clipping + CRv3 weight-copying penalty; `scripts/ops/testnet_ops.py configure-crv3` configures CRv3 (`bittensor-drand`). On-chain NetUID 682 hyperparameters are LIVE (`commit_reveal_weights_enabled=True`, `commit_reveal_period=1`, `yuma3_enabled=True`, `liquid_alpha_enabled=True`, `weights_version=2010`, `immunity_period=5000`) with dual-validator commits (Validator #2 `8616333-0008` revealed at round `34645029`; Validator #1 `8616375-0006` committed for round `34646471`). | Retire `UID 2` and `UID 3`, which share the owner coldkey. The subnet runs without a break since Dec 23, 2026, planned to Jan 23, 2027. |
| **Unauthorized `/probe` Abuse & Replay** | `CallerGuard` (`subnet/auth.py`) enforces sr25519 hotkey signatures, `payload_digest`, `60s` clock skew, nonce replay defense, and caller budgets (`429`); Rust uses `subtle::ConstantTimeEq`. | Wire live Testnet metagraph validator permits on public NetUID. |
