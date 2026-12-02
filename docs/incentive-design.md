# Incentive Mechanism Design (30% Judging Weight)

## 1. Hard Gate (`passes_hard_gate`)

Every observation must pass four mandatory conditions or score **`0.0`** immediately:

1. `evidence_valid == True` (valid hotkey signature + challenge `nonce` bound into `evidence_hash`)
2. `canary_passed == True` (no failure on rotating validator canary traps)
3. `geo_score >= 0.70` (egress matches expected ASN/region & RTT bounds)
4. `0.0 <= latency_ms <= max_latency_ms` (`5000` ms Tier-1 fast probe, `12000` ms Tier-2 headless probe)

## 2. Weighted Reward & Vantage Tier Multiplier (`score_response`)

For observations passing the Hard Gate:

`S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`

- **Vantage Tier Multiplier:** `residential` and `mobile` ASNs receive **`1.0`**. `datacenter` nodes (including transparent VPS testnet/demo miners) receive **`0.25`**, giving genuine residential nodes a **4x advantage** without contradicting testnet VPS deployments.
- **Consensus vs Sybil Clustering (`compute_sybil_factors`):** Distinct `/24` prefixes reaching the same verdict are rewarded via `consensus_score` without penalty. Only duplicate `(ip_prefix_hash, dom_hash)` clones sharing the same `/24` prefix are decayed by `1 / k`.
- **Bounded Latency (`compute_speed_score`):** Applies an `800 ms` latency floor (`LATENCY_FLOOR_MS`) so ultra-low-ping datacenter proxies gain zero advantage over authentic residential connections.
- **WAF Handling (`status_class == "waf_blocked"`):** Grants a bounded partial score (`0.30 * tier_multiplier`) when valid HTTP/TLS proofs confirm a Cloudflare/WAF block, preventing unfair canary penalization while keeping 403-farming unprofitable.

## 3. Epoch Aggregation & Zero-Failure Safety

- **EMA & Canary Reset (`compute_epoch_weights`):** `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`. Failing a canary trap forces `EMA_i(t) = 0.0`.
- **Sharpening & Zero-Sum Guard (`normalize_weights`):** Applies `^1.5` sharpening. If every miner scores `0.0` (`total <= 0.0`), `normalize_weights` returns `0.0` across all UIDs instead of splitting weights evenly among bad actors.
- **Anti-Weight-Copying:** Paired with Bittensor Commit-Reveal Weights (CRv3) and per-validator private rotating canary URLs.
