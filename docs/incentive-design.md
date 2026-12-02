# Incentive Mechanism Design (30% Judging Weight)

## 1. Hard Gate (`G_i`)

Before computing weighted quality scores, a miner observation must pass every mandatory safety and authenticity check. Failing any check sets `score = 0.0` immediately:

1. `evidence_valid == True` (valid hotkey signature + `nonce` bound into TLS/DOM evidence hash)
2. `S_geo >= 0.70` (egress matches residential/mobile ISP ASN and RTT bounds)
3. `latency_ms <= T_max` (`5000` ms Tier-1 fast probe, `12000` ms Tier-2 headless probe) and `canary_fail == 0`

## 2. Weighted Reward Formula (`S_i`)

For observations passing `G_i == 1`:

`S_i = 0.35 * C_detect + 0.25 * S_geo + 0.20 * N_novel + 0.10 * Q_evid + 0.10 * L_speed`

- **`C_detect` in `[0, 1]`:** Cloaking and threat accuracy (`Delta_cloak * Malice_verified` or F1 against canary ground truth). Benign regional localization without malice signals receives zero threat score.
- **`S_geo` in `[0, 1]`:** `0.40 * I_asn_res + 0.35 * S_rtt_bound + 0.25 * I_geo_match` (PeeringDB/CAIDA residential ASN verification + RTT speed-of-light triangulation).
- **`N_novel` in `[0, 1]`:** Sybil cluster penalty grouped by `(ASN, /24 IPv4 or /48 IPv6 prefix, DOM/AST similarity > 0.92)`. Identical `/24` clones receive `1 / k`; legitimate CGNAT ISP peers with distinct fingerprints receive `1 / sqrt(k)`. Includes first-discovery bonus `1 / (1 + 0.2 * rank_t)`.
- **`Q_evid` in `[0, 1]`:** Completeness of HTTP redirect trace, TLS cert hash, DOM hash, drainer ABI calldata artifacts, and viewport `pHash`.
- **`L_speed` in `[0, 1]`:** Bounded latency with an `800 ms` floor (`L_floor = 800`) so ultra-fast datacenter proxies cannot outscore genuine residential nodes:
  `L_speed = 1.0 - max(0.0, latency_ms - 800.0) / (T_max - 800.0)`

## 3. Epoch Aggregation & Anti-Weight-Copying

- **Exponential Moving Average:** `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)` (hard reset to `0.0` on canary trap failure).
- **Sharpened Weights:** `w_i = (EMA_i ^ 1.5) / sum_j(EMA_j ^ 1.5)`.
- **Commit-Reveal Weights (CRv3):** Validators commit `H(weights || salt)` and reveal after `1-2` tempos to neutralize validator weight-copying.

## 4. Decentralized Ground Truth & Edge Cases

1. **Private Rotating Canaries (15-25% traffic):** Validators host ephemeral geo-cloaked targets returning clean pages to datacenter IPs and nonced mock drainer payloads (`H(nonce || region || client_ip)`) only to residential IPs in the target region.
2. **Deterministic Local Malice Verification:** Validators replay extracted JS/ABI artifacts inside an isolated local EVM/DOM sandbox without needing residential IPs to verify malice.
3. **WAF / Turnstile Handling:** Valid HTTP/TLS traces returning `403`/challenge are classified as `waf_blocked` with partial score (`0.30`) rather than penalized as canary failures, while blocking `403`-farming.
