# User Flows & Demo Storyboard

## 1. Miner Flow (Geo-Vantage Node)
1. **Onboarding:** Operator runs miner CLI/Docker, binds Bittensor `coldkey`/`hotkey`, registers to Testnet NetUID, and advertises region + ASN tier (`residential` 1.0x or `datacenter` 0.25x).
2. **Challenge Receipt:** Receives `VantageProbeSynapse` (`target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
3. **Sandboxed Probe:** Executes isolated read-only inspection (`curl_cffi` Tier-1 or `playwright` Tier-2 with mock `window.ethereum` / EIP-6963) over local egress (never mixing personal home IPs without optional isolated tunnel).
4. **Proof Packaging:** Binds `nonce`, `region`, `asn`, and `dom_hash` into `evidence_hash` and returns `status_class`, `drainer_signals`, `cloaking_delta`, and `latency_ms`.
5. **Reward:** Passes Hard Gate `passes_hard_gate` and earns TAO emissions scaled by `tier_multiplier`, cross-`/24` consensus, and zero-day discovery novelty.

## 2. Validator Flow (Baseline + Verifier + Weight Setter)
1. **Baseline & Ingest:** Pulls target URLs from B2B `api/` queue, zero-day miner submissions, and Private Rotating Canaries (15-25%), enforcing global domain cooldown (`domain_cooldown_s = 600.0`) so targets are never flooded. Runs **Profile A (US Datacenter Baseline)** locally.
2. **Multi-Region Dispatch:** Sends nonced challenges to APAC/LATAM/EU miners for Profiles B & C.
3. **Deterministic Replay & Anti-Gaming:** Replays captured DOM/JS/ABI artifacts in local sandbox, verifies canary tokens, applies `/24` Sybil clustering (`1/k` inside same `/24` only), and enforces `0.0` weight if all miners fail (`normalize_weights`).
4. **Feed Publication:** Pushes verified pre-click verdicts and `evidence_hash` proofs to `api/` blocklist & telemetry store.

## 3. B2B Consumer Flow (Pre-Click Blocklist & Brand SOC)
1. **Setup:** Integrator uses `X-API-Key` for `POST /v1/scan` or consumes `GET /v1/feed` blocklists.
2. **Pre-Navigation Check:** Browser/wallet/SOC queries URL + target region before navigation or ad-link approval.
3. **Verdict Delivery:** Cache hits return `<250ms` verdict (`is_cloaked`, `risk_score`, `drainer_signals`, `evidence_hash`); cache misses queue async live probes without blocking user UX.
4. **Mitigation:** Pre-click warning blocks domain access before any wallet prompt appears; SOC triggers registrar/host takedown with multi-region proof.

## 4. Judge Demo Dashboard Flow (`web/`) & 2.5-Minute Video Storyboard
1. **0:00-0:30 Problem Proof:** Show a geo-cloaked canary URL appearing clean from Validator US Datacenter Baseline (Profile A).
2. **0:30-1:20 Live Multi-Vantage Split-Screen:** Trigger live probe in `web/`; contrast Profile A (`Clean 200 OK`) vs Profile C (`APAC Residential + Mock Wallet: Permit2 Drainer Detected`) with decoded ABI + `evidence_hash`.
3. **1:20-2:00 Incentive & Anti-Gaming Proof:** Run `scripts/run_local_sim.py` / live leaderboard showing cross-`/24` residential peers (`1.0x`) beating same-`/24` Sybil clones, VPS nodes (`0.25x`), and canary spoofers slashed to `0.0`.
4. **2:00-2:30 Pre-Click B2B Payoff:** Show `<250ms` `POST /v1/scan` JSON verdict and simulated wallet pre-navigation warning blocking the cloaked drainer domain.
