# User Flows & Demo Storyboard

## 1. Miner Flow (Geo-Residential Node)
1. **Onboarding:** Operator installs CLI/Docker, binds Bittensor `coldkey`/`hotkey`, registers to Testnet NetUID, and advertises region + residential ASN profile.
2. **Challenge Receipt:** Receives `VantageProbeSynapse` with `target_url`, `required_regions`, `probe_tier`, `nonce`, and `deadline_ms`.
3. **Sandboxed Probe:** Launches ephemeral isolated container (`curl_cffi` Tier-1 -> `playwright` Tier-2 with read-only mock `window.ethereum` / EIP-6963) over local residential egress.
4. **Proof Packaging:** Computes `evidence_hash = SHA256(nonce || dom_hash || screenshot_hash || abi_signals)` and returns verdict, redirect trace, drainer selectors, and `latency_ms`.
5. **Reward:** Passes Hard Gate `G_i` and earns TAO emissions weighted by accuracy, geo-authenticity, novelty, evidence completeness, and bounded latency.

## 2. Validator Flow (Orchestrator & Weight Setter)
1. **Ingest:** Pulls target URLs from B2B `api/` queue, public threat feeds, and Private Rotating Canary Traps (15-25% of traffic).
2. **Multi-Vantage Dispatch:** Sends uniquely nonced challenges simultaneously to US Datacenter baseline nodes and APAC/LATAM/EU residential miners.
3. **Differential & Deterministic Check:** Computes Cloaking Delta (`US DC` vs `Target Residential`) and replays captured JS/ABI artifacts inside a deterministic local validator sandbox.
4. **Scoring & CRv3 Weights:** Slashes canary failures or datacenter spoofers to `0.0`, updates EMA weights, and commits/reveals weights to Subtensor.
5. **Feed Publication:** Writes verified verdicts and `evidence_hash` proofs to `api/` cache.

## 3. B2B Consumer Flow (Wallet / Exchange / SOC)
1. **Setup:** Integrator generates `X-API-Key` on `api/` or installs the `Vantage Guard` MetaMask Snap / browser extension.
2. **Pre-Sign / Triage Trigger:** Calls `POST /v1/scan` with `{url, user_region}` before wallet transaction signing or during SOC domain triage.
3. **Verdict Delivery:** Cache hit returns `<250ms` verdict (`is_cloaked`, `risk_score`, `drainer_family`, `targeted_regions`, `evidence_hash`); cache miss dispatches live probes.
4. **Mitigation:** Wallet blocks signature and explains regional cloaking mismatch; SOC triggers webhook/STIX takedown workflow.

## 4. Judge Demo Dashboard Flow (`web/`) & 2.5-Minute Video Storyboard
1. **0:00-0:30 Problem Proof:** Show a geo-cloaked phishing URL appearing 100% clean from a standard US Datacenter scanner.
2. **0:30-1:20 Live Multi-Vantage Split-Screen:** Trigger scan in `web/`; show live Geo-Vantage map pulse and side-by-side diff (`US Datacenter: Clean 200 OK` vs `APAC Residential + Mock Wallet: Permit2 Drainer Detected` + DOM diff + `evidence_hash`).
3. **1:20-2:00 Incentive & Anti-Gaming Proof:** Show live `reward.py` and `yuma_sim.py` leaderboard where honest residential miners earn top weight while Sybil `/24` clones and canary-failing spoofers drop to `0.0`.
4. **2:00-2:30 B2B Payoff:** Show `<250ms` `POST /v1/scan` JSON response and `Vantage Guard` wallet extension blocking the drainer before `eth_signTypedData_v4`.
