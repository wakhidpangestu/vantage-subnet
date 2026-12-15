# Known Limitations & Honest Boundaries

Truth-locked on **2026-12-15** against `main`. This page lists what Vantage does **not** yet do, where a live deployment differs from the code, and which numbers come from archived snapshots rather than a live feed. It is kept consistent with the judge disclosures in [`submission/README_DISCLOSURE.md`](../submission/README_DISCLOSURE.md); if the two ever disagree, treat that as a bug and report it.

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) (Section 6 threat model) | [Architecture](architecture.md) | [Operations](operations.md) | [Security & AUP](../.github/SECURITY.md)

---

## At a Glance

| # | Area | What is true today | What it means for scoring or trust | Path to close it |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Testnet miner supply & multi-region coverage** | Single-region Residential CGNAT (`UID 4`, `103.26.188.5`, `AS142319`, `APAC-ID`, `1.0x`) vs Azure datacenter (`UID 6` SG + `UID 7` HK, `AS8075`, `0.25x`) is proven live on-chain at `last_step = 8,664,943`; multi-region residential coverage (`LATAM-BR`, `EU-DE`, etc.) is not yet deployed | Residential `1.0x` vs `0.25x` cloud and `UID 0` reserve burn are verified on-chain, but geographic breadth is still APAC-only | Independent community residential/mobile operators joining across additional regions during Jan 5 - Jan 16, 2027 and post-hackathon rollout |
| 2 | **Per-miner sandbox mode** | `UID 6` runs Playwright as `app_layer_only`; `UID 7` and local WSL `UID 4` run `http_direct_fallback` | Live hosts do not yet run the `UID 10001` `iptables`/`ip6tables` container; that sandbox is proven separately in Docker | Run miners from `scripts/deploy/docker-compose.browser-sandbox.yml` on hosts with enough RAM |
| 3 | **`vantage-tlsn` evidence fallback** | Missing witness scores `Q_evid = 0.5`; a tampered or untrusted witness scores `0.0` (Hard Gate) | A miner without a notary loses at most `0.05` of round score; it is not rejected | Python miner prover (Phase 4) and notary rollout to every validator |
| 4 | **Merkle root cadence** | Gateways compute a live SQLite Merkle root; chain 945 holds only operator-published epoch roots (one so far: epoch `1`) | The gateway root can be ahead of the anchored root; only anchored epochs are verifiable on chain | Scheduled `publish_epoch_root` per epoch, then M-of-N quorum publishing |

---

## 1. Testnet Miner Supply: Single-Region Residential CGNAT (`UID 4`, `1.0x`) Proven vs Azure Datacenter (`AS8075`, `0.25x`)

- **Dec 15 settled live roster (`last_step = 8,664,943`, verified `head_block = 8,664,964`).** Three miners scored live on independent coldkeys under Mechanism v2 + CRv3 (`8664293-0009`, `8664432-0006`, `8664541-0006`, revealed at blocks `8,664,588` & `8,664,589`):
  - **`UID 4`** (`103.26.188.5`, `AS142319`, `APAC-ID`, outbound `vantage relay` behind consumer ISP CGNAT, `1.0x` tier): settled **`incentive = 0.828061` (`82.81%`, `122.2236` TAO-alpha)**.
  - **`UID 0`** (Validator + `reserve_burn_uid = 0`): settled **`incentive = 0.085161` (`8.52%` reserve burn on-chain, `div = 1.0`, `160.1710` TAO-alpha)**.
  - **`UID 6`** (`48.193.41.41:8091`, Azure SG, `AS8075`, `0.25x` datacenter): settled **`incentive = 0.083528` (`8.35%`, `12.3296` TAO-alpha)**.
  - **`UID 7`** (`20.205.40.66:8092`, Azure HK, `AS8075`, `0.25x` datacenter): settled **`incentive = 0.003220` (`0.32%`, `0.4774` TAO-alpha)**.
- **Region label.** `UID 7` fills the canonical `APAC-SG` slot from Hong Kong (`eastasia`) because Azure `southeastasia` (Singapore) is not available on the Azure for Students subscription used for this build.
- **How the cap is applied.** The bundled static list (`subnet/asn_verifier.py` `DATACENTER_CIDRS` + `subnet/data/datacenter_asns.json`) does not cover every Azure range: `48.193.41.41` and `20.205.40.66` are not in it, so their `0.25x` classification depends on the `AS8075` ASN (the `datacenter_asn_override` path, or an IP-to-ASN database via `VANTAGE_ASN_DB_PATH`). A miner on an unlisted cloud range that hides its ASN is capped at the `0.50x` unverified-claim tier, not `0.25x` (`classify_miner_asn_tier("48.193.41.41", "AS7713", "residential")` returns `miner_claimed_unverified`). The bundled list is a floor, not a full map; production validators should set `VANTAGE_ASN_DB_PATH`.
- **Mechanism v2 & reserve burn proven live on-chain.** On Dec 15, the live Azure validator ran `9` blind canary challenges (`canary_challenges_total = 9`, `false_positive_total = 0`): at `07:33:17Z`, blind canary `http://48.193.41.41:8090` produced `weights={4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}` as `UID 4` cleared `QUALITY_EMISSION_TARGET = 0.60` so reserve burn dropped to `0.0`. When local WSL `UID 4` later idled, Epoch 43 explicitly triggered the reserve-burn fallback on-chain: `ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`, `reserve_burn_share = 0.80332` (and Epoch 44 committed `8664978-0007` with `reserve_burn_share = 0.801476`).
- **Snapshot, not a 24/7 live VM feed between Dec 15 and Jan 5.** Incentive figures above (`last_step = 8,664,943`, verified `head_block = 8,664,964`) are verified on-chain settlements archived in `artifacts/phase3/testnet_proof.json`. The two Azure VMs (`48.193.41.41` and `20.205.40.66`) are parked (`VM deallocated`) between Dec 15 and Jan 5, 2027 to conserve Azure Student credits ahead of the continuous Jan 12 - Jan 16 judging window; on-chain registrations persist, while `https://vantage-subnet.vercel.app` runs 24/7 in `live_finney_rpc` + Dec 15 fallback snapshot mode.
- **Owner coldkey overlap.** Legacy `UID 2` and `UID 3` share the owner coldkey and are inactive (`0.0000` incentive). Retiring or re-registering them on independent coldkeys is an open operator step.
- **What closes multi-region breadth.** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `1.0x`) is proven live on-chain via `vantage relay`. Multi-region expansion to independent community residential/mobile operators across additional regions (`LATAM-BR`, `EU-DE`, etc.) remains planned for the Jan 5 - Jan 16 continuous window and post-hackathon rollout.

## 2. Per-Miner Sandbox Honesty (`UID 6` `app_layer_only`, `UID 7` `http_direct_fallback`)

- **`UID 6`** runs Playwright Chromium on the Azure host without the root-owned container marker (`/run/vantage-sandbox-active`), so its probes report `sandbox_mode = "app_layer_only"`: app-layer `page.route` interception, method filtering, `validate_public_host` on every request and the zero-key EIP-6963 sentinel are active; the container `iptables`/`ip6tables` egress firewall is not.
- **`UID 7`** has 1 GiB of RAM and no Chromium install, so it probes in `sandbox_mode = "http_direct_fallback"` (read-only anti-SSRF `safe_fetch`, no JavaScript execution).
- **Where the full sandbox is proven.** The non-root `UID 10001` container with `18` `iptables` + `16` `ip6tables` `OUTPUT` lines, the root-owned marker and `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` fail-closed behavior is verified in [`artifacts/phase3/docker_sandbox_proof.json`](../artifacts/phase3/docker_sandbox_proof.json) (Gate 1, Dec 7, 2026), not on the live Azure miners.
- **Effect on detection.** A JS-only drainer that needs script execution is visible to `UID 6` and invisible to `UID 7`. Static HTML signals and URL-level phishing analysis work on both.

## 3. `vantage-tlsn` Witness: `0.5x` Missing-Witness Fallback vs `0.0` Rejection

| Witness state (validator has `VANTAGE_TLSN_NOTARY_KEYS` set, `https://` target) | `Q_evid` | Effect |
| :--- | :-: | :--- |
| Valid presentation: trusted notary key, challenged host and path, `X-Vantage-Nonce`, `<= 600 s` old, body not redacted | `1.0` | Full evidence credit |
| No presentation attached (no notary configured on the miner, Python miner, TLS 1.3-only server, response above `--max-recv`) | `0.5` | Scored, loses `0.10 x 0.5 = 0.05` of the weighted sum |
| Forged, corrupted, untrusted notary, wrong host/path, missing nonce, stale, or redacted body | n/a | `evidence_valid = False`, Hard Gate fails, score **`0.0`** |

- The missing-witness fallback exists so honest miners are not zeroed while notary coverage is partial. It is not proof of provenance.
- The Python miner (`subnet/miner.py`) does not produce TLSNotary presentations yet; Rust miners do when `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` are set. Both validators verify them identically (`tests/fixtures/tlsn_witness_vectors.json`).
- `vantage-tlsn` (`tlsn v0.1.0-beta.1`) proves HTTP response provenance and integrity through MPC-TLS. It is **not** a zero-knowledge proof of the miner's physical location, and it supports TLS 1.2 servers only. Notarization costs about `1.3 s` at 16 KiB and `18.8 s` at 160 KiB.
- The archived NetUID 682 proof (`artifacts/phase3/testnet_proof.json`) contains no `vantage-tlsn` witness: TLSN-backed scoring is proven in tests and in [`artifacts/phase3/tier2_tlsnotary_protocol_e2e.json`](../artifacts/phase3/tier2_tlsnotary_protocol_e2e.json), not yet in a live on-chain round.

## 4. Gateway SQLite Merkle Root vs Anchored Chain 945 Epoch Roots

- **Two different roots.** Both gateways serve `GET /v1/merkle/latest?epoch=N`, a `StandardMerkleTree` root computed on request from verified, non-simulated scans in the local SQLite WAL database. That root changes whenever a new verified scan lands.
- **What is anchored.** Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`) stores only roots an operator publishes with `python -m scripts.ops.publish_epoch_root`. One epoch is anchored today: epoch `1`, `14` leaves, root `0xe0551e3a...dfadbdd`, block `8651812`, single attester ([`artifacts/roots/epoch-1.onchain.json`](../artifacts/roots/epoch-1.onchain.json), `verifyThreat` `14/14`).
- **No automatic cadence.** Publishing is operator-triggered; there is no scheduler tying roots to Subtensor epochs (tempo) yet. Between publications the gateway root runs ahead of the chain, and a consumer that needs on-chain verification must use an anchored epoch and its saved batch (`artifacts/roots/epoch-<N>.json`), because proofs must be rebuilt from the exact published records.
- **Single attester.** The registry runs in single-attester mode (`quorumThreshold 1`). `enableQuorumGovernance` and `publishRootQuorum` (M-of-N EIP-712) are implemented and tested (`77/77` Foundry) but not enabled on chain because only one validator holds an EVM key.
- **`isDomainFlagged` is report-based.** `isDomainFlagged(bytes32)` answers from per-domain `anchorReport` records, not from epoch roots. Epoch-root membership is checked with `verifyThreat` and a Merkle proof.
- **Consensus source of truth.** Bittensor Subtensor (CRv3 + Yuma3) remains the only consensus layer. The registry is an optional audit and inclusion layer.

---

## 5. Other Boundaries

- **Single-mechanism + Liquid Alpha trade-off.** Vantage keeps all 256 UID slots in one cohesive incentive mechanism with quality-floored reserve burn (`UID 0`) and `liquid_alpha_enabled = True` rather than splitting capacity across a dual-mechanism (`2 x 128` UID) layout. A single pool maximizes cross-region `/24` quorum density and avoids cross-mechanism arbitrage, at the cost of coupling discovery and canary-recall incentives inside one weight vector (full rationale in [`docs/mechanism.md`](mechanism.md) and [`docs/architecture.md`](architecture.md)).
- **Non-custodial advisory pre-click boundary.** Vantage never holds user keys, never signs transactions, and never acts as a replacement blockchain RPC node. `/v1/check`, `/v1/rpc` (`-32000`), Chrome MV3, and `@vantage_subnet_bot` return advisory security signals before a wallet popup opens; final signing policy and fail-open vs fail-closed enforcement remain under integrator or user control.
- **Commercial residential proxy pools.** An adversary renting residential proxies can bypass static ASN/CIDR lists. `1/k` prefix decay, `^2` sharpening, the cross-prefix collusion penalty, PBQC geo-RTT bounds, cold-start EMA and canaries compress its return, but physical residency proofs are research work.
- **Blind canary reachability (`:8090` vs public gateway URL).** The embedded canary origin (`subnet/canary_origin.py`) binds port `8090` by default (`--canary-bind 0.0.0.0:8090`) and only activates when the validator has a routable `--canary-public-url` or `VANTAGE_EXTERNAL_IP` and port `8090` open; otherwise it logs `embedded_canary_disabled` rather than failing honest miners. Pointing canaries at the public gateway hostname risks letting miners fingerprint canary URLs, so production validators must serve and rotate neutral canary origins separately from the consumer gateway.
- **VM cost-saving parking schedule (Dec 15 - Jan 5, 2027).** The two Azure testnet VMs (`48.193.41.41` SG and `20.205.40.66` HK) are parked (`VM deallocated`) between Dec 15 and Jan 5, 2027 to conserve Azure Student credits ahead of the continuous **Jan 12 - Jan 16, 2027** live judging window. On-chain NetUID 682 registrations and Chain 945 contract state persist regardless, and the Vercel portal (`https://vantage-subnet.vercel.app`) stays online 24/7 in `live_finney_rpc` + updated Dec 15 fallback snapshot mode (`8,664,943` / `8,664,964`).
- **Relay that re-fetches.** The mirror detector catches relays that share one fetch or one witness. A relay that re-fetches the page per miner pays the per-region fetch cost and is bounded by the Sybil, ASN, geo-RTT and canary defenses instead.
- **Reference gateways differ slightly.** The Rust gateway runs URL-level brand-phishing analysis on `GET /v1/check` (`BLOCKED_PHISHING_RISK`, `status_class = "phishing_risk"`); the Python reference gateway (`api/server.py`) only returns cached verdicts and punycode homograph blocks on that path. Integrators should treat both `status_class` and `verdict` as inputs (see [`examples/integrator_quickstart.py`](../examples/integrator_quickstart.py)).
- **Gate 3 multi-region expansion.** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `103.26.188.5`, `AS142319`, `1.0x`) vs Datacenter (`UID 6`/`UID 7`, `0.25x`) is now proven live on-chain via `vantage relay`. Multi-region expansion to independent community residential/mobile operators across additional regions (`LATAM-BR`, `EU-DE`, etc.) plus a signed multi-host `egress_proof.json` witness ring remains planned for the Jan 5 - Jan 16 continuous window and post-hackathon rollout.
- **Billing is off.** `live_billing_enabled: false`. Unit economics are modeled, there are no paying customers, and pricing tiers are targets.
- **Miner `active` flag.** Subtensor derives `active` from `LastUpdate`, which only weight setting advances, so miner UIDs can show `active = False` while still receiving incentive from validator weights.

## How to Re-Check These Claims

```bash
make prove-mechanism              # 15 attacks + Python/Rust/TS parity, zero network
python -m scripts.ops.checkpoint2_readiness --testnet-proof artifacts/phase3/testnet_proof.json --docker-proof artifacts/phase3/docker_sandbox_proof.json
btcli query metagraph --netuid 682 -n test    # live roster when the VMs are up
```
