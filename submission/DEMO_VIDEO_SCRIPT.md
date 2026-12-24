# Vantage Checkpoint #2 Judge Demo Script (2m 45s, archived)

> **Archived.** This is the script of the first demo, written before Dec 23, 2026. Its numbers and wording are out of date (for example the test count, and an example that no longer reflects what we measured). Current facts: [README](../README.md) and [real-world evidence](../docs/real-world-evidence.md).

**Current videos (YouTube, unlisted), not made from this script:**
- **Pitch Video (01:03):** https://youtu.be/LKQM5ia4DPQ
- **Demo Video (01:50):** https://youtu.be/PQmQoMI1eAA

**Live Hosted Surfaces:** `https://vantage-subnet.vercel.app` (Web Portal, 24/7 `live_finney_rpc` + Dec 15 fallback snapshot) | `https://48-193-41-41.sslip.io` (Azure HTTPS Gateway, back on since Dec 23, 2026, planned to Jan 23, 2027)  
**Target Duration (Script Shot Plan):** 2 minutes 45 seconds (1080p, 30fps, clean terminal + browser split or quick cuts)  
**Prep Time:** < 15 minutes  
**Pre-Flight Setup (local dev):**
1. For local dev, run `vantage cluster` (or `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`) and `pnpm --dir web dev` so local Gateway `:8080` and Next.js `:3000` are live (or open the live Vercel portal at `https://vantage-subnet.vercel.app`).
2. Load `clients/extension/` as an unpacked Chrome MV3 extension (`chrome://extensions`).
3. Open 3 clean windows/tabs:
   - Browser Tab 1: `http://localhost:3000` (local dev Overview & Hero; or `https://vantage-subnet.vercel.app`)
   - Browser Tab 2: `http://localhost:3000/workbench` (local dev 4-tab Live Security Workbench; or `https://vantage-subnet.vercel.app/workbench`)
   - Terminal: `$REPO_ROOT` (`.`, repository root) with large readable font (`16pt`).

---

## Shot-by-Shot Script & Recording Checklist

### Shot 1 (0:00 - 0:25) | Hook: Why Geo-Cloaked Drainers Defeat Cloud Scanners
- **Visual Cue:** Show `http://localhost:3000` (local dev) Hero + quick cut to `/workbench` Cloaking Diff Inspector (`?tab=inspector`).
- **On-Screen Action:** Hover over the cloaking diff comparing a clean datacenter response vs. a residential `Permit2` drainer payload.
- **Voiceover:**
  > "Most Web3 wallet security tools only inspect transactions after you click Sign. Worse, modern drainer kits geo-cloak: they show a harmless mint page to cloud scanners in AWS or GCP, while serving a Permit2 or Seaport drainer to residential wallets in APAC or LATAM. Vantage is a Bittensor Track 1 subnet that catches geo-cloaking before you ever click."

### Shot 2 (0:25 - 1:05) | Live Pre-Click Firewall (MV3 + Workbench + Rust Gateway)
- **Visual Cue:** Browser Tab 2 (`/workbench`), then trigger the Chrome MV3 extension popup and a blocked `POST /v1/rpc` call, plus terminal `curl` check.
- **Terminal Command (local dev):**
  ```bash
  # Local dev quickstart (Azure HTTPS gateway https://48-193-41-41.sslip.io/health is back on since Dec 23, 2026, planned to Jan 23, 2027)
  curl -sS http://127.0.0.1:8080/health
  curl -sS "http://127.0.0.1:8080/v1/check?url=https://canary.local/permit2-kit"
  ```
- **On-Screen Action:** Click `Scan` in `/workbench`, show sub-millisecond Rust/Axum `GET /v1/check` verdict and `POST /v1/rpc` JSON-RPC `-32000` block on a `Permit2` approval, then show the MV3 extension badge blocking the origin.
- **Voiceover:**
  > "Our Option A Rust-first gateway runs in a single binary alongside 5 regional miners and a validator loop. In benchmarks it parses HTML drainers in 30.68 microseconds. When a user visits a flagged origin or a dApp requests a blind eth_sign or Permit2 approval, our Chrome MV3 guard blocks the RPC in under a millisecond before a wallet prompt ever opens."

### Shot 3 (1:05 - 1:45) | Live Bittensor Testnet NetUID 682 (CRv3 + Yuma3)
- **Visual Cue:** Terminal showing live `btcli query metagraph --netuid 682 -n test`, `artifacts/phase3/testnet_proof.json`, and cheater-slashing proof (`UID 5 = 0.0` / Stage B `--cheat-fraction 0.5`).
- **Terminal Command:**
  ```bash
  btcli query metagraph --netuid 682 -n test
  python -c "import json; d=json.load(open('artifacts/phase3/testnet_proof.json')); print('NetUID:', d['netuid'], d['subnet_name'], 'CRv3:', d['commit_reveal_weights_enabled'], 'Extrinsic:', d['extrinsic_hash'], 'RevealRound:', d['reveal_round'])"
  ```
- **On-Screen Action:** Highlight the verified Dec 15 Mechanism v2 + Residential CGNAT settlement on Finney NetUID 682 (`last_step = 8,664,943`, verified `head_block = 8,664,964`, `LiquidAlphaOn = True`, `CommitReveal = True (period=1)`, `Yuma = 3`, `WeightsVersion = 2010`, archived in `artifacts/phase3/testnet_proof.json`): Residential CGNAT `UID 4` (`AS142319`, outbound `vantage relay`, `1.0x`) earned `0.828061` (`82.81%`, `122.2236` TAO-alpha); Validator #1 + `reserve_burn_uid = 0` earned `0.085161` (`8.52%` reserve burn, `div = 1.0`, `160.1710` TAO-alpha); Azure Indonesia `UID 6` (`48.193.41.41:8091`, `0.25x`) earned `0.083528` (`12.3296` TAO-alpha); Azure HK `UID 7` (`20.205.40.66:8092`, `0.25x`) earned `0.003220` (`0.4774` TAO-alpha). Cite CRv3 commits `8664293-0009`, `8664432-0006`, `8664541-0006` (reveals `8,664,588` & `8,664,589`), `9` live blind canaries (`07:33:17Z` `weights={4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}`), and Epoch 43 reserve-burn fallback (`ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`, `reserve_burn_share = 0.80332`). Add the `--cheat-fraction 0.5 -> 0.000` E2E proof (`tests/e2e/test_cheater_miner_e2e.py`) and switch briefly to `/workbench?tab=simulator` to show `/24` Sybil `1/k` decay and `u16` quantization (`sum == 65535`).
- **Voiceover:**
  > "Vantage is live on the public Bittensor Finney Testnet as NetUID 682, with Liquid Alpha, Commit-Reveal v3, Yuma3, and weights version 2010 active on-chain. At settled step 8,664,943, our residential CGNAT miner UID 4 over outbound vantage relay earned 82.81 percent of emissions at the 1.0x tier, while Azure datacenter miners UID 6 and UID 7 were capped at 0.25x and UID 0 collected an 8.52 percent Mechanism v2 reserve burn on-chain. When UID 4 later idled, Epoch 43 automatically routed 80.33 percent to UID 0 reserve burn."

### Shot 4 (1:45 - 2:15) | Live Docker Sandbox Firewall (UID 10001 + EIP-6963)
- **Visual Cue:** Terminal showing `artifacts/phase3/docker_sandbox_proof.json`.
- **Terminal Command:**
  ```bash
  python -c "import json; d=json.load(open('artifacts/phase3/docker_sandbox_proof.json')); print('UID:', d['runtime_uid'], 'IPv4 rules:', len(d['iptables_output']), 'IPv6 rules:', len(d['ip6tables_output']), 'EIP6963:', d['eip6963_sentinel_probe']['selected_address'])"
  ```
- **On-Screen Action:** Highlight `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`17` IPv4 + `15` IPv6 active rules blocking `169.254.169.254`, RFC1918, NAT64, Teredo, and 6to4 ranges), and the randomized per-session zero-key EIP-6963 sentinel `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`.
- **Voiceover:**
  > "Probing live phishing sites in a browser is dangerous, so every Playwright prober runs inside a non-root Docker sandbox at UID 10001 with 18 iptables and 16 ip6tables OUTPUT lines dropping cloud metadata and private networks, paired with a randomized zero-key EIP-6963 sentinel."

### Shot 5 (2:15 - 2:45) | Multi-Region Egress Kit & Path to Mainnet
- **Visual Cue:** Terminal showing `checkpoint2_readiness.py` + `scripts/deploy/vps/bootstrap-ubuntu.sh` + `/architecture` tab.
- **Terminal Command:**
  ```bash
  python -m scripts.ops.checkpoint2_readiness --testnet-proof artifacts/phase3/testnet_proof.json --docker-proof artifacts/phase3/docker_sandbox_proof.json
  ```
- **On-Screen Action:** Show `VERIFIED_LOCAL: VERIFIED`, `zero_em_dashes: VERIFIED`, and `PHASE3_EXTERNAL: 3/4 VERIFIED` from the readiness CLI, alongside the Azure HTTPS gateway (`https://48-193-41-41.sslip.io`, back on since Dec 23, 2026, planned to Jan 23, 2027) paired with Azure miners `UID 6/7` at the `0.25x` datacenter cap, the Vercel portal (`https://vantage-subnet.vercel.app`), and Chain 945 v3 MerkleRegistry `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`. State clearly that the CLI's remaining proof is independent physical/residential multi-region egress; show the Ubuntu 24.04 VPS bootstrapper as the deployment path, not as completed proof.
- **Voiceover:**
  > "Our 6-job CI suite is green with 789 unique tests (194 Cargo, 481 Python, 77 Foundry [CI prints 76], and 37 Web) and zero skipped tests on Rust, Bittensor v11, Playwright, and Foundry, plus an offline make prove-mechanism prover neutralizing 15 of 15 attacks with zero drift across Python, Rust, and TypeScript. Mechanism v2 adds quality-floored Reserve Burn to UID 0, 5-kit blind canary rotation, cross-prefix collusion defense, and non-cloaked phishing detection across our Workbench, Chrome MV3 extension, and @vantage_subnet_bot Telegram Guard. Gates 1 through 4 are live across our UID 10001 Docker sandbox, Finney NetUID 682, Chain 945 v3, the Azure HTTPS gateway at https://48-193-41-41.sslip.io, and Vercel. Candidly, the readiness CLI remains at 3 of 4 external proofs because our Azure miners run in AS8075 at the 0.25x datacenter tier; 1.0x residential CGNAT multi-region expansion via our Ubuntu bootstrapper is queued ahead of Final Submission on January 19, 2027. Vantage: see what scanners miss."
