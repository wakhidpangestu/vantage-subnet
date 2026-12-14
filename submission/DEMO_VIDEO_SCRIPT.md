# Vantage Checkpoint #2 Judge Demo Script (2m 45s)

**Target Duration:** 2 minutes 45 seconds (1080p, 30fps, clean terminal + browser split or quick cuts)  
**Prep Time:** < 15 minutes  
**Pre-Flight Setup:**
1. Run `vantage cluster` (or `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`) and `pnpm --dir web dev` so Gateway `:8080` and Next.js `:3000` are live.
2. Load `clients/extension/` as an unpacked Chrome MV3 extension (`chrome://extensions`).
3. Open 3 clean windows/tabs:
   - Browser Tab 1: `http://localhost:3000` (Vantage Overview & Hero)
   - Browser Tab 2: `http://localhost:3000/workbench` (4-tab Live Security Workbench)
   - Terminal: `$REPO_ROOT` (`.`, repository root) with large readable font (`16pt`).

---

## Shot-by-Shot Script & Recording Checklist

### Shot 1 (0:00 - 0:25) | Hook: Why Geo-Cloaked Drainers Defeat Cloud Scanners
- **Visual Cue:** Show `http://localhost:3000` Hero + quick cut to `/workbench` Cloaking Diff Inspector (`?tab=inspector`).
- **On-Screen Action:** Hover over the cloaking diff comparing a clean datacenter response vs. a residential `Permit2` drainer payload.
- **Voiceover:**
  > "Most Web3 wallet security tools only inspect transactions after you click Sign. Worse, modern drainer kits geo-cloak: they show a harmless mint page to cloud scanners in AWS or GCP, while serving a Permit2 or Seaport drainer to residential wallets in APAC or LATAM. Vantage is a Bittensor Track 1 subnet that catches geo-cloaking before you ever click."

### Shot 2 (0:25 - 1:05) | Live Pre-Click Firewall (MV3 + Workbench + Rust Gateway)
- **Visual Cue:** Browser Tab 2 (`/workbench`), then trigger the Chrome MV3 extension popup and a blocked `POST /v1/rpc` call, plus terminal `curl` check.
- **Terminal Command:**
  ```bash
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
- **On-Screen Action:** Highlight `NetUID 682 (Vantage)`, `neuron_count: 8` across `6` coldkeys / `8` hotkeys at `block 8655402` with live Azure miners `UID 6` (`48.193.41.41:8091`) and `UID 7` (`20.205.40.66:8092`), Validator #1 CRv3 `8655333-0007` (`reveal_round 34802614`; show `incentive > 0` only once it is observed on-chain), then the historical round: Validator #2 `8616333-0008` revealed on-chain at round `34645029` (`UIDs 2, 3, 4` weighted, `UID 5 = 0.0`), and Validator #1 `8616375-0006` committed for round `34646471`. Switch briefly to `/workbench?tab=simulator` to show `/24` Sybil `1/k` decay and `u16` quantization (`sum == 65535`).
- **Voiceover:**
  > "Vantage is live on the public Bittensor Finney Testnet as NetUID 682 with 8 UIDs, two validators, and two live Azure miners on independent coldkeys. Our validators enforce ASN tier multipliers, 1.0x for residential and 0.25x for datacenter, plus 1/k Sybil decay per /24 subnet. Weights are protected by Commit-Reveal v3 with Validator #2 already revealed on-chain at round 34645029 and Validator #1 committed for round 34646471 under Yuma3 so copy-validators cannot free-ride."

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
- **On-Screen Action:** Show `VERIFIED_LOCAL: VERIFIED`, `zero_em_dashes: VERIFIED`, `PHASE3_EXTERNAL: 3/4 VERIFIED` (including live Vercel web portal `https://vantage-subnet.vercel.app` and Chain 945 v3 MerkleRegistry `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`), and our 1-command Ubuntu 24.04 VPS bootstrapper ready for multi-region witnesses.
- **Voiceover:**
  > "Our 6-job CI suite is green with 674 unique tests and zero skipped tests on Rust, Bittensor v11, Playwright, and Foundry. Gates 1, 2, and 4 are verified across Docker, Finney NetUID 682, Chain 945 v3, and Vercel, and our 1-command Ubuntu bootstrapper is ready to bring physical multi-region egress witnesses online ahead of Final Submission on January 12, 2027. Vantage: see what scanners miss."
