# Vantage 5-Minute Multi-Region VPS & Vercel Runbook

Deploy Gate 3 (2-3 physically separate egress witnesses) and Gate 4 (public Rust Gateway + Vercel `web/` dashboard) using GitHub Student Developer Pack credits (DigitalOcean $200 or Azure $100) on **Ubuntu 24.04 LTS**.

## 1. Regional Egress Witnesses (3 Droplets / VMs)

Provision 3 Ubuntu 24.04 VMs across distinct regions such as DigitalOcean `sgp1` (`APAC-SG`, `2 vCPU / 2 GB RAM` so it can also host the Rust Gateway), `fra1` (`EU-DE`, `1 vCPU / 1 GB RAM`), and `nyc1` (`US-NY`, `1 vCPU / 1 GB RAM`).

Run the 1-command bootstrapper on each host using two distinct high-entropy secrets (`<WITNESS_SIGNING_SECRET>` and `<CALLER_HMAC_SECRET>`, never equal):

```bash
# Singapore (sgp1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/scripts/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region APAC-SG --secret "<WITNESS_SIGNING_SECRET>" --caller-secret "<CALLER_HMAC_SECRET>" --port 8790

# Frankfurt (fra1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/scripts/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region EU-DE --secret "<WITNESS_SIGNING_SECRET>" --caller-secret "<CALLER_HMAC_SECRET>" --port 8790

# New York (nyc1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/scripts/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region US-NY --secret "<WITNESS_SIGNING_SECRET>" --caller-secret "<CALLER_HMAC_SECRET>" --port 8790
```

### Verify Multi-Region Independence (Cross-Region Peer Ring)

Because an egress witness attests the **caller's TCP peer IP**, each regional VPS must call a **peer** witness (`APAC-SG -> EU-DE`, `EU-DE -> US-NY`, `US-NY -> APAC-SG`) so every attestation captures a genuinely distinct regional public IP and `/24` prefix.

**Option A (1-command SSH ring from your workstation):**

```bash
export VANTAGE_WITNESS_SECRET="<WITNESS_SIGNING_SECRET>"
export VANTAGE_CALLER_HMAC_SECRET="<CALLER_HMAC_SECRET>"
python -m scripts.ops.verify_multi_region_egress \
  --ssh-ring "APAC-SG=root@<SGP1_IP>:8790,EU-DE=root@<FRA1_IP>:8790,US-NY=root@<NYC1_IP>:8790" \
  --uid 1 \
  --hotkey 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq \
  --out artifacts/phase3/egress_proof.json
```

**Option B (Web console fallback without local SSH):** Run `--request-one` from the repo directory on each VPS against the next peer witness (requires `python3` + `httpx`, or run inside a one-off Python container), save the 3 JSON outputs into `peer_attestations.jsonl`, then verify locally:

```bash
# On SGP1 (calling FRA1 witness):
cd /opt/vantage-subnet && python3 -m scripts.ops.verify_multi_region_egress --request-one --region APAC-SG \
  --witness-url "http://<FRA1_IP>:8790" --uid 1 \
  --hotkey 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq --caller-secret "<CALLER_HMAC_SECRET>"

# Locally verify all 3 collected JSON lines into artifacts/phase3/egress_proof.json:
python -m scripts.ops.verify_multi_region_egress \
  --verify-attestations peer_attestations.jsonl \
  --witness-secret "<WITNESS_SIGNING_SECRET>" \
  --out artifacts/phase3/egress_proof.json
```

## 2. Public Rust Gateway with Automatic HTTPS (1 VM, can share the 2 GB VM)

On an Ubuntu 24.04 VM (`2 vCPU / 2 GB RAM`, e.g., your `sgp1` VM; ports `80`/`443` do not conflict with witness port `8790`), run with fail-closed production flags (`VANTAGE_PRODUCTION_MODE=1`, explicit API keys, and explicit non-wildcard CORS origins):

```bash
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/scripts/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode gateway \
  --api-keys "<HIGH_ENTROPY_API_KEY_1>,<HIGH_ENTROPY_API_KEY_2>" \
  --cors-origins "https://<your-vercel-app>.vercel.app" \
  --miner-endpoints "1|ed25519:<HEX_PK_1>@https://<MINER_1>,2|ed25519:<HEX_PK_2>@https://<MINER_2>" \
  --witness-urls "http://<SGP1_IP>:8096,http://<FRA1_IP>:8096"
```

- `--mode gateway` fails fast before launching Docker if neither `--miner-endpoints` / `--miner-bindings` / `--witness-urls` nor `--with-local-witness` (optional `--profile local-witness` Compose service) is configured, preventing accidental `single_host_canary` degradation under `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`.
- Gateway Compose passes `VANTAGE_NETUID` (default `682`), `VANTAGE_WITNESS_PQC_ENABLED` (default `1`), `VANTAGE_REQUIRE_RTT_ATTESTATION` (default `1`), `VANTAGE_MINER_ENDPOINTS`, `VANTAGE_WITNESS_URLS`, `VANTAGE_EVM_RPC_URL`, and `VANTAGE_REGISTRY_ADDRESS`.

- Production mode (`VANTAGE_PRODUCTION_MODE=1`) fails closed at startup if `VANTAGE_REQUIRE_API_KEY` is disabled, `VANTAGE_API_KEYS` is empty, `VANTAGE_CORS_ORIGINS` is empty or contains `*`, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK` is disabled, `VANTAGE_ALLOW_LOCAL_CANARY=1`, or any consensus miner in `VANTAGE_MINER_ENDPOINTS` / `VANTAGE_MINER_BINDINGS` lacks an explicit `uid|ed25519:<pubkey>@url` identity binding.
- If `--domain` is omitted, the script auto-detects the public IPv4 and configures `<ip-with-dashes>.sslip.io` with automatic Let's Encrypt TLS via Caddy.
- Pass `--domain api.yourdomain.com` if you have a custom DNS A record pointing to the VM.
- If total RAM is below 3.5 GB without swap, the script automatically creates a 2 GB `/swapfile` so the Rust release build does not OOM.

## 3. Vercel Dashboard (`web/`)

1. Import `wakhidpangestu/vantage-subnet` in Vercel.
2. Set **Root Directory** to `web`.
3. Add server-only environment variable `VANTAGE_GATEWAY_URL=https://<your-gateway-host>` (used by `web/src/app/api/gateway/[...path]/route.ts`; browser clients route through `/api/gateway`). Optionally set `VANTAGE_API_KEY` if `VANTAGE_REQUIRE_API_KEY=1` is enabled on your gateway.
4. Deploy and run the full Checkpoint #2 readiness audit:

```bash
python -m scripts.ops.checkpoint2_readiness \
  --testnet-proof artifacts/phase3/testnet_proof.json \
  --docker-proof artifacts/phase3/docker_sandbox_proof.json \
  --egress-proof artifacts/phase3/egress_proof.json \
  --dashboard-url https://<your-vercel-app>.vercel.app \
  --strict-external
```
