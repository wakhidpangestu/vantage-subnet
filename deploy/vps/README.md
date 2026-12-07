# Vantage 5-Minute Multi-Region VPS & Vercel Runbook

Deploy Gate 3 (2-3 physically separate egress witnesses) and Gate 4 (public Rust Gateway + Vercel `web/` dashboard) using GitHub Student Developer Pack credits (DigitalOcean $200 or Azure $100) on **Ubuntu 24.04 LTS**.

## 1. Regional Egress Witnesses (3 Droplets / VMs)

Provision 3 small Ubuntu 24.04 VMs (`1 vCPU / 1 GB RAM`) across distinct regions such as DigitalOcean `sgp1` (`APAC-SG`), `fra1` (`EU-DE`), and `nyc1` (`US-NY`).

Run the 1-command bootstrapper on each host (replace `<SHARED_WITNESS_SECRET>` with a strong random string):

```bash
# Singapore (sgp1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region APAC-SG --secret "<SHARED_WITNESS_SECRET>" --port 8790

# Frankfurt (fra1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region EU-DE --secret "<SHARED_WITNESS_SECRET>" --port 8790

# New York (nyc1)
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode witness --region US-NY --secret "<SHARED_WITNESS_SECRET>" --port 8790
```

Verify multi-region independence from your workstation:

```bash
export VANTAGE_WITNESS_SECRET="<SHARED_WITNESS_SECRET>"
export VANTAGE_CALLER_HMAC_SECRET="<SHARED_WITNESS_SECRET>"
python -m scripts.verify_multi_region_egress \
  --witnesses "APAC-SG=http://<SGP1_IP>:8790,EU-DE=http://<FRA1_IP>:8790,US-NY=http://<NYC1_IP>:8790" \
  --uid 1 \
  --hotkey 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq \
  --out artifacts/phase3/egress_proof.json
```

## 2. Public Rust Gateway with Automatic HTTPS (1 VM)

On an Ubuntu 24.04 VM (`2 vCPU / 2 GB RAM`), run:

```bash
curl -fsSL https://raw.githubusercontent.com/wakhidpangestu/vantage-subnet/main/deploy/vps/bootstrap-ubuntu.sh | bash -s -- \
  --mode gateway
```

- If `--domain` is omitted, the script auto-detects the public IPv4 and configures `<ip-with-dashes>.sslip.io` with automatic Let's Encrypt TLS via Caddy.
- Pass `--domain api.yourdomain.com` if you have a custom DNS A record pointing to the VM.

## 3. Vercel Dashboard (`web/`)

1. Import `wakhidpangestu/vantage-subnet` in Vercel.
2. Set **Root Directory** to `web`.
3. Add environment variable `NEXT_PUBLIC_API_URL=https://<your-gateway-host>` (used by `web/src/app/api/gateway/[...path]/route.ts` and client telemetry).
4. Deploy and run the full Checkpoint #2 readiness audit:

```bash
python -m scripts.checkpoint2_readiness \
  --testnet-proof artifacts/phase3/testnet_proof.json \
  --docker-proof artifacts/phase3/docker_sandbox_proof.json \
  --egress-proof artifacts/phase3/egress_proof.json \
  --dashboard-url https://<your-vercel-app>.vercel.app
```
