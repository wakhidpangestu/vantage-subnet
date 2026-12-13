# Vantage Multi-Region Egress Witness Deployment Kit

Deploy the native Rust witness (`vantage witness` via `scripts/deploy/egress-witness/Dockerfile`) across 2-3 physically separate regions (for example `APAC-SG`, `EU-DE`, and `LATAM-BR` / `US-NY`) so validators can verify `egress_verified = true` and `multi_region_independent = true` from non-loopback, distinct public egress IPs.

## Security Rules

- **Fail-closed secrets:** Always set distinct, high-entropy `VANTAGE_WITNESS_SECRET` and `VANTAGE_CALLER_HMAC_SECRET` values in production (`VANTAGE_CALLER_HMAC_SECRET != VANTAGE_WITNESS_SECRET`). Never reuse dev secrets.
- **Reverse-proxy trust boundary:** Leave `VANTAGE_TRUST_X_FORWARDED_FOR=0` on direct VPS deployments so the TCP peer IP is used directly. Set `VANTAGE_TRUST_X_FORWARDED_FOR=1` only behind a trusted reverse proxy (Fly.io, Railway, Cloudflare/Nginx) that appends the client's public IP as the rightmost `X-Forwarded-For` hop.

---

## Option A: Ubuntu / Debian VPS (1-Command Docker Compose)

Run on each regional VPS (e.g. Singapore `APAC-SG`, Frankfurt `EU-DE`, Sao Paulo `LATAM-BR` / Virginia `US-NY`):

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
VANTAGE_WITNESS_REGION=APAC-SG \
VANTAGE_WITNESS_SECRET="replace-with-witness-secret" \
VANTAGE_CALLER_HMAC_SECRET="replace-with-distinct-caller-secret" \
VANTAGE_TRUST_X_FORWARDED_FOR=0 \
docker compose -f scripts/deploy/egress-witness/docker-compose.yml up -d --build
```

Verify health locally:

```bash
curl -fsS http://127.0.0.1:8096/health
```

---

## Option B: Fly.io (Multi-Region App Deployment)

Fly.io terminates TLS at its edge proxy and appends the client IP to `X-Forwarded-For`, so set `VANTAGE_TRUST_X_FORWARDED_FOR=1`:

```bash
# Deploy 1 independent app per region (sin = APAC-SG, fra = EU-DE, gru = LATAM-BR)
fly launch --dockerfile scripts/deploy/egress-witness/Dockerfile --name vantage-witness-sin --region sin --no-deploy
fly secrets set --app vantage-witness-sin \
  VANTAGE_WITNESS_REGION=APAC-SG \
  VANTAGE_WITNESS_SECRET="replace-with-witness-secret" \
  VANTAGE_CALLER_HMAC_SECRET="replace-with-distinct-caller-secret" \
  VANTAGE_TRUST_X_FORWARDED_FOR=1
fly deploy --app vantage-witness-sin --dockerfile scripts/deploy/egress-witness/Dockerfile
```

Repeat for `--name vantage-witness-fra --region fra` (`VANTAGE_WITNESS_REGION=EU-DE`) and `--name vantage-witness-gru --region gru` (`VANTAGE_WITNESS_REGION=LATAM-BR`).

---

## Option C: Railway (Dockerfile Service)

1. Create a new Railway service pointing to `wakhidpangestu/vantage-subnet` with Dockerfile path `scripts/deploy/egress-witness/Dockerfile`.
2. Set environment variables:
   - `VANTAGE_WITNESS_REGION=APAC-SG` (or `EU-DE` / `US-NY`)
   - `VANTAGE_WITNESS_SECRET=<witness-secret>`
   - `VANTAGE_CALLER_HMAC_SECRET=<distinct-caller-secret>`
   - `VANTAGE_TRUST_X_FORWARDED_FOR=1`
3. Deploy across 2-3 Railway projects/regions and copy each generated `https://*.up.railway.app` URL.

---

## Verify Multi-Region Independence & Export Checkpoint #2 Proof

From your operator machine (with public egress, or from each regional miner host):

```bash
python -m scripts.ops.verify_multi_region_egress \
  --witnesses "APAC-SG=https://witness-sin.example,EU-DE=https://witness-fra.example,LATAM-BR=https://witness-gru.example" \
  --uid 1 \
  --hotkey 5YourMinerHotkeyHere \
  --out artifacts/phase3/egress_proof.json
```

All witnesses must return valid cryptographic attestations, non-loopback/non-RFC1918 public `egress_ip` values, and distinct `/24` prefixes across at least 2 regions for `egress_verified = true` and `multi_region_independent = true`.
