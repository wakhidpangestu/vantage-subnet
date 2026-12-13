# Vantage Blue-Green Zero-Downtime Deployment Runbook

This runbook covers zero-downtime production deployments and instant rollbacks for both the Vantage frontend (`web/`) and the Vantage Rust API Gateway (`vantage-blue` / `vantage-green`).

## 1. Architecture Overview

### Frontend (`vantage-subnet.vercel.app`)
- Deployed via **Vercel atomic immutable deployments**.
- Each commit to `main` builds a complete isolated immutable deployment; production DNS/edge routing switches atomically only after the Next.js build succeeds.
- Instant rollback is 1-click in the Vercel dashboard (or `vercel rollback`) because previous immutable builds remain warm on Vercel's edge.

### Backend / API Gateway (Azure VM / Docker Blue-Green)
- Two identical hardened gateway slots (`vantage-blue` on `127.0.0.1:8081` and `vantage-green` on `127.0.0.1:8082`) sit behind a lightweight Nginx reverse proxy (`vantage-proxy`, `nginx:1.27-alpine`, listening on `${VANTAGE_PROXY_PORT:-8080}`).
- Both slots mount the shared persistent SQLite volume (`vantage_gateway_data:/var/lib/vantage`) with `VANTAGE_SQLITE_WAL=1` and `VANTAGE_SQLITE_BUSY_TIMEOUT_MS=5000` so concurrent reads/writes during the short overlap window stay safe.
- Traffic routing is controlled by `deploy/nginx/active-upstream.conf`, which defines both `upstream vantage_active` and the `X-Vantage-Slot` response header (`blue` or `green`).
- Cutover uses an atomic file swap (`cp` to `.tmp` + `mv -f`), `nginx -t` config validation, and `nginx -s reload` (graceful worker reload with zero dropped connections).
- Readiness gate polls `/health`, `/v1/network/health`, and `/v1/merkle/latest` on the standby slot before any traffic is routed to it. If the candidate fails, the deploy script dumps logs, removes only the failed candidate container, and leaves live traffic 100% untouched.

## 2. One-Command Deploy and Rollback (Azure VM)

Run from the repository root (`/opt/vantage-subnet`) on the Azure VM:

```bash
# Preview planned cutover without modifying containers or Nginx
./deploy/blue-green-deploy.sh --dry-run

# Zero-downtime Blue-Green deploy (stops previous slot after 5s drain window)
./deploy/blue-green-deploy.sh

# Zero-downtime deploy keeping the previous slot running as a warm standby (<1s rollback)
./deploy/blue-green-deploy.sh --keep-previous

# Instant rollback to the previous slot (<1s when warm standby is running)
./deploy/blue-green-rollback.sh
```

Useful optional flags:
- `--timeout <sec>`: Override readiness gate timeout (default `60`s for deploy, `30`s for rollback).
- `--drain <sec>`: Override graceful drain window before stopping the previous slot (default `5`s).
- `--keep-previous`: Leave the old slot running so rollback completes in under 1 second without container startup time.

## 3. GitHub Actions Automated CD

Workflow file: `.github/workflows/deploy-blue-green.yml`

Triggers:
1. Automatic after `Vantage CI` succeeds on `main` (`workflow_run`).
2. Manual via `workflow_dispatch` with:
   - `action`: `deploy` or `rollback`
   - `verify_vercel`: `true` (default) or `false`

Required GitHub Actions Repository Secrets (configure when the Azure VM is provisioned):
- `AZURE_VM_HOST`: Public IP or DNS hostname of the Azure VM.
- `AZURE_SSH_USER`: SSH username on the Azure VM (for example `azureuser` or `ubuntu`).
- `AZURE_SSH_KEY`: Private SSH key authorized for `AZURE_SSH_USER`.

Optional Repository Secrets:
- `AZURE_APP_DIR`: Repo path on the VM (defaults to `/opt/vantage-subnet`).
- `AZURE_SSH_PORT`: SSH port (defaults to `22`).
- `VANTAGE_BACKEND_URL`: External HTTPS/HTTP URL for post-deploy `/health` verification (defaults to `http://<AZURE_VM_HOST>:8080`).

Safety guard: if `AZURE_VM_HOST`, `AZURE_SSH_USER`, or `AZURE_SSH_KEY` is not set yet, the workflow still runs the Blue-Green config/controller test suite and Vercel smoke check, then skips the SSH step cleanly with a green status.

## 4. Local Verification (No Docker Required)

Run the cross-platform Python controller verification to prove 0 failed requests under concurrent load across `blue -> green` promotion, `green -> blue` rollback, and unhealthy candidate abort:

```bash
python deploy/blue_green_ctl.py verify-local
pytest tests/ops/test_blue_green_deploy.py -v
```
