#!/usr/bin/env bash
set -euo pipefail

# Vantage Ubuntu 24.04 1-Command VPS Bootstrapper
# Modes:
#   --mode witness --region <apac|eu|us|...> --secret <VANTAGE_WITNESS_SECRET> --caller-secret <VANTAGE_CALLER_HMAC_SECRET> [--domain <host>] [--port 8790]
#   --mode gateway --api-keys <CSV> --cors-origins <CSV> [--domain <host>] [--netuid 682]

REPO_URL="${VANTAGE_REPO_URL:-https://github.com/wakhidpangestu/vantage-subnet.git}"
INSTALL_DIR="${VANTAGE_INSTALL_DIR:-/opt/vantage-subnet}"
MODE=""
REGION=""
WITNESS_SECRET=""
CALLER_SECRET=""
DOMAIN=""
PORT=""
NETUID="${VANTAGE_NETUID:-682}"
API_KEYS="${VANTAGE_API_KEYS:-}"
CORS_ORIGINS="${VANTAGE_CORS_ORIGINS:-}"
MINER_ENDPOINTS="${VANTAGE_MINER_ENDPOINTS:-}"
MINER_BINDINGS="${VANTAGE_MINER_BINDINGS:-}"
WITNESS_URLS="${VANTAGE_WITNESS_URLS:-}"
WITNESS_PQC_ENABLED="${VANTAGE_WITNESS_PQC_ENABLED:-1}"
REQUIRE_RTT_ATTESTATION="${VANTAGE_REQUIRE_RTT_ATTESTATION:-1}"
EVM_RPC_URL="${VANTAGE_EVM_RPC_URL:-}"
REGISTRY_ADDRESS="${VANTAGE_REGISTRY_ADDRESS:-}"
WITH_LOCAL_WITNESS="${VANTAGE_WITH_LOCAL_WITNESS:-0}"

usage() {
  cat <<'EOF'
Usage:
  bootstrap-ubuntu.sh --mode witness --region <REGION> --secret <WITNESS_SECRET> --caller-secret <CALLER_SECRET> [--domain <HOST>] [--port 8096]
  bootstrap-ubuntu.sh --mode gateway --api-keys <CSV> --cors-origins <CSV> [--miner-endpoints <CSV> | --witness-urls <CSV> | --with-local-witness] [--domain <HOST>] [--netuid 682]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --region)
      REGION="${2:-}"
      shift 2
      ;;
    --secret)
      WITNESS_SECRET="${2:-}"
      shift 2
      ;;
    --caller-secret)
      CALLER_SECRET="${2:-}"
      shift 2
      ;;
    --domain)
      DOMAIN="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-}"
      shift 2
      ;;
    --netuid)
      NETUID="${2:-682}"
      shift 2
      ;;
    --api-keys)
      API_KEYS="${2:-}"
      shift 2
      ;;
    --cors-origins)
      CORS_ORIGINS="${2:-}"
      shift 2
      ;;
    --miner-endpoints)
      MINER_ENDPOINTS="${2:-}"
      shift 2
      ;;
    --miner-bindings)
      MINER_BINDINGS="${2:-}"
      shift 2
      ;;
    --witness-urls)
      WITNESS_URLS="${2:-}"
      shift 2
      ;;
    --evm-rpc-url)
      EVM_RPC_URL="${2:-}"
      shift 2
      ;;
    --registry-address)
      REGISTRY_ADDRESS="${2:-}"
      shift 2
      ;;
    --with-local-witness)
      WITH_LOCAL_WITNESS="1"
      shift 1
      ;;
    --dir)
      INSTALL_DIR="${2:-/opt/vantage-subnet}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ "$MODE" != "witness" && "$MODE" != "gateway" ]]; then
  echo "Error: --mode must be 'witness' or 'gateway'." >&2
  usage
  exit 1
fi

if [[ "$MODE" == "witness" ]]; then
  if [[ -z "$REGION" || -z "$WITNESS_SECRET" || -z "$CALLER_SECRET" ]]; then
    echo "Error: --mode witness requires --region, --secret, and --caller-secret." >&2
    exit 1
  fi
  if [[ "$WITNESS_SECRET" == "$CALLER_SECRET" ]]; then
    echo "Error: --caller-secret must be distinct from --secret." >&2
    exit 1
  fi
  REGION="$(echo "$REGION" | tr '[:lower:]' '[:upper:]')"
  if [[ "$REGION" == "GLOBAL" ]]; then
    echo "Error: --region cannot be GLOBAL; pass a specific region such as APAC-SG or EU-DE." >&2
    exit 1
  fi
  PORT="${PORT:-8096}"
  if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [[ "$PORT" -lt 1 || "$PORT" -gt 65535 ]]; then
    echo "Error: --port must be a valid TCP port (1-65535)." >&2
    exit 1
  fi
  if [[ "$PORT" == "80" || "$PORT" == "443" ]]; then
    echo "Error: --port cannot be 80 or 443 in witness mode (reserved for gateway/Caddy)." >&2
    exit 1
  fi
else
  PORT="${PORT:-8080}"
  if [[ -z "${API_KEYS// }" ]]; then
    echo "Error: --mode gateway requires non-empty --api-keys <CSV> (or VANTAGE_API_KEYS)." >&2
    exit 1
  fi
  if [[ -z "${CORS_ORIGINS// }" ]]; then
    echo "Error: --mode gateway requires explicit --cors-origins <CSV> (or VANTAGE_CORS_ORIGINS)." >&2
    exit 1
  fi
  if [[ ",${CORS_ORIGINS}," == *",*,"* || "${CORS_ORIGINS}" == *"*"* ]]; then
    echo "Error: --mode gateway forbids wildcard '*' in --cors-origins." >&2
    exit 1
  fi
  if [[ -z "${MINER_ENDPOINTS// }" && -z "${MINER_BINDINGS// }" && -z "${WITNESS_URLS// }" && "$WITH_LOCAL_WITNESS" != "1" ]]; then
    echo "Error: --mode gateway sets VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1 and requires configured miner or witness endpoints so the gateway does not drop to single_host_canary." >&2
    echo "Pass --miner-endpoints <uid|hotkey@url,...> or --witness-urls <url,...> (or export VANTAGE_MINER_ENDPOINTS / VANTAGE_WITNESS_URLS), or pass --with-local-witness to start the optional local-witness Compose service." >&2
    exit 1
  fi
fi

SUDO=""
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  SUDO="sudo"
fi

echo "[1/5] Checking base packages (curl, git, docker)..."
export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update -qq
$SUDO apt-get install -y -qq curl git ca-certificates >/dev/null

if ! command -v docker >/dev/null 2>&1; then
  echo "[1/5] Installing Docker and Compose v2 via signed Ubuntu APT repositories..."
  $SUDO apt-get install -y -qq docker.io docker-compose-v2 >/dev/null
  $SUDO systemctl enable --now docker
fi

if ! docker compose version >/dev/null 2>&1 && ! $SUDO docker compose version >/dev/null 2>&1; then
  $SUDO apt-get install -y -qq docker-compose-v2 >/dev/null
fi

if docker info >/dev/null 2>&1; then
  DOCKER_CMD="docker"
else
  DOCKER_CMD="$SUDO docker"
fi

ensure_swap_for_rust_build() {
  local mem_mb swap_mb
  mem_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 4096)"
  swap_mb="$(awk '/SwapTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  if [[ "$mem_mb" -lt 3500 && "$swap_mb" -lt 1024 && ! -f /swapfile ]]; then
    echo "[1/5] Detected ${mem_mb} MB RAM without swap; creating 2 GB /swapfile for Rust release build..."
    $SUDO fallocate -l 2G /swapfile || $SUDO dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
    $SUDO chmod 600 /swapfile
    $SUDO mkswap /swapfile >/dev/null
    $SUDO swapon /swapfile
  fi
}

ensure_swap_for_rust_build

detect_public_ipv4() {
  curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null \
    || curl -fsS -4 --max-time 5 https://ifconfig.me 2>/dev/null \
    || true
}

PUBLIC_IP="$(detect_public_ipv4)"
if [[ -z "$DOMAIN" && "$MODE" == "gateway" ]]; then
  if [[ -z "$PUBLIC_IP" ]]; then
    echo "Error: Could not auto-detect public IPv4; pass --domain <host>." >&2
    exit 1
  fi
  DOMAIN="${PUBLIC_IP//./-}.sslip.io"
  echo "[2/5] Auto-detected public IPv4 ${PUBLIC_IP} -> using sslip.io TLS host ${DOMAIN}"
elif [[ -n "$DOMAIN" ]]; then
  echo "[2/5] Using configured domain: ${DOMAIN}"
else
  echo "[2/5] Witness mode direct HTTP on port ${PORT} (public IP: ${PUBLIC_IP:-unknown})"
fi

echo "[3/5] Configuring UFW firewall (preserving SSH port 22)..."
if command -v ufw >/dev/null 2>&1; then
  $SUDO ufw allow 22/tcp >/dev/null || true
  if [[ "$MODE" == "gateway" ]]; then
    $SUDO ufw allow 80/tcp >/dev/null || true
    $SUDO ufw allow 443/tcp >/dev/null || true
  else
    $SUDO ufw allow "${PORT}/tcp" >/dev/null || true
  fi
  if $SUDO ufw status | grep -q "Status: inactive"; then
    $SUDO ufw --force enable >/dev/null || true
  fi
fi

echo "[4/5] Syncing Vantage repository at ${INSTALL_DIR}..."
if [[ -d "${INSTALL_DIR}/.git" ]]; then
  git -C "$INSTALL_DIR" fetch --quiet origin main
  git -C "$INSTALL_DIR" checkout --quiet main
  git -C "$INSTALL_DIR" pull --ff-only --quiet origin main
else
  $SUDO mkdir -p "$(dirname "$INSTALL_DIR")"
  $SUDO git clone --depth 1 --branch main "$REPO_URL" "$INSTALL_DIR"
  $SUDO chown -R "$(id -u):$(id -g)" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"

echo "[5/5] Launching Vantage ${MODE} container stack..."
if [[ "$MODE" == "witness" ]]; then
  ENV_FILE="${INSTALL_DIR}/scripts/deploy/egress-witness/.env"
  cat > "$ENV_FILE" <<EOF
VANTAGE_WITNESS_REGION=${REGION}
VANTAGE_WITNESS_SECRET=${WITNESS_SECRET}
VANTAGE_CALLER_HMAC_SECRET=${CALLER_SECRET}
VANTAGE_TRUST_X_FORWARDED_FOR=${VANTAGE_TRUST_X_FORWARDED_FOR:-0}
VANTAGE_ALLOWED_HOTKEYS=${VANTAGE_ALLOWED_HOTKEYS:-}
VANTAGE_TRUSTED_PROXIES=${VANTAGE_TRUSTED_PROXIES:-}
VANTAGE_WITNESS_PORT=${PORT}
EOF
  chmod 600 "$ENV_FILE"

  $DOCKER_CMD compose --env-file "$ENV_FILE" -f scripts/deploy/egress-witness/docker-compose.yml up -d --build

  for _ in $(seq 1 20); do
    if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
  curl -fsS "http://127.0.0.1:${PORT}/health"
  echo ""

  WITNESS_HOST="${DOMAIN:-${PUBLIC_IP:-127.0.0.1}}"
  WITNESS_URL="http://${WITNESS_HOST}:${PORT}"

  echo ""
  echo "Witness ready in region ${REGION}: ${WITNESS_URL}"
  echo "Note: Witness mode serves direct HTTP on port ${PORT}; place Caddy or a TLS reverse proxy in front of 127.0.0.1:${PORT} for HTTPS."
  echo "Next command (run from your workstation after deploying 2-3 regions):"
  echo "  python -m scripts.ops.verify_multi_region_egress --ssh-ring \"${REGION}=root@${PUBLIC_IP:-<IP>}:${PORT},...\" --uid 1 --hotkey <MINER_SS58> --out artifacts/phase3/egress_proof.json"
else
  ENV_FILE="${INSTALL_DIR}/scripts/deploy/vps/.env"
  COMPOSE_ARGS=(--env-file "$ENV_FILE" -f scripts/deploy/vps/docker-compose.gateway.yml)
  LOCAL_WITNESS_SECRET="${VANTAGE_WITNESS_SECRET:-}"
  LOCAL_CALLER_SECRET="${VANTAGE_CALLER_HMAC_SECRET:-}"
  if [[ "$WITH_LOCAL_WITNESS" == "1" ]]; then
    COMPOSE_ARGS+=(--profile local-witness)
    if [[ -z "${WITNESS_URLS// }" ]]; then
      WITNESS_URLS="http://vantage-local-witness:8096"
    fi
    if [[ -z "${LOCAL_WITNESS_SECRET// }" ]]; then
      LOCAL_WITNESS_SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    fi
    if [[ -z "${LOCAL_CALLER_SECRET// }" ]]; then
      LOCAL_CALLER_SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    fi
  fi
  cat > "$ENV_FILE" <<EOF
VANTAGE_PRODUCTION_MODE=1
VANTAGE_PUBLIC_HOST=${DOMAIN}
VANTAGE_NETUID=${NETUID}
VANTAGE_TRUST_REVERSE_PROXY=1
VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1
VANTAGE_ALLOW_LOCAL_CANARY=0
VANTAGE_WITNESS_PQC_ENABLED=${WITNESS_PQC_ENABLED}
VANTAGE_REQUIRE_RTT_ATTESTATION=${REQUIRE_RTT_ATTESTATION}
VANTAGE_MINER_ENDPOINTS=${MINER_ENDPOINTS}
VANTAGE_MINER_BINDINGS=${MINER_BINDINGS}
VANTAGE_WITNESS_URLS=${WITNESS_URLS}
VANTAGE_EVM_RPC_URL=${EVM_RPC_URL}
VANTAGE_REGISTRY_ADDRESS=${REGISTRY_ADDRESS}
VANTAGE_WITNESS_REGION=${VANTAGE_WITNESS_REGION:-LOCAL-VPS}
VANTAGE_WITNESS_SECRET=${LOCAL_WITNESS_SECRET}
VANTAGE_CALLER_HMAC_SECRET=${LOCAL_CALLER_SECRET}
VANTAGE_HMAC_SECRET=${VANTAGE_HMAC_SECRET:-}
VANTAGE_VALIDATOR_CALLER_SEED_HEX=${VANTAGE_VALIDATOR_CALLER_SEED_HEX:-}
VANTAGE_VERIFIED_ORIGINS=${VANTAGE_VERIFIED_ORIGINS:-}
VANTAGE_REQUIRE_API_KEY=1
VANTAGE_API_KEYS=${API_KEYS}
VANTAGE_CORS_ORIGINS=${CORS_ORIGINS}
EOF
  chmod 600 "$ENV_FILE"

  $DOCKER_CMD compose "${COMPOSE_ARGS[@]}" up -d --build

  echo "Waiting for HTTPS certificate and gateway /health on https://${DOMAIN}/health ..."
  HEALTH_OK="0"
  for _ in $(seq 1 30); do
    if curl -fsS "https://${DOMAIN}/health" >/dev/null 2>&1; then
      HEALTH_OK="1"
      break
    fi
    sleep 3
  done

  if [[ "$HEALTH_OK" == "1" ]]; then
    curl -fsS "https://${DOMAIN}/health"
    echo ""
  else
    echo "Warning: HTTPS healthcheck did not respond within 90s; check '$DOCKER_CMD compose -f scripts/deploy/vps/docker-compose.gateway.yml logs caddy'." >&2
  fi

  echo ""
  echo "Gateway ready at: https://${DOMAIN}"
  echo "Set VANTAGE_GATEWAY_URL=https://${DOMAIN} in Vercel (Root Directory = web), then verify:"
  echo "  python -m scripts.ops.checkpoint2_readiness --testnet-proof artifacts/phase3/testnet_proof.json --docker-proof artifacts/phase3/docker_sandbox_proof.json --egress-proof artifacts/phase3/egress_proof.json --dashboard-url https://<your-vercel-app>.vercel.app"
fi
