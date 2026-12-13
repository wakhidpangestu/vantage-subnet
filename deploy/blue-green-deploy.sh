#!/usr/bin/env bash
set -euo pipefail

# Zero-downtime Blue-Green deployment script for Vantage Rust Gateway.
#
# Flow:
#   1. Detect active slot (blue|green) from deploy/nginx/active-upstream.conf.
#   2. Select standby target slot (green if blue is active, else blue).
#   3. Build and start ONLY vantage-$TARGET.
#   4. Poll /health, /v1/network/health, and /v1/merkle/latest until all return HTTP 200.
#   5. On failure: dump logs, remove ONLY failed target container, leave live slot untouched.
#   6. On success: atomically swap active-upstream.conf, validate nginx -t, reload nginx gracefully,
#      verify live proxy /health returns 200 with X-Vantage-Slot: $TARGET.
#   7. Wait DRAIN_SECONDS for in-flight requests on old slot, then stop old slot unless --keep-previous.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-${SCRIPT_DIR}/docker-compose.blue-green.yml}"
NGINX_DIR="${NGINX_DIR:-${SCRIPT_DIR}/nginx}"
ACTIVE_CONF="${NGINX_DIR}/active-upstream.conf"

DRY_RUN=0
KEEP_PREVIOUS=0
READINESS_TIMEOUT="${READINESS_TIMEOUT:-60}"
POLL_INTERVAL="${POLL_INTERVAL:-2}"
DRAIN_SECONDS="${DRAIN_SECONDS:-5}"
PROXY_PORT="${VANTAGE_PROXY_PORT:-8080}"

usage() {
  cat <<'EOF'
Usage: deploy/blue-green-deploy.sh [OPTIONS]

Options:
  --dry-run          Print planned Blue-Green actions without executing Docker/Nginx commands
  --keep-previous    Keep the previous slot container running as a warm standby after cutover
  --timeout <sec>    Readiness gate timeout in seconds (default: 60)
  --drain <sec>      Graceful drain window before stopping previous slot (default: 5)
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --keep-previous)
      KEEP_PREVIOUS=1
      shift
      ;;
    --timeout)
      READINESS_TIMEOUT="${2:?--timeout requires a numeric value}"
      shift 2
      ;;
    --drain)
      DRAIN_SECONDS="${2:?--drain requires a numeric value}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_active_slot() {
  if [[ -f "${ACTIVE_CONF}" ]]; then
    if grep -qE "vantage-green:8080|Active slot: green" "${ACTIVE_CONF}"; then
      echo "green"
      return
    fi
    if grep -qE "vantage-blue:8080|Active slot: blue" "${ACTIVE_CONF}"; then
      echo "blue"
      return
    fi
  fi
  echo "blue"
}

slot_port() {
  case "$1" in
    blue) echo "8081" ;;
    green) echo "8082" ;;
    *)
      echo "ERROR: Invalid slot '$1'" >&2
      exit 1
      ;;
  esac
}

ACTIVE_SLOT="$(detect_active_slot)"
if [[ "${ACTIVE_SLOT}" == "blue" ]]; then
  TARGET_SLOT="green"
else
  TARGET_SLOT="blue"
fi

TARGET_SERVICE="vantage-${TARGET_SLOT}"
ACTIVE_SERVICE="vantage-${ACTIVE_SLOT}"
TARGET_PORT="$(slot_port "${TARGET_SLOT}")"
TARGET_CONF="${NGINX_DIR}/upstream-${TARGET_SLOT}.conf"
PREVIOUS_CONF="${NGINX_DIR}/upstream-${ACTIVE_SLOT}.conf"
ENDPOINTS=("/health" "/v1/network/health" "/v1/merkle/latest")

if [[ ! -f "${TARGET_CONF}" ]]; then
  echo "ERROR: Missing upstream template: ${TARGET_CONF}" >&2
  exit 1
fi

echo "[blue-green] Active slot: ${ACTIVE_SLOT} (${ACTIVE_SERVICE})"
echo "[blue-green] Target slot: ${TARGET_SLOT} (${TARGET_SERVICE}, loopback 127.0.0.1:${TARGET_PORT})"
echo "[blue-green] Readiness timeout: ${READINESS_TIMEOUT}s | Drain window: ${DRAIN_SECONDS}s | Keep previous: ${KEEP_PREVIOUS}"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] Would run: docker compose -f ${COMPOSE_FILE} up -d --build ${TARGET_SERVICE}"
  echo "[dry-run] Would poll 127.0.0.1:${TARGET_PORT} endpoints: ${ENDPOINTS[*]} (timeout ${READINESS_TIMEOUT}s)"
  echo "[dry-run] Would atomically swap ${TARGET_CONF} -> ${ACTIVE_CONF}"
  echo "[dry-run] Would validate nginx -t and execute nginx -s reload inside vantage-proxy"
  echo "[dry-run] Would verify http://127.0.0.1:${PROXY_PORT}/health returns 200 with X-Vantage-Slot: ${TARGET_SLOT}"
  if [[ "${KEEP_PREVIOUS}" -eq 1 ]]; then
    echo "[dry-run] Would wait ${DRAIN_SECONDS}s and keep ${ACTIVE_SERVICE} running as warm standby"
  else
    echo "[dry-run] Would wait ${DRAIN_SECONDS}s and stop ${ACTIVE_SERVICE}"
  fi
  exit 0
fi

# Step 1: Build and start ONLY the target slot
echo "[blue-green] Building and starting ${TARGET_SERVICE}..."
docker compose -f "${COMPOSE_FILE}" up -d --build "${TARGET_SERVICE}"

# Step 2: Strict readiness gate on target slot
echo "[blue-green] Running strict readiness gate on http://127.0.0.1:${TARGET_PORT}..."
DEADLINE=$(( $(date +%s) + READINESS_TIMEOUT ))
READY=0

while [[ $(date +%s) -le ${DEADLINE} ]]; do
  ALL_OK=1
  for ep in "${ENDPOINTS[@]}"; do
    CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:${TARGET_PORT}${ep}" || echo "000")"
    if [[ "${CODE}" != "200" ]]; then
      ALL_OK=0
      break
    fi
  done

  if [[ "${ALL_OK}" -eq 1 ]]; then
    READY=1
    break
  fi
  sleep "${POLL_INTERVAL}"
done

if [[ "${READY}" -ne 1 ]]; then
  echo "[blue-green] ERROR: ${TARGET_SERVICE} failed readiness gate within ${READINESS_TIMEOUT}s." >&2
  echo "[blue-green] Dumping recent logs for ${TARGET_SERVICE}:" >&2
  docker compose -f "${COMPOSE_FILE}" logs --tail=80 "${TARGET_SERVICE}" >&2 || true
  echo "[blue-green] Aborting safely: removing failed ${TARGET_SERVICE} while leaving ${ACTIVE_SERVICE} untouched." >&2
  docker compose -f "${COMPOSE_FILE}" rm -sf "${TARGET_SERVICE}" >/dev/null 2>&1 || true
  exit 1
fi

echo "[blue-green] Readiness gate passed for ${TARGET_SERVICE} (all endpoints returned HTTP 200)."

# Step 3: Ensure proxy is running before cutover
docker compose -f "${COMPOSE_FILE}" up -d vantage-proxy

# Step 4: Atomic config swap + nginx -t validation + graceful reload
TMP_CONF="${ACTIVE_CONF}.tmp.$$"
cp "${TARGET_CONF}" "${TMP_CONF}"
mv -f "${TMP_CONF}" "${ACTIVE_CONF}"

if ! docker compose -f "${COMPOSE_FILE}" exec -T vantage-proxy nginx -t; then
  echo "[blue-green] ERROR: nginx -t failed after switching to ${TARGET_SLOT}; restoring ${ACTIVE_SLOT} config!" >&2
  cp "${PREVIOUS_CONF}" "${TMP_CONF}"
  mv -f "${TMP_CONF}" "${ACTIVE_CONF}"
  exit 1
fi

docker compose -f "${COMPOSE_FILE}" exec -T vantage-proxy nginx -s reload

# Step 5: Verify live proxy health and active slot header
LIVE_HEADERS="$(curl -sSI --max-time 5 "http://127.0.0.1:${PROXY_PORT}/health" | tr -d '\r')"
LIVE_STATUS="$(printf '%s\n' "${LIVE_HEADERS}" | awk 'NR==1 {print $2}')"
LIVE_SLOT="$(printf '%s\n' "${LIVE_HEADERS}" | awk -F': ' 'tolower($1)=="x-vantage-slot" {print $2}' | tail -n 1)"

if [[ "${LIVE_STATUS}" != "200" || "${LIVE_SLOT}" != "${TARGET_SLOT}" ]]; then
  echo "[blue-green] ERROR: Live proxy verification failed (status=${LIVE_STATUS:-none}, slot=${LIVE_SLOT:-none}, expected=${TARGET_SLOT})." >&2
  echo "[blue-green] Rolling back proxy immediately to ${ACTIVE_SLOT}..." >&2
  cp "${PREVIOUS_CONF}" "${TMP_CONF}"
  mv -f "${TMP_CONF}" "${ACTIVE_CONF}"
  docker compose -f "${COMPOSE_FILE}" exec -T vantage-proxy nginx -s reload || true
  exit 1
fi

echo "[blue-green] Live cutover verified: HTTP 200 with X-Vantage-Slot: ${LIVE_SLOT}."

# Step 6: Graceful drain window for in-flight requests on previous slot
if [[ "${DRAIN_SECONDS}" -gt 0 ]]; then
  echo "[blue-green] Draining in-flight connections on ${ACTIVE_SERVICE} for ${DRAIN_SECONDS}s..."
  sleep "${DRAIN_SECONDS}"
fi

if [[ "${KEEP_PREVIOUS}" -eq 1 ]]; then
  echo "[blue-green] Keeping ${ACTIVE_SERVICE} running as warm standby (--keep-previous)."
else
  echo "[blue-green] Stopping previous slot ${ACTIVE_SERVICE}..."
  docker compose -f "${COMPOSE_FILE}" stop "${ACTIVE_SERVICE}" || true
fi

echo "[blue-green] Deployment complete. Active slot is now: ${TARGET_SLOT}."
