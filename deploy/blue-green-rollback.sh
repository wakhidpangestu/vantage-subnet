#!/usr/bin/env bash
set -euo pipefail

# Instant (<1s when warm) Blue-Green rollback script for Vantage Rust Gateway.
# Flips active-upstream.conf back to the standby slot, ensures it is healthy,
# validates nginx -t, executes graceful nginx -s reload, and verifies live /health.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-${SCRIPT_DIR}/docker-compose.blue-green.yml}"
NGINX_DIR="${NGINX_DIR:-${SCRIPT_DIR}/nginx}"
ACTIVE_CONF="${NGINX_DIR}/active-upstream.conf"

DRY_RUN=0
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-30}"
PROXY_PORT="${VANTAGE_PROXY_PORT:-8080}"

usage() {
  cat <<'EOF'
Usage: deploy/blue-green-rollback.sh [OPTIONS]

Options:
  --dry-run          Print planned rollback actions without executing Docker/Nginx commands
  --timeout <sec>    Max seconds to wait if previous slot needs to be restarted (default: 30)
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --timeout)
      HEALTH_TIMEOUT="${2:?--timeout requires a numeric value}"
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

CURRENT_SLOT="$(detect_active_slot)"
if [[ "${CURRENT_SLOT}" == "green" ]]; then
  ROLLBACK_SLOT="blue"
else
  ROLLBACK_SLOT="green"
fi

ROLLBACK_SERVICE="vantage-${ROLLBACK_SLOT}"
ROLLBACK_PORT="$(slot_port "${ROLLBACK_SLOT}")"
ROLLBACK_CONF="${NGINX_DIR}/upstream-${ROLLBACK_SLOT}.conf"
CURRENT_CONF="${NGINX_DIR}/upstream-${CURRENT_SLOT}.conf"

if [[ ! -f "${ROLLBACK_CONF}" ]]; then
  echo "ERROR: Missing rollback upstream template: ${ROLLBACK_CONF}" >&2
  exit 1
fi

echo "[blue-green-rollback] Current slot: ${CURRENT_SLOT} -> Rolling back to: ${ROLLBACK_SLOT} (${ROLLBACK_SERVICE})"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[dry-run] Would verify ${ROLLBACK_SERVICE} health on 127.0.0.1:${ROLLBACK_PORT} (starting it if stopped)"
  echo "[dry-run] Would atomically swap ${ROLLBACK_CONF} -> ${ACTIVE_CONF}"
  echo "[dry-run] Would run nginx -t and nginx -s reload inside vantage-proxy"
  echo "[dry-run] Would confirm http://127.0.0.1:${PROXY_PORT}/health returns 200 with X-Vantage-Slot: ${ROLLBACK_SLOT}"
  exit 0
fi

START_MS=$(( $(date +%s%N 2>/dev/null || echo 0) / 1000000 ))

# Ensure previous slot is healthy; start it only if not already serving 200
CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${ROLLBACK_PORT}/health" || echo "000")"
if [[ "${CODE}" != "200" ]]; then
  echo "[blue-green-rollback] ${ROLLBACK_SERVICE} is not warm; starting container..."
  docker compose -f "${COMPOSE_FILE}" up -d "${ROLLBACK_SERVICE}"

  DEADLINE=$(( $(date +%s) + HEALTH_TIMEOUT ))
  READY=0
  while [[ $(date +%s) -le ${DEADLINE} ]]; do
    CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${ROLLBACK_PORT}/health" || echo "000")"
    if [[ "${CODE}" == "200" ]]; then
      READY=1
      break
    fi
    sleep 1
  done

  if [[ "${READY}" -ne 1 ]]; then
    echo "[blue-green-rollback] ERROR: ${ROLLBACK_SERVICE} did not become healthy within ${HEALTH_TIMEOUT}s." >&2
    exit 1
  fi
fi

# Atomic upstream swap + nginx -t + graceful reload
TMP_CONF="${ACTIVE_CONF}.tmp.$$"
cp "${ROLLBACK_CONF}" "${TMP_CONF}"
mv -f "${TMP_CONF}" "${ACTIVE_CONF}"

if ! docker compose -f "${COMPOSE_FILE}" exec -T vantage-proxy nginx -t; then
  echo "[blue-green-rollback] ERROR: nginx -t failed; restoring ${CURRENT_SLOT}." >&2
  cp "${CURRENT_CONF}" "${TMP_CONF}"
  mv -f "${TMP_CONF}" "${ACTIVE_CONF}"
  exit 1
fi

docker compose -f "${COMPOSE_FILE}" exec -T vantage-proxy nginx -s reload

LIVE_HEADERS="$(curl -sSI --max-time 5 "http://127.0.0.1:${PROXY_PORT}/health" | tr -d '\r')"
LIVE_STATUS="$(printf '%s\n' "${LIVE_HEADERS}" | awk 'NR==1 {print $2}')"
LIVE_SLOT="$(printf '%s\n' "${LIVE_HEADERS}" | awk -F': ' 'tolower($1)=="x-vantage-slot" {print $2}' | tail -n 1)"

if [[ "${LIVE_STATUS}" != "200" || "${LIVE_SLOT}" != "${ROLLBACK_SLOT}" ]]; then
  echo "[blue-green-rollback] ERROR: Post-rollback proxy check failed (status=${LIVE_STATUS:-none}, slot=${LIVE_SLOT:-none})." >&2
  exit 1
fi

END_MS=$(( $(date +%s%N 2>/dev/null || echo 0) / 1000000 ))
if [[ "${START_MS}" -gt 0 && "${END_MS}" -ge "${START_MS}" ]]; then
  ELAPSED_MS=$(( END_MS - START_MS ))
  echo "[blue-green-rollback] Rollback complete in ${ELAPSED_MS}ms. Active slot is now: ${ROLLBACK_SLOT}."
else
  echo "[blue-green-rollback] Rollback complete. Active slot is now: ${ROLLBACK_SLOT}."
fi
