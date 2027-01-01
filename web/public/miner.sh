#!/usr/bin/env bash
# 1-line external miner onboarding for Vantage (Bittensor NetUID 682).
# Usage:
#   curl -fsSL https://vantage-subnet.vercel.app/miner.sh | bash
#   curl -fsSL https://vantage-subnet.vercel.app/miner.sh | bash -s -- --wallet-name my_miner --wallet-hotkey default --check

set -euo pipefail

WALLET_NAME="${VANTAGE_WALLET_NAME:-vantage-miner}"
WALLET_HOTKEY="${VANTAGE_WALLET_HOTKEY:-default}"
WALLET_PATH="${VANTAGE_WALLET_PATH:-}"
NETWORK="${VANTAGE_NETWORK:-test}"
NETUID="${VANTAGE_NETUID:-682}"
RELAY_URL="${VANTAGE_RELAY_URL:-https://48-193-41-41.sslip.io}"
REGION="${VANTAGE_REGION:-}"
ASN="${VANTAGE_ASN:-}"
MOBILE=0
CHECK_ONLY=0
INSTALL_DIR="${VANTAGE_DIR:-$HOME/vantage-subnet}"
REPO_URL="${VANTAGE_REPO_URL:-https://github.com/wakhidpangestu/vantage-subnet.git}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --wallet-name|-w) WALLET_NAME="$2"; shift 2 ;;
    --wallet-hotkey|-H) WALLET_HOTKEY="$2"; shift 2 ;;
    --wallet-path) WALLET_PATH="$2"; shift 2 ;;
    --network|-n) NETWORK="$2"; shift 2 ;;
    --netuid) NETUID="$2"; shift 2 ;;
    --relay-url) RELAY_URL="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --asn) ASN="$2"; shift 2 ;;
    --mobile) MOBILE=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --help|-h)
      echo "Vantage NetUID 682 1-line miner onboarding"
      echo "Options: --wallet-name NAME --wallet-hotkey HOTKEY --wallet-path PATH --network test --netuid 682 --relay-url URL --region REGION --asn AS_NUM --mobile --check --dir DIR"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 (>= 3.10) is required." >&2
  exit 1
fi

if [[ -f "pyproject.toml" && -d "subnet" ]]; then
  INSTALL_DIR="$(pwd)"
elif [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" pull --ff-only || true
else
  if ! command -v git >/dev/null 2>&1; then
    echo "error: git is required to clone $REPO_URL" >&2
    exit 1
  fi
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"

if [[ ! -d ".venv" ]]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

python -m pip install --upgrade pip >/dev/null
python -m pip install -e ".[subnet,browser]"

if ! python -c "from playwright.sync_api import sync_playwright; p = sync_playwright().start(); ok = bool(p.chromium.executable_path); p.stop(); raise SystemExit(0 if ok else 1)" 2>/dev/null; then
  python -m playwright install chromium
fi

ARGS=(
  --wallet-name "$WALLET_NAME"
  --wallet-hotkey "$WALLET_HOTKEY"
  --network "$NETWORK"
  --netuid "$NETUID"
  --relay-url "$RELAY_URL"
)
if [[ -n "$WALLET_PATH" ]]; then ARGS+=(--wallet-path "$WALLET_PATH"); fi
if [[ -n "$REGION" ]]; then ARGS+=(--region "$REGION"); fi
if [[ -n "$ASN" ]]; then ARGS+=(--asn "$ASN"); fi
if [[ "$MOBILE" -eq 1 ]]; then ARGS+=(--mobile); fi

echo "Running Vantage miner-check..."
python -m subnet.cli miner-check "${ARGS[@]}"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  exit 0
fi

echo "Starting Vantage miner via outbound CGNAT relay ($RELAY_URL)..."
exec python -m subnet.join "${ARGS[@]}"
