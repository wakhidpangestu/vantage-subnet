#!/usr/bin/env bash
# Install the two timers that feed the early-warning pool (docs/early-warning.md) on the validator host:
# `watch` reads commitments every 5 minutes, `settle` runs daily at 06:20 UTC.
#
#   sudo scripts/deploy/early-warning.sh --python /path/to/venv/bin/python --user <validator user> [--dir <folder>]
#
# It never touches the validator. The pool starts to pay only after you add --early-warning-dir to it.
set -euo pipefail

PYTHON="" RUN_AS="" DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --python) PYTHON="${2:-}"; shift 2 ;;
    --user) RUN_AS="${2:-}"; shift 2 ;;
    --dir) DIR="${2:-}"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR="${DIR:-$REPO/.vantage_runtime/early_warning}"
UNITS="${VANTAGE_SYSTEMD_DIR:-/etc/systemd/system}"

[[ -x "$PYTHON" ]] || { echo "--python must be the validator's Python, for example .venv/bin/python" >&2; exit 2; }
id "$RUN_AS" >/dev/null 2>&1 || { echo "--user must be the user the validator runs as" >&2; exit 2; }
for path in "$REPO" "$PYTHON" "$DIR"; do
  [[ "$path" == /* && "$path" != *[[:space:]%]* ]] || { echo "need an absolute path without spaces or %: $path" >&2; exit 2; }
done
(cd "$REPO" && "$PYTHON" -c "import bittensor, scripts.ops.early_warning")

install -d -o "$RUN_AS" "$DIR"
unit() { # name, description, timer line
  cat >"$UNITS/vantage-early-warning-$1.service" <<EOF
[Unit]
Description=Vantage early warning: $2
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=$RUN_AS
WorkingDirectory=$REPO
ExecStart=$PYTHON -m scripts.ops.early_warning $1 --dir $DIR
TimeoutStartSec=15min
EOF
  cat >"$UNITS/vantage-early-warning-$1.timer" <<EOF
[Unit]
Description=Vantage early warning: $2

[Timer]
$3
Persistent=true

[Install]
WantedBy=timers.target
EOF
}
unit watch "read commitments from the chain" "OnCalendar=*:0/5"
unit settle "settle rounds against the public lists" "OnCalendar=*-*-* 06:20:00 UTC"

systemctl daemon-reload
systemctl enable --now vantage-early-warning-watch.timer vantage-early-warning-settle.timer
systemctl start vantage-early-warning-watch.service
echo "Timers are on. To let the pool pay, add this to the validator's command and restart it:"
echo "  --early-warning-dir $DIR"
