#!/bin/sh
# Vantage browser sandbox entrypoint.
#
# Flushes and installs strict egress firewall rules, verifies every rule per line with grep -E,
# and only then writes the verified sandbox marker before dropping privileges via gosu.
set -eu

MARKER_FILE="${VANTAGE_SANDBOX_MARKER:-/tmp/.vantage-sandbox-active}"

log() { echo "[sandbox] $*" >&2; }

if [ "$(id -u)" = "0" ] && command -v iptables >/dev/null 2>&1; then
    log "flushing and applying egress firewall rules"

    iptables -F OUTPUT 2>/dev/null || true

    # Allow established/related return traffic and Docker embedded DNS (127.0.0.11) ONLY on port 53.
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -d 127.0.0.11/32 -p udp --dport 53 -j ACCEPT
    iptables -A OUTPUT -d 127.0.0.11/32 -p tcp --dport 53 -j ACCEPT

    # Block cloud metadata, loopback, RFC1918, CGNAT, and IPv4 bogon ranges BEFORE generic rules.
    iptables -A OUTPUT -d 169.254.169.254/32 -j DROP
    iptables -A OUTPUT -d 169.254.0.0/16   -j DROP
    iptables -A OUTPUT -d 0.0.0.0/8        -j DROP
    iptables -A OUTPUT -d 10.0.0.0/8       -j DROP
    iptables -A OUTPUT -d 172.16.0.0/12    -j DROP
    iptables -A OUTPUT -d 192.168.0.0/16   -j DROP
    iptables -A OUTPUT -d 100.64.0.0/10    -j DROP
    iptables -A OUTPUT -d 127.0.0.0/8      -j DROP
    iptables -A OUTPUT -d 198.18.0.0/15    -j DROP
    iptables -A OUTPUT -d 224.0.0.0/4      -j DROP
    iptables -A OUTPUT -d 240.0.0.0/4      -j DROP

    # Drop all external DNS (prevent port 53 exfiltration) and all other UDP (WebRTC leak guard).
    iptables -A OUTPUT -p udp --dport 53 -j DROP
    iptables -A OUTPUT -p tcp --dport 53 -j DROP
    iptables -A OUTPUT -p udp ! --dport 53 -j DROP

    # Apply IPv6 egress blocks when IPv6 stack is active; fail closed if ip6tables is missing.
    if [ -e /proc/net/if_inet6 ]; then
        if ! command -v ip6tables >/dev/null 2>&1; then
            log "ERROR: IPv6 active but ip6tables missing"
            exit 1
        fi
        ip6tables -F OUTPUT 2>/dev/null || true
        ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        ip6tables -A OUTPUT -d ::/128       -j DROP
        ip6tables -A OUTPUT -d ::1/128      -j DROP
        ip6tables -A OUTPUT -d ::ffff:0:0/96 -j DROP
        ip6tables -A OUTPUT -d 64:ff9b::/96  -j DROP
        ip6tables -A OUTPUT -d 64:ff9b:1::/48 -j DROP
        ip6tables -A OUTPUT -d 100::/64     -j DROP
        ip6tables -A OUTPUT -d 2001::/32    -j DROP
        ip6tables -A OUTPUT -d 2002::/16    -j DROP
        ip6tables -A OUTPUT -d fc00::/7     -j DROP
        ip6tables -A OUTPUT -d fe80::/10    -j DROP
        ip6tables -A OUTPUT -d ff00::/8     -j DROP
        ip6tables -A OUTPUT -p udp --dport 53 -j DROP
        ip6tables -A OUTPUT -p tcp --dport 53 -j DROP
        ip6tables -A OUTPUT -p udp ! --dport 53 -j DROP
    fi

    log "verifying rules per line"
    RULES="$(iptables -S OUTPUT 2>/dev/null || true)"

    missing=""
    for needle in \
        "169.254.169.254/32" \
        "169.254.0.0/16" \
        "0.0.0.0/8" \
        "10.0.0.0/8" \
        "172.16.0.0/12" \
        "192.168.0.0/16" \
        "100.64.0.0/10" \
        "127.0.0.0/8" \
        "198.18.0.0/15" \
        "224.0.0.0/4" \
        "240.0.0.0/4"
    do
        esc="$(printf '%s' "$needle" | sed 's/\./\\./g')"
        if ! printf '%s\n' "$RULES" | grep -qE "^-A OUTPUT -d ${esc}( -j DROP)$"; then
            missing="$missing $needle"
        fi
    done

    if ! printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -d 127\.0\.0\.11/32 -p udp( -m udp)? --dport 53 -j ACCEPT$'; then
        missing="$missing dns-udp-127.0.0.11"
    fi
    if ! printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -d 127\.0\.0\.11/32 -p tcp( -m tcp)? --dport 53 -j ACCEPT$'; then
        missing="$missing dns-tcp-127.0.0.11"
    fi
    if printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -d 127\.0\.0\.11/32 -j ACCEPT$'; then
        missing="$missing unrestricted-127.0.0.11"
    fi
    if ! printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -p udp( -m udp)? --dport 53 -j DROP$'; then
        missing="$missing udp-dns-drop"
    fi
    if ! printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -p tcp( -m tcp)? --dport 53 -j DROP$'; then
        missing="$missing tcp-dns-drop"
    fi
    if ! printf '%s\n' "$RULES" | grep -qE '^-A OUTPUT -p udp( -m udp)? ! --dport 53 -j DROP$'; then
        missing="$missing udp-non-dns-drop"
    fi

    if [ -e /proc/net/if_inet6 ]; then
        if ! command -v ip6tables >/dev/null 2>&1; then
            log "ERROR: IPv6 active but ip6tables missing"
            exit 1
        fi
        RULES6="$(ip6tables -S OUTPUT 2>/dev/null || true)"
        for needle6 in "::/128" "::1/128" "::ffff:0.0.0.0/96" "64:ff9b::/96" "64:ff9b:1::/48" "100::/64" "2001::/32" "2002::/16" "fc00::/7" "fe80::/10" "ff00::/8"; do
            esc6="$(printf '%s' "$needle6" | sed 's/\./\\./g')"
            if ! printf '%s\n' "$RULES6" | grep -qE "^-A OUTPUT -d ${esc6} -j DROP$"; then
                missing="$missing ipv6:$needle6"
            fi
        done
        if ! printf '%s\n' "$RULES6" | grep -qE '^-A OUTPUT -p udp( -m udp)? --dport 53 -j DROP$'; then
            missing="$missing ipv6:udp-dns-drop"
        fi
        if ! printf '%s\n' "$RULES6" | grep -qE '^-A OUTPUT -p tcp( -m tcp)? --dport 53 -j DROP$'; then
            missing="$missing ipv6:tcp-dns-drop"
        fi
        if ! printf '%s\n' "$RULES6" | grep -qE '^-A OUTPUT -p udp( -m udp)? ! --dport 53 -j DROP$'; then
            missing="$missing ipv6:udp-non-dns-drop"
        fi
    fi

    if [ -n "$missing" ]; then
        log "ERROR: firewall verification FAILED, missing/invalid rules:$missing"
        log "refusing to start with unverified network isolation"
        exit 1
    fi

    log "egress firewall verified"
    if [ -n "${VANTAGE_SANDBOX_MARKER:-}" ]; then
        echo "1" > "$MARKER_FILE"
        chown 0:0 "$MARKER_FILE" 2>/dev/null || true
        chmod 0444 "$MARKER_FILE" 2>/dev/null || true
    else
        if [ -d /run ] && [ -w /run ]; then
            echo "1" > /run/vantage-sandbox-active
            chown 0:0 /run/vantage-sandbox-active
            chmod 0444 /run/vantage-sandbox-active
        fi
        echo "1" > /tmp/.vantage-sandbox-active
        chown 0:0 /tmp/.vantage-sandbox-active
        chmod 0444 /tmp/.vantage-sandbox-active
    fi
    export VANTAGE_SANDBOX_ACTIVE=1
    export VANTAGE_SANDBOX_VERIFIED=1
else
    log "no iptables/root: network isolation NOT verified"
    if [ "${VANTAGE_REQUIRE_BROWSER_SANDBOX:-0}" = "1" ]; then
        log "ERROR: VANTAGE_REQUIRE_BROWSER_SANDBOX=1 but firewall cannot be applied"
        exit 1
    fi
    export VANTAGE_SANDBOX_ACTIVE=0
    export VANTAGE_SANDBOX_VERIFIED=0
fi

exec "$@"
