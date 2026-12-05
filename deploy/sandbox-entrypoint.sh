#!/bin/sh
# Vantage browser sandbox entrypoint.
#
# Applies the egress firewall the Dockerfile only *recommended* in comments, verifies that the
# rules are actually in place, and only then marks the sandbox as active.
#
# The audit's point: `VANTAGE_SANDBOX_ACTIVE=1` was set by compose and trusted by the app, which
# proved nothing about network isolation. This script makes the marker mean something: it is
# exported only after the rules are installed AND verified by reading them back.
set -eu

MARKER_FILE="${VANTAGE_SANDBOX_MARKER:-/tmp/.vantage-sandbox-active}"

log() { echo "[sandbox] $*" >&2; }

if [ "$(id -u)" = "0" ] && command -v iptables >/dev/null 2>&1; then
    log "applying egress firewall rules"

    # Allow established/related return traffic and Docker embedded DNS (127.0.0.11 post-DNAT).
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    iptables -A OUTPUT -d 127.0.0.11/32 -j ACCEPT 2>/dev/null || true
    iptables -A OUTPUT -s 127.0.0.11/32 -j ACCEPT 2>/dev/null || true

    # Block cloud metadata and every private/link-local range BEFORE generic public DNS rules
    # so hostile page scripts cannot reach internal RFC1918 hosts over port 53.
    iptables -A OUTPUT -d 169.254.169.254/32 -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 169.254.0.0/16   -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 10.0.0.0/8       -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 172.16.0.0/12    -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 192.168.0.0/16   -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 100.64.0.0/10    -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 127.0.0.0/8      -j DROP 2>/dev/null || true

    # Allow public DNS queries and drop all other UDP so WebRTC cannot leak around page.route().
    iptables -A OUTPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || true
    iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT 2>/dev/null || true
    iptables -A OUTPUT -p udp ! --dport 53 -j DROP 2>/dev/null || true
    # Allow established DNS replies back in.
    iptables -A INPUT -p udp --sport 53 -j ACCEPT 2>/dev/null || true

    # Apply IPv6 egress blocks when ip6tables is available.
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        ip6tables -A OUTPUT -d ::1/128    -j DROP 2>/dev/null || true
        ip6tables -A OUTPUT -d fc00::/7   -j DROP 2>/dev/null || true
        ip6tables -A OUTPUT -d fe80::/10  -j DROP 2>/dev/null || true
        ip6tables -A OUTPUT -p udp ! --dport 53 -j DROP 2>/dev/null || true
    fi

    log "verifying rules were actually installed"
    RULES="$(iptables -S OUTPUT 2>/dev/null || true)"

    missing=""
    for needle in "169.254.169.254" "169.254.0.0/16" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "100.64.0.0/10" "127.0.0.0/8"; do
        case "$RULES" in
            *"$needle"*) ;;
            *) missing="$missing $needle" ;;
        esac
    done
    case "$RULES" in
        *"-p udp"*"--dport 53"*"DROP"*) ;;
        *) missing="$missing udp-non-dns-drop" ;;
    esac

    if command -v ip6tables >/dev/null 2>&1 && [ -e /proc/net/if_inet6 ]; then
        RULES6="$(ip6tables -S OUTPUT 2>/dev/null || true)"
        for needle6 in "::1/128" "fc00::/7" "fe80::/10"; do
            case "$RULES6" in
                *"$needle6"*) ;;
                *) missing="$missing ipv6:$needle6" ;;
            esac
        done
        case "$RULES6" in
            *"-p udp"*"--dport 53"*"DROP"*) ;;
            *) missing="$missing ipv6:udp-non-dns-drop" ;;
        esac
    fi

    if [ -n "$missing" ]; then
        log "ERROR: firewall verification FAILED, missing rules:$missing"
        log "refusing to start with unverified network isolation"
        exit 1
    fi

    log "egress firewall verified"
    echo "1" > "$MARKER_FILE"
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
