"""Validator-side IP/CIDR and ASN tier verifier for Vantage Geo-Miners."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

VALID_ASN_TIERS = frozenset({"residential", "mobile", "datacenter"})

_ASN_RE = re.compile(r"^(?:AS)?(\d+)\b", re.IGNORECASE)

# Deterministic cloud/datacenter ASNs across major hosting and CDN providers.
DATACENTER_ASNS: Dict[str, str] = {
    "AS16509": "aws",
    "AS14618": "aws",
    "AS15169": "gcp",
    "AS396982": "gcp",
    "AS8075": "azure",
    "AS13335": "cloudflare",
    "AS14061": "digitalocean",
    "AS24940": "hetzner",
    "AS16276": "ovh",
    "AS20473": "vultr",
    "AS63949": "linode",
    "AS31898": "oracle",
    "AS51167": "contabo",
    "AS60781": "leaseweb",
    "AS28753": "leaseweb",
    "AS9009": "m247",
    "AS12876": "scaleway",
    "AS45102": "alibaba",
    "AS37963": "alibaba",
    "AS36352": "colocrossing",
    "AS36007": "kamatera",
    "AS47583": "hostinger",
    "AS174": "cogent",
    "AS24961": "myloc",
    "AS197540": "netcup",
    "AS212238": "datacamp",
}

_RAW_DATACENTER_CIDRS: Tuple[Tuple[str, str], ...] = (
    # AWS (AS16509 / AS14618)
    ("3.80.0.0/12", "aws"),
    ("3.208.0.0/12", "aws"),
    ("13.52.0.0/14", "aws"),
    ("18.204.0.0/14", "aws"),
    ("35.160.0.0/13", "aws"),
    ("52.0.0.0/11", "aws"),
    ("54.144.0.0/12", "aws"),
    ("54.160.0.0/11", "aws"),
    ("54.224.0.0/12", "aws"),
    ("2600:1f18::/33", "aws"),
    # GCP (AS15169 / AS396982)
    ("8.8.4.0/24", "gcp"),
    ("8.8.8.0/24", "gcp"),
    ("34.64.0.0/10", "gcp"),
    ("35.184.0.0/13", "gcp"),
    ("35.192.0.0/12", "gcp"),
    ("35.208.0.0/12", "gcp"),
    ("35.224.0.0/12", "gcp"),
    ("35.240.0.0/13", "gcp"),
    ("2600:1900::/28", "gcp"),
    # Azure (AS8075)
    ("20.36.0.0/14", "azure"),
    ("20.40.0.0/13", "azure"),
    ("20.48.0.0/12", "azure"),
    ("20.64.0.0/10", "azure"),
    ("40.64.0.0/10", "azure"),
    ("52.160.0.0/11", "azure"),
    ("2603:1000::/24", "azure"),
    # Cloudflare (AS13335)
    ("1.0.0.0/24", "cloudflare"),
    ("1.1.1.0/24", "cloudflare"),
    ("104.16.0.0/12", "cloudflare"),
    ("162.158.0.0/15", "cloudflare"),
    ("172.64.0.0/13", "cloudflare"),
    ("2606:4700::/32", "cloudflare"),
    # DigitalOcean (AS14061)
    ("134.209.0.0/16", "digitalocean"),
    ("138.68.0.0/16", "digitalocean"),
    ("142.93.0.0/16", "digitalocean"),
    ("159.65.0.0/16", "digitalocean"),
    ("159.89.0.0/16", "digitalocean"),
    ("165.22.0.0/16", "digitalocean"),
    ("167.71.0.0/16", "digitalocean"),
    ("167.99.0.0/16", "digitalocean"),
    # Hetzner (AS24940)
    ("5.9.0.0/16", "hetzner"),
    ("65.21.0.0/16", "hetzner"),
    ("88.99.0.0/16", "hetzner"),
    ("95.216.0.0/16", "hetzner"),
    ("116.202.0.0/16", "hetzner"),
    ("135.181.0.0/16", "hetzner"),
    ("138.201.0.0/16", "hetzner"),
    ("168.119.0.0/16", "hetzner"),
    ("2a01:4f8::/32", "hetzner"),
    # OVH (AS16276)
    ("51.38.0.0/16", "ovh"),
    ("51.68.0.0/16", "ovh"),
    ("51.75.0.0/16", "ovh"),
    ("51.77.0.0/16", "ovh"),
    ("51.79.0.0/16", "ovh"),
    ("51.83.0.0/16", "ovh"),
    ("51.89.0.0/16", "ovh"),
    ("54.36.0.0/16", "ovh"),
    ("145.239.0.0/16", "ovh"),
    # Vultr (AS20473)
    ("45.32.0.0/16", "vultr"),
    ("45.63.0.0/16", "vultr"),
    ("45.76.0.0/16", "vultr"),
    ("45.77.0.0/16", "vultr"),
    ("66.42.0.0/16", "vultr"),
    ("108.61.0.0/16", "vultr"),
    ("149.28.0.0/16", "vultr"),
    ("207.148.0.0/16", "vultr"),
    # Linode / Akamai Cloud (AS63949)
    ("45.33.0.0/17", "linode"),
    ("45.56.64.0/18", "linode"),
    ("45.79.0.0/16", "linode"),
    ("50.116.0.0/18", "linode"),
    ("139.162.0.0/16", "linode"),
    ("172.104.0.0/15", "linode"),
    ("172.232.0.0/13", "linode"),
    # Oracle Cloud (AS31898)
    ("129.146.0.0/16", "oracle"),
    ("129.153.0.0/16", "oracle"),
    ("130.61.0.0/16", "oracle"),
    ("132.145.0.0/16", "oracle"),
    ("140.238.0.0/16", "oracle"),
    ("150.136.0.0/16", "oracle"),
    ("152.67.0.0/16", "oracle"),
)

DATACENTER_CIDRS: Tuple[Tuple[IPNetwork, str], ...] = tuple(
    (ipaddress.ip_network(cidr, strict=False), provider)
    for cidr, provider in _RAW_DATACENTER_CIDRS
)

_DB_CACHE: Dict[str, Tuple[int, Dict[str, str], List[Tuple[IPNetwork, str]]]] = {}


def normalize_asn(raw_asn: Optional[str]) -> Optional[str]:
    """Normalize an ASN string such as '16509' or 'as16509 Amazon' to 'AS16509'."""
    if not isinstance(raw_asn, str):
        return None
    cleaned = raw_asn.strip()
    if not cleaned:
        return None
    match = _ASN_RE.match(cleaned)
    if not match:
        return None
    return f"AS{int(match.group(1))}"


def _parse_public_ip(raw_ip: Optional[str]) -> Optional[IPAddress]:
    """Return a parsed IP address only when it is globally routable (non-loopback, non-private)."""
    if not isinstance(raw_ip, str):
        return None
    cleaned = raw_ip.strip()
    if not cleaned or "%" in cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        not addr.is_global
        or addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return None
    return addr


def is_globally_routable_ip(raw_ip: Optional[str]) -> bool:
    """Return True only when raw_ip parses as a globally routable public IP address."""
    return _parse_public_ip(raw_ip) is not None


def _ingest_override_entries(
    mapping: Dict[str, Any],
    asn_overrides: Dict[str, str],
    cidr_overrides: List[Tuple[IPNetwork, str]],
) -> None:
    for raw_key, raw_tier in mapping.items():
        if not isinstance(raw_key, str) or not isinstance(raw_tier, str):
            continue
        tier = raw_tier.strip().lower()
        if tier not in VALID_ASN_TIERS:
            continue
        key = raw_key.strip()
        if not key:
            continue

        # Check IP or CIDR first so numeric-looking keys with dots/colons/slashes parse as networks.
        if "/" in key or "." in key or ":" in key:
            try:
                net = ipaddress.ip_network(key, strict=False)
            except ValueError:
                pass
            else:
                cidr_overrides.append((net, tier))
                continue

        norm_asn = normalize_asn(key)
        if norm_asn is not None:
            asn_overrides[norm_asn] = tier


def _load_asn_override_db(
    asn_db_path: Optional[str] = None,
) -> Tuple[Dict[str, str], List[Tuple[IPNetwork, str]]]:
    """Load and cache optional JSON ASN/CIDR/IP tier overrides."""
    raw_path = asn_db_path if asn_db_path is not None else os.getenv("VANTAGE_ASN_DB_PATH")
    if not isinstance(raw_path, (str, Path)):
        return {}, []
    path_str = str(raw_path).strip()
    if not path_str:
        return {}, []

    path = Path(path_str)
    if not path.is_file():
        return {}, []

    resolved = str(path.resolve())
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        return {}, []

    cached = _DB_CACHE.get(resolved)
    if cached is not None and cached[0] == mtime_ns:
        return cached[1], cached[2]

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}, []
    if not isinstance(payload, dict):
        return {}, []

    asn_overrides: Dict[str, str] = {}
    cidr_overrides: List[Tuple[IPNetwork, str]] = []

    _ingest_override_entries(payload, asn_overrides, cidr_overrides)
    for section in ("asns", "cidrs", "ips", "overrides"):
        sub = payload.get(section)
        if isinstance(sub, dict):
            _ingest_override_entries(sub, asn_overrides, cidr_overrides)

    # Sort networks most-specific prefix first so /32 or /128 beats broader prefixes.
    cidr_overrides.sort(key=lambda item: item[0].prefixlen, reverse=True)
    _DB_CACHE[resolved] = (mtime_ns, asn_overrides, cidr_overrides)
    return asn_overrides, cidr_overrides


def _match_cidr_tier(addr: IPAddress, networks: List[Tuple[IPNetwork, str]]) -> Optional[str]:
    for net, tier in networks:
        if addr.version == net.version and addr in net:
            return tier
    return None


def is_datacenter_ip(observed_ip: Optional[str]) -> bool:
    """Return True when observed_ip is a public IP inside a known cloud/datacenter CIDR."""
    pub_ip = _parse_public_ip(observed_ip)
    if pub_ip is None:
        return False
    return any(pub_ip.version == net.version and pub_ip in net for net, _ in DATACENTER_CIDRS)


def classify_miner_asn_tier(
    observed_ip: Optional[str],
    claimed_asn: Optional[str],
    claimed_tier: str,
    asn_db_path: Optional[str] = None,
) -> tuple[str, str]:
    """Classify a miner's effective ASN tier and return (effective_asn_tier, verification_source).

    Verification sources:
      - 'asn_db_override': matched operator JSON override map (VANTAGE_ASN_DB_PATH / asn_db_path)
      - 'ip_cidr_override': observed public IP matched a known cloud/datacenter CIDR block
      - 'datacenter_asn_override': claimed ASN matched a known cloud/datacenter ASN
      - 'miner_claimed_unverified': local/private/unknown IP and non-datacenter ASN; preserves claimed_tier
    """
    pub_ip = _parse_public_ip(observed_ip)
    norm_asn = normalize_asn(claimed_asn)
    asn_overrides, cidr_overrides = _load_asn_override_db(asn_db_path)

    db_ip_tier = _match_cidr_tier(pub_ip, cidr_overrides) if pub_ip is not None else None
    db_asn_tier = asn_overrides.get(norm_asn) if norm_asn is not None else None

    if db_ip_tier == "datacenter" or db_asn_tier == "datacenter":
        return "datacenter", "asn_db_override"

    if db_ip_tier is not None:
        if norm_asn in DATACENTER_ASNS and db_asn_tier is None:
            return "datacenter", "datacenter_asn_override"
        return db_ip_tier, "asn_db_override"

    if pub_ip is not None and is_datacenter_ip(str(pub_ip)):
        return "datacenter", "ip_cidr_override"

    if db_asn_tier is not None:
        return db_asn_tier, "asn_db_override"

    if norm_asn in DATACENTER_ASNS:
        return "datacenter", "datacenter_asn_override"

    return claimed_tier, "miner_claimed_unverified"
