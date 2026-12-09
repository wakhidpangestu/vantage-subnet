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
    ("13.212.0.0/14", "aws"),
    ("18.136.0.0/14", "aws"),
    ("18.204.0.0/14", "aws"),
    ("18.228.0.0/14", "aws"),
    ("35.160.0.0/13", "aws"),
    ("52.0.0.0/11", "aws"),
    ("54.144.0.0/12", "aws"),
    ("54.160.0.0/11", "aws"),
    ("54.224.0.0/12", "aws"),
    ("108.136.0.0/15", "aws"),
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
    ("2400:6180::/32", "digitalocean"),
    ("2604:a880::/32", "digitalocean"),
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
    ("2001:41d0::/32", "ovh"),
    # Vultr (AS20473)
    ("45.32.0.0/16", "vultr"),
    ("45.63.0.0/16", "vultr"),
    ("45.76.0.0/16", "vultr"),
    ("45.77.0.0/16", "vultr"),
    ("66.42.0.0/16", "vultr"),
    ("108.61.0.0/16", "vultr"),
    ("149.28.0.0/16", "vultr"),
    ("207.148.0.0/16", "vultr"),
    ("2001:19f0::/32", "vultr"),
    # Linode / Akamai Cloud (AS63949)
    ("45.33.0.0/17", "linode"),
    ("45.56.64.0/18", "linode"),
    ("45.79.0.0/16", "linode"),
    ("50.116.0.0/18", "linode"),
    ("139.162.0.0/16", "linode"),
    ("172.104.0.0/15", "linode"),
    ("172.232.0.0/13", "linode"),
    ("2600:3c00::/32", "linode"),
    # Oracle Cloud (AS31898)
    ("129.146.0.0/16", "oracle"),
    ("129.153.0.0/16", "oracle"),
    ("130.61.0.0/16", "oracle"),
    ("132.145.0.0/16", "oracle"),
    ("140.238.0.0/16", "oracle"),
    ("150.136.0.0/16", "oracle"),
    ("152.67.0.0/16", "oracle"),
    ("2603:c020::/32", "oracle"),
    # Contabo (AS51167)
    ("5.189.128.0/18", "contabo"),
    ("161.97.64.0/18", "contabo"),
    ("173.212.192.0/18", "contabo"),
    ("207.180.192.0/18", "contabo"),
    ("2a02:c207::/32", "contabo"),
    # LeaseWeb (AS60781 / AS28753)
    ("5.79.64.0/18", "leaseweb"),
    ("37.48.64.0/18", "leaseweb"),
    ("85.17.0.0/16", "leaseweb"),
    ("209.58.128.0/18", "leaseweb"),
    # M247 (AS9009)
    ("37.120.128.0/17", "m247"),
    ("89.45.64.0/18", "m247"),
    ("146.70.0.0/16", "m247"),
    ("185.216.32.0/22", "m247"),
    # Scaleway (AS12876)
    ("51.15.0.0/16", "scaleway"),
    ("51.158.0.0/15", "scaleway"),
    ("62.210.0.0/16", "scaleway"),
    ("163.172.0.0/16", "scaleway"),
    ("2001:bc8::/32", "scaleway"),
    # Alibaba / Aliyun (AS45102 / AS37963)
    ("8.208.0.0/13", "alibaba"),
    ("39.96.0.0/13", "alibaba"),
    ("47.88.0.0/14", "alibaba"),
    ("47.240.0.0/13", "alibaba"),
    # ColoCrossing / RackNerd (AS36352)
    ("23.94.0.0/16", "colocrossing"),
    ("107.172.0.0/14", "colocrossing"),
    ("192.227.128.0/17", "colocrossing"),
    ("198.23.128.0/17", "colocrossing"),
    # Hostinger (AS47583)
    ("31.170.160.0/21", "hostinger"),
    ("82.180.152.0/21", "hostinger"),
    ("147.93.0.0/16", "hostinger"),
    ("185.224.136.0/22", "hostinger"),
    # netcup (AS197540)
    ("46.38.224.0/19", "netcup"),
    ("152.53.0.0/16", "netcup"),
    ("185.183.156.0/22", "netcup"),
    ("193.29.60.0/22", "netcup"),
    # Datacamp / CDN77 (AS212238)
    ("138.199.0.0/18", "datacamp"),
    ("143.244.32.0/19", "datacamp"),
    ("185.229.59.0/24", "datacamp"),
    ("195.181.160.0/19", "datacamp"),
    # Kamatera (AS36007)
    ("185.174.136.0/22", "kamatera"),
    ("194.156.100.0/22", "kamatera"),
)

DATACENTER_CIDRS: Tuple[Tuple[IPNetwork, str], ...] = tuple(
    (ipaddress.ip_network(cidr, strict=False), provider)
    for cidr, provider in _RAW_DATACENTER_CIDRS
)

_DB_CACHE: Dict[str, Tuple[int, Dict[str, str], List[Tuple[IPNetwork, str]]]] = {}
_BUNDLED_ASN_DB_PATH = Path(__file__).resolve().parent / "data" / "datacenter_asns.json"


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


def _load_asn_db_file(path: Path) -> Tuple[Dict[str, str], List[Tuple[IPNetwork, str]]]:
    """Load and mtime-cache a JSON ASN/CIDR/IP override file."""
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


def _load_bundled_datacenter_db() -> Tuple[Dict[str, str], List[Tuple[IPNetwork, str]]]:
    """Load the bundled offline cloud/VPS/CDN ASN and CIDR fallback dataset."""
    return _load_asn_db_file(_BUNDLED_ASN_DB_PATH)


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
    return _load_asn_db_file(Path(path_str))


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
    if any(pub_ip.version == net.version and pub_ip in net for net, _ in DATACENTER_CIDRS):
        return True
    _, bundled_cidrs = _load_bundled_datacenter_db()
    return _match_cidr_tier(pub_ip, bundled_cidrs) == "datacenter"


def classify_miner_asn_tier(
    observed_ip: Optional[str],
    claimed_asn: Optional[str],
    claimed_tier: str,
    asn_db_path: Optional[str] = None,
) -> tuple[str, str]:
    """Classify a miner's effective ASN tier and return (effective_asn_tier, verification_source).

    Verification sources:
      - 'asn_db_ip_verified': observed public IP matched a non-datacenter CIDR in ASN DB
      - 'asn_db_ip_datacenter': observed public IP matched a datacenter CIDR in ASN DB
      - 'ip_cidr_override': observed public IP matched a known cloud/datacenter CIDR block
      - 'datacenter_asn_override': claimed ASN matched a known cloud/datacenter ASN (downgrade-only)
      - 'miner_claimed_unverified': local/private/unknown IP and non-datacenter ASN; preserves claimed_tier
    """
    pub_ip = _parse_public_ip(observed_ip)
    norm_asn = normalize_asn(claimed_asn)
    asn_overrides, cidr_overrides = _load_asn_override_db(asn_db_path)
    bundled_asns, bundled_cidrs = _load_bundled_datacenter_db()

    db_ip_tier = _match_cidr_tier(pub_ip, cidr_overrides) if pub_ip is not None else None
    db_asn_tier = asn_overrides.get(norm_asn) if norm_asn is not None else None

    if db_ip_tier == "datacenter":
        return "datacenter", "asn_db_ip_datacenter"

    explicit_asn_dc = db_asn_tier == "datacenter" or norm_asn in DATACENTER_ASNS
    bundled_asn_dc = (
        db_asn_tier is None
        and norm_asn is not None
        and bundled_asns.get(norm_asn) == "datacenter"
    )
    claimed_is_datacenter = explicit_asn_dc or bundled_asn_dc

    if db_ip_tier is not None:
        if claimed_is_datacenter:
            return "datacenter", "datacenter_asn_override"
        return db_ip_tier, "asn_db_ip_verified"

    if pub_ip is not None:
        if any(pub_ip.version == net.version and pub_ip in net for net, _ in DATACENTER_CIDRS):
            return "datacenter", "ip_cidr_override"
        if _match_cidr_tier(pub_ip, bundled_cidrs) == "datacenter":
            return "datacenter", "ip_cidr_override"

    if claimed_is_datacenter:
        return "datacenter", "datacenter_asn_override"

    return claimed_tier, "miner_claimed_unverified"
