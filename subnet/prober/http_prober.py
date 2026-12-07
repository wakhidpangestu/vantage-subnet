"""Anti-SSRF safe HTTP prober with DNS pre-resolution, IP pinning, and manual redirects."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import asyncio
import hashlib
import ipaddress
import os
import socket
import ssl
import time
from typing import Mapping, Optional, Tuple
import urllib.parse

import httpx

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB hard response cap
DEFAULT_TIMEOUT_S = 5.0
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
ALLOWED_SCHEMES = ("http", "https")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")
_BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:2::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("3fff::/20"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("::ffff:0:0/96"),
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL or resolved IP violates anti-SSRF policy."""


class TooManyRedirectsError(ValueError):
    """Raised when redirect hops exceed max_redirects."""


@dataclass
class ProbeResult:
    """Bounded result from a safe HTTP probe."""

    url: str
    final_url: str
    status_code: int
    resolved_ip: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    body_sha256: str = ""
    truncated: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    probe_timestamp_utc: str = ""
    resolved_target_ip: str = ""
    dns_answers: Tuple[str, ...] = ()
    tls_cert_sha256: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


FetchResult = ProbeResult


def _check_ip(ip_str: str) -> str:
    if "%" in ip_str:
        raise SSRFBlockedError(f"Zone ID not allowed in IP: {ip_str}")
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid IP address: {ip_str}") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise SSRFBlockedError(f"IPv4-mapped IPv6 blocked: {ip}")
    if not ip.is_global or any(ip in net for net in _BLOCKED_NETS):
        raise SSRFBlockedError(f"Non-public IP blocked: {ip}")
    return str(ip)


def _parse_http_url(url: str) -> tuple[urllib.parse.SplitResult, str, int]:
    return _parse_http_url_raw(url, allow_loopback_ports=())


def _parse_http_url_raw(
    url: str,
    *,
    allow_loopback_ports: tuple[int, ...] = (),
) -> tuple[urllib.parse.SplitResult, str, int]:
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("URL must be a non-empty string")
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise SSRFBlockedError("URL contains control characters")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Blocked URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Embedded URL credentials are not allowed")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFBlockedError("URL has no hostname")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in URL: {url!r}") from exc

    stripped_host = raw_host.rstrip(".")
    if not stripped_host:
        raise SSRFBlockedError("URL has no hostname")
    try:
        ipaddress.ip_address(stripped_host)
        host = stripped_host.lower()
    except ValueError:
        try:
            host = stripped_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SSRFBlockedError(f"Invalid IDNA hostname in URL: {raw_host!r}") from exc

    if _is_loopback_allowed(host, port, allow_loopback_ports):
        return parsed, host, port
    if not host or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        raise SSRFBlockedError(f"Blocked hostname: {host!r}")
    return parsed, host, port


def _is_loopback_allowed(host: str, port: int, allow_loopback_ports: tuple[int, ...]) -> bool:
    return bool(allow_loopback_ports) and host in ("127.0.0.1", "localhost") and port in allow_loopback_ports


def is_canary_target(url: str, allow_loopback_ports: tuple[int, ...] = ()) -> bool:
    """True when URL targets an allowlisted local canary or a host in VANTAGE_CANARY_HOSTS."""
    try:
        parsed = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        return False
    raw_host = (parsed.hostname or "").rstrip(".").lower()
    if not raw_host:
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        port = 0
    if _is_loopback_allowed(raw_host, port, allow_loopback_ports):
        return True
    canary_hosts = {
        h.strip().rstrip(".").lower()
        for h in os.getenv("VANTAGE_CANARY_HOSTS", "").split(",")
        if h.strip()
    }
    return raw_host in canary_hosts


def validate_public_host(url: str, *, allow_loopback_ports: tuple[int, ...] = ()) -> list[str]:
    """Validate URL scheme/host and pre-resolve A/AAAA records; return public IPs."""
    _, host, port = _parse_http_url_raw(url, allow_loopback_ports=allow_loopback_ports)

    if _is_loopback_allowed(host, port, allow_loopback_ports):
        return ["127.0.0.1"]

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [_check_ip(host)]

    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host!r}") from exc

    ips: list[str] = []
    for _, _, _, _, sockaddr in infos:
        ip_str = _check_ip(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise SSRFBlockedError(f"No public IPs resolved for {host!r}")
    return ips


def _is_default_port(scheme: str, port: int | None) -> bool:
    return (scheme == "http" and port == 80) or (scheme == "https" and port == 443)


def _pin_url(parsed: urllib.parse.SplitResult, ip_str: str) -> str:
    pinned_host = f"[{ip_str}]" if ":" in ip_str else ip_str
    use_port = parsed.port is not None and not _is_default_port(parsed.scheme, parsed.port)
    netloc = f"{pinned_host}:{parsed.port}" if use_port else pinned_host
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, ""))


def _extract_tls_cert_sha256(resp: httpx.Response) -> str:
    stream = resp.extensions.get("network_stream")
    if stream is None or not hasattr(stream, "get_extra_info"):
        return ""
    try:
        ssl_obj = stream.get_extra_info("ssl_object")
        cert_der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    except Exception:
        return ""
    return hashlib.sha256(cert_der).hexdigest() if cert_der else ""


async def _read_bounded(resp: httpx.Response) -> tuple[bytes, bool]:
    chunks = bytearray()
    truncated = False
    async for chunk in resp.aiter_bytes():
        remaining = MAX_BODY_BYTES - len(chunks)
        if len(chunk) > remaining:
            chunks.extend(chunk[:remaining])
            truncated = True
            break
        chunks.extend(chunk)
    return bytes(chunks), truncated


async def validate_public_host_async(
    url: str,
    *,
    allow_loopback_ports: tuple[int, ...] = (),
) -> list[str]:
    """Non-blocking wrapper around validate_public_host so DNS resolution never stalls the event loop."""
    return await asyncio.to_thread(
        validate_public_host, url, allow_loopback_ports=allow_loopback_ports
    )


async def safe_fetch(
    url: str,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    *,
    method: str = "GET",
    follow_redirects: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_loopback_ports: tuple[int, ...] = (),
) -> ProbeResult:
    """Fetch an HTTP/HTTPS URL safely with IP pinning, manual redirects, and 2MB cap."""
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if max_redirects < 0:
        raise ValueError("max_redirects must be >= 0")
    eff_method = method.upper()
    if eff_method not in ("GET", "HEAD", "OPTIONS"):
        raise ValueError(f"Unsupported safe_fetch method: {method!r}")

    base_headers = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
    base_headers.setdefault("User-Agent", DEFAULT_USER_AGENT)

    try:
        import certifi
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ssl_ctx = ssl.create_default_context()
    start = time.perf_counter()
    current_url = url
    redirect_chain: list[str] = []

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout_s,
        verify=ssl_ctx,
        trust_env=False,
        transport=transport,
    ) as client:
        for _ in range(max_redirects + 1):
            parsed, host, _ = _parse_http_url_raw(current_url, allow_loopback_ports=allow_loopback_ports)
            ips = await validate_public_host_async(current_url, allow_loopback_ports=allow_loopback_ports)

            host_header = f"[{host}]" if ":" in host else host
            if parsed.port is not None and not _is_default_port(parsed.scheme, parsed.port):
                host_header = f"{host_header}:{parsed.port}"
            req_headers = {**base_headers, "Host": host_header}
            extensions = {"sni_hostname": host} if parsed.scheme == "https" else {}

            last_conn_err: Optional[Exception] = None
            next_url: Optional[str] = None
            resp_result: Optional[ProbeResult] = None
            for pinned_ip in ips:
                pinned_url = _pin_url(parsed, pinned_ip)
                try:
                    async with client.stream(eff_method, pinned_url, headers=req_headers, extensions=extensions) as resp:
                        if follow_redirects and resp.status_code in _REDIRECT_STATUSES and "location" in resp.headers:
                            redirect_chain.append(current_url)
                            next_url = urllib.parse.urljoin(current_url, resp.headers["location"].strip())
                            break

                        body, truncated = await _read_bounded(resp)
                        tls_cert_sha256 = _extract_tls_cert_sha256(resp) if parsed.scheme == "https" else ""
                        resp_result = ProbeResult(
                            url=url,
                            final_url=current_url,
                            status_code=resp.status_code,
                            resolved_ip=pinned_ip,
                            headers=dict(resp.headers),
                            body=body,
                            body_sha256=hashlib.sha256(body).hexdigest(),
                            truncated=truncated,
                            redirect_chain=redirect_chain,
                            latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
                            probe_timestamp_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                            resolved_target_ip=pinned_ip,
                            dns_answers=tuple(ips),
                            tls_cert_sha256=tls_cert_sha256,
                        )
                        break
                except httpx.ConnectError as exc:
                    last_conn_err = exc
                    continue

            if resp_result is not None:
                return resp_result
            if next_url is not None:
                current_url = next_url
                continue
            if last_conn_err is not None:
                raise last_conn_err

    raise TooManyRedirectsError(f"Exceeded max_redirects={max_redirects}")
