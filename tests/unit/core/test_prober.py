"""Unit tests for anti-SSRF HTTP prober."""

import asyncio
from datetime import datetime
import hashlib
import socket

import httpx
import pytest

from subnet.prober import (
    MAX_BODY_BYTES,
    ProbeResult,
    SSRFBlockedError,
    TooManyRedirectsError,
    safe_fetch,
    validate_public_host,
)


def _fake_dns(mapping: dict[str, list[str]]):
    def _getaddrinfo(host: str, port: int, family: int = 0, type: int = 0):
        if host not in mapping:
            raise socket.gaierror(f"Name not resolved: {host}")
        results = []
        for ip in mapping[host]:
            af = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if af == socket.AF_INET6 else (ip, port)
            results.append((af, socket.SOCK_STREAM, 6, "", sockaddr))
        return results

    return _getaddrinfo


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/file",
        "http://localhost/admin",
        "http://LOCALHOST./admin",
        "http://sub.localhost/admin",
        "http://service.internal/metrics",
        "http://printer.local/",
        "http://127.0.0.1/",
        "http://127.0.1.1:8080/health",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/",
        "http://10.0.0.1/",
        "http://172.16.0.5/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:93.184.216.34]/",
        "http://0.0.0.0/",
        "http://user:pass@example.com/",
        "",
    ],
)
def test_validate_public_host_blocks_ssrf_targets(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_public_host(bad_url)


def test_validate_public_host_blocks_mixed_dns_with_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({"rebind.example": ["93.184.216.34", "10.0.0.8"]}),
    )
    with pytest.raises(SSRFBlockedError):
        validate_public_host("https://rebind.example/path")


def test_validate_public_host_accepts_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({"public.example": ["93.184.216.34", "2606:2800:220:1::248"]}),
    )
    ips = validate_public_host("https://public.example/login")
    assert ips == ["93.184.216.34", "2606:2800:220:1::248"]


def test_safe_fetch_pins_ip_and_sets_sni_and_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({"phish.example": ["93.184.216.34"]}),
    )
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(200, text="<html>ok</html>", headers={"Content-Type": "text/html"})

    transport = httpx.MockTransport(handler)
    result = asyncio.run(safe_fetch("https://phish.example/check?a=1", transport=transport))

    assert isinstance(result, ProbeResult)
    assert result.status_code == 200
    assert result.resolved_ip == "93.184.216.34"
    assert result.resolved_target_ip == "93.184.216.34"
    assert result.dns_answers == ("93.184.216.34",)
    assert result.probe_timestamp_utc.endswith("Z")
    assert datetime.fromisoformat(result.probe_timestamp_utc).tzinfo is not None
    assert result.tls_cert_sha256 == ""
    assert result.final_url == "https://phish.example/check?a=1"
    assert result.text == "<html>ok</html>"
    assert result.body_sha256 == hashlib.sha256(b"<html>ok</html>").hexdigest()
    assert result.truncated is False

    assert len(seen_requests) == 1
    req = seen_requests[0]
    assert req.url.host == "93.184.216.34"
    assert req.headers["host"] == "phish.example"
    assert req.extensions.get("sni_hostname") == "phish.example"


def test_safe_fetch_blocks_redirect_to_private_and_file_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({
            "redirector.example": ["93.184.216.34"],
            "evil.internal.example": ["169.254.169.254"],
        }),
    )

    for target in (
        "http://127.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://evil.internal.example/meta",
        "file:///etc/passwd",
    ):
        called_urls: list[str] = []

        def handler(request: httpx.Request, redirect_to: str = target) -> httpx.Response:
            called_urls.append(str(request.url))
            return httpx.Response(302, headers={"Location": redirect_to})

        transport = httpx.MockTransport(handler)
        with pytest.raises(SSRFBlockedError):
            asyncio.run(safe_fetch("https://redirector.example/start", transport=transport))
        assert len(called_urls) == 1


def test_safe_fetch_follows_public_redirect_and_caps_body_and_hops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({
            "hop1.example": ["93.184.216.34"],
            "hop2.example": ["1.1.1.1"],
        }),
    )

    oversized = b"X" * (MAX_BODY_BYTES + 1024)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "93.184.216.34":
            return httpx.Response(301, headers={"Location": "https://hop2.example/final"})
        return httpx.Response(200, content=oversized)

    transport = httpx.MockTransport(handler)
    result = asyncio.run(safe_fetch("https://hop1.example/", transport=transport))
    assert result.final_url == "https://hop2.example/final"
    assert result.redirect_chain == ["https://hop1.example/"]
    assert result.resolved_ip == "1.1.1.1"
    assert result.truncated is True
    assert len(result.body) == MAX_BODY_BYTES

    def loop_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://hop1.example/next"})

    with pytest.raises(TooManyRedirectsError):
        asyncio.run(
            safe_fetch("https://hop1.example/", max_redirects=2, transport=httpx.MockTransport(loop_handler))
        )


def test_safe_fetch_records_dns_answers_and_tls_cert_sha256(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns({"tls.example": ["93.184.216.34", "2606:2800:220:1::248"]}),
    )
    fake_der = b"fake-der-certificate-bytes"

    class _FakeSSLObject:
        def getpeercert(self, binary_form: bool = False) -> bytes:
            assert binary_form is True
            return fake_der

    class _FakeNetworkStream:
        def get_extra_info(self, info: str) -> object:
            return _FakeSSLObject() if info == "ssl_object" else None

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="ok",
            extensions={"network_stream": _FakeNetworkStream()},
        )

    result = asyncio.run(safe_fetch("https://tls.example/", transport=httpx.MockTransport(handler)))
    assert result.resolved_target_ip == "93.184.216.34"
    assert result.dns_answers == ("93.184.216.34", "2606:2800:220:1::248")
    assert result.tls_cert_sha256 == hashlib.sha256(fake_der).hexdigest()
    assert result.probe_timestamp_utc.endswith("Z")
