"""Vantage integrator quickstart (Python, standard library only).

Three calls a wallet, dApp, RPC provider or AI agent makes against Vantage:

1. Pre-click origin check: ``GET /v1/check?url=...&region=...``. Blocks geo-cloaked drainers
   (``BLOCKED_CLOAKED_DRAINER``) and non-cloaked brand phishing (``status_class == "phishing_risk"``,
   ``BLOCKED_PHISHING_RISK``) before the page is opened.
2. EIP-1193 pre-sign firewall: ``POST /v1/rpc`` with the wallet request. A blocked request comes back
   as JSON-RPC error ``-32000`` and must be surfaced to the dApp as a rejected ``request()``.
3. On-chain verification: ``isDomainFlagged(bytes32)`` on ``VantageThreatRegistry`` (Subtensor EVM,
   chain 945) via a plain ``eth_call``, so the verdict can be checked without trusting the gateway.

Run it against a local gateway (``vantage cluster`` or ``uvicorn api.server:app --port 8080``):

    python examples/integrator_quickstart.py --url https://metamask-airdrop.example/claim
    python examples/integrator_quickstart.py --url https://example.org --chain-rpc https://test.chain.opentensor.ai

No third-party packages are needed. Keccak-256 is implemented below (Ethereum Keccak, not NIST
SHA3-256) and pinned against ``api/registry_bridge.py`` by ``tests/unit/gateway/test_integrator_quickstart.py``.
Verdicts are advisory risk signals; see ``.github/SECURITY.md`` for the acceptable-use policy.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, Mapping, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_GATEWAY = os.getenv("VANTAGE_GATEWAY_URL", "http://127.0.0.1:8080")
CHAIN_945_RPC = "https://test.chain.opentensor.ai"
REGISTRY_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F"  # VantageThreatRegistry v3, chain 945
SIGNING_METHODS = frozenset(
    {
        "eth_sendTransaction",
        "eth_signTransaction",
        "eth_sign",
        "personal_sign",
        "eth_signTypedData",
        "eth_signTypedData_v3",
        "eth_signTypedData_v4",
        "wallet_sendCalls",
        "signTransaction",
        "signAllTransactions",
        "signAndSendTransaction",
        "signMessage",
    }
)

# (method, url, headers, json_body) -> (status, parsed JSON). Swap it for tests or your HTTP stack.
HttpFn = Callable[[str, str, Mapping[str, str], Optional[Dict[str, Any]]], Tuple[int, Any]]


# --------------------------------------------------------------------------- keccak-256
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_M64 = (1 << 64) - 1


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (pad 0x01, rate 136 bytes)."""
    rate = 136
    buf = bytearray(data) + b"\x01"
    buf += b"\x00" * (-len(buf) % rate)
    buf[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(buf[off + 8 * i: off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y] ^ d[x], _ROT[x][y])
            for x in range(5):
                for y in range(5):
                    a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# --------------------------------------------------------------------------- registry ABI
IS_DOMAIN_FLAGGED_SELECTOR = keccak256(b"isDomainFlagged(bytes32)")[:4]


def normalize_domain(domain_or_url: str) -> str:
    """Host of a URL or bare domain: lowercase, IDNA ASCII, no trailing dot (matches the contract)."""
    text = domain_or_url.strip()
    host = urllib.parse.urlsplit(text).hostname if "://" in text else text
    host = (host or "").strip().rstrip(".")
    if not host:
        raise ValueError("empty domain")
    return host.encode("idna").decode("ascii").lower()


def domain_hash(domain_or_url: str) -> str:
    return "0x" + keccak256(normalize_domain(domain_or_url).encode("utf-8")).hex()


def encode_is_domain_flagged(dhash: str) -> str:
    raw = bytes.fromhex(dhash[2:] if dhash.startswith("0x") else dhash)
    if len(raw) != 32:
        raise ValueError("domain hash must be 32 bytes")
    return "0x" + (IS_DOMAIN_FLAGGED_SELECTOR + raw).hex()


def decode_is_domain_flagged(result_hex: str) -> Dict[str, Any]:
    """ABI-decode ``(bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp)``."""
    body = result_hex[2:] if result_hex.startswith("0x") else result_hex
    if len(body) != 256:
        raise ValueError("expected 4 ABI words")
    words = [int(body[i * 64:(i + 1) * 64], 16) for i in range(4)]
    if words[0] > 1 or words[2] >= 1 << 16 or words[3] >= 1 << 40:
        raise ValueError("non-canonical ABI return")
    return {
        "flagged": words[0] == 1,
        "latest_report_id": "0x" + body[64:128],
        "cloaking_delta_bps": words[2],
        "timestamp": words[3],
    }


# --------------------------------------------------------------------------- HTTP
def urllib_http(method: str, url: str, headers: Mapping[str, str], body: Optional[Dict[str, Any]]) -> Tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (http/https only, set by caller)
            return resp.status, json.loads(resp.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "null")


class ProviderRpcError(Exception):
    """EIP-1193 error surfaced to the dApp when Vantage blocks a signing request."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data


class VantageClient:
    def __init__(self, gateway: str = DEFAULT_GATEWAY, api_key: Optional[str] = None, http: HttpFn = urllib_http):
        if not gateway.startswith(("http://", "https://")):
            raise ValueError("gateway must be an http(s) URL")
        self.gateway = gateway.rstrip("/")
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self.http = http

    # 1. Pre-click check --------------------------------------------------------------
    def check(self, url: str, region: str = "APAC-ID") -> Dict[str, Any]:
        q = urllib.parse.urlencode({"url": url, "region": region})
        status, body = self.http("GET", f"{self.gateway}/v1/check?{q}", self.headers, None)
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"/v1/check failed: HTTP {status}")
        return body

    @staticmethod
    def preclick_action(verdict: Dict[str, Any]) -> str:
        """Map a ``/v1/check`` verdict to what the wallet UI should do."""
        if verdict.get("verdict") == "BLOCKED_CLOAKED_DRAINER":
            return "block:cloaked_drainer"
        # Non-cloaked phishing has no regional diff to show; it is flagged by the phishing analyzer.
        if verdict.get("status_class") == "phishing_risk" or verdict.get("verdict") == "BLOCKED_PHISHING_RISK":
            return "warn:phishing_risk"
        if verdict.get("blocked"):
            return f"block:{str(verdict.get('verdict', 'blocked')).lower()}"
        if verdict.get("verdict") == "UNKNOWN_UNSCANNED":
            return "allow:unscanned"  # optionally queue POST /v1/scan in the background
        return "allow"

    # 2. EIP-1193 pre-sign firewall ---------------------------------------------------
    def guard_rpc(self, method: str, params: Any, origin: str, region: str = "APAC-ID", rpc_id: Any = 1) -> Dict[str, Any]:
        payload = {"id": rpc_id, "method": method, "params": params, "origin": origin, "region": region}
        status, body = self.http("POST", f"{self.gateway}/v1/rpc", self.headers, payload)
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"/v1/rpc failed: HTTP {status}")
        return body

    def enforce(self, method: str, params: Any, origin: str, region: str = "APAC-ID") -> Dict[str, Any]:
        """Call before forwarding a signing request; raises ``ProviderRpcError(-32000)`` when blocked."""
        if method not in SIGNING_METHODS:
            return {"allowed": True, "verdict": "NOT_A_SIGNING_METHOD"}
        res = self.guard_rpc(method, params, origin, region)
        err = res.get("error")
        if res.get("blocked") or (isinstance(err, dict) and err.get("code") == -32000):
            message = err.get("message", "Blocked by Vantage") if isinstance(err, dict) else "Blocked by Vantage"
            raise ProviderRpcError(-32000, message, {"reasons": res.get("reasons", [])})
        return res

    # 3. On-chain registry ------------------------------------------------------------
    def is_domain_flagged(self, domain_or_url: str, chain_rpc: str = CHAIN_945_RPC,
                          registry: str = REGISTRY_ADDRESS) -> Dict[str, Any]:
        dhash = domain_hash(domain_or_url)
        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": registry.lower(), "data": encode_is_domain_flagged(dhash)}, "latest"],
        }
        status, body = self.http("POST", chain_rpc, {}, call)
        if status != 200 or not isinstance(body, dict) or "result" not in body:
            raise RuntimeError(f"eth_call failed: HTTP {status} {body!r}")
        return {"domain_hash": dhash, **decode_is_domain_flagged(str(body["result"]))}


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Vantage integrator quickstart")
    ap.add_argument("--gateway", default=DEFAULT_GATEWAY)
    ap.add_argument("--api-key", default=os.getenv("VANTAGE_API_KEY"))
    ap.add_argument("--url", default="https://metamask-airdrop.example/claim")
    ap.add_argument("--region", default="APAC-ID")
    ap.add_argument("--chain-rpc", default=None, help=f"also verify on chain 945 (e.g. {CHAIN_945_RPC})")
    args = ap.parse_args(argv)

    client = VantageClient(args.gateway, args.api_key)
    verdict = client.check(args.url, args.region)
    print(f"[1] /v1/check {args.url} -> {verdict.get('verdict')} ({client.preclick_action(verdict)})")

    permit2 = [
        "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
        {
            "primaryType": "PermitSingle",
            "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
            "message": {
                "details": {"token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                            "amount": "1461501637330902918203684832716283019655932542975"},
                "spender": "0xbad0000000000000000000000000000000000bad",
            },
        },
    ]
    try:
        client.enforce("eth_signTypedData_v4", permit2, origin=args.url, region=args.region)
        print("[2] /v1/rpc unlimited Permit2 -> allowed")
    except ProviderRpcError as exc:
        print(f"[2] /v1/rpc unlimited Permit2 -> rejected with EIP-1193 code {exc.code}: {exc}")

    dhash = domain_hash(args.url)
    print(f"[3] domainHash({normalize_domain(args.url)}) = {dhash}")
    print(f"    isDomainFlagged calldata = {encode_is_domain_flagged(dhash)}")
    if args.chain_rpc:
        onchain = client.is_domain_flagged(args.url, args.chain_rpc)
        print(f"    chain 945 {REGISTRY_ADDRESS}: flagged={onchain['flagged']} "
              f"delta_bps={onchain['cloaking_delta_bps']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
