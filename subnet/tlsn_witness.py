"""Check a verified TLSNotary presentation against one validator challenge.

Python twin of ``rust/crates/vantage-core/src/tlsn_witness.rs``: same rules, same error strings,
pinned by ``tests/fixtures/tlsn_witness_vectors.json`` which both test suites run.

The cryptographic verification (notary signature, server certificate chain, transcript
commitments) is done by ``vantage-tlsn verify`` (``rust/tlsn-witness``). This module checks that
what it proved is the witness the validator asked for: a trusted notary, the challenged host and
path, the challenge nonce in a revealed request header, a fresh connection time and an unredacted
response body.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import time
from typing import Any, Dict, Optional, Sequence, Tuple

NONCE_HEADER = "x-vantage-nonce"
MAX_PRESENTATION_B64 = 384 * 1024
VERIFY_TIMEOUT_S = 10.0


def https_host_and_path(url: str) -> Optional[Tuple[str, str]]:
    """``(host, path_and_query)`` of an https URL, host lower-cased, default path ``/``."""
    text = url.strip()
    if not text.startswith("https://"):
        return None
    rest = text[len("https://"):]
    cut = min((i for i in (rest.find("/"), rest.find("?"), rest.find("#")) if i >= 0), default=-1)
    authority, path = (rest[:cut], rest[cut:]) if cut >= 0 else (rest, "/")
    path = path.split("#", 1)[0]
    if path.startswith("?"):
        path = "/" + path
    host = authority.rsplit("@", 1)[-1].split(":", 1)[0].lower()
    if not host:
        return None
    return host, (path or "/")


def _is_hex(s: str) -> bool:
    return all(c in "0123456789abcdefABCDEF" for c in s)


def _trusted(keys: Sequence[str], key: str) -> bool:
    key = key.strip()
    return len(key) == 66 and _is_hex(key) and any(k.strip().lower() == key.lower() for k in keys)


def _as_str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _parse_response_status(response_head: Any) -> Optional[int]:
    """Parse HTTP status code from ``response_head`` (e.g. ``HTTP/1.1 200 OK\\r\\n...``)."""
    if not isinstance(response_head, str):
        return None
    first_line = response_head.split("\r\n", 1)[0].split("\n", 1)[0].strip()
    parts = first_line.split(" ")
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        return None
    code_s = parts[1].strip()
    if len(code_s) != 3 or not code_s.isdigit():
        return None
    code = int(code_s)
    if 100 <= code <= 599:
        return code
    return None


def check_witness(
    verify_json: Dict[str, Any],
    *,
    trusted_notary_keys: Sequence[str],
    target_url: str,
    nonce: str,
    now_unix: int,
    max_age_s: int,
    expected_method: str = "GET",
    expected_body_sha256: Optional[str] = None,
    require_status: bool = False,
) -> Tuple[bool, Any]:
    """``(True, facts)`` if the verified presentation matches the challenge, else ``(False, reason)``."""
    if verify_json.get("verified") is not True:
        return False, "presentation not verified"
    key = _as_str(verify_json.get("notary_public_key"))
    if not _trusted(trusted_notary_keys, key):
        return False, "notary is not trusted by this validator"
    parsed = https_host_and_path(target_url)
    if parsed is None:
        return False, "target is not an https URL"
    host, path = parsed
    server = _as_str(verify_json.get("server_name")).lower()
    if server != host:
        return False, f"witness is for {server}, challenge is for {host}"
    lines = _as_str(verify_json.get("request_revealed")).split("\r\n")
    parts = lines[0].split(" ")
    method = parts[0].strip().upper() if len(parts) > 0 else ""
    want_method = (expected_method or "GET").strip().upper()
    if method != want_method:
        return False, f"witness method is {method}, expected {want_method}"
    target = parts[1] if len(parts) > 1 else ""
    if target != path:
        return False, f"witness requested {target}, challenge is {path}"
    nonce_ok = bool(nonce) and any(
        ":" in line
        and line.split(":", 1)[0].strip().lower() == NONCE_HEADER
        and line.split(":", 1)[1].strip() == nonce
        for line in lines[1:]
    )
    if not nonce_ok:
        return False, "challenge nonce is not in the notarized request"
    t = verify_json.get("connection_time_unix")
    if isinstance(t, bool) or not isinstance(t, int) or t < 0:
        return False, "no connection time"
    if t + max_age_s < now_unix or t > now_unix + 60:
        return False, f"connection time {t} is not fresh (now {now_unix})"
    if verify_json.get("response_body_redacted") is not False:
        return False, "response body is redacted"
    response_status: Optional[int] = None
    if "response_head" in verify_json and verify_json.get("response_head") is not None:
        response_status = _parse_response_status(verify_json.get("response_head"))
        if response_status is None:
            return False, "invalid response status line"
        if not (200 <= response_status < 400):
            return False, f"witness HTTP status {response_status} is not acceptable"
    elif require_status:
        return False, "missing response status line"
    body_sha = _as_str(verify_json.get("response_body_sha256")).strip().lower()
    if expected_body_sha256 is not None:
        want_sha = expected_body_sha256.strip().lower()
        if (
            len(body_sha) != 64
            or not _is_hex(body_sha)
            or len(want_sha) != 64
            or not _is_hex(want_sha)
            or not hmac.compare_digest(body_sha, want_sha)
        ):
            return False, "witness response body hash does not match evidence_html"
    return True, {
        "notary_public_key": key.lower(),
        "server_name": server,
        "connection_time_unix": t,
        "response_body_sha256": body_sha,
        "request_method": method,
        "response_status": response_status,
    }


def sha256_evidence_html(evidence_html: Any) -> Optional[str]:
    """Compute SHA-256 hex digest of non-empty ``evidence_html`` UTF-8 bytes."""
    if not isinstance(evidence_html, str) or not evidence_html:
        return None
    return hashlib.sha256(evidence_html.encode("utf-8")).hexdigest()


def verify_presentation(bin_path: str, presentation_b64: str) -> Tuple[bool, Any]:
    """Run ``vantage-tlsn verify``; ``(True, json_output)`` or ``(False, reason)``."""
    if len(presentation_b64) > MAX_PRESENTATION_B64:
        return False, "presentation too large"
    try:
        raw = base64.b64decode(presentation_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False, "presentation is not base64"
    fd, path = tempfile.mkstemp(prefix="vantage-tlsn-pyval-", suffix=".tlsn")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        try:
            proc = subprocess.run(
                [bin_path, "verify", "--presentation", path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=VERIFY_TIMEOUT_S,
            )
        except FileNotFoundError as exc:
            return False, f"cannot start verifier: {exc}"
        except subprocess.TimeoutExpired:
            return False, "verifier timed out"
        if proc.returncode != 0:
            lines = (proc.stderr or "").strip().splitlines()
            return False, (lines[-1] if lines else "verification failed")[:300]
        try:
            return True, json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return False, f"verifier output: {exc}"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def now_unix() -> int:
    return int(time.time())
