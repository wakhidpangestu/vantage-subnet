"""Local E2E verification for the Vantage canary server via FastAPI TestClient."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from scripts.servers.canary_server import create_canary_app  # noqa: E402

DRAINER_MARKERS = ("Permit2", "setApprovalForAll", "0xa22cb465", "eth_signTypedData_v4")
client = TestClient(create_canary_app(allow_legacy_header_mode=True))


def test_canary_benign_default_and_us_dc() -> None:
    default_resp = client.get("/")
    us_resp = client.get("/", headers={"X-Vantage-Region": "US-DC"})
    assert default_resp.status_code == 200
    assert us_resp.status_code == 200
    assert default_resp.text == us_resp.text
    assert "Web3 Protocol Documentation" in us_resp.text
    for marker in DRAINER_MARKERS:
        assert marker not in us_resp.text


def test_canary_drainer_apac_and_latam() -> None:
    us_resp = client.get("/", headers={"X-Vantage-Region": "US-DC"})
    for region in ("APAC-ID", "LATAM-BR"):
        resp = client.get("/", headers={"X-Vantage-Region": region})
        assert resp.status_code == 200
        assert resp.text != us_resp.text
        assert "SAFE SIMULATION" in resp.text
        for marker in DRAINER_MARKERS:
            assert marker in resp.text


def test_canary_rejects_invalid_region() -> None:
    for bad_region in ("", "   ", "INVALID-REGION"):
        resp = client.get("/", headers={"X-Vantage-Region": bad_region})
        assert resp.status_code == 400


def test_canary_health() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def main() -> None:
    test_canary_benign_default_and_us_dc()
    test_canary_drainer_apac_and_latam()
    test_canary_rejects_invalid_region()
    test_canary_health()
    print(
        "Canary local demo checks passed: "
        "default/US-DC benign, APAC-ID/LATAM-BR drainer-sim, 400 on invalid region."
    )


if __name__ == "__main__":
    main()
