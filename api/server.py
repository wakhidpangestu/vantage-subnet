"""Lightweight health and telemetry endpoint stub."""

from typing import Dict


def get_health_status(netuid: int = 0, mode: str = "vantage") -> Dict[str, object]:
    """Return current subnet gateway health payload."""
    return {
        "status": "ok",
        "netuid": netuid,
        "mode": mode,
    }
