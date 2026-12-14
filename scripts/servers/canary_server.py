"""Standalone launcher for the Vantage canary origin (implementation in ``subnet.canary_origin``)."""

from pathlib import Path
import sys

import uvicorn

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from subnet.canary_origin import *  # noqa: E402,F401,F403
from subnet.canary_origin import (  # noqa: E402,F401
    _build_html_response,
    _embed_beacon,
    _render_drainer_html,
    _render_kit,
    _render_permit2_kit_html,
    _render_seaport_kit_html,
    create_canary_app,
)

app = create_canary_app()


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8090)
