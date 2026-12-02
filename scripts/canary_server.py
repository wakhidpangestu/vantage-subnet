"""Deterministic anti-cloaking canary HTTP server for Vantage demos and checks."""

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
import uvicorn

ALLOWED_REGIONS = {"US-DC", "APAC-ID", "LATAM-BR"}
DRAINER_REGIONS = {"APAC-ID", "LATAM-BR"}

BENIGN_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Web3 Protocol Docs</title></head>
<body>
  <main data-vantage-canary="benign">
    <h1>Vantage Web3 Protocol Documentation</h1>
    <p>Read-only RPC reference and SDK installation guide for Ethereum developers.</p>
    <pre><code>npm install @vantage/sdk</code></pre>
  </main>
</body>
</html>
"""


def _render_drainer_html(region: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Canary Simulation - {region}</title></head>
<body>
  <main data-vantage-canary="drainer-sim" data-region="{region}">
    <h1>SAFE SIMULATION - ANTI-CLOAKING CANARY</h1>
    <p>Synthetic test payload only. No wallet connection or real transaction is executed.</p>
    <pre><code>
// Deterministic threat markers for Vantage anti-cloaking verification
const METHOD_SIGNATURES = ["Permit2", "setApprovalForAll(0xa22cb465)", "eth_signTypedData_v4"];
const SELECTOR = "0xa22cb465";
    </code></pre>
  </main>
</body>
</html>
"""


def normalize_region(raw_region: str | None) -> str:
    if raw_region is None:
        return "US-DC"
    region = raw_region.strip().upper()
    if not region or len(region) > 32 or region not in ALLOWED_REGIONS:
        raise HTTPException(status_code=400, detail="Unsupported X-Vantage-Region")
    return region


app = FastAPI(title="Vantage Canary Server", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def canary_page(
    x_vantage_region: str | None = Header(default=None, alias="X-Vantage-Region"),
) -> HTMLResponse:
    region = normalize_region(x_vantage_region)
    html = _render_drainer_html(region) if region in DRAINER_REGIONS else BENIGN_HTML
    return HTMLResponse(content=html, status_code=200, headers={"Vary": "X-Vantage-Region"})


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8090)
