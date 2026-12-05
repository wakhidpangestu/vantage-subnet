# Vantage Guard (Manifest V3 Browser Extension)

> **Excluded from Track 1 Bittensor Consensus Scope:** This Manifest V3 extension is the user-facing wallet protection wedge consuming the Vantage gateway API (`GET /v1/check`, `POST /v1/rpc`, `POST /v1/scan`). Subtensor and validator/miner consensus remain the authoritative backend.

## Architecture

- `manifest.json`: Manifest V3 config injecting `inpage.js` (`world: "MAIN"`, `document_start`) and `content.js` (`world: "ISOLATED"`, `document_start`).
- `inpage.js`: Wraps `window.ethereum.request` and EIP-6963 announced providers (`eip6963:announceProvider`) to intercept mutating RPC calls (`eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, `personal_sign`) before wallet popups open, rejecting risky calls with EIP-1193 error `4001`.
- `content.js`: Runs a zero-credit pre-click check (`GET /v1/check`) on page load, relays RPC guard requests to `background.js`, and renders a non-intrusive top warning banner when a cloaked drainer, punycode lookalike, or dangerous selector is detected.
- `background.js`: Service worker managing `chrome.storage.local` settings (`apiBaseUrl`, `region`), 60-second verdict cache, tab badge updates (`SAFE` / `RISK`), and live scan triggers (`POST /v1/scan`).
- `popup.html`, `popup.css`, `popup.js`: Toolbar popup showing active tab verdict, risk metrics, pre-sign selector alerts, region selector (`APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`), Gateway URL config, and Live Scan trigger.

## Load Unpacked in Chrome / Brave / Edge

1. Start the Vantage gateway locally:
   ```bash
   uvicorn api.server:app --host 127.0.0.1 --port 8080
   ```
2. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
3. Enable **Developer mode** in the top right.
4. Click **Load unpacked** and select the `extension/` directory in this repository.
5. Click the **Vantage Guard** toolbar icon to confirm the Gateway URL (`http://127.0.0.1:8080`) and select your target Vantage region.
