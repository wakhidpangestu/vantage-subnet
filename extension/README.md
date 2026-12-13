# Vantage Guard (Manifest V3 Browser Extension)

> **Excluded from Track 1 Bittensor Consensus Scope:** This Manifest V3 extension is the user-facing wallet protection wedge consuming the Vantage gateway API (`GET /health`, `GET /v1/check`, `POST /v1/rpc`, `POST /v1/scan`). Subtensor and validator/miner consensus remain the authoritative backend.

## Architecture

- `manifest.json`: Manifest V3 config injecting `inpage.js` (`world: "MAIN"`, `document_start`, `all_frames: true`) and `content.js` (`world: "ISOLATED"`, `document_start`, `all_frames: true`).
- `inpage.js`: Wraps `window.ethereum`, `window.ethereum.providers`, EIP-6963 announced providers (`eip6963:announceProvider`), wallet-specific EVM globals (`window.phantom?.ethereum`, `window.rabby`, `window.okxwallet`, `window.coinbaseWalletExtension`), and Solana wallet providers (`window.solana`, `window.phantom?.solana`, `window.solflare`). Intercepts mutating EVM calls (`eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, `personal_sign`, `wallet_sendCalls`, `wallet_requestPermissions`, `wallet_addEthereumChain`, `wallet_watchAsset`) across all 4 canonical drainer vectors (`Permit2`, `Seaport OrderComponents/BulkOrder`, `ERC20.transfer`/`approve`, and Solana `signAllTransactions`) plus `signTransaction`, `signAndSendTransaction`, and `signMessage` before wallet popups open, rejecting risky calls with error `4001` or fail-closed `-32000`. Uses `MessageChannel` as primary bridge transport with a `bridgeSecret`-authenticated `postMessage` fallback.
- `content.js`: Runs a top-frame-only (`window === window.top`) zero-credit pre-click check (`GET /v1/check`) on page load, relays RPC guard requests to `background.js`, and renders a structured warning banner (`#vantage-guard-warning-banner`, DOM `createElement` + `textContent` only) showing method, decoded selector/action summary, target `to` address, reasons, and warnings.
- `background.js`: Service worker managing `chrome.storage.local` settings (`apiBaseUrl` defaulting to `http://127.0.0.1:8080`, `region`, `apiKey`, `failClosed` defaulting to `false` advisory fail-open), HTTPS transport protection refusing to send `X-API-Key` over plaintext non-loopback `http://`, `AbortController` fetch timeouts, 60-second verdict cache, tab badge sync (`SAFE`, `RISK`, `BLK`, `?`, `OFF`), live health checks (`GET /health`), persisted 20-entry `guardHistory`, popup-only 5-minute temporary origin overrides, and live scan triggers (`POST /v1/scan`).
- `popup.html`, `popup.css`, `popup.js`: Toolbar popup showing live Gateway Health pill (plus amber offline guidance when unreachable), active tab verdict (`SAFE` for clean `SAFE_PASS`, `RISK`, or `UNSCANNED`), risk metrics, temporary 5-minute origin override countdown/revoke controls, pre-sign RPC intercepts, recent guard activity with Clear button, region selector for all 8 canonical regions (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`), Gateway URL (`http://127.0.0.1:8080` or custom HTTPS), optional `X-API-Key`, Strict Fail-Closed Mode toggle (advisory fail-open by default), and Live Scan trigger.

## Load Unpacked in Chrome / Brave / Edge

1. Start the local Rust cluster (`http://127.0.0.1:8080`, the extension default), or deploy an HTTPS Vantage gateway:
   ```bash
   vantage cluster
   ```
   (Or run from source with Cargo: `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`.)
2. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
3. Enable **Developer mode** in the top right.
4. Click **Load unpacked** and select the `extension/` directory in this repository (or unzip `web/public/vantage-guard-mv3.zip`).
5. Click the **Vantage Guard** toolbar icon to confirm the Gateway URL (`http://127.0.0.1:8080` out of the box, or switch to your deployed HTTPS gateway URL), verify the green Gateway Health pill, select your target Vantage region, and optionally toggle **Strict Fail-Closed Mode**.
