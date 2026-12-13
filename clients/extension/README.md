# Vantage Guard (Manifest V3 Browser Extension)

> **Excluded from Track 1 Bittensor Consensus Scope:** This Manifest V3 extension is the user-facing wallet protection wedge consuming the Vantage gateway API (`GET /health`, `GET /v1/check`, `POST /v1/rpc`, `POST /v1/scan`, `GET /v1/keys/me`). Subtensor and validator/miner consensus remain the authoritative backend.

## Architecture

- `manifest.json`: Manifest V3 config injecting `inpage.js` (`world: "MAIN"`, `document_start`, `all_frames: true`) and `content.js` (`world: "ISOLATED"`, `document_start`, `all_frames: true`) with the Cloak Aperture icon kit (`16`, `32`, `48`, `128`).
- `inpage.js`: Wraps `window.ethereum`, `window.ethereum.providers`, EIP-6963 announced providers (`eip6963:announceProvider`), wallet-specific EVM globals (`window.phantom?.ethereum`, `window.rabby`, `window.okxwallet`, `window.coinbaseWalletExtension`), and Solana wallet providers (`window.solana`, `window.phantom?.solana`, `window.solflare`). Intercepts mutating EVM and Solana calls before wallet popups open, serializes `@solana/web3.js` `Transaction` / `VersionedTransaction` and `Uint8Array` payloads to base64 (`serialized_tx_b64` / `transactions_b64`) for LiteSVM simulation, and rejects blocked calls with standard JSON-RPC error code `-32000` carrying structured `data` (`reason`, `verdict`, `state_diff`, `intent_mismatch`, `tier_executed`, `source: "vantage-guard"`). Uses a `10500` ms bridge timeout above `background.js`'s `7500` ms gateway timeout so advisory fail-open (`failClosed: false`) resolves cleanly without premature aborts.
- `content.js`: Runs a top-frame-only (`window === window.top`) zero-credit pre-click check (`GET /v1/check`) on page load, relays RPC guard requests to `background.js`, and renders a structured warning banner (`#vantage-guard-warning-banner`, DOM `createElement` + `textContent` only) surfacing method, decoded selector/action, target `to`, `tier_executed`, `simulation.mode` (`revm`/`litesvm`/`static_only`), `state_diff`, `intent_mismatch`, `domainless_firewall`, `registry_commitment`, reasons, and warnings.
- `background.js`: Service worker managing `chrome.storage.local` settings (`apiBaseUrl` defaulting to `http://127.0.0.1:8080`, `region`, `apiKey`, `failClosed` defaulting to `false` advisory fail-open), HTTPS transport protection refusing to send `X-API-Key` over plaintext non-loopback `http://`, `7500` ms `AbortController` RPC timeout with clean fail-open/fail-closed handling, 60-second verdict cache, tab badge sync (`SAFE`, `RISK`, `BLK`, `?`, `OFF`), live health checks (`GET /health`), API key quota verification (`GET /v1/keys/me`), empty-by-default Quick URL Check with explicit HTTP 422 policy handling, persisted 20-entry rich `guardHistory`, popup-only 5-minute temporary origin overrides, and live scan triggers (`POST /v1/scan`).
- `popup.html`, `popup.css`, `popup.js`: Cloak Aperture branded toolbar popup showing Strict Fail-Closed badge, live Gateway Health pill, active tab verdict (`SAFE`, `RISK`, or `UNSCANNED`), rich Tier-0/Tier-1/Registry metadata, empty-by-default Quick URL Check input, pre-sign RPC intercepts, recent guard activity with 1-click Workbench Inspector & Explorer deep links, 8 canonical regions (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`), Gateway URL, optional `X-API-Key` with Verify Key quota button, Strict Fail-Closed Mode toggle, and Finney NetUID 682 / Chain 945 v3 footer links.

## Load Unpacked in Chrome / Brave / Edge

1. Start the local Rust cluster (`http://127.0.0.1:8080`, the extension default), or deploy an HTTPS Vantage gateway:
   ```bash
   vantage cluster
   ```
   (Or run from source with Cargo: `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`.)
2. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
3. Enable **Developer mode** in the top right.
4. Click **Load unpacked** and select the `clients/extension/` directory in this repository (or unzip `web/public/vantage-guard-mv3.zip`).
5. Click the **Vantage Guard** toolbar icon to confirm the Gateway URL (`http://127.0.0.1:8080` out of the box, or switch to your deployed HTTPS gateway URL), verify the green Gateway Health pill, optionally verify your API key quota, select your target Vantage region, and toggle **Strict Fail-Closed Mode** if desired.
