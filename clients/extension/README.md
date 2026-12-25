# Vantage Guard (Manifest V3 Browser Extension)

> **Excluded from Track 1 Bittensor Consensus Scope:** This Manifest V3 extension is the user-facing wallet protection wedge consuming the Vantage gateway API (`GET /health`, `GET /v1/check`, `POST /v1/rpc`, `POST /v1/scan`, `GET /v1/keys/me`). Subtensor and validator/miner consensus remain the authoritative backend.

## Architecture

- `manifest.json`: Manifest V3 config injecting `inpage.js` (`world: "MAIN"`, `document_start`, `all_frames: true`) and `content.js` (`world: "ISOLATED"`, `document_start`, `all_frames: true`) with the Cloak Aperture icon kit (`16`, `32`, `48`, `128`).
- `inpage.js`: Wraps `window.ethereum`, `window.ethereum.providers`, EIP-6963 announced providers (`eip6963:announceProvider`), wallet-specific EVM globals (`window.phantom?.ethereum`, `window.rabby`, `window.okxwallet`, `window.coinbaseWalletExtension`), and Solana wallet providers (`window.solana`, `window.phantom?.solana`, `window.solflare`), and wallets announced through Wallet Standard (`wallet-standard:register-wallet`, `wallet-standard:app-ready`). Intercepts mutating EVM and Solana calls before wallet popups open, serializes `@solana/web3.js` `Transaction` / `VersionedTransaction` and `Uint8Array` payloads to base64 (`serialized_tx_b64` / `transactions_b64`) for LiteSVM simulation, and rejects blocked calls with standard JSON-RPC error code `-32000` carrying structured `data` (`reason`, `verdict`, `state_diff`, `intent_mismatch`, `tier_executed`, `source: "vantage-guard"`). Uses a `10500` ms bridge timeout above `background.js`'s `7500` ms gateway timeout so advisory fail-open (`failClosed: false`) resolves cleanly without premature aborts.
- `content.js`: Runs a top-frame-only (`window === window.top`) zero-credit pre-click check (`GET /v1/check`) on page load, relays RPC guard requests to `background.js`, and draws every on-page warning in a closed shadow root in the browser's top layer, with `textContent` only. A dangerous site gets a full-screen warning (**Leave this site**, **Details**, and a two-click **Open this site anyway**). A stopped signature or transaction gets a dialog that says in plain words what it would have done, with the technical fields (`method`, target, `tier_executed`, `simulation.mode`, `state_diff`, `intent_mismatch`, `domainless_firewall`, `registry_commitment`) under **Details**. A name that only resembles a brand gets a small notice.
- `background.js`: Service worker managing `chrome.storage.local` settings (`apiBaseUrl` defaulting to `https://48-193-41-41.sslip.io` with one-click switch to `http://127.0.0.1:8080`, `region`, `apiKey`, `failClosed` defaulting to `false` advisory fail-open), HTTPS transport protection refusing to send `X-API-Key` over plaintext non-loopback `http://`, `7500` ms `AbortController` RPC timeout with clean fail-open/fail-closed handling, 60-second verdict cache, client-side brand-impersonation / free-host crypto lure / multi-hyphen / typosquat / punycode phishing heuristics, `live_probe: true` scans, tab badge sync (`SAFE`, `RISK`, `BLK`, `?`, `OFF`), live health + `/v1/telemetry` checks, API key quota verification (`GET /v1/keys/me`), empty-by-default Quick URL Check with explicit HTTP 422 policy handling, persisted 20-entry rich `guardHistory`, popup-only 5-minute temporary origin overrides, and live scan triggers (`POST /v1/scan`).
- `popup.html`, `popup.css`, `popup.js`: Toolbar popup with three tabs. **This site** shows the verdict in plain words, a live scan button, the technical fields, a 5-minute pause of the wallet guard, and a check for any link. **Activity** lists what was stopped on this tab and the last 20 events, with report links. **Settings** holds strict mode, the 8 canonical regions (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`), the Gateway URL, and an optional `X-API-Key` with a quota check.

**Works without the subnet.** Every site is also checked against the MetaMask and Scam Sniffer blocklists through `https://vantage-subnet.vercel.app/api/check`. Listed sites are blocked with the gateway on or off. Only the host and path are sent, never the query string or wallet data.

**Block or caution.** The built-in name check blocks only strong look-alikes, such as a wallet brand next to "claim" or "verify", or swapped letters. Weaker resemblance shows a caution and blocks nothing. On the 54,041 real sites in `web/data/known-sites.json` it blocks none and cautions 148. The word lists were tuned against that same file, so expect a few false alarms on sites outside it.

**What leaves the browser.** The automatic check sends the host and path of the page. Pages on this computer or a private network are not sent anywhere.

## Load Unpacked in Chrome / Brave / Edge

1. Out of the box, the extension connects to the live Azure NetUID 682 HTTPS gateway (`https://48-193-41-41.sslip.io`), or you can switch to a local Rust cluster (`http://127.0.0.1:8080`):
   ```bash
   vantage cluster
   ```
   (Or run from source with Cargo: `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`.)
2. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
3. Enable **Developer mode** in the top right.
4. Click **Load unpacked** and select the `clients/extension/` directory in this repository (or unzip `web/public/vantage-guard-mv3.zip`).
5. Click the **Vantage Guard** toolbar icon and confirm the pill says **Online**. The region, strict mode, and (under **Advanced**) the Gateway URL, **Use Local :8080** and API key are in the **Settings** tab.

After changing a file here, rebuild the download: `python3 scripts/build_extension_zip.py`.
