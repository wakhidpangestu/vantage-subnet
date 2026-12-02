# Execution Roadmap (Dec 2, 2026 - Jan 12, 2027)

All dates aligned with the official HackQuest schedule (WIB / UTC+7).

## Phase 1: Checkpoint #1 Proposal & Spec Lock (Dec 2 - Dec 6, 2026)
- **Dec 2-4:** Freeze `VantageProbeSynapse` schema (`subnet/protocol.py`), 5-factor incentive design (`docs/incentive-design.md`), and anti-SSRF/sandbox spec (`SECURITY.md`).
- **Dec 5:** Finalize GTM pitch (`docs/gtm-pitch.md`) and system architecture (`docs/architecture.md`).
- **Dec 6 (Checkpoint #1 Gate, 22:59 WIB):** Submit Project Proposal on HackQuest and lock Core Sprint scope.

## Phase 2: Core Building Sprint (Dec 6 - Dec 18, 2026)
- **Dec 6-10 (`subnet/` & `simulator/`):** Implement `subnet/prober/` (`curl_cffi` + `playwright` + mock Web3 wallet), `subnet/detector/` (DOM + EVM ABI decoder), Hard Gate + 5-factor `subnet/reward.py`, `scripts/canary_server.py`, and Sybil/spoof stress tests in `simulator/yuma_sim.py`.
- **Dec 11-14 (`api/` & `web/`):** Build FastAPI gateway (`POST /v1/scan`, `GET /v1/feed`, `X-API-Key` metering, SQLite WAL) and Next.js split-screen dashboard (`US Datacenter` vs `APAC/LATAM Residential`) + live Yuma weights table.
- **Dec 15-18 (Testnet & Security Prep):** Request Testnet TAO faucet early (by **Dec 16**), register Testnet NetUID, and audit SSRF/container isolation.

## Phase 3: Checkpoint #2 Working Prototype (Dec 19 - Dec 22, 2026)
- **Dec 19-20:** Deploy 1 Validator + minimum 3 Geo-Tagged Miners on Bittensor Testnet and verify stable `set_weights` epochs.
- **Dec 21:** Run end-to-end demo against 3 safe simulated geo-cloaked drainer URLs on `scripts/canary_server.py`.
- **Dec 22 (Checkpoint #2 Gate, 22:59 WIB):** Submit Working Prototype on HackQuest and freeze features before holiday break.

## Phase 4: Holiday Break & Final Submission (Dec 22, 2026 - Jan 12, 2027)
- **Dec 22 - Jan 3:** Passive Testnet uptime monitoring, canary scenario enrichment, and documentation cleanup.
- **Jan 4-7:** 72-hour Testnet burn-in, edge-case hardening, and one-command local reproduction tests (`pytest -q`). Hard code freeze on **Jan 7**.
- **Jan 8-10:** Record 2-3 minute Demo & Pitch Video and prepare `docs/submission-checklist.md` fields.
- **Jan 11:** Clean-clone verification, secret scan, and public link audit.
- **Jan 12 (Final Submission):** Submit on HackQuest by **18:00 WIB** (nearly 5 hours before the **22:59 WIB** cutoff).
