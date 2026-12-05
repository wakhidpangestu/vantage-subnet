# Status Perbaikan Audit & Integrasi (Option A Hybrid Rust-First Ledger)

**Basis audit pertama:** `223977c` ([AUDIT_223977c.md](AUDIT_223977c.md)) | **Audit kedua:** `6a7070e` | **Hardening Wave 6:** `056051a`+ | **Wave 7:** `18ea972` | **Wave 8 Terintegrasi (`main`):** Option A Hybrid Rust-First Runtime (`vantage-rs` / `vantage.exe` + Thin Python Bittensor v11 CRv3 & Playwright Bridge)

> **Peringatan jujur:** Semua temuan audit kode (`223977c` dan `6a7070e`) telah ditutup dan dikunci dengan regression tests (`tests/test_audit_regressions.py`, `tests/test_second_audit_regressions.py`) serta suite protokol & E2E (`tests/test_wave7_protocol_and_yuma.py`, `tests/test_wave7_gateway_and_extension.py`, `tests/test_wave7_e2e_cluster.py`) dan diperkuat oleh workspace Rust `vantage-core` / `vantage-services` / `vantage-cli`. Tiga prasyarat infrastruktur eksternal tetap dicatat secara terbuka di bagian bawah tanpa klaim berlebihan.

---

## Status Nyata Semua Temuan & Peningkatan (Waves 1-8)

### Audit Pertama (`223977c`)

| # | Temuan | Status Setelah Audit 2 | Status Sekarang |
| :--- | :--- | :--- | :--- |
| 1 | `/probe` menerima anonim | Diperbaiki benar (P0-1) | **DITUTUP** (fail-closed `CallerGuard` + test E2E + `subtle` constant-time HMAC di Rust) |
| 2 | `rpc_calls` miner dipercaya | Diperbaiki (unattested diabaikan) | **DITUTUP** + `sign_runtime_witness` / `verify_runtime_witness` + auto-signing `BaseMiner` |
| 3 | Axon loopback di harness | Diperbaiki + CLI (P1-11) | **DITUTUP** (fail-closed di non-local mode) |
| 4 | Challenge ke seluruh metagraph | Diperbaiki | **DITUTUP** (cohort eksplisit pada proof mode) |
| 5 | `--fund-from-alice` hanya cek flag | Diperbaiki | **DITUTUP** (verifikasi identitas endpoint lokal) |
| 6 | `submitted` dianggap on-chain | Diperbaiki (P0-2) | **DITUTUP** (`submitted` vs `included` vs `finalized`, `persisted_local_validator` + `unverified_local_metadata`) |
| 7 | Canary != lokasi fisik | Prasyarat infrastruktur | **KODE SIAP (`egress_witness_server.py`) / INFRA TERBUKA** - butuh 2-3 host VPS/residensial fisik (Phase 3) |
| 8 | `--create-subnet` menelan error | Diperbaiki | **DITUTUP** |
| 9 | Migrasi DB tidak atomik | Diperbaiki | **DITUTUP** (transaksi atomik + backup + `rusqlite` WAL `BEGIN IMMEDIATE`) |
| 10 | UI fallback demo diam-diam | Diperbaiki | **DITUTUP** (error eksplisit + UI overhaul) |
| 11 | Satu region != consensus | Prasyarat infrastruktur | **BRIDGE KODE SIAP (`validator_consensus`) / INFRA TERBUKA** - `multi_region_independent` hanya `true` untuk endpoint non-loopback `>=2` `/24` prefixes |

### Audit Kedua (`6a7070e`), Hardening Wave 6, Wave 7 & Wave 8 Option A Hybrid Runtime

| # | Temuan / Kemampuan | Tingkat | Status Sekarang |
| :--- | :--- | :--- | :--- |
| P0-1 | Validator<->miner saling menolak | P0 | **DITUTUP** + test E2E + proof harness `CallerPolicy` & `bt.Subtensor` |
| P0-2 | Harness cari `submitted:<hash>` | P0 | **DITUTUP** (`last_weight_inclusion`, wajib `included`) |
| P0-3 | Sandbox tak menerapkan firewall | P0 | **DITUTUP DI KODE** (IPv4+IPv6 `iptables`/`ip6tables`, `gosu`, `VANTAGE_SANDBOX_VERIFIED=1`); **bukti Docker daemon live masih dijadwalkan di Phase 3** |
| P0-4 | Browser bisa non-GET/HEAD | P0 | **DITUTUP** (`page.route` abort non-GET/HEAD/OPTIONS & `sendBeacon`) |
| P1-5 | Signature replay & payload tak terikat | P1 | **DITUTUP** (`_seen_nonces` TTL + `payload_digest()`) |
| P1-6 | Auth hanya allowlist statis | P1 | **DIHARDENING DI KODE** (dynamic metagraph validator verifier; uji live menunggu Testnet NetUID Phase 3) |
| P1-7 | RPC runtime & witness attestasi | P1 | **DITUTUP** (`sign_runtime_witness` / `verify_runtime_witness` + Solana RPC monitoring) |
| P1-8 | `canary_beacon_passed` != lokasi fisik | P1 | **DITUTUP DI KODE** (`egress_witness_server.py` + `verify_egress_witness` + pemisahan `egress_verified`); deploy fisik menunggu Phase 3 |
| P1-9 | Scan terbuka default | P1 | **DIHARDENING DI KODE** (`VANTAGE_REQUIRE_API_KEY=1` + `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`) |
| P1-10 | Dua fetch != multi-region | P1 | **DITUTUP** (`single_host_canary` vs `validator_consensus`, `multi_region_independent: false` untuk loopback) |
| P1-11 | CLI bisa iklankan loopback | P1 | **DITUTUP** |
| W7-1 | Spoofing `asn_tier` datacenter | Wave 7 | **DITUTUP** (`subnet/asn_verifier.py` override ASN/CIDR cloud & `VANTAGE_ASN_DB_PATH` ke `datacenter` `0.25x`) |
| W7-2 | Weight-copying validator & CRv3 | Wave 7 | **DITUTUP DI KODE/SIM** (`simulator/yuma_sim.py` + `scripts/testnet_ops.py configure-crv3` + `bittensor-drand`) |
| W7-3 | Pre-click wedge, WAF 403/429 & Model A | Wave 7 | **DITUTUP** (`GET /v1/check`, `POST /v1/rpc`, MV3 `extension/`, `VantageThreatRegistry.sol`, `Model A $2,250 BEP`, WAF tidak masuk `/v1/feed`) |
| W7-4 | Dedicated zero-skip CI jobs & SQLite validator sync | Wave 7-8 | **DITUTUP (6-JOB CI MATRIX AKTIF)** (`300` total automated tests: `45/45` cargo test [27 core + 18 services] + `5/5` `tests/test_rust_parity.py` `0` skipped, `python` `224` core + `8` extra tests routed to `bittensor-v11` [`31` passed, `0` skipped] & `browser-prober` [`11` passed, `0` skipped], `foundry` [`18/18`], `web` [`tsc` + `next build`], + `BEGIN IMMEDIATE` WAL sync) |
| W8-A | Option A Hybrid Rust-First Runtime & `START.bat` Fix | Wave 8 | **DITUTUP & TERINTEGRASI** (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli` single binary `vantage.exe` via `tokio`/`axum`/`reqwest`+`rustls`/`rusqlite`/`tiny-keccak`/`subtle` + thin Python Bittensor v11 CRv3 / Playwright bridge; Linux CI release `vantage bench`: `30.68 us` / `32,592.25 ops/s` `drainer_analyze_html`, `2.37 us` / `421,775.42 ops/s` `registry_compute_report_id`, `95.86 us` / `10,431.64 ops/s` 4-epoch Yuma CRv3; Windows local baseline `51.58 us` / `3.65 us` / `204.85 us`; one-click Windows cluster launcher `START.bat` / `STOP.bat` + auto-install `web/node_modules`) |
| W9-12 | Red-Team E2E Audit (`F-01`..`F-11`), Large-HTML (`>16 KB`) Truncation Fix & 3-Route App Router UX | Waves 9-12 | **DITUTUP & TERVERIFIKASI (`300` Tests: `45` Cargo + `237` Pytest + `18` Foundry across 6-Job CI)** (1) Red-team E2E audit fixes: `F-01` `/v1/rpc` `target_region` + clean baseline `SAFE_PASS`; `F-02` `/v1/scan` cluster state isolation keeping 5/5 miners PASS; `F-03` `YumaSimulatorPanel` `normalized_weights` parsing; `F-04` zero React hydration errors; `F-05` `0px` mobile overflow at `390px`; `F-06`/`F-09` MV3 `inpage.js` `Proxy` frozen provider + EIP-6963 + least-privilege manifest; `F-07` stdin-safe `START.bat`/`STOP.bat`; `F-08` exact 4-tuple Solidity `isDomainFlagged`; `F-10` Rust duration/finite guards; `F-11` `allowedDevOrigins` & offline Geist fonts. (2) Large-HTML (`>16 KB`) truncation false-positive fix across Rust (`gateway.rs`, `miner.rs`, `validator.rs`) and Python (`api/server.py`, `subnet/miner.py`, `subnet/validator.py`) with regression tests (verified live: `ethereum.org` and `www.wakhidpangestu.web.id` return `is_cloaked: false`, `cloaking_delta: 0.0`). (3) Hardened same-origin `/api/gateway/[...path]` proxy + 3-route App Router UX (`/`, `/workbench`, `/architecture`); `live_billing_enabled: false` tetap dipertahankan. |

---

## Prasyarat Infrastruktur Eksternal yang Masih Terbuka (Jujur, Belum Diklaim Live)

Tiga tugas operasional eksternal berikut tetap **belum live** dan dijadwalkan untuk **Phase 3 (Dec 7 - Dec 18, 2026 UTC+8 / Dec 6 23:00 - Dec 18 22:59 WIB)** serta **Phase 4 (Jan 2 - Jan 11, 2027 UTC+8)**:

1. **Funded Public Bittensor Testnet (`tTAO`) NetUID + CRv3 + Included `set_weights`:** Menjalankan `scripts/testnet_ops.py` dengan `tTAO` untuk registrasi NetUID publik, konfigurasi CRv3 (`bittensor-drand`), `ServeAxon` pada IP publik routable, dan extrinsic `set_weights` yang `included`/`finalized`.
2. **2-3 Host Egress Geografis Fisik Terpisah + `egress_witness_server.py`:** Menjalankan miner pada node fisik di region/ASN berbeda dengan witness eksternal agar `egress_verified: true` dan `multi_region_independent: true` tercapai secara nyata.
3. **Bukti Eksekusi Docker Daemon Live (P0-3 runtime):** Menjalankan `deploy/docker-compose.browser-sandbox.yml` dan `deploy/sandbox-entrypoint.sh` pada Docker daemon live dan mengarsipkan log aktual `iptables -S OUTPUT` / `ip6tables -S OUTPUT`.
