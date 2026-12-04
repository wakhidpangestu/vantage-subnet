# Status Perbaikan Audit (Wave 6 Ledger)

**Basis audit pertama:** `223977c` ([AUDIT_223977c.md](AUDIT_223977c.md)) | **Audit kedua:** `6a7070e` | **Hardening Wave 6:** `056051a`+

> **Peringatan jujur:** Versi awal dokumen ini sempat menandai beberapa blocker sebagai "DITUTUP" padahal audit kedua (`6a7070e`) menemukan bahwa perbaikan pertama memutus jalur autentikasi validator<->miner dan proof harness tidak sinkron dengan status transaksi baru. Semua regresi tersebut telah ditutup di Wave 6 dan dikunci dengan regression tests (`tests/test_audit_regressions.py` dan `tests/test_second_audit_regressions.py`), sementara prasyarat infrastruktur eksternal tetap dicatat secara terbuka di bawah.

---

## Status Nyata Semua Temuan

### Audit Pertama (`223977c`)

| # | Temuan | Status Setelah Audit 2 | Status Wave 6 Sekarang |
| :--- | :--- | :--- | :--- |
| 1 | `/probe` menerima anonim | Diperbaiki benar (P0-1) | **DITUTUP** (fail-closed `CallerGuard` + test E2E) |
| 2 | `rpc_calls` miner dipercaya | Diperbaiki (unattested diabaikan) | **DITUTUP** + `sign_runtime_witness` / `verify_runtime_witness` (P1-7) |
| 3 | Axon loopback di harness | Diperbaiki + CLI (P1-11) | **DITUTUP** (fail-closed di non-local mode) |
| 4 | Challenge ke seluruh metagraph | Diperbaiki | **DITUTUP** (cohort eksplisit pada proof mode) |
| 5 | `--fund-from-alice` hanya cek flag | Diperbaiki | **DITUTUP** (verifikasi identitas endpoint lokal) |
| 6 | `submitted` dianggap on-chain | Diperbaiki (P0-2) | **DITUTUP** (`submitted` vs `included` vs `finalized`, `persisted_local_validator` + `unverified_local_metadata`) |
| 7 | Canary != lokasi fisik | Prasyarat infrastruktur | **TERBUKA (Infrastruktur Eksternal)** - butuh 2-3 egress fisik + witness eksternal (Phase 3) |
| 8 | `--create-subnet` menelan error | Diperbaiki | **DITUTUP** |
| 9 | Migrasi DB tidak atomik | Diperbaiki | **DITUTUP** (transaksi atomik + backup) |
| 10 | UI fallback demo diam-diam | Diperbaiki | **DITUTUP** (error eksplisit, bukan synthetic diam-diam) |
| 11 | Satu region != consensus | Prasyarat infrastruktur | **TERBUKA (Infrastruktur Eksternal)** - butuh node lintas region fisik (Phase 3) |

### Audit Kedua (`6a7070e`) & Hardening Wave 6

| # | Temuan | Tingkat | Status Wave 6 |
| :--- | :--- | :--- | :--- |
| P0-1 | Validator<->miner saling menolak | P0 | **DITUTUP** + test E2E + proof harness `CallerPolicy` & `bt.Subtensor` |
| P0-2 | Harness cari `submitted:<hash>` | P0 | **DITUTUP** (baca `last_weight_inclusion` + wajib `included`, bukan `submitted`) |
| P0-3 | Sandbox tak menerapkan firewall | P0 | **DITUTUP DI KODE** (IPv4+IPv6 `iptables`/`ip6tables`, DNS, `SETUID`/`SETGID` drop via `gosu`, `VANTAGE_SANDBOX_VERIFIED=1`); **bukti eksekusi container Docker nyata masih dijadwalkan di Phase 3** |
| P0-4 | Browser bisa non-GET/HEAD | P0 | **DITUTUP** (`page.route` membatalkan metode non-`GET`/`HEAD`/`OPTIONS` & `sendBeacon` sebelum validasi URL) |
| P1-5 | Signature bisa di-replay, payload tak terikat | P1 | **DITUTUP** (`_seen_nonces` TTL + `payload_digest()` di canonical payload) |
| P1-6 | Auth hanya allowlist statis | P1 | **DIHARDENING DI KODE** (dukungan verifier metagraph dinamis di `subnet/auth.py` + `CallerPolicy`; uji live on-chain tetap menunggu Testnet NetUID Phase 3) |
| P1-7 | RPC runtime dibuang / model bukti belum lengkap | P1 | **DIHARDENING DI KODE** (`sign_runtime_witness` / `verify_runtime_witness` di `subnet/validator.py`; unattested `rpc_calls` tetap tidak diberi skor) |
| P1-8 | `canary_beacon_passed` != lokasi fisik | P1 | **DIHARDENING DI KODE** (`sign_egress_witness` / `verify_egress_witness` kriptografis + pembedaan eksplisit `canary_beacon_passed` vs `egress_verified`; deployment host egress independen tetap prasyarat Phase 3) |
| P1-9 | Scan bisa terbuka default | P1 | **DIHARDENING DI KODE** (`VANTAGE_REQUIRE_API_KEY=1` fail-closed + `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` fail-closed lintas scan/telemetry/feed; default demo tetap eksplisit `open_demo_metering`) |
| P1-10 | Dua fetch != multi-region | P1 | **DITUTUP** (label eksplisit `single_host_canary`, `multi_region_independent: false`, `geo_verified: false`) |
| P1-11 | CLI bisa iklankan loopback | P1 | **DITUTUP** |
| P2 | WAF spoofing, payload unbounded, operasional lokal | P2 | **DITUTUP** (validasi WAF `403`/`429`/`503` + `dom_hash`, batas `512 KiB` / `65536` chars / nested depth `<= 8`, launcher `START.bat` & `STOP.bat`) |

---

## Ringkasan Teknis Perbaikan Utama (Wave 6)

1. **Jalur Auth Validator<->Miner End-to-End & Proof Harness (`subnet/auth.py`, `subnet/miner.py`, `subnet/validator.py`, `scripts/run_subtensor_localnet_proof.py`):**
   - `run_miner_server()` wajib menerima `caller_policy` (fail-closed default; `allow_open` harus eksplisit untuk demo lokal).
   - `query_http_miners()` menandatangani setiap request dengan hotkey validator (`X-Vantage-Hotkey`, `X-Vantage-Signature`, `X-Vantage-Timestamp`, `X-Vantage-Nonce`, termasuk `payload_digest`).
   - `CallerGuard` menolak request anonim, penandatangan tak terotorisasi, payload termodifikasi, serta replay nonce (`401`), mendukung verifier metagraph dinamis untuk otorisasi validator (P1-6), dan membatasi laju/target per pemanggil (`429`).
   - Proof harness localnet terhubung dengan `CallerPolicy` dan `bt.Subtensor` tanpa bypass auth.
2. **Skema Status Transaksi & Kejujuran Telemetry (`subnet/validator.py`, `api/server.py`):**
   - Validator memisahkan `submitted`, `included` (ada block hash), dan `finalized` lewat `last_weight_inclusion`.
   - `GET /v1/telemetry` melaporkan `execution_mode: "persisted_local_validator"` + `chain_verification_status: "unverified_local_metadata"` (`chain_synced: false`) untuk transaksi yang baru `submitted`, dan hanya mengaktifkan `onchain_verified` (`chain_verification_status: "rpc_verified"`, `chain_synced: true`) bila benar-benar `included`/`finalized`.
3. **Witness Kriptografis & Batas Payload/WAF (`subnet/validator.py`):**
   - `sign_runtime_witness` / `verify_runtime_witness` (P1-7) dan `sign_egress_witness` / `verify_egress_witness` (P1-8) mengikat `(uid, hotkey, nonce)` dengan `MAX_WITNESS_AGE_S = 300s`. Klaim `rpc_calls` tanpa attestasi tetap tidak pernah diberi skor.
   - Klaim `waf_blocked` wajib memakai HTTP `403`/`429`/`503` + `dom_hash` valid pada HTML non-malicious. Payload dibatasi pada `MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_EVIDENCE_HTML_CHARS = 65536`, `MAX_RPC_CALLS = 64`, `MAX_DRAINER_SIGNALS = 32`, `MAX_REDIRECT_CHAIN = 16`, `MAX_RESULT_DEPTH = 8`.
4. **Isolasi Sandbox Browser IPv4+IPv6 (`deploy/sandbox-entrypoint.sh`, `deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`):**
   - Entrypoint root memasang aturan `iptables` (IPv4) dan `ip6tables` (IPv6) untuk memblokir metadata cloud, RFC1918, CGNAT, loopback, IPv6 ULA/link-local, dan UDP non-DNS (sambil mengizinkan balasan DNS), memverifikasi aturan lewat `iptables -S OUTPUT`, menulis marker + mengekspor `VANTAGE_SANDBOX_VERIFIED=1`, lalu menurunkan hak akses ke user `vantage` (`UID 10001`, kapabilitas `SETUID`/`SETGID` diperlukan saat drop via `gosu`).
   - Aplikasi menolak `VANTAGE_SANDBOX_ACTIVE=1` saja bila `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` aktif tanpa verifikasi sandbox.
5. **Gateway & Operasional Lokal (`api/server.py`, `START.bat`, `STOP.bat`):**
   - `VANTAGE_REQUIRE_API_KEY=1` mematikan `open_demo_metering` secara fail-closed (`503` jika `VANTAGE_API_KEYS` kosong, `401` jika kunci tidak valid).
   - `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` menonaktifkan fallback sintetis secara fail-closed di `/v1/scan`, `/v1/telemetry`, dan `/v1/feed`.
   - Launcher `START.bat` dan `STOP.bat` menyediakan start/stop satu klik di Windows dengan terminasi pohon proses lengkap.

---

## Prasyarat Infrastruktur Eksternal yang Masih Terbuka (Jujur, Belum Diklaim Selesai)

Tidak ada perubahan kode lokal yang dapat menggantikan bukti infrastruktur eksternal. Tiga hal berikut tetap **belum live** dan dijadwalkan untuk **Phase 3 (Dec 6 - Dec 18, 2026)** serta **Phase 4 (Jan 3 - Jan 11, 2027)**:

1. **Bukti Eksekusi Container Docker Nyata (P0-3 runtime):** `deploy/sandbox-entrypoint.sh` telah diuji sintaks (`sh -n`) dan logika penolakan env var diuji lewat unit test, namun eksekusi langsung di Docker daemon dengan log aktual `iptables -S OUTPUT` / `ip6tables -S OUTPUT` masih perlu dijalankan di Phase 3.
2. **Funded Public Bittensor Testnet (`tTAO`) NetUID + Included `set_weights`:** Menjalankan registrasi NetUID publik, `ServeAxon` pada IP publik routable, dan memperoleh extrinsic hash `set_weights` yang terkonfirmasi `included`/`finalized` di Bittensor Testnet.
3. **2-3 Host Egress Geografis Fisik Terpisah + Witness Egress Independen:** Menjalankan miner pada node fisik di region/ASN berbeda (mis. APAC, EU/LATAM, baseline US) dengan endpoint witness eksternal independen agar `egress_verified: true` dan `multi_region_independent: true` tercapai secara nyata.

---

## Kesimpulan

Fondasi kode Wave 6 sekarang konsisten, fail-closed, dan terkunci oleh test suite otomatis. Namun **repository ini belum diklaim sebagai subnet geo-vantage multi-region live** sampai tiga prasyarat eksternal di atas dibuktikan pada Phase 3/4 Testnet deployment.
