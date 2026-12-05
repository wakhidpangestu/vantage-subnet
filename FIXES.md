# Status Perbaikan Audit & Integrasi (Wave 7 Master Ledger)

**Basis audit pertama:** `223977c` ([AUDIT_223977c.md](AUDIT_223977c.md)) | **Audit kedua:** `6a7070e` | **Hardening Wave 6:** `056051a`+ | **Integrasi Master Wave 7:** `main`

> **Peringatan jujur:** Semua temuan audit kode (`223977c` dan `6a7070e`) telah ditutup dan dikunci dengan regression tests (`tests/test_audit_regressions.py`, `tests/test_second_audit_regressions.py`) serta suite Wave 7 (`tests/test_wave7_protocol_and_yuma.py`, `tests/test_wave7_gateway_and_extension.py`, `tests/test_wave7_e2e_cluster.py`). Prasyarat infrastruktur eksternal tetap dicatat secara terbuka di bagian bawah tanpa klaim berlebihan.

---

## Status Nyata Semua Temuan & Peningkatan Wave 7

### Audit Pertama (`223977c`)

| # | Temuan | Status Setelah Audit 2 | Status Wave 7 Sekarang |
| :--- | :--- | :--- | :--- |
| 1 | `/probe` menerima anonim | Diperbaiki benar (P0-1) | **DITUTUP** (fail-closed `CallerGuard` + test E2E) |
| 2 | `rpc_calls` miner dipercaya | Diperbaiki (unattested diabaikan) | **DITUTUP** + `sign_runtime_witness` / `verify_runtime_witness` + auto-signing `BaseMiner` |
| 3 | Axon loopback di harness | Diperbaiki + CLI (P1-11) | **DITUTUP** (fail-closed di non-local mode) |
| 4 | Challenge ke seluruh metagraph | Diperbaiki | **DITUTUP** (cohort eksplisit pada proof mode) |
| 5 | `--fund-from-alice` hanya cek flag | Diperbaiki | **DITUTUP** (verifikasi identitas endpoint lokal) |
| 6 | `submitted` dianggap on-chain | Diperbaiki (P0-2) | **DITUTUP** (`submitted` vs `included` vs `finalized`, `persisted_local_validator` + `unverified_local_metadata`) |
| 7 | Canary != lokasi fisik | Prasyarat infrastruktur | **KODE SIAP (`egress_witness_server.py`) / INFRA TERBUKA** - butuh 2-3 host VPS/residensial fisik (Phase 3) |
| 8 | `--create-subnet` menelan error | Diperbaiki | **DITUTUP** |
| 9 | Migrasi DB tidak atomik | Diperbaiki | **DITUTUP** (transaksi atomik + backup) |
| 10 | UI fallback demo diam-diam | Diperbaiki | **DITUTUP** (error eksplisit + UI overhaul Wave 7) |
| 11 | Satu region != consensus | Prasyarat infrastruktur | **BRIDGE KODE SIAP (`validator_consensus`) / INFRA TERBUKA** - `multi_region_independent` hanya `true` untuk endpoint non-loopback `>=2` `/24` prefixes |

### Audit Kedua (`6a7070e`), Hardening Wave 6 & Master Integration Wave 7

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
| W7-2 | Weight-copying validator & CRv3 | Wave 7 | **DITUTUP DI KODE/SIM** (`simulator/yuma_sim.py` + `scripts/testnet_ops.py configure-crv3`) |
| W7-3 | Pre-click wedge, WAF 403/429 & Model A | Wave 7 | **DITUTUP** (`GET /v1/check`, `POST /v1/rpc`, MV3 `extension/`, `VantageThreatRegistry.sol`, `Model A $2,250 BEP`, WAF tidak masuk `/v1/feed`) |
| W7-4 | 5-job zero-skip CI & SQLite validator sync | Wave 7 | **DITUTUP** (`python`, `bittensor-v11`, `browser-prober`, `web`, `foundry` + `VANTAGE_DB_PATH` `BEGIN IMMEDIATE` sync) |

---

## Prasyarat Infrastruktur Eksternal yang Masih Terbuka (Jujur, Belum Diklaim Live)

Tiga tugas operasional eksternal berikut tetap **belum live** dan dijadwalkan untuk **Phase 3 (Dec 7 - Dec 18, 2026 UTC+8 / Dec 6 23:00 - Dec 18 22:59 WIB)** serta **Phase 4 (Jan 2 - Jan 11, 2027 UTC+8)**:

1. **Funded Public Bittensor Testnet (`tTAO`) NetUID + CRv3 + Included `set_weights`:** Menjalankan `scripts/testnet_ops.py` dengan `tTAO` untuk registrasi NetUID publik, konfigurasi CRv3, `ServeAxon` pada IP publik routable, dan extrinsic `set_weights` yang `included`/`finalized`.
2. **2-3 Host Egress Geografis Fisik Terpisah + `egress_witness_server.py`:** Menjalankan miner pada node fisik di region/ASN berbeda dengan witness eksternal agar `egress_verified: true` dan `multi_region_independent: true` tercapai secara nyata.
3. **Bukti Eksekusi Docker Daemon Live (P0-3 runtime):** Menjalankan `deploy/docker-compose.browser-sandbox.yml` dan `deploy/sandbox-entrypoint.sh` pada Docker daemon live dan mengarsipkan log aktual `iptables -S OUTPUT` / `ip6tables -S OUTPUT`.
