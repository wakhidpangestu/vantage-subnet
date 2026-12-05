# Vantage Blueprint: Decentralized Geo-Vantage Threat & Anti-Cloaking Subnet

> **ARCHIVED PLANNING DOCUMENT (Wave 1 Snapshot):** This blueprint is kept for historical reference only and is superseded by the current Wave 6 documentation: [README.md](../README.md), [docs/architecture.md](architecture.md), [docs/incentive-design.md](incentive-design.md), and [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md).

**Track:** Track 1: Build a Subnet (2026 Bittensor Global Hackathon)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*  
**Category:** Adversarial Geo-Vantage Cybersecurity & Real-World Threat Intelligence

---

## 1. Konsep & Masalah Inti

### Masalah
Banyak kampanye Web3 drainer dan phishing kit modern menggunakan **geo-cloaking**, **ASN blacklisting** (AWS/GCP/Azure/OVH/Hetzner), dan **header/referrer/wallet fingerprinting** untuk menghindari deteksi crawler keamanan terpusat:
- Saat dicek dari IP datacenter US oleh scanner terpusat, situs menampilkan halaman jinak (landing page kosong, blog, atau dokumentasi).
- Saat diakses dari region target (**APAC, LATAM, atau EU**) atau dengan profil klien tertentu, situs menyajikan payload phishing atau indikator drainer (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`).

### Mengapa Harus Bittensor (10% Suitability)
Vantage memosisikan diri sebagai **Decentralized Adversarial Threat Hunter & Cloaking Verifier**:
1. **Unblockable ASN Diversity:** Infrastruktur terpusat mudah di-fingerprint dan diblokir attacker; jaringan miner independen lintas ASN/region menghasilkan diversitas vantage point alami.
2. **Zero-Day Discovery Competition:** Miner bersaing mendeteksi URL cloaked baru dan mengekstrak sinyal drainer ter-obfuscate.
3. **Verifiable Multi-Vantage Consensus:** Konsensus lintas `/24` independen membuktikan kapan sebuah domain melakukan cloaking secara objektif.

---

## 2. Arsitektur End-to-End (Sinkron 100% dengan Wave 1 Active Code)

Komponen berikut adalah scope **Wave 1 Aktif** yang dibangun langsung di repository:

1. **Control & Incentive Layer (`subnet/`):**
   - **Protocol (`subnet/protocol.py`):** Mendefinisikan `VantageProbeSynapse` dengan field `target_url`, `target_region`, `probe_tier`, `asn_tier`, `ip_prefix_hash`, `dom_hash`, `drainer_signals`, `cloaking_delta`, dan `evidence_hash`.
   - **Validator (`subnet/validator.py`):** Menjalankan `BaseValidator`, menjaga global cooldown per domain (`domain_cooldown_s = 600.0` detik) untuk mencegah flooding ke target, membuat challenge ber-nonce kriptografis, dan mengevaluasi bobot epoch.
   - **Miner (`subnet/miner.py`):** Menjalankan `BaseMiner` untuk mengeksekusi probe dan mengikat `nonce`, `target_url`, `region`, `asn`, serta `dom_hash` ke dalam `evidence_hash`.
   - **Safe Async Prober (`subnet/prober/` - `http_prober`):** Prober HTTP asinkron read-only (`GET`/`HEAD`) berbasis `httpx` dengan proteksi **anti-SSRF** ketat: hanya mengizinkan skema `http`/`https`, menolak kredensial tertanam di URL, memvalidasi resolusi DNS/IP pada request awal dan setiap redirect hop (blokir RFC1918, loopback, link-local/metadata cloud, CGNAT, IPv4-mapped IPv6, `.local`/`.internal`), serta menerapkan batas timeout, hop redirect, dan ukuran respons.
   - **Static Drainer Detector (`subnet/detector/` - `drainer_parser`):** Parser HTML/JS statis berbasis `beautifulsoup4` dan inspeksi pola/selector EVM (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, hook obfuscated, dan indikator spoofing brand) serta perhitungan Cloaking Delta antar vantage profile.
   - **Hard Gate Reward Engine (`subnet/reward.py`):** Menjalankan `passes_hard_gate`, formula 5-faktor `score_response`, `VANTAGE_TIER_MULTIPLIERS`, `/24` Sybil clustering `compute_sybil_factors`, EMA (`alpha = 0.20`), `^1.5` sharpening, dan zero-weight safety `normalize_weights`.
2. **Canary & Anti-Gaming Simulation (`scripts/` & `simulator/`):**
   - **Canary Server (`scripts/canary_server.py`):** Server HTTP lokal terkontrol untuk menyimulasikan target geo-cloaked drainer secara aman dan menguji ketahanan miner terhadap canary trap tanpa membanjiri situs pihak ketiga.
   - **Yuma Simulator (`simulator/yuma_sim.py` & `scripts/run_local_sim.py`):** Pengujian offline deterministik terhadap `/24` Sybil clones, datacenter spoofing, WAF partial credit, dan kegagalan canary.
3. **Gateway & Threat Feed (`api/`):**
   - **FastAPI Gateway (`api/server.py` & `api/pricing.py`):** Menyediakan endpoint `POST /v1/scan`, `GET /v1/feed` (JSON feed), dan health/telemetry berbasis FastAPI + Uvicorn + Pydantic + SQLite WAL (`vantage.db`), lengkap dengan `X-API-Key` credit metering (`HTTP 429` saat kuota habis), validasi URL anti-SSRF (maks 2048 karakter), serta sanitasi query parameter sensitif & URL fragment sebelum caching/probing.
4. **Web Inspector (`web/`):**
   - **Dashboard (`web/`):** Antarmuka Next.js + React + Tailwind CSS untuk memantau status gateway, membandingkan hasil probe lintas vantage (baseline vs regional), melihat sinyal `drainer_parser`, dan memvisualisasikan skor/bobot miner.
5. **On-Chain Threat Registry (`contracts/`):**
   - **`contracts/src/VantageThreatRegistry.sol`:** Smart contract registry untuk mencatat hash bukti ancaman terverifikasi (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`, serta flag `revoked` untuk pencabutan false positive) tanpa menyimpan PII maupun query parameter sensitif di on-chain.

### Scope Post-Hackathon / Phase 2 Optional (Tidak Diklaim Aktif di Wave 1)
Fitur di bawah ini dipindahkan secara eksplisit ke **Post-Hackathon / Phase 2 Optional** dan belum aktif di codebase Wave 1:
- **Playwright Full-Browser Container:** Headless Chromium di dalam rootless Docker container terisolasi (`--read-only`, `noexec tmpfs`, disabled downloads/WebRTC), injeksi runtime read-only mock wallet (`window.ethereum` / EIP-6963), screenshot, dan perceptual hashing (`pHash`).
- **Browser Extension Wedge (`extension/`):** Ekstensi browser / MetaMask Snap pre-navigation guard yang memanggil `POST /v1/scan` sebelum pengguna berinteraksi dengan dApp.
- **Ekstensi Produksi Lanjutan:** TLS/HTTP2 fingerprint impersonation (`curl_cffi`), decoding biner ABI penuh (`eth-abi`), daemon sinkronisasi Subtensor Testnet/Mainnet penuh, feed STIX/webhook enterprise, payment gateway billing otomatis, serta MPC-TLS (`TLSNotary`) / hardware TEE / Firecracker microVM.

---

## 3. Tech Stack & Tools (Wave 1 Active vs Phase 2 Optional)

### Active in Wave 1 Build

| Layer | Tools & Module | Peran Aktif |
| :--- | :--- | :--- |
| **Subnet Core & Reward** | Python 3.10+, `subnet/` (`protocol.py`, `validator.py`, `miner.py`, `reward.py`) | `VantageProbeSynapse`, cooldown 600s, nonced evidence, Hard Gate + 5-factor scoring |
| **Safe Async Prober** | `httpx`, `subnet/prober/` (`http_prober`) | Probe HTTP `GET`/`HEAD` read-only dengan anti-SSRF IP/redirect pinning & batas payload |
| **Static Drainer Parser** | `beautifulsoup4`, `subnet/detector/` (`drainer_parser`) | Deteksi HTML/JS statis, sinyal `Permit`/`Permit2`/`setApprovalForAll`, dan Cloaking Delta |
| **Canary & Simulator** | `scripts/canary_server.py`, `simulator/yuma_sim.py`, `pytest` | Canary trap terkontrol & verifikasi anti-Sybil/anti-spoofing deterministik |
| **API Gateway** | `fastapi`, `uvicorn`, `pydantic`, SQLite WAL (`api/server.py`) | `POST /v1/scan`, `GET /v1/feed`, `X-API-Key` metering (`429`), sanitasi query param, anti-SSRF |
| **Web Dashboard** | Next.js 16, React 19, Tailwind CSS (`web/`) | Dashboard inspeksi hasil probe, cloaking diff, dan bobot miner |
| **On-Chain Registry** | Solidity (`contracts/src/VantageThreatRegistry.sol`) | Pencatatan `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`, dan status `revoked` (tanpa PII) |

### Post-Hackathon / Phase 2 Optional

| Layer | Rencana Teknologi | Catatan Status |
| :--- | :--- | :--- |
| **Browser Container** | `playwright` Chromium + Rootless Docker (`--read-only`, `noexec tmpfs`) | Phase 2 Optional; belum diaktifkan di Wave 1 |
| **Extension Wedge** | `extension/` (Browser Guard / Wallet Snap) | Phase 2 Optional; saat ini berupa placeholder |
| **Advanced Infra** | `curl_cffi`, `eth-abi`, `bittensor` live NetUID daemon, STIX, MPC-TLS/TEE | Phase 2 Optional |

*Catatan kejujuran teknis:* Wave 1 MVP menjalankan inspeksi HTTP pasif (`http_prober`), analisis statis (`drainer_parser`), Hard Gate reward engine, local `canary_server`, FastAPI gateway, `web/` dashboard, dan kontrak `VantageThreatRegistry.sol`. Wave 1 tidak mengklaim Playwright headless container, `extension/` aktif, TLSNotary/MPC-TLS, TEE, maupun Firecracker microVM.

---

## 4. Incentive Mechanism & Anti-Gaming (`subnet/reward.py`)

### Hard Gate (`passes_hard_gate`)
Miner langsung menerima **`0.0`** jika salah satu gagal:
- `evidence_valid == False` atau `canary_passed == False`
- `geo_score < 0.70`
- `latency_ms < 0.0` atau `latency_ms > max_latency_ms` (`5000` ms Tier-1, `12000` ms default/Tier-2)

### Weighted Formula (`score_response`)
`S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`

- **Vantage Tier Multiplier:** `residential` / `mobile` = **`1.0`**, `datacenter` (termasuk node VPS demo/testnet) = **`0.25`**.
- **Anti-Sybil `/24` vs Consensus:** Kesamaan verdict dari `/24` prefix berbeda dihargai lewat `consensus_score`; duplikat `(ip_prefix_hash, dom_hash)` dari cluster `/24` yang sama dipotong `1 / k`.
- **Zero-Weight Safety (`normalize_weights`):** Jika seluruh miner gagal (`total <= 0.0`), seluruh bobot mengembalikan `0.0` (tidak pernah dibagi rata ke miner curang), dengan `sharpen_power = 1.5` dan EMA `alpha = 0.20` (kegagalan canary mereset EMA ke `0.0`).
- **WAF Handling & Latency Floor:** `waf_blocked` mendapat partial score `0.30 * tier_multiplier`. `LATENCY_FLOOR_MS = 800.0` ms mencegah node datacenter mendominasi hanya karena ping rendah.

---

## 5. Keamanan, Rate Limit, Sanitasi & Disclaimer Legal (Selaras dengan `SECURITY.md`)

### Aturan Rate Limit & Anti-Flooding
- **Global Validator Cooldown:** `BaseValidator` menerapkan cooldown per domain (`domain_cooldown_s = 600.0` detik default) sebelum mengirim challenge ke cohort miner agar target tidak pernah dibanjiri traffic.
- **API Gateway Rate Limit & Credit Metering:** FastAPI gateway (`api/server.py`) menerapkan `X-API-Key` credit metering (default `1000` kredit, mengembalikan HTTP `429` saat kuota terlampaui), batas panjang URL (`2048` karakter), serta timeout dan batas ukuran respons pada `http_prober`, dengan backoff pada respons upstream `429`/`503`.

### Sanitasi Query Parameter & Privasi
- **Strip Parameter Sensitif:** `sanitize_target_url` di `api/server.py` dan prober membersihkan parameter query sensitif (`token`, `auth`, `session`, `email`, `wallet`, `access_token`, `auth_token`, `session_id`), URL fragment (`#...`), serta kredensial tertanam (`user:pass@`) sebelum logging, caching, atau probing.
- **Anti-SSRF Ketat:** Menolak seluruh skema non-`http`/`https` dan memblokir alamat RFC1918, loopback, link-local/metadata cloud (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, serta host `.local`/`.internal` termasuk setelah redirect.
- **Zero Raw IP & Data Minimization:** IP residential miner mentah tidak pernah disimpan atau dipublikasikan; hanya `ip_prefix_hash` bergaram, bucket region, dan kategori ASN yang diekspos. `VantageThreatRegistry.sol` dan feed publik hanya menyimpan hash bukti dan metadata verdict, tanpa PII atau HTML mentah.

### Disclaimer Legal & Batas Kepatuhan
- **Output Bersifat Advisory ("AS IS"):** Seluruh skor risiko, cloaking delta, sinyal `drainer_parser`, dan catatan pada `VantageThreatRegistry.sol` adalah indikator heuristik otomatis yang disediakan "AS IS" tanpa jaminan akurasi atau kelengkapan, serta bukan merupakan nasihat hukum, keuangan, maupun audit keamanan final. Integrator dan operator bertanggung jawab penuh melakukan verifikasi independen sebelum memblokir domain atau mengambil tindakan hukum/operasional.
- **Inspeksi Pasif & Penggunaan Sah:** Vantage hanya mengizinkan HTTP `GET`/`HEAD` pasif dan analisis statis (tanpa eksploitasi, tanpa mutasi `POST`, tanpa bypass CAPTCHA/WAF, tanpa interaksi wallet live). Operator wajib mematuhi hukum setempat serta menyediakan mekanisme pelaporan false positive dan delisting domain.

---

## 6. Model Ekonomi (Rancangan GTM, Bukan Billing Aktif Wave 1)

- **Posisi Produk:** Fokus pada **Pre-Click Threat Intelligence** (domain blocklist, brand protection, verifikasi tautan iklan/sosial) sebelum transaksi on-chain terbentuk.
- **Rancangan Tier & Flywheel (Target Mainnet/Komersial):** Open Feed (`$0`), Builder (`$199/mo`), Growth (`$999/mo`), Enterprise (`$3,500+/mo`) dengan usulan distribusi **50% Buyback dTAO Alpha / 30% Active Pool / 20% Treasury** (belum diaktifkan sebagai sistem billing di Wave 1).

---

## 7. Roadmap Eksekusi (Wave 1 -> Post-Hackathon)

- **Wave 1 Build (Aktif Sekarang):** Sinkronisasi `subnet/` (`protocol`, `validator`, `miner`, `reward`), `http_prober` anti-SSRF, `drainer_parser`, `scripts/canary_server.py`, `simulator/yuma_sim.py`, FastAPI gateway (`api/`), `web/` dashboard, Solidity `VantageThreatRegistry.sol`, serta audit `SECURITY.md` & `docs/BLUEPRINT.md`.
- **Integration & Testnet Prep (Des 2026):** End-to-end demo menggunakan `canary_server.py`, verifikasi test suite `pytest`, serta persiapan deployment Testnet NetUID.
- **Final Submission (12 Jan 2027):** Burn-in, video demo, dan submit dengan bukti kode yang 100% sinkron dengan dokumentasi.
- **Post-Hackathon / Phase 2 Optional:** Playwright full-browser container terisolasi (mock `window.ethereum` / EIP-6963 & screenshot pHash), ekstensi browser `extension/`, `curl_cffi`, `eth-abi`, dan payment gateway billing komersial.
