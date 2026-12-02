# Vantage Blueprint: Decentralized Geo-Vantage Threat & Anti-Cloaking Subnet

**Track:** Track 1: Build a Subnet (2026 Bittensor Global Hackathon)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*  
**Category:** Adversarial Geo-Vantage Cybersecurity & Real-World Threat Intelligence

---

## 1. Konsep & Masalah Inti

### Masalah
Banyak kampanye Web3 drainer dan phishing kit modern menggunakan **geo-cloaking**, **ASN blacklisting** (AWS/GCP/Azure/OVH/Hetzner), dan **browser/wallet fingerprinting** untuk menghindari deteksi crawler keamanan tradisional:
- Saat dicek dari IP datacenter US oleh scanner keamanan terpusat, situs menampilkan halaman jinak (landing page kosong, blog, atau dokumentasi).
- Saat diakses oleh target pengguna di region **APAC, LATAM, atau EU** (khususnya dengan referrer social/ads dan provider wallet aktif), situs menyajikan payload phishing atau drainer (`Permit`, `Permit2`, `setApprovalForAll`, `eth_sendTransaction`).

### Mengapa Harus Bittensor (10% Suitability)
Vantage tidak memosisikan diri sebagai sekadar penyewa proxy terpusat, melainkan **Decentralized Adversarial Threat Hunter & Cloaking Verifier**:
1. **Unblockable ASN Diversity:** Infrastruktur terpusat mudah di-fingerprint dan diblokir attacker; jaringan miner independen lintas ASN/region terus berubah secara alami.
2. **Zero-Day Discovery Competition:** Miner bersaing menemukan URL cloaked baru yang belum tercatat di feed publik (PhishTank/OpenPhish) serta mengklasifikasikan payload drainer yang ter-obfuscate.
3. **Verifiable Multi-Vantage Consensus:** Konsensus lintas `/24` independen membuktikan kapan sebuah domain melakukan cloaking regional secara objektif.

---

## 2. Arsitektur End-to-End (100% Sinkron dengan Scope MVP)

1. **Control & Incentive Layer (`subnet/`):**
   - **Validator (`subnet/validator.py`):** Menjalankan **Baseline US Datacenter (Profile A)**, menjaga global cooldown per domain (default 600s, mencegah burst/DoS ke target), menyisipkan Private Rotating Canaries (15-25% traffic), dan melakukan dispatch `VantageProbeSynapse` ke cohort miner lintas region.
   - **Geo-Miner (`subnet/miner.py`):** Menjalankan probe dari region target (`APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`) dalam dua profil:
     - **Profile B:** Target Region tanpa mock wallet.
     - **Profile C:** Target Region + Read-Only Mock Wallet (`window.ethereum` / EIP-6963).
   - **Reward Engine (`subnet/reward.py`):** Menghitung Cloaking Delta antara Baseline Validator (A) dan hasil Miner (B/C), memvalidasi ulang artefak DOM/JS/ABI di sandbox deterministik lokal Validator, memeriksa ASN tier & canary witness, lalu menormalisasi bobot dengan EMA dan `^1.5` sharpening (CRv3 ready).
2. **Anti-Gaming & Offline Verification (`simulator/`):**
   - `simulator/yuma_sim.py` membuktikan secara deterministik ketahanan terhadap `/24` Sybil clones, datacenter spoofing, WAF false positives, dan canary failures.
3. **Gateway & Threat Feed (`api/`):**
   - FastAPI + SQLite WAL (`POST /v1/scan` dengan `<250ms` cached verdict + async live queue pada cache miss, `GET /v1/feed` JSON/STIX feed, `X-API-Key` credit metering, dan sanitasi query parameter).
4. **Web Inspector (`web/`):**
   - Next.js dashboard dengan Geo-Vantage map, split-screen diff (`US Datacenter Validator Baseline: Clean` vs `APAC/LATAM Miner: Drainer Detected`), EVM ABI decoder, dan live Yuma miner weights table.

---

## 3. Tech Stack & Tools (Razor-Sharp MVP)

| Layer | Tools & Library | Status & Peran |
| :--- | :--- | :--- |
| **Bittensor Core** | `bittensor>=8.0.0`, `btcli`, Python 3.10+ | `VantageProbeSynapse`, Axon/Dendrite, Subtensor Testnet NetUID |
| **Tier-1 Fast Probe** | `curl_cffi` (TLS/HTTP2 impersonation) | Cek cepat (<5s) status HTTP, geo-redirect, dan HTML awal |
| **Tier-2 Deep Probe** | `playwright` Chromium (isolated context) | Eksekusi JS (<12s), mock EIP-6963/`window.ethereum` read-only, DOM & pHash |
| **EVM & DOM Detector** | `beautifulsoup4`, `lxml`, `eth-abi` | Scan brand spoofing, JS hook, decode `approve`/`setApprovalForAll`/`Permit2` |
| **Container Isolation** | Rootless Docker `--read-only` + `tmpfs` (`noexec`) + DNS pinning | Ephemeral 1-task-1-context, anti-SSRF RFC1918/metadata block |
| **API & Storage** | `fastapi`, `uvicorn`, `pydantic>=2`, SQLite WAL | Gateway, cache `<250ms`, `X-API-Key` metering, webhook alerts |
| **Web Dashboard** | Next.js 15 (TS), Tailwind CSS, `shadcn/ui`, Recharts | Split-screen diff inspector, telemetry map, Yuma leaderboard |

*Catatan kejujuran teknis:* Prototipe MVP tidak mengklaim MPC-TLS (`TLSNotary`), Intel TDX/TEE, maupun Firecracker microVM sebelum kode benar-benar terpasang. Verifikasi integritas menggunakan signed nonced evidence, rotating canary witness server, dan deterministic local replay di Validator.

---

## 4. Incentive Mechanism & Anti-Gaming (`subnet/reward.py`)

### Hard Gate (`passes_hard_gate`)
Miner langsung menerima **`0.0`** jika salah satu gagal:
- `evidence_valid == False` atau `canary_passed == False`
- `geo_score < 0.70`
- `latency_ms < 0` atau `latency_ms > max_latency_ms` (`5000` ms Tier-1, `12000` ms Tier-2)

### Weighted Formula (`score_response`)
`S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`

- **Vantage Tier Multiplier:** `residential` / `mobile` = **`1.0`**, `datacenter` (termasuk node VPS demo/testnet) = **`0.25`**. Node VPS testnet tetap valid berjalan transparan, sementara node residential asli unggul **4x**.
- **Anti-Sybil `/24` vs Consensus:** Kesamaan jawaban dari `/24` prefix yang berbeda dihargai lewat `consensus_score`; duplikat `(ip_prefix_hash, dom_hash)` dari cluster `/24` yang sama dipotong `1 / k`.
- **Zero-Weight Safety (`normalize_weights`):** Jika seluruh miner gagal (`total <= 0.0`), seluruh bobot mengembalikan `0.0` (tidak pernah dibagi rata ke miner curang).
- **WAF Handling & Latency Floor:** `waf_blocked` mendapat partial score `0.30 * tier_multiplier` agar tidak dihukum canary tanpa membuka celah 403-farming. `L_floor = 800 ms` mencegah node DC mendominasi karena ping rendah.

---

## 5. User Flow, Ekonomi & GTM

### Posisi Produk & GTM yang Tajam
Alih-alih bersaing head-to-head dengan transaction simulator on-chain (`Blockaid`/`Blowfish`) pada saat user menekan *Sign*, Vantage memfokuskan produk pada **Pre-Click Threat Intelligence, Blocklist Feeds, Brand/Domain Protection, dan Ad/Link Verification** di mana simulator transaksi buta sebelum transaksi terbentuk:
- **ICP #1:** Wallet Blocklist & Pre-Navigation Feeds (MetaMask `eth-phishing-detect` style feeds, Rabby, Phantom)
- **ICP #2:** DEX Frontends, Link Aggregators & RPC Providers
- **ICP #3:** Regional Crypto Exchanges & FinTech SOC Teams (STIX/JSON webhook feeds)
- **Pricing Tiers:** Open Feed (`$0`), Builder (`$199/mo`), Growth (`$999/mo`), Enterprise (`$3,500+/mo`) dengan flywheel **50% Buyback dTAO Alpha / 30% Active Pool / 20% Treasury**.

---

## 6. Roadmap Eksekusi (2 Des 2026 - 12 Jan 2027)

- **Checkpoint #1 (6 Des 2026):** Proposal Vantage + sinkronisasi `subnet/` + `simulator/` + `scripts/canary_server.py`.
- **Core Sprint (6-18 Des 2026):** Implementasi `prober/` (`curl_cffi` + `playwright`), `detector/` (`eth-abi` + DOM diff), `api/` (`POST /v1/scan` + metering), dan `web/` split-screen inspector. Request tTAO Testnet paling lambat **16 Des**.
- **Checkpoint #2 (22 Des 2026):** Live Testnet NetUID (1 Validator + 3 Geo-Tagged Miners) + Working Prototype end-to-end.
- **Final Submission (12 Jan 2027):** 72-jam burn-in, video demo 2.5 menit + `docs/submission-checklist.md`, submit paling lambat **18:00 WIB** (batas **22:59 WIB**).
