# Vantage Blueprint: Decentralized Geo-Vantage Threat & Anti-Cloaking Subnet

**Track:** Track 1: Build a Subnet (2026 Bittensor Global Hackathon)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*  
**Category:** Adversarial Geo-Vantage Cybersecurity & Real-World Threat Intelligence

---

## 1. Konsep & Masalah Inti

### Masalah
Lebih dari 80% situs Web3 wallet drainer dan phishing kit modern menggunakan **geo-cloaking**, **ASN blacklisting** (AWS/GCP/Azure/OVH/Hetzner), dan **browser/wallet fingerprinting**:
- Ketika diakses oleh scanner keamanan terpusat (IP datacenter US/EU tanpa wallet), situs menampilkan halaman web jinak (blog, dokumentasi, atau landing page bersih).
- Ketika diakses oleh korban asli dari IP residential di **APAC, LATAM, atau EU** (sering kali dengan referrer X/Telegram/Ads dan ekstensi wallet terpasang), situs langsung menukar DOM dan memicu payload drainer (`Permit`, `Permit2`, `setApprovalForAll`, `eth_sendTransaction`).

### Mengapa Harus Bittensor (10% Suitability)
Keamanan terpusat gagal secara struktural di masalah ini karena satu entitas tidak bisa menskalakan node residential autentik yang tersebar di ratusan ASN ISP lokal secara ekonomis tanpa langsung ketahuan dan diblokir attacker. Di Bittensor, keberagaman IP/ASN miner justru menjadi keunggulan kompetitif utama: miner dibayar TAO untuk membuktikan apa yang benar-benar dilihat user lokal secara kriptografis, sementara validator menguji kejujuran mereka secara terdesentralisasi.

---

## 2. Arsitektur End-to-End

Vantage membagi sistem menjadi empat layer terpisah di monorepo:

1. **Control & Incentive Layer (`subnet/`):**
   - Validator menyusun `VantageProbeSynapse` (`target_url`, `required_regions`, `probe_tier`, `nonce`, `deadline_ms`).
   - Miner menjalankan probe dari IP residential target pada **3 profil diferensial**:
     - **(A) US Datacenter Baseline** (tanpa mock wallet)
     - **(B) Target Residential Region** (tanpa mock wallet)
     - **(C) Target Residential Region + Read-Only Mock Wallet** (`window.ethereum` / EIP-6963)
   - Validator menghitung **Cloaking Delta** antara baseline A dan profil B/C, memverifikasi `evidence_hash` + witness canary + RTT/ASN, lalu melakukan commit-reveal weight (`set_weights`) ke Bittensor Subtensor.
2. **Anti-Gaming & Offline Verification Layer (`simulator/`):**
   - `simulator/yuma_sim.py` menguji ketahanan formula reward terhadap Sybil `/24` clones, fake residential VPN/datacenter spoofing, canary manipulation, dan WAF false-positives sebelum deploy ke Testnet.
3. **Gateway & Threat Feed Layer (`api/`):**
   - FastAPI gateway menyediakan `POST /v1/scan` (sub-250ms untuk cached verdict, live async dispatch jika cache miss), `GET /v1/feed` (JSON/STIX threat feed), `X-API-Key` credit metering, dan telemetry SSE/WebSocket untuk dashboard.
4. **Presentation & Demo Layer (`web/` + `extension/`):**
   - Dashboard Next.js menampilkan peta geo-vantage live, side-by-side diff (`US Datacenter: Clean` vs `APAC/LATAM Residential: Drainer Detected`), hasil decode EVM calldata drainer, dan tabel bobot miner Yuma.
   - Wedge ekstensi/MetaMask Snap (`Vantage Guard`) memblokir transaksi sebelum user menandatangani signature berbahaya.

---

## 3. Tech Stack & Tools

| Layer | Tools & Library Pilihan | Peran |
| :--- | :--- | :--- |
| **Bittensor Core** | `bittensor>=8.0.0`, `btcli`, Python 3.10+ | Synapse, Axon/Dendrite, Subtensor Testnet NetUID, CRv3 weights |
| **Tier-1 Fast Probe** | `curl_cffi` (TLS/HTTP2 browser impersonation) | Cek cepat (<1s) geo-redirect, status HTTP, perbedaan HTML awal |
| **Tier-2 Deep Probe** | `playwright` Chromium (+ opsional `camoufox` Firefox stealth) | Eksekusi JS, hook EIP-6963/`window.ethereum` read-only, DOM & pHash |
| **EVM & DOM Analyzer** | `beautifulsoup4`/`lxml`, `eth-abi`, `web3.py` | Deteksi brand spoofing & decode `0x095ea7b3`, `0xa22cb465`, `0xd505accf` (Permit/Permit2) |
| **Sandbox & Security** | Rootless container / gVisor, `tmpfs` (`noexec`), custom DNS pinning | Isolasi 1 task = 1 container, blokir SSRF/RFC1918/cloud metadata |
| **API & Storage** | `fastapi`, `uvicorn`, `pydantic>=2`, SQLite WAL / `aiosqlite` | Gateway `POST /v1/scan`, metering kredit, cache & telemetry stream |
| **Frontend Dashboard** | Next.js 15 (App Router, TS), Tailwind CSS, `shadcn/ui`, Recharts | Split-screen cloaking inspector, peta region, live Yuma weights |
| **Local Demo & Sim** | `pytest`, `scripts/canary_server.py`, `simulator/yuma_sim.py` | Simulasi situs geo-cloaked deterministik & uji anti-Sybil offline |

---

## 4. Incentive Mechanism & Anti-Gaming (30% Judging Weight)

### Hard Gate (`G_i`)
Miner langsung mendapat skor **`0.0`** jika salah satu syarat gagal:
1. `evidence_valid == True` (hotkey signature valid + `nonce` terikat dalam bundle bukti)
2. `S_geo >= 0.70` (egress lolos cek ASN residential + RTT bound)
3. `latency_ms <= T_max` (`5000` ms Tier-1 / `12000` ms Tier-2) dan `canary_fail == 0`

### Weighted Score (`S_i`)
Untuk miner yang lolos Hard Gate:

`S_i = 0.35 * C_detect + 0.25 * S_geo + 0.20 * N_novel + 0.10 * Q_evid + 0.10 * L_speed`

- **`C_detect`**: Akurasi deteksi cloaking (`Delta_cloak * Malice_verified` atau F1 terhadap canary ground truth). Situs e-commerce/berita yang beda bahasa tanpa indikator malice tidak dihitung phishing.
- **`S_geo`**: `0.40 * I_asn_res + 0.35 * S_rtt_bound + 0.25 * I_geo_match`. Menolak IP cloud/VPN tunnel lewat cek PeeringDB/CAIDA ASN dan triangulasi RTT speed-of-light.
- **`N_novel`**: Anti-Sybil berbasis cluster `(ASN, prefix /24 IPv4 atau /48 IPv6, DOM/AST sim > 0.92)`. Clone identik dalam `/24` dikenai penalti `1/k`, sedangkan CGNAT carrier ISP sah dengan fingerprint berbeda memakai `1/sqrt(k)`.
- **`Q_evid`**: Kelengkapan trace HTTP, TLS cert hash, DOM hash, drainer ABI artifacts, dan viewport `pHash`.
- **`L_speed`**: Bounded decay dengan floor `800 ms` agar server datacenter tidak menang hanya karena ping ekstrem rendah.

### Agregasi & Anti-Weight-Copying
- **EMA & Weight Sharpening:** `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)`, lalu `w_i = (EMA_i^1.5) / sum(EMA_j^1.5)`.
- **Commit-Reveal Weights (CRv3):** Mencegah validator free-rider menyalin bobot sebelum Yuma Consensus.
- **Private Validator Canaries (15-25% traffic):** Setiap validator menyisipkan canary geo-cloaked berotasi dengan token terikat `H(nonce || region || client_ip)` yang hanya muncul jika diakses dari IP residential asli.

---

## 5. User Flow Lengkap (4 Aktor Utama)

### A. Miner (Geo-Residential Node)
1. Operator install CLI/Docker, bind Bittensor `coldkey`/`hotkey`, registrasi ke NetUID. Node mengiklankan region & ASN profile.
2. Terima `VantageProbeSynapse` berisi `target_url`, `required_regions`, `nonce`, `deadline_ms`.
3. Jalankan probe read-only terisolasi dalam ephemeral container (`curl_cffi` -> `playwright` + mock `window.ethereum` jika perlu) dari IP residential lokal.
4. Kemas `evidence_hash = SHA256(nonce + dom_hash + screenshot_hash + abi_signals)`, kirim hasil & `latency_ms`.
5. Terima skor `S_i` dan emisi TAO plus bonus region langka (`APAC`, `LATAM`).

### B. Validator (Orchestrator & Verifier)
1. Tarik target URL dari antrean API B2B, public threat feeds (CertStream/PhishTank), dan Private Canary Engine (15-25%).
2. Dispatch challenge ber-nonce unik ke cohort miner lintas region (US DC baseline vs APAC/LATAM/EU residential).
3. Hitung Cloaking Delta, validasi ulang payload JS/ABI secara deterministik di sandbox lokal validator, dan cek `S_geo`.
4. Hukum skor `0.0` untuk spoof/canary failure, hitung EMA + `w_i`, lalu submit CRv3 weights ke Subtensor.
5. Publikasikan verdict terverifikasi ke cache & gateway `api/`.

### C. B2B Consumer (Wallet / Exchange / SOC)
1. Buat `X-API-Key` di gateway `api/` atau pasang ekstensi `Vantage Guard`.
2. Kirim `POST /v1/scan` dengan `{url, user_region}` sebelum user menekan tombol *Sign* di wallet atau sebagai pipeline triage SOC.
3. Cache hit mengembalikan verdict (`is_cloaked`, `risk_score`, `drainer_family`, `targeted_regions`, `evidence_hash`) dalam `<250ms`; cache miss memicu live subnet probe.
4. Wallet memblokir signature berbahaya dengan penjelasan diff lintas region; SOC menerima webhook JSON/STIX untuk takedown.

### D. Demo Dashboard Juri (`web/`)
1. **Telemetry Header:** Jumlah Geo-Miners per benua, Validator online, total cloaked threats terdeteksi, median latency.
2. **Interactive Geo-Vantage Map:** Visualisasi node Datacenter Baseline vs Residential Miners dengan pulse live saat challenge dikirim.
3. **Side-by-Side Anti-Cloaking Inspector:** Split-screen kiri (US Datacenter: Clean 200 OK) vs kanan (APAC/LATAM Residential: Drainer Permit2 Detected + DOM diff + `evidence_hash`).
4. **Anti-Gaming Monitor:** Tabel live bobot miner jujur vs Sybil/spoofer yang ter-slash ke `0.0` oleh Canary Trap.

---

## 6. Model Ekonomi, GTM & Legal

### Pricing Tiers (Harmonis CFO + CRO) & Flywheel
- **Open Threat Feed ($0/bln):** Public cloaked feed + 1,000 URL checks/bln (rate-limited).
- **Builder ($199/bln):** 100k multi-region scans/bln, 3 region utama, webhook alert, SLA 99.5%.
- **Growth / Wallet Pro ($999/bln):** 1M scans/bln, 10+ region ASNs, raw signed `evidence_hash` + DOM diff, `<250ms` cached verdict, SLA 99.9%.
- **Enterprise SOC ($3,500+/bln):** Volume custom, STIX/TAXII & SIEM connector, brand monitoring, SLA 99.95%.
- **Revenue Split (50 / 30 / 20):** 50% Buyback & Lock/Burn dTAO Alpha, 30% Active Validator/Miner Bonus Pool, 20% Protocol Treasury.
- **Unit Economics & MVP Burn:** COGS ~$0.35-$0.65 per 1.000 scans (gross margin 80-85%; BEP mainnet ~$3,200 MRR). Estimasi burn infra MVP hackathon (6 minggu): **~$70-$95 total**.

### GTM Wedge
1. **Beachhead ICP:** Web3 Wallets & Snaps (Rabby, MetaMask Snap, Phantom), disusul DEX Frontends/RPC dan Regional Exchanges/SOC.
2. **Acquisition Wedge:** Ekstensi/Snap gratis **"Vantage Guard"** + open feed *"Missed by US Scanners"* + PR ke blocklist open-source (`eth-phishing-detect`).
3. **Compliance & Legal:** Murni defensive read-only probing (`SECURITY.md`), MIT License (`LICENSE`), stripping query params sensitif di `api/`, dan full disclosure di HackQuest.

---

## 7. Roadmap Eksekusi (2 Des 2026 - 12 Jan 2027)

- **2 - 6 Des 2026 (Pasca IMPHNEN, Checkpoint #1 Proposal):** Kunci `VantageProbeSynapse`, upgrade `subnet/reward.py` & `simulator/yuma_sim.py`, bangun `scripts/canary_server.py`, submit Proposal Checkpoint #1.
- **6 - 18 Des 2026 (Core Building Sprint):** Implementasi `prober/` (`curl_cffi` + `playwright`) & `detector/` (DOM + EVM ABI), bangun `api/` + metering & dashboard split-screen `web/`, audit SSRF/sandbox.
- **19 - 22 Des 2026 (Checkpoint #2 Prototype):** Registrasi Testnet NetUID (target paling lambat 16 Des untuk menghindari bottleneck faucet), deploy 1 validator + 3 geo-tagged miners live, submit Working Prototype.
- **22 Des - 3 Jan 2027 (Holiday Break):** Feature freeze, monitoring uptime Testnet, pengayaan skenario canary cloaking.
- **4 - 12 Jan 2027 (Final Polish & Submission):** 72-jam burn-in Testnet, rekaman video demo 2-3 menit + pitch deck, pre-flight clean-clone QA, final submit di HackQuest maksimal **12 Jan 2027, 18:00 WIB** (buffer sebelum batas 22:59 WIB).
