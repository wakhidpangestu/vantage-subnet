# Status Perbaikan Audit

**Basis audit pertama:** `223977c` · **audit kedua:** `6a7070e`
**Rollback/kesalahan:** audit kedua menemukan bahwa perbaikan saya **memutus jalur inti**. Dokumen ini mencatat itu secara terbuka.

> **Peringatan jujur:** versi sebelumnya dari dokumen ini menyebut blocker "DITUTUP" padahal audit
> kedua membuktikan jalur autentikasi validator↔miner **tidak pernah tersambung** dan harness
> proof membaca format status yang **sudah tidak diproduksi**. Klaim "selesai" di dokumen lama
> terlalu cepat. Bagian di bawah menggantikannya.

---

## Status nyata semua temuan

### Audit pertama (`223977c`)

| # | Temuan | Status sebelum | Status sekarang |
|---|---|---|---|
| 1 | `/probe` menerima anonim | diperbaiki, **tapi memutus jalur** | **diperbaiki benar** (P0-1) |
| 2 | `rpc_calls` miner dipercaya | diperbaiki | tetap benar (P1-7) |
| 3 | Axon loopback di harness | diperbaiki | tetap benar, + CLI (P1-11) |
| 4 | Challenge ke seluruh metagraph | diperbaiki | tetap benar |
| 5 | `--fund-from-alice` | diperbaiki | tetap benar |
| 6 | `submitted` dianggap on-chain | diperbaiki, **tak sinkron** | **diperbaiki benar** (P0-2) |
| 7 | Canary ≠ lokasi fisik | tidak dapat ditutup | tetap (infrastruktur) |
| 8 | `--create-subnet` menelan error | diperbaiki | tetap benar |
| 9 | Migrasi DB tidak atomik | diperbaiki | tetap benar |
| 10 | UI fallback demo diam-diam | diperbaiki | tetap benar |
| 11 | Satu region ≠ consensus | tidak dapat ditutup | tetap (infrastruktur) |

### Audit kedua (`6a7070e`) - yang dikerjakan sekarang

| # | Temuan | Tingkat | Status |
|---|---|---|---|
| P0-1 | Validator↔miner saling menolak | P0 | **DITUTUP** + test E2E |
| P0-2 | Harness cari `submitted:<hash>` | P0 | **DITUTUP** |
| P0-3 | Sandbox tak menerapkan firewall | P0 | **DITUTUP** (sebagian, lihat catatan) |
| P0-4 | Browser bisa non-GET/HEAD | P0 | **DITUTUP** |
| P1-5 | Signature bisa di-replay, payload tak terikat | P1 | **DITUTUP** |
| P1-6 | Auth hanya allowlist statis | P1 | **DIDOKUMENTASIKAN**, belum chain-check |
| P1-7 | RPC runtime dibuang, external JS tak dibaca | P1 | **DIDOKUMENTASIKAN** (model bukti) |
| P1-8 | `canary_beacon_passed` ≠ lokasi | P1 | **DIDOKUMENTASIKAN** |
| P1-9 | Scan bisa terbuka default | P1 | **tetap** - lihat catatan |
| P1-10 | Dua fetch ≠ multi-region | P1 | **DITUTUP di UI** (label) |
| P1-11 | CLI bisa iklankan loopback | P1 | **DITUTUP** |
| P2 | Klaim UI berlebih | P2 | **sebagian** |

---

## P0-1 - Jalur auth end-to-end (regresi saya sendiri)

**Yang saya rusak:** saya membuat miner *fail closed*, tetapi tidak pernah menyambungkan validator
untuk mengirim kredensial. `run_miner_server()` membuat app tanpa policy (jadi menolak semua),
sementara `query_http_miners()` mengirim POST biasa tanpa header. **Jalur canary/probe inti mati.**

**Perbaikan:**

1. `run_miner_server()` sekarang menerima `caller_policy` dan tidak pernah membuat app tanpa
   policy. `allow_open` harus eksplisit.
2. `query_http_miners(..., signer_keypair=...)` menandatangani setiap request dengan hotkey
   validator.
3. `run_validator_step` menurunkan keypair dari wallet lewat `_validator_signer_keypair()`.
4. Harness localnet menjalankan miner dengan policy yang benar.

**Bukti E2E (miner dengan policy produksi, bukan `allow_open`):**

| Skenario | Hasil |
|---|---|
| validator terdaftar, request ditandatangani | **diterima** |
| request tanpa signature | ditolak |
| penandatangan tak terdaftar | ditolak |
| replay nonce sama | ditolak |
| payload diubah setelah signing | `HTTP 401` |

---

## P0-2 - Skema status transaksi

**Masalah:** validator menulis `last_weight_tx_status` bernilai `submitted`/`included`/`finalized`
plus hash terpisah, tetapi harness masih mencari string `submitted:<hash>`. Akibatnya transaksi
**sukses** dilaporkan `WEIGHT_TX_NOT_CONFIRMED`. Lebih buruk: harness menerima `submitted`
sebagai bukti, padahal submitted ≠ finalized.

**Perbaikan:**
- Harness membaca `last_weight_inclusion` + `last_weight_extrinsic_hash` terpisah.
- `submitted` **bukan** sukses; wajib `included`. Ada blocker baru `WEIGHT_TX_NOT_INCLUDED`.
- Payload sukses menyatakan `weight_submitted` / `weight_included` / `weight_finalized` apa adanya.
- `_is_onchain_verified()` di API tidak lagi menerima `submitted:` tanpa block hash.

---

## P0-3 - Isolasi sandbox (SEBAGIAN)

**Masalah:** compose memberi `NET_ADMIN` dan menyetel `VANTAGE_SANDBOX_ACTIVE=1`; aplikasi
mempercayai env var itu sebagai bukti isolasi. Dockerfile hanya menulis aturan firewall di
komentar. Image berjalan non-root, jadi tidak mungkin memasang aturan.

**Perbaikan:**
- `deploy/sandbox-entrypoint.sh`: root → pasang iptables (metadata, RFC1918, link-local,
  loopback, UDP non-DNS) → **verifikasi dengan `iptables -S OUTPUT`** → tulis marker → `gosu`
  turun ke user `vantage` → jalankan miner.
- Dockerfile meng-install `iptables` + `gosu`, entrypoint sebagai root.
- Compose **tidak** lagi menyetel `VANTAGE_SANDBOX_ACTIVE`; nilainya diturunkan dari marker.
- Aplikasi menuntut `VANTAGE_SANDBOX_VERIFIED` atau marker file, bukan `ACTIVE` saja.

**Yang belum dibuktikan:** saya tidak menjalankan container ini. Skrip belum dieksekusi di Docker
nyata. Yang ada: kode enforcement + verifikasi, dan test unit bahwa env var saja ditolak.
**Bukti container nyata masih kurang** dan saya tidak akan mengklaimnya.

---

## P0-4 - Blokir method mutatif

Route handler sekarang membatalkan setiap request yang method-nya bukan `GET`/`HEAD`/`OPTIONS`
**sebelum** validasi URL, sehingga JavaScript halaman tidak bisa memakai `fetch`/XHR untuk POST ke
target. Ini penegakan di lapisan jaringan, bukan sekadar guard UI.

---

## P1-5 - Replay dan binding payload

- `CallerGuard` menyimpan nonce yang sudah dipakai (`_seen_nonces`) dengan TTL; replay ditolak.
- `payload_digest()` dimasukkan ke canonical payload yang ditandatangani, jadi payload tidak bisa
  ditukar setelah signing.

---

## Yang masih terbuka - dan saya tidak mengklaimnya

1. **P1-6 - otorisasi validator dinamis.** Allowlist masih statis; belum ada verifikasi status
   validator di metagraph. Ini butuh koneksi chain, bukan sekadar kode.
2. **P1-7 - model bukti runtime.** RPC runtime dari browser masih diperlakukan sebagai klaim, dan
   parser statis belum membaca isi external JS. Keputusan model bukti belum final.
3. **P1-9 - scan default terbuka.** `VANTAGE_API_KEYS` belum wajib; rate limit masih in-process.
4. **P0-3 - bukti container nyata.** Skrip firewall belum dijalankan di Docker.
5. **Dua prasyarat infrastruktur:** witness egress independen dan consensus multi-region. Tidak
   dapat diselesaikan dengan kode.

---

## Kesimpulan

Audit kedua **benar**: perbaikan pertama saya memutus jalur inti dan tidak sinkron dengan harness.
Itu sudah diperbaiki dan dikunci dengan test.

**Tetapi repository ini tetap bukan subnet geo-vantage terverifikasi.** Yang berubah adalah:
jalur auth hidup lagi, status transaksi jujur, method mutatif diblokir, firewall ditegakkan dalam
kode. Yang belum: bukti runtime container nyata, otorisasi chain, dan egress independen.

Perlakukan sebagai **prototype defensif dengan simulasi/single-host**, sampai bukti eksternal ada.
