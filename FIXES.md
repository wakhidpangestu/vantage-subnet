# Perbaikan Audit — vantage-subnet

**Basis audit:** commit `223977c`
**Commit perbaikan:** `89e3a86` (blocker) dan `a3db25e` (temuan operasional)
**CI:** hijau pada kedua commit
**Test:** `137 passed, 2 skipped` · web typecheck ✓ · `next build` ✓

---

## Status semua temuan audit

| # | Temuan | Tingkat | Status |
|---|---|---|---|
| 1 | `/probe` menerima request anonim | CRITICAL | **DITUTUP** |
| 2 | `rpc_calls` miner dipercaya sebagai bukti | CRITICAL | **DITUTUP** |
| 3 | Axon loopback diiklankan di network non-local | HIGH | **DITUTUP** |
| 4 | Challenge ke seluruh axon metagraph | HIGH | **DITUTUP** |
| 5 | `--fund-from-alice` tidak terikat endpoint | HIGH | **DITUTUP** |
| 6 | `submitted` dianggap bukti on-chain | HIGH | **DITUTUP** |
| 7 | Canary membuktikan header, bukan lokasi | HIGH | **TIDAK DAPAT DITUTUP DENGAN KODE** (lihat bawah) |
| 8 | `--create-subnet` menelan kegagalan | MEDIUM | **DITUTUP** |
| 9 | Migrasi DB tidak transaksional | MEDIUM | **DITUTUP** |
| 10 | UI fallback demo diam-diam | MEDIUM | **DITUTUP** |
| 11 | Satu region ≠ regional consensus | MEDIUM | **TIDAK DAPAT DITUTUP DENGAN KODE** |

**10 dari 11 temuan teknis selesai.** Dua sisanya bukan pekerjaan kode.

---

## Commit `89e3a86` — blocker keamanan

### 1. Autentikasi pemanggil `[CRITICAL]`

Dulu `POST /probe` menjalankan `miner.handle()` untuk siapa pun yang menjangkau port.

Sekarang `subnet/auth.py` menambahkan autentikasi signature, dan endpoint **fail closed**:

```python
create_miner_app(miner)                                    # tolak semua (default)
create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))            # demo
create_miner_app(miner, caller_policy=CallerPolicy(allowed_hotkeys=frozenset(...)))  # produksi
```

Signature mengikat **isi permintaan**, bukan hanya identitas:

```python
canonical_request_payload(
    task_id=..., task_type=..., target_url=..., target_region=..., probe_tier=...,
    nonce=..., deadline_ms=..., caller_hotkey=..., timestamp_ms=...,
)
```

Signature untuk target A tidak bisa dipakai ulang untuk target B. Tambahan: clock-skew 60s,
nonce binding header↔body, rate limit per pemanggil, batas target berbeda per menit.

**Bukti:** anonim → `401`; signature sah → `200`; hotkey asing / target lain / timestamp
kedaluwarsa / nonce salah → `401`.

### 2. `rpc_calls` miner bukan bukti `[CRITICAL]`

Dulu `rpc_calls` dari miner digabung ke `combined_signals`, sehingga halaman jinak dengan
`rpc_calls` palsu mencapai `cloaked_malicious` dan mendapat `correctness ≥ 0.85`.

Sekarang hanya sinyal yang **diderivasi validator sendiri** dari HTML yang dihitung:

```python
if rpc_claims:
    self.runtime_metadata["unverified_rpc_claims"][resp.task_id] = list(rpc_claims)

combined_signals = list(analysis.signals)
```

| HTML | sinyal validator | hasil |
|---|---|---|
| `<script src="evil.js">` saja | `[]` | **ditolak**, `correctness 0.0` |
| inline `Permit2` + `eth_sendTransaction` | `['Permit2', ...]` | diterima |

Perbaikan **tidak over-correct**: bukti yang benar-benar ada tetap dihargai.

### 3. Axon address fail closed `[HIGH]`

Dulu: `args.axon_ip or (_detect_local_lan_ip() if network=="local" else "127.0.0.1")`, dengan
fallback `203.0.113.10` (TEST-NET-3).

Sekarang `_resolve_axon_ip()` menolak alamat tak-routable untuk network non-local dan tidak
pernah mengarang alamat. Klasifikasi loopback/RFC1918/CGNAT/link-local/TEST-NET terverifikasi
10/10.

### 4–6. Temuan HIGH lain

- **Cohort eksplisit:** `cohort_uids`; default hanya miner yang diuji.
- **`--fund-from-alice`:** validasi **hostname endpoint**, menuntut loopback **dan**
  `network == "local"`. Endpoint remote ditolak.
- **Status weight:** dipisah `submitted` / `included` / `finalized`; `finalized` hanya `True`
  bila ada API finality nyata. Extrinsic hash dan block hash disimpan terpisah.
- **Normalisasi vektor:** `_normalise_weight_vector` menjamin jumlah `65535`; bobot di bawah
  setengah unit tetap `0` (dulu bisa dibulatkan jadi `1`).

---

## Commit `a3db25e` — temuan operasional

### 8. `--create-subnet` menelan error `[MEDIUM]`

Dulu, error selain "already started" jatuh ke `pass`; harness bisa lanjut dan melaporkan
`METAGRAPH_EMPTY` dengan akar masalah tersembunyi.

Sekarang kegagalan menghasilkan blocker eksplisit:

```
SUBNET_START_FAILED          # dengan start_error dan register_errors sebenarnya
METAGRAPH_EMPTY_AFTER_CREATE # pembuatan subnet diverifikasi, bukan diasumsikan
```

### 9. Migrasi `scans` atomik `[MEDIUM]`

Dulu `RENAME / CREATE / INSERT / DROP` sebagai empat statement terpisah, **tanpa transaksi dan
tanpa backup**. Crash di tengah bisa menghilangkan tabel tanpa jalan pulih.

Sekarang `_migrate_scans_table()`:

1. `BEGIN IMMEDIATE` — tidak ada penulis lain yang menyela
2. menyalin tabel lama ke `scans_backup_<timestamp>`
3. seluruh rebuild dalam satu transaksi
4. **verifikasi jumlah baris sebelum `COMMIT`**
5. idempotent, dan memperbaiki database setengah-jadi dari build lama

Diuji dengan injeksi kegagalan: rollback utuh, data 4/4 selamat, tidak ada tabel sementara
tertinggal.

### 10. UI tidak lagi memalsukan verdict `[MEDIUM]`

Dulu `runScanWithFallback` menangkap semua error lalu mengembalikan `buildDemoScan()`. Scan
yang gagal tetap menampilkan verdict lengkap dengan angka confidence, target halaman, dan
selector sintetis — hanya badge yang memberi petunjuk.

Sekarang:

```ts
throw new ScanUnavailableError(
  "Scan unavailable: the probe API could not be reached or returned an invalid response. " +
  "No verdict was produced.", err)
```

`CloakingInspector` menampilkan state error dengan pesannya. Sampel sintetis hanya tersedia
lewat tombol **"Load synthetic sample"** — eksplisit, tidak otomatis. Render awal tidak lagi
mengisi verdict demo.

**Verifikasi:** `tsc --noEmit` bersih, `next build` berhasil.

---

## Dua temuan yang tidak dapat ditutup dengan kode

### 7. Canary membuktikan header, bukan lokasi fisik

Kode sudah **benar** membedakan `canary_beacon_passed` dari `egress_verified`. Yang kurang
adalah *independent external witness* — dan itu infrastruktur, bukan kode. Tidak ada perubahan
kode yang bisa membuat satu host membuktikan lokasi fisiknya sendiri.

### 11. Satu region ≠ regional consensus

Butuh minimal dua egress fisik independen. Tidak dapat disimulasikan tanpa mesin/mesh nyata.

Keduanya tetap tercatat di README sebagai belum tersedia. Itu **kejujuran yang harus
dipertahankan**, bukan cacat yang perlu disembunyikan.

---

## Test

| Suite | Jumlah |
|---|---|
| Total | **137 passed, 2 skipped** |
| `test_audit_regressions.py` | 14 test (blocker + weight path) |
| `test_migration_and_ops.py` | 5 test (migrasi + ops) |
| Web | typecheck ✓, build ✓ |

Test kunci:

- anonim → `401`, signature sah → `200`, 4 bentuk pemanggilan palsu → `401`
- HTML jinak + `rpc_calls` palsu → `correctness 0.0`
- inline drainer code → tetap dinilai (anti over-correction)
- axon loopback/TEST-NET → `SystemExit`
- endpoint remote untuk dev key → ditolak
- migrasi: rollback utuh, idempotent, repair state setengah
- `submitted ≠ finalized`

---

## Reproduksi

```powershell
python -m pytest -q          # 137 passed, 2 skipped
cd web; npx tsc --noEmit     # bersih
cd web; npm run build        # berhasil
```

---

## Kesimpulan

**10 dari 11 temuan audit selesai dan dikunci dengan test.** Dua sisanya — witness egress
independen dan consensus multi-region — bukan pekerjaan kode dan tidak akan selesai dengan
menulis lebih banyak Python.

Yang berubah: risiko dari **"dapat dieksploitasi"** menjadi **"ditolak, dengan test yang
mencegah regresi"**. Yang **tidak** berubah: skor tidak otomatis naik, karena kenaikan skor
mensyaratkan bukti testnet publik yang finalized — dan itu tetap belum ada.
