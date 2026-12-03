# Perbaikan Audit — vantage-subnet

**Basis audit:** commit `223977c`
**Status:** semua blocker dan temuan HIGH yang dapat diperbaiki tanpa testnet publik telah ditutup
**Verifikasi:** `132 passed, 2 skipped` (118 lama + 14 regresi adversarial baru)

---

## Ringkasan

| Temuan | Tingkat | Status | Bukti |
|---|---|---|---|
| `/probe` menerima request anonim | CRITICAL | **DITUTUP** | request anonim → `401` |
| `rpc_calls` miner dipercaya sebagai bukti | CRITICAL | **DITUTUP** | HTML jinak + `rpc_calls` palsu → `correctness 0.0` |
| Axon loopback diiklankan di network non-local | HIGH | **DITUTUP** | `SystemExit`, fail closed |
| `submitted` dianggap bukti on-chain | HIGH | **DITUTUP** | status dipisah: submitted/included/finalized |
| `--fund-from-alice` tidak terikat endpoint | HIGH | **DITUTUP** | endpoint remote ditolak |
| Challenge ke seluruh metagraph | HIGH | **DITUTUP** | `cohort_uids`, default miner under test |
| Normalisasi weight fallback | HIGH | **DITUTUP** | vektor dijamin berjumlah `65535` |
| Migrasi DB tidak transaksional | MEDIUM | belum | butuh perubahan schema terpisah |
| UI fallback demo diam-diam | MEDIUM | belum | perubahan frontend terpisah |
| Bukti testnet publik + 2 egress | HIGH | **tidak dapat diklaim** | butuh infrastruktur nyata, bukan kode |

---

## Blocker 1 — Autentikasi pemanggil

**Dulu:** `POST /probe` menjalankan `miner.handle()` untuk siapa pun yang bisa menjangkau port.

**Sekarang:** `subnet/auth.py` menambahkan autentikasi berbasis signature hotkey, dan endpoint
**fail closed**: tanpa `CallerPolicy` eksplisit, setiap request ditolak.

Tiga mode, semuanya eksplisit:

```python
create_miner_app(miner)                      # tolak semua (default)
create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))          # demo lokal
create_miner_app(miner, caller_policy=CallerPolicy(allowed_hotkeys=frozenset({...})))  # produksi
```

Yang diikat oleh signature — bukan hanya identitas, tapi juga **isi permintaan**:

```python
canonical_request_payload(
    task_id=..., task_type=..., target_url=..., target_region=..., probe_tier=...,
    nonce=..., deadline_ms=..., caller_hotkey=..., timestamp_ms=...,
)
```

Konsekuensinya: signature untuk target A tidak bisa dipakai ulang untuk target B.

**Kontrol tambahan:** jendela clock skew 60 detik, nonce harus cocok antara header dan body,
rate limit per pemanggil, dan batas jumlah target berbeda per menit.

**Bukti:** request anonim → `401`; signature sah → `200`; hotkey asing, target lain, timestamp
kedaluwarsa, dan nonce tidak cocok → `401`.

> Catatan yang audit tekankan dan tetap berlaku: miner menandatangani **respons**-nya, yang
> membuktikan miner menandatangani payload — bukan bahwa validator resmi memintanya. Kedua
> lapisan (autentikasi permintaan + integritas respons) memang berbeda dan sekarang keduanya ada.

---

## Blocker 2 — Bukti runtime tidak lagi dapat dikarang

**Dulu:** `rpc_calls` dari respons miner digabung ke `combined_signals`, sehingga halaman jinak
dengan `rpc_calls` palsu mencapai jalur `cloaked_malicious` dan mendapat `correctness >= 0.85`.

**Sekarang:** sinyal hanya berasal dari HTML yang dikembalikan, yang dianalisis sendiri oleh
validator (`analyze_html`). `rpc_calls` tetap dicatat, tapi sebagai **klaim tak terverifikasi**:

```python
if rpc_claims:
    self.runtime_metadata["unverified_rpc_claims"][resp.task_id] = list(rpc_claims)

combined_signals = list(analysis.signals)   # hanya sinyal yang dilihat validator
```

**Bukti perbedaan:**

| HTML | sinyal validator | hasil |
|---|---|---|
| `<script src="evil.js">` saja | `[]` | **ditolak** (`correctness 0.0`) |
| inline `Permit2` + `signTypedData` + `eth_sendTransaction` | `['Permit2', 'eth_sendTransaction']` | diterima (`correctness > 0`) |

Ini penting: perbaikannya **tidak over-correct**. Bukti yang benar-benar ada di HTML tetap
dihargai; yang hilang hanyalah kepercayaan pada klaim.

---

## Blocker 3 — Axon address fail closed

**Dulu:**
```python
axon_ip = args.axon_ip or (_detect_local_lan_ip() if args.network == "local" else "127.0.0.1")
```
dan `_detect_local_lan_ip()` fallback ke `203.0.113.10` (TEST-NET-3, alamat dokumentasi).

**Sekarang:** `_resolve_axon_ip()` menolak alamat tak-routable untuk network non-local, dan
**tidak pernah** mengarang alamat:

```
auto-detect pada network 'test' -> SystemExit: cannot determine a routable Axon IP...
```

`_is_unroutable_address()` mengklasifikasi loopback, RFC1918, CGNAT, link-local, dan ketiga
blok TEST-NET. Terverifikasi 10/10 kasus.

---

## Temuan HIGH lain

### Status weight tidak lagi dibesar-besarkan

Dulu satu `tx_hash` mencampur `extrinsic_id`, `extrinsic_hash`, dan `block_hash`, lalu ditulis
sebagai `submitted:<hash>` — seolah bukti on-chain.

Sekarang dipisah dan jujur:

```python
{"status": "submitted", "submitted": True,  "included": False, "finalized": False}
{"status": "included",  "submitted": True,  "included": True,  "finalized": False}
{"status": "finalized", "submitted": True,  "included": True,  "finalized": True}
```

`finalized` hanya `True` bila client benar-benar menyediakan API finality. Tanpa API itu,
status berhenti di `included` dengan catatan eksplisit — bukan asumsi.

### Normalisasi vektor weight

```python
q_weights = [max(1, round(w * 65535)) for w in ...]   # dulu: bobot ~0 bisa jadi 1
q_weights = _normalise_weight_vector(...)             # sekarang: jumlah dijamin 65535
```

Bobot di bawah setengah unit tetap `0`. Terverifikasi: `[0.9999999, 0.0000001]` → `[65535, 0]`.

### `--fund-from-alice` terikat endpoint

Cek lama hanya `args.network == "local"`, sementara `--endpoint` menentukan tujuan transaksi
sebenarnya. Sekarang `_assert_localnet_endpoint()` memeriksa **hostname endpoint** dan menuntut
loopback **dan** `network == "local"`:

```
wss://entrypoint-finney.opentensor.ai:443 + network local  -> DITOLAK
ws://127.0.0.1:9944                      + network test   -> DITOLAK
ws://127.0.0.1:9944                      + network local  -> diterima
```

### Proof hanya untuk cohort eksplisit

`run_validator_step(..., cohort_uids=[...])`. Default: hanya miner yang diuji. Menargetkan
seluruh metagraph publik kini membutuhkan flag eksplisit, dan UID yang tidak ada dicatat di
`cohort_unknown_uids` alih-alih diabaikan diam-diam.

---

## Test regresi

`tests/test_audit_regressions.py` — 14 test yang mengunci setiap perbaikan:

| Test | Mengunci |
|---|---|
| `test_probe_fails_closed_without_policy` | default tolak semua |
| `test_probe_rejects_anonymous_even_with_valid_payload` | skema valid ≠ terautentikasi |
| `test_probe_accepts_signed_request_and_rejects_forgeries` | 4 bentuk pemalsuan |
| `test_open_mode_is_explicit_only` | demo harus eksplisit |
| `test_header_lookup_is_case_insensitive` | regresi lowercase header |
| `test_rate_limit_applies_per_caller` | budget per pemanggil |
| `test_miner_rpc_calls_alone_earn_no_correctness` | klaim ≠ bukti |
| `test_inline_drainer_code_still_scores` | tidak over-correct |
| `test_axon_ip_never_falls_back_to_documentation_address` | TEST-NET |
| `test_axon_ip_refuses_loopback_on_public_network` | fail closed |
| `test_axon_ip_allows_loopback_only_on_local` | localnet tetap bisa |
| `test_fund_from_alice_refuses_remote_endpoint` | dev key |
| `test_weight_vector_is_normalised` | normalisasi |
| `test_weight_status_is_not_overstated` | submitted ≠ finalized |

---

## Yang belum diperbaiki (jujur)

1. **Migrasi DB belum transaksional** (`api/server.py`). Perlu perubahan schema terpisah.
2. **UI masih fallback ke demo diam-diam** (`web/src/lib/vantage-data.ts`). Perlu perubahan frontend.
3. **Bukti testnet publik + dua egress independen** — ini **tidak bisa** diselesaikan dengan kode.
   Butuh infrastruktur nyata dan NetUID publik. Sampai itu ada, klaim "subnet geo-vantage
   terverifikasi" memang belum boleh dibuat.

---

## Reproduksi

```powershell
python -m pytest -q                                    # 132 passed, 2 skipped
python -m pytest tests/test_audit_regressions.py -q     # 14 passed
```

Semua perbaikan diverifikasi dengan menjalankan ulang eksploitasi asli: ketiganya kini ditolak.

---

## Kesimpulan

Ketiga blocker audit sudah tertutup dan dikunci dengan test. Perubahan bersifat **fail-closed**:
default aman, dan mode terbuka harus diminta secara eksplisit.

Yang perlu ditegaskan: **skor tidak otomatis naik hanya karena blocker tertutup.** Yang berubah
adalah risiko — dari "dapat dieksploitasi" menjadi "ditolak dengan test". Kenaikan skor tetap
mensyaratkan bukti testnet publik yang finalized, dan itu pekerjaan infrastruktur, bukan kode.
