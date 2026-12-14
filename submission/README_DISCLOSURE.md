# Hackathon disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules**:

- **Track:** Track 1 (Build a Subnet)
- **Timeline:** November 27, 2026 00:00 UTC+8 through January 12, 2027 15:59 UTC+8 (14:59 WIB)
- **Prior work:** None. All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `clients/`, `contracts/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** specifically for Track 1 (Build a Subnet). Zero pre-existing proprietary templates, legacy subnet forks, or recycled codebases were imported.
- **Pre-existing third-party FOSS libraries only:** External dependencies consist exclusively of standard public open-source libraries, crates, and toolchains pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `revm` (`43.0.3`), `rquickjs` (`0.15`), `litesvm`, `tract-onnx`, `tlsn` (`v0.1.0-beta.1` in `rust/tlsn-witness`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `fips204` (NIST FIPS 204 ML-DSA-65), `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor>=11.3.11,<12.0.0` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `beautifulsoup4`, `playwright>=1.65.3`, `pytest`.
  - **Web & smart contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), OpenZeppelin `StandardMerkleTree` leaf parity, and Solidity `0.8.24`.
- **License:** Released under the MIT License ([`LICENSE`](../LICENSE)).
- **Scope honesty:** Live commercial billing is disabled (`live_billing_enabled: false`). Bittensor Subtensor (`NetUID 682`, CRv3 + Yuma3) is the sole source of consensus truth; `VantageThreatRegistry.sol` v3 on Chain 945 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`) is an optional O(1) audit/inclusion commitment layer.

## Candid judge disclosures

- **Checkpoint #1 PDF is a historical archive:** [`submission/Vantage_Checkpoint_1_Proposal.pdf`](Vantage_Checkpoint_1_Proposal.pdf) is the Dec 9, 2026 Checkpoint #1 submission kept unchanged for the record. Its original `23:59` checkpoint deadline is superseded by the official final cutoff of **January 12, 2027 15:59 UTC+8 (14:59 WIB)**; current figures live in this repository and in [`submission/Vantage_Checkpoint_2_Prototype.pdf`](Vantage_Checkpoint_2_Prototype.pdf).
- **Azure testnet miners are datacenter-tier by design:** `UID 6` (`48.193.41.41:8091`, Azure `indonesiacentral`, Jakarta) and `UID 7` (`20.205.40.66:8092`, Azure `eastasia`) both egress from `AS8075` (Microsoft). The validator's ASN override therefore scores them at the `0.25x` datacenter cap rather than the `1.0x` residential tier, which is a live demonstration that the override is enforced, not a claim of residential coverage.
- **UID 7 region label:** `UID 7` occupies the canonical `APAC-SG` slot from Azure `eastasia` (Hong Kong) because the `southeastasia` (Singapore) region is unavailable on the Azure for Students subscription used for this build. The label is the slot it fills in the 8-region mesh, not a claim that the host is in Singapore.
- **UID 7 Tier-2 mode:** the `UID 7` host has 1 GiB of RAM and no Chromium install, so its probes currently run in `http_direct_fallback` mode (recorded in each result's `sandbox_mode`) instead of the isolated `UID 10001` browser sandbox.
- **Registry NatSpec edit changes no deployed code:** one `VantageThreatRegistry.sol` NatSpec comment (`presentationCommitment`) was reworded to say 2PC-TLS after deployment. The edit leaves the executable code and the ABI unchanged; a fresh recompile differs only in the compiler metadata hash appended to the bytecode. The deployed Chain 945 contract at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (block `8649830`) is untouched.
