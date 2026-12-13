# Hackathon disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules**:

- **Track:** Track 1 (Build a Subnet)
- **Timeline:** November 27, 2026 00:00 UTC+8 through January 12, 2027 15:59 UTC+8 (14:59 WIB)
- **Prior work:** None. All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `extension/`, `integrations/`, `contracts/`, `deploy/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** specifically for Track 1 (Build a Subnet). Zero pre-existing proprietary templates, legacy subnet forks, or recycled codebases were imported.
- **Pre-existing third-party FOSS libraries only:** External dependencies consist exclusively of standard public open-source libraries, crates, and toolchains pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `revm` (`43.0.3`), `rquickjs` (`0.15`), `litesvm`, `tract-onnx`, `tlsn` (`v0.1.0-beta.1` in `rust/tlsn-witness`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `fips204` (NIST FIPS 204 ML-DSA-65), `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor>=11.3.8,<12.0.0` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `beautifulsoup4`, `playwright>=1.65.3`, `pytest`.
  - **Web & smart contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), OpenZeppelin `StandardMerkleTree` leaf parity, and Solidity `0.8.24`.
- **License:** Released under the MIT License ([`LICENSE`](../LICENSE)).
- **Scope honesty:** Live commercial billing is disabled (`live_billing_enabled: false`). Bittensor Subtensor (`NetUID 682`, CRv3 + Yuma3) is the sole source of consensus truth; `VantageThreatRegistry.sol` v3 on Chain 945 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`) is an optional O(1) audit/inclusion commitment layer.
