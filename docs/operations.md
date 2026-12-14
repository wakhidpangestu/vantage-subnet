# Operations runbook

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [Architecture](architecture.md) | [Configuration](configuration.md) | [Economics](economics.md)

How to run, deploy and operate Vantage, end to end. Every command here was verified on
2026-12-14 against `main`. Variables are described in [`configuration.md`](configuration.md), honest operational boundaries are in [`LIMITATIONS.md`](LIMITATIONS.md), and the formal Track 1 scoring/security specification is in [`mechanism.md`](mechanism.md).

## 1. Verify the whole repository

Use the root [`Makefile`](../Makefile) (`make install && make test && make e2e && make prove-mechanism && make test-foundry`) or run each suite directly:

```bash
(cd contracts && forge fmt --check && forge test)
pytest                                   # needs the Python deps from pyproject.toml
python scripts/ops/prove_mechanism.py    # offline 15-attack prover + Py/Rust/TS parity
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --all-targets
pnpm --dir web test && pnpm --dir web exec tsc --noEmit && pnpm --dir web build
```

Result on this branch: Foundry `77` (the CI `forge` prints `76` because it reports the two Roots invariants as one run), pytest `451` (`433` non-parity + `18` Rust parity [`12` core + `6` mechanism v2]; `bittensor-v11` `38`, `browser-prober` `17`, and the `4` release-binary tests in `rust` run zero-skip in dedicated CI jobs), cargo `187`, web `36`. Total **751 unique automated tests** (includes Mechanism v2 reserve burn / collusion / false-positive suites, offline `prove_mechanism.py`, integrator quickstart tests, Stage B protocol hardening, and Rust `stage_b_hardening_tests.rs`).

## 2. Run the stack locally

| Piece | Command | Port |
| --- | --- | --- |
| Rust cluster (canary, 5 miners, validator, gateway) | `vantage cluster --no-web` (or `cargo run --release -p vantage-cli -- cluster --no-web`) | 8080, canary 8090, miners 8091..8095 |
| Rust gateway alone | `vantage gateway --port 8080` | 8080 |
| Python gateway (also serves `POST /mcp`) | `uvicorn api.server:app --port 8000` | 8000 |
| MCP server over stdio | `python -m api.mcp_server` (set `PYTHONPATH` to the repo root when run from elsewhere) | stdio |
| Web app | `VANTAGE_GATEWAY_URL=http://127.0.0.1:8080 pnpm --dir web dev` | 3000 |
| Local chain for contract work | `anvil` | 8545 |

Miner and validator authentication uses Ed25519 hotkeys: start the miner with
`--keypair-seed <hex>` and `--allowed-hotkeys <validator hotkey>`, and the validator with
`--caller-seed <hex>` and `--miners "uid|<miner hotkey>@http://host:port"`. The miner's
`--allow-local-canary` only allows the canary on port 8090.

## 3. The on-chain registry (Subtensor EVM, chain 945)

Live deployment (post-audit v3): `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, deploy block
8649830. Proof: [`artifacts/phase3/evm_registry_v3_proof.json`](../artifacts/phase3/evm_registry_v3_proof.json).
It runs with one attester (threshold 1).

### Deploy a new registry

`forge script` cannot simulate against Subtensor EVM (no `mixHash` in blocks), so use the
PowerShell script, which uses `forge create` and `cast send`:

```powershell
cd contracts
./script/deploy-chain945.ps1 -Validators 0xYourValidator -DryRun
./script/deploy-chain945.ps1 -Validators 0xYourValidator
```

The first run imports the deployer key into an encrypted Foundry keystore
(`~/.foundry/keystores/vantage-deployer`) and asks for its password; the script never prints
the key. It asks for `YES` before sending. A deployment costs about 4.5M gas (about 0.047 TAO
at 10 gwei).

The deployer needs testnet TAO on its EVM address. Fund it by sending TAO on Subtensor testnet
to the address's SS58 mirror (`ss58(blake2_256("evm:" + h160))`, prefix 42).

After a new deployment, update `REGISTRY_CONTRACT_ADDRESS` in
`web/src/lib/testnet-telemetry.mjs`, `VANTAGE_REGISTRY_ADDRESS` in your gateway environment,
and the address in `README.md` and `docs/architecture.md`.

### Publish an epoch root

`scripts/ops/publish_epoch_root.py` turns verified scans into an on-chain root:

```bash
# Build and save the batch, send nothing
python -m scripts.ops.publish_epoch_root --registry 0x29dD... --gateway http://127.0.0.1:8080 --dry-run
# Send (single-attester registry); cast asks for the keystore password
python -m scripts.ops.publish_epoch_root --registry 0x29dD... --gateway http://127.0.0.1:8080 --account vantage-deployer
```

- The epoch defaults to `latestEpoch + 1`; the script refuses epochs the contract would reject
  (not increasing, or more than `MAX_EPOCH_GAP` = 256 ahead) and paused registries.
- Records come from the gateway's `GET /v1/merkle/latest`, which only uses verified,
  non-simulated scans, or from a JSON file (`--records`).
- The batch (records, root, proofs, calldata) is saved to `artifacts/roots/epoch-<N>.json`.
  Keep it: proofs for that epoch must be rebuilt from these exact records, because the gateway
  database keeps changing. `POST /v1/merkle/proof` with `"records": [...]` rebuilds them.
- After sending it reads `getEpochRoot` back and runs `verifyThreat` on every leaf.

Quorum registries: run once without `--signature` to get the EIP-712 digest, have each
validator sign it with `cast wallet sign --no-hash <digest> --account <validator>`, then rerun
with `--signature ADDRESS:SIGNATURE` for each signer (any order; the script sorts them).

### Move to quorum governance

Once two or more validators have EVM keys:

```bash
cast send <registry> "setAttester(address,bool)" <validator> true --account vantage-deployer --legacy --rpc-url https://test.chain.opentensor.ai
cast send <registry> "enableQuorumGovernance(uint16)" 2 --account vantage-deployer --legacy --rpc-url https://test.chain.opentensor.ai
```

From then on single-key `publishRoot` and `anchorReport` are closed and every root needs
threshold signatures. Optionally set a guardian that can pause publication:
`setGuardian(address)`.

## 3b. TLSNotary witnesses (Tier 2, MPC-TLS)

`rust/tlsn-witness` is its own Cargo workspace (TLSNotary `tlsn` v0.1.0-beta.1 is a large MPC
stack the gateway does not link). Build it once:

```bash
cargo build --release --manifest-path rust/tlsn-witness/Cargo.toml
```

Roles: the validator runs the notary, the miner proves. The notary key file holds 32 raw bytes;
keep it outside the repository.

```bash
# validator: prints {"public_key": ...}
rust/tlsn-witness/target/release/vantage-tlsn notary --listen 0.0.0.0:7047 --key-file ~/.vantage/notary.key
# miner: MPC-TLS with the notary against a real TLS 1.2 server
vantage-tlsn prove --notary <validator>:7047 --url https://test.chain.opentensor.ai --method POST \
  --body '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' --out-prefix out/w1
vantage-tlsn present --out-prefix out/w1     # hides the User-Agent and Set-Cookie values
vantage-tlsn verify --presentation out/w1.presentation.tlsn --expect-notary <public_key>
```

To accept presentations in the Rust gateway, set `VANTAGE_TLSN_BIN` and
`VANTAGE_TLSN_NOTARY_KEYS`, then `POST /v1/witness/tlsn/verify` with
`{"presentation_base64": "..."}`. The answer is `valid: true` only for an intact presentation
signed by a trusted notary. In the subnet protocol: the validator runs the notary and sets `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_KEYS`; each miner sets `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR=<validator>:7047`. Miners then attach a nonce-bound witness to every https probe and the validator scores it (see `docs/configuration.md`). A local check: run a notary, export the three variables plus `VANTAGE_CLUSTER_EXTRA_TARGETS=https://app.uniswap.org/robots.txt`, and run `vantage cluster`; `runtime_metadata.tlsn_witnesses_last_step` in the validator state lists each verified witness. Limits: TLS 1.2 servers only, and `--max-recv` (16 KiB by default)
must cover the whole response; a larger limit costs more time (about 19 s at 160 KiB in
`artifacts/phase3/tier2_tlsnotary_witness.json`). Re-measure with
`python scripts/benchmarks/bench_tier2_tlsnotary.py`.

## 4. Deploy the gateway

The production image is the Rust gateway (`scripts/deploy/vps/Dockerfile.gateway`).

- Single host with TLS: [`scripts/deploy/vps/README.md`](../scripts/deploy/vps/README.md).
- Web on Vercel: root directory `web`, server-only `VANTAGE_GATEWAY_URL` (and `VANTAGE_API_KEY`
  when the gateway requires keys).

## 5. Pre-deployment checklist

| Check | Why |
| --- | --- |
| `VANTAGE_PRODUCTION_MODE=1` | The gateway then refuses to start without API keys, explicit CORS, synthetic fallback off and bound miner endpoints. |
| `VANTAGE_CORS_ORIGINS` set to your web origin | Empty means `*`. |
| `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` | No simulated verdicts reach users. |
| `VANTAGE_EVM_RPC_URL` and `VANTAGE_REGISTRY_ADDRESS` set | `/v1/check` and `/v1/guard` then block origins flagged on-chain. |
| Own `VANTAGE_CANARY_BEACON_SECRET` | `vantage cluster` otherwise uses a fixed local value. |
| `VANTAGE_ALLOW_LOOPBACK_PORTS` and `VANTAGE_ALLOW_LOCAL_CANARY` unset | Both are local-development escape hatches in the SSRF guard. |
| Registry address in the web app matches the deployment | `REGISTRY_CONTRACT_ADDRESS` in `web/src/lib/testnet-telemetry.mjs`. |
| Readiness endpoints return 200 on the new image | `curl -fsS http://127.0.0.1:8080/health && curl -fsS http://127.0.0.1:8080/v1/network/health && curl -fsS http://127.0.0.1:8080/v1/merkle/latest` |

## 6. What the gateways do and do not serve

| Route | Rust gateway | Python gateway |
| --- | --- | --- |
| `/health`, `/v1/network/health`, `/v1/scan`, `/v1/check`, `/v1/rpc`, `/v1/guard`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`, `/v1/keys`, `/v1/keys/me` | yes | yes |
| `GET /v1/merkle/latest`, `POST /v1/merkle/proof` | yes | yes (identical output) |
| `POST /mcp` | no (use `python -m api.mcp_server`) | yes |

The web app's `/api/gateway` proxy allowlists 15 `(method, path)` routes (see
`ALLOWED_GATEWAY_ROUTES` in `web/src/lib/gateway-proxy.mjs`), including `/v1/merkle/latest`,
`/v1/merkle/proof`, `/v1/witness/tlsn/verify`, and `/mcp`, alongside client-side
`StandardMerkleTree` verification and direct Chain 945 RPC reads.
