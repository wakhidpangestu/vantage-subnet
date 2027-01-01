# Operations runbook

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [Architecture](architecture.md) | [Configuration](configuration.md) | [Economics](economics.md)

How to run, deploy and operate Vantage, end to end. Every command here was verified on
2026-12-14 against `main`. Variables are described in [`configuration.md`](configuration.md), honest operational boundaries are in [`LIMITATIONS.md`](LIMITATIONS.md), and the formal Track 1 scoring/security specification is in [`mechanism.md`](mechanism.md).

## 1. Verify the whole repository

Use the root [`Makefile`](../Makefile) (`make install && make test && make e2e && make prove-mechanism && make test-foundry`) or run each suite directly:

```bash
(cd contracts && forge fmt --check && forge test)
pytest                                   # needs the Python deps from pyproject.toml
python scripts/ops/prove_mechanism.py    # offline 16-attack prover + Py/Rust/TS parity
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --all-targets
pnpm --dir web test && pnpm --dir web exec tsc --noEmit && pnpm --dir web build
```

Result on this branch: Foundry `77` (the CI `forge` prints `76` because it reports the two Roots invariants as one run), pytest `513` (`494` non-parity + `19` Rust parity [`12` core + `7` mechanism v2]; `bittensor-v11` `38`, `browser-prober` `18`, and the `4` release-binary tests in `rust` run zero-skip in dedicated CI jobs), cargo `202`, web `62`. Total **854 unique automated tests** (includes Mechanism v2 reserve burn / collusion / false-positive suites, offline `prove_mechanism.py`, integrator quickstart tests, Stage B protocol hardening, and Rust `stage_b_hardening_tests.rs`).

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

### Public scans through testnet miners

Without miners bound to it, the gateway answers `POST /v1/scan` alone and the result is never called safe. To let testnet miners open the submitted URL:

1. Create a separate Bittensor hotkey for the gateway. It needs no registration and no TAO. Do not reuse the validator's hotkey: miners cap requests per caller, and public traffic would eat the validator's share.
2. Let each miner accept it with a second `--allowed-validator-hotkey <gateway hotkey>`, and add it to the relay's `--validator-hotkeys` for miners behind CGNAT. Restart those services.
3. Give the gateway the seed and the miners, then restart it. Keep the seed in a root-only environment file.

```bash
VANTAGE_GATEWAY_SR25519_SEED_HEX=...   # the gateway hotkey's secretSeed
VANTAGE_MINER_ENDPOINTS='6|<ss58>@http://<miner host>:<port>,4|<ss58>@relay+https://<relay host>'
VANTAGE_MINER_SCANS_PER_MIN=30
```

A scan then reports `execution_mode = "validator_consensus"`, and `consensus_slash24_count` says how many networks agreed. A network counts only when the validator has verified it for that hotkey (`VANTAGE_VALIDATOR_STATE_PATH`). With cloud miners alone a scan can still catch and block a site, but a quiet page stays not confirmed: that takes a miner on a home or mobile network.

**Ask before you bind somebody's home connection.** A public scan opens whatever address a visitor types, so the owner of that site sees the miner's IP address. Anyone can point a scan at their own server and read it from the log. Bind only miners whose operator agreed to that. The chain validator picks its own targets and does not have this problem to the same degree.

### Open the subnet to outside miners

1. Start the relay with `--miner-roster <validator state JSON>` (the file given to the validator as `--state-path`). Every registered hotkey may then pull the work of its own UID, and of no other. The relay needs read access to the file.
2. Start the validator without `--cohort-uids` and `--relay-uids`. With them it challenges only the UIDs on the list, so a new miner would be admitted and never asked. Name retired UIDs in `--exclude-uids 1,2,3,5` instead: they are never challenged, and everyone else is.

3. Start the validator with `--target-feed`, so ordinary rounds open freshly listed phishing pages and real crypto sites instead of a fixed list. Keep `--targets-file` as the fallback. The validator's machine and every miner then fetch live phishing pages with plain read-only requests, and the owner of such a page sees their IP address. Tell your miners.

A miner is known to the relay after the next validator round. If the UID is later taken over by another hotkey, the old one is refused from the round after that. Each UID may hold 4 open requests.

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
| `/health`, `/v1/network/health`, `/v1/scan`, `/v1/sandbox`, `/v1/check`, `/v1/rpc`, `/v1/guard`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`, `/v1/keys`, `/v1/keys/me` | yes | yes |
| `GET /v1/merkle/latest`, `POST /v1/merkle/proof` | yes | yes (identical output) |
| `POST /mcp` | no (use `python -m api.mcp_server`) | yes |

The web app's `/api/gateway` proxy allowlists 15 `(method, path)` routes (see
`ALLOWED_GATEWAY_ROUTES` in `web/src/lib/gateway-proxy.mjs`), including `/v1/merkle/latest`,
`/v1/merkle/proof`, `/v1/witness/tlsn/verify`, and `/mcp`, alongside client-side
`StandardMerkleTree` verification and direct Chain 945 RPC reads.

## 7. Public round logs

With `--round-log-dir`, the Python validator writes one JSON file per epoch: every scored observation, the scoring settings, the resulting weights and the on-chain submission. Anyone can recompute the weights from it:

```bash
# Validator: refresh the blocklist snapshot daily, then run with both options
python -m subnet.discovery_baseline --out .vantage_runtime/blocklist.json
vantage-validator ... --discovery-blocklist .vantage_runtime/blocklist.json \
  --round-log-dir .vantage_runtime/rounds

# Anyone: exit code 0 means every file matches, 1 means a mismatch
python -m scripts.ops.recompute_round .vantage_runtime/rounds/*.json
```

In a browser, [vantage-subnet.vercel.app/verify](https://vantage-subnet.vercel.app/verify) downloads the public rounds, checks each SHA-256 and scores them again on your side. To check every public round of the testnet validator from any machine:

```bash
python -m scripts.ops.recompute_round --from https://48-193-41-41.sslip.io/rounds
```

It downloads each file listed in [`index.json`](https://48-193-41-41.sslip.io/rounds/index.json), checks its SHA-256, recomputes the weights and names any missing epoch.

### Publish them

Run the publisher on a timer, about once an hour, and serve its folder as static files:

```bash
python -m scripts.ops.publish_rounds --source .vantage_runtime/rounds --out /srv/vantage-public/rounds
```

```caddyfile
# Inside the site block, before the gateway's reverse_proxy
handle /rounds/* {
	root * /srv/vantage-public
	header Access-Control-Allow-Origin "*"
	file_server
}
```

- A log is published three hours after its round. Weights are committed sealed and open one tempo later. An earlier log would let another validator copy them.
- A log that does not recompute is published too, with `"recomputes": false` in the index.
- A log with an unredacted IP prefix or an unknown field is refused, and the command exits with 1. Error text of a failed submission is cut to its kind.

What a log proves and what it does not:

- It proves the published weights follow from the published observations. It does not prove the observations are honest: that rests on canaries, signatures and more than one validator.
- IP prefixes and page hashes are replaced with per-round labels, and the target is left out. A log exposes no miner network and names no site.
- The scores can still hint that a finished round was a blind canary. That does not help with the next one: each round is drawn at random, by default with a chance of one in four.
- Hotkeys and UIDs are in the log; they are already public on chain.

The Rust `vantage validator` has neither option; it is for local runs.

To pay miners for naming threats before the public lists do, install the two timers described in [`early-warning.md`](early-warning.md#run-it).

## 7b. Review sites that send the datacenter elsewhere

All six hidden sites in our [field study](real-world-evidence.md) sent the datacenter to `google.com` and looked harmless to the page detector. The Python validator now records that pattern as a lead when:

- its own datacenter fetch got HTTP 200 on another owner's site, and
- miners on two home or mobile networks (or one with a verified TLSNotary proof) got HTTP 200 on the site itself.

The last 100 leads are in the validator's state file under `runtime_metadata.datacenter_redirects`. A lead changes no score and blocks nothing. Miners report their own landing URL, and a real site can redirect by country, so open the evidence yourself before you add a site to an epoch. The Rust miner does not report its landing URL yet, so its answers do not count.

## 8. Field study: how many sites hide from datacenters

[`scripts/ops/field_study.py`](../scripts/ops/field_study.py) measures the problem Vantage is built on. It scans the same fresh phishing URLs from a cloud VM and from a home connection and counts sites that show the threat only to the home visitor.

```bash
python -m scripts.ops.field_study sample --limit 300 --out targets.json

# Within the same hour. Cloud VM, twice: the second scan measures ordinary page churn
python -m scripts.ops.field_study scan --targets targets.json --label datacenter --out dc.jsonl.gz
python -m scripts.ops.field_study scan --targets targets.json --label datacenter --out dc2.jsonl.gz
# Home connection, no VPN
python -m scripts.ops.field_study scan --targets targets.json --label residential --out home.jsonl.gz

python -m scripts.ops.field_study compare --datacenter dc.jsonl.gz --residential home.jsonl.gz \
  --control dc2.jsonl.gz --out artifacts/field_study/report.json
```

It sends plain GET requests to live phishing sites from your IP, runs no JavaScript and submits nothing. Sites that cloak in JavaScript are missed, so the result is a lower bound. The scan files hold raw phishing HTML: keep them private. The report has only defanged URLs, counts and a confidence interval. Report the number whatever it turns out to be.

The first published result is in [real-world evidence](real-world-evidence.md). Add a control run on popular sites (`sample --feed popular`) to see how often ordinary sites trip the same rules.

## 9. Azure RG-VANTAGE live VM hardening (production_mode & UID 10001 sandbox)

Read-only inspection via `az vm list -g RG-VANTAGE` and `az vm run-command invoke` confirmed:

- `vantage-node-sg` (`48.193.41.41`) runs `vantage-gateway.service` (`127.0.0.1:8080`, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`, `EnvironmentFile=/etc/vantage-gateway.env`), `vantage-relay.service` (`127.0.0.1:8098`), `vantage-validator.service` (NetUID 682, publishing `/rounds/`), `vantage-miner-uid6.service` (host Python miner on port `8091`), and `caddy`. Docker is installed, but the `vantage-browser-sandbox` image has not been built yet and port `8091` is actively bound by `vantage-miner-uid6.service`.
- `vantage-node-hk` (`20.205.40.66`) runs `vantage-miner-uid7.service` (host Python miner on port `8092`). Docker is not installed on `vantage-node-hk`.

Why both toggles remain documented rather than blindly flipped in place:

1. `VANTAGE_PRODUCTION_MODE=1` enforces `GatewayConfig::validate_production()`, which refuses to boot unless `VANTAGE_REQUIRE_API_KEY=1`, non-empty `VANTAGE_API_KEYS`, strict `VANTAGE_CORS_ORIGINS`, and `VANTAGE_MINER_ENDPOINTS` are all configured together. Flipping it without updating `/etc/vantage-gateway.env` and issuing portal keys would break anonymous public `/v1/scan` and `/v1/keys` calls.
2. `scripts/deploy/docker-compose.browser-sandbox.yml` binds `127.0.0.1:8091:8091`, which collides with `vantage-miner-uid6.service` unless the systemd miner is stopped and the container is mounted with the miner's Bittensor wallet and `--allowed-validator-hotkey` flags.

Safe rollout sequence when ready for a maintenance window:

```bash
# 1. On vantage-node-sg (48.193.41.41): configure strict production gateway env
sudo tee -a /etc/vantage-gateway.env >/dev/null <<'EOF'
VANTAGE_PRODUCTION_MODE=1
VANTAGE_REQUIRE_API_KEY=1
VANTAGE_API_KEYS=<issued-comma-separated-keys>
VANTAGE_CORS_ORIGINS=https://vantage-subnet.vercel.app
VANTAGE_MINER_ENDPOINTS=6|<uid6-ss58>@http://127.0.0.1:8091,7|<uid7-ss58>@http://20.205.40.66:8092
EOF
sudo systemctl restart vantage-gateway.service

# 2. On vantage-node-sg: build and launch UID 10001 iptables browser sandbox on port 8091
cd ~/vantage-subnet
sudo systemctl stop vantage-miner-uid6.service
docker compose -f scripts/deploy/docker-compose.browser-sandbox.yml build
docker compose -f scripts/deploy/docker-compose.browser-sandbox.yml run -d --name vantage-miner-uid6-sandbox \
  -p 127.0.0.1:8091:8091 \
  -v ~/.bittensor/wallets:/home/vantage/.bittensor/wallets:ro \
  vantage-browser-sandbox \
  --uid 6 --region APAC-ID --asn-tier datacenter --external-ip 48.193.41.41 --port 8091 \
  --netuid 682 --network test --wallet-name vantage_miner_apac --wallet-hotkey default \
  --allowed-validator-hotkey 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq

# 3. Verify UID 10001 + iptables rules inside the running sandbox container
docker exec vantage-miner-uid6-sandbox id
docker exec vantage-miner-uid6-sandbox iptables -L OUTPUT -n -v
```

