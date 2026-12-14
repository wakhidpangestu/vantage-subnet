# Vantage Track 1 Subnet Makefile (Bittensor NetUID 682)
# Aligned with Bittensor Global Hackathon Track 1 Master Repo conventions.

PYTHON ?= python3
ifeq ($(OS),Windows_NT)
  PYTHON := python
endif
CARGO ?= cargo
NPM ?= npm
PNPM ?= pnpm
FORGE ?= forge

NETUID ?= 682
NETWORK ?= test
MINER_UID ?= 2
MINER_REGION ?= APAC-ID
MINER_PORT ?= 8091
WALLET_NAME ?= vantage_owner
WALLET_HOTKEY ?= default
VALIDATOR_HOTKEY ?= validator
MINER_HOTKEY ?= miner_apac
LOCALNET_CONTAINER ?= vantage-subtensor-localnet

.PHONY: help install test test-rust test-py test-foundry test-web hygiene e2e prove-mechanism \
	localnet localnet-stop bootstrap miner miners validator clean-local \
	testnet-deploy testnet-miners testnet-validator

help:
	@echo "Vantage Track 1 Subnet (Bittensor NetUID $(NETUID))"
	@echo ""
	@echo "Core verification targets:"
	@echo "  make install           Install Python editable pkg + dev deps, build Rust workspace, install web deps"
	@echo "  make test              Run fast verification suite (Rust + Python + Web + Hygiene)"
	@echo "  make test-rust         Run Cargo workspace tests (all targets)"
	@echo "  make test-py           Run Python pytest suite"
	@echo "  make test-foundry      Run Foundry smart contract tests inside contracts/ (skips cleanly if forge absent)"
	@echo "  make test-web          Run Next.js web unit tests"
	@echo "  make hygiene           Assert zero em-dashes, zero forbidden legacy v10 imports, and clean tracked state"
	@echo "  make e2e               Run end-to-end verification (pytest tests/e2e -v + Rust runtime smoke check)"
	@echo "  make prove-mechanism   Offline 15-attack prover + Python/Rust/TS parity checksum (zero network; ARGS=--json)"
	@echo ""
	@echo "Local cluster & Subtensor localnet targets:"
	@echo "  make localnet          Start local Subtensor Docker container (ws://127.0.0.1:9944)"
	@echo "  make localnet-stop     Stop and remove local Subtensor Docker container"
	@echo "  make bootstrap         Run local Subtensor/canary proof and verify environment"
	@echo "  make miner             Run a single Vantage Python miner (vantage-miner / subnet.cli)"
	@echo "  make miners            Run the local single-binary Rust 5-miner cluster (vantage cluster)"
	@echo "  make validator         Run a Vantage validator node (vantage-validator / subnet.cli)"
	@echo "  make clean-local       Remove temporary local SQLite WAL, caches, and scratch artifacts"
	@echo ""
	@echo "Finney testnet targets (NETWORK=$(NETWORK), NETUID=$(NETUID)):"
	@echo "  make testnet-deploy    Verify testnet env and register/configure CRv3 via scripts/ops/testnet_ops.py"
	@echo "  make testnet-miners    Start a Bittensor testnet miner connected to NetUID $(NETUID)"
	@echo "  make testnet-validator Start a Bittensor testnet validator connected to NetUID $(NETUID)"

install:
	$(PYTHON) -m pip install -r requirements-dev.txt -e .
	@if command -v $(CARGO) >/dev/null 2>&1; then \
		$(CARGO) --version; \
		$(CARGO) build --manifest-path rust/Cargo.toml --workspace; \
	else \
		echo "WARNING: cargo not found in PATH; skipping Rust workspace build."; \
	fi
	@if [ -d web ]; then \
		if command -v $(PNPM) >/dev/null 2>&1; then \
			$(PNPM) --dir web install --frozen-lockfile; \
		elif command -v $(NPM) >/dev/null 2>&1; then \
			$(NPM) --prefix web install; \
		else \
			echo "WARNING: neither pnpm nor npm found in PATH; skipping web dependency install."; \
		fi; \
	fi

test: test-rust test-py test-web hygiene

test-rust:
	$(CARGO) test --manifest-path rust/Cargo.toml --workspace --all-targets

test-py:
	$(PYTHON) -m pytest -q

test-foundry:
	@if command -v $(FORGE) >/dev/null 2>&1; then \
		$(FORGE) test --root contracts; \
	else \
		echo "SKIP: forge not found in PATH; install Foundry to run contracts/ tests (77 test functions)."; \
	fi

test-web:
	$(NPM) --prefix web test

hygiene:
	$(PYTHON) -c 'import subprocess; from pathlib import Path; files = subprocess.check_output(["git", "ls-files"], text=True).splitlines(); em_hits, v10_hits = [], []; exec("for r in files:\n p = Path(r)\n if not p.is_file(): continue\n try: t = p.read_bytes().decode(\"utf-8\")\n except UnicodeDecodeError: continue\n if \"\\u2014\" in t: em_hits.append((r, t.count(\"\\u2014\")))\n if r.endswith(\".py\") and any(k in t for k in (\"bt.wallet(\", \"bt.subtensor(\", \"bt.axon(\", \"bt.dendrite(\")): v10_hits.append(r)\nprint(f\"Hygiene checked {len(files)} tracked files.\")\nassert not em_hits, f\"Em-dash found: {em_hits}\"\nassert not v10_hits, f\"Legacy Bittensor v10 API found: {v10_hits}\"\nprint(\"Hygiene PASS: 0 em-dashes, 0 legacy v10 imports.\")")'

e2e:
	$(PYTHON) -m pytest -m e2e tests/e2e/test_cheater_miner_e2e.py -v
	$(PYTHON) -m pytest tests/e2e -v --ignore=tests/e2e/test_cheater_miner_e2e.py
	@if command -v $(CARGO) >/dev/null 2>&1; then \
		$(CARGO) run --manifest-path rust/Cargo.toml -p vantage-cli -- --help >/dev/null && echo "Rust CLI smoke check: OK"; \
	fi

prove-mechanism:
	$(PYTHON) scripts/ops/prove_mechanism.py $(ARGS)

localnet:
	docker run -d --rm --name $(LOCALNET_CONTAINER) -p 9944:9944 -p 9945:9945 ghcr.io/opentensor/subtensor-localnet:devnet-ready

localnet-stop:
	-docker rm -f $(LOCALNET_CONTAINER)

bootstrap:
	$(PYTHON) -m scripts.ops.run_subtensor_localnet_proof

miner:
	$(PYTHON) -m subnet.cli miner --uid $(MINER_UID) --region $(MINER_REGION) --port $(MINER_PORT)

miners:
	$(CARGO) run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster

validator:
	$(PYTHON) -m subnet.cli validator --netuid $(NETUID) --network $(NETWORK)

clean-local:
	$(PYTHON) -c 'import shutil; from pathlib import Path; [shutil.rmtree(p, ignore_errors=True) for p in [Path(".pytest_cache"), Path("htmlcov")]]; [p.unlink(missing_ok=True) for p in Path(".").glob("*.db*")]; print("Local caches cleaned.")'

testnet-deploy:
	$(PYTHON) -m scripts.ops.testnet_ops check-env --network $(NETWORK)
	$(PYTHON) -m scripts.ops.testnet_ops configure-crv3 --network $(NETWORK) --netuid $(NETUID) --wallet-name $(WALLET_NAME) --wallet-hotkey $(WALLET_HOTKEY)

testnet-miners:
	$(PYTHON) -m subnet.cli miner --mode bittensor --network $(NETWORK) --netuid $(NETUID) --wallet-name $(WALLET_NAME) --wallet-hotkey $(MINER_HOTKEY) --uid $(MINER_UID) --region $(MINER_REGION) --port $(MINER_PORT)

testnet-validator:
	$(PYTHON) -m subnet.cli validator --mode bittensor --network $(NETWORK) --netuid $(NETUID) --wallet-name $(WALLET_NAME) --wallet-hotkey $(VALIDATOR_HOTKEY)
