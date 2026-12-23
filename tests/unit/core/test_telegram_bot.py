from __future__ import annotations

import asyncio
import json

import httpx

from clients.telegram.bot import (
    CANONICAL_REGIONS,
    DEFAULT_GATEWAY_URL,
    FINNEY_EXPLORER_URL,
    FINNEY_REFERENCE_BLOCK,
    REGISTRY_CONTRACT_ADDRESS,
    build_checktx_presets_keyboard,
    build_inline_keyboard,
    build_menu_keyboard,
    build_merkle_presets_keyboard,
    build_region_picker_keyboard,
    build_scan_presets_keyboard,
    check_url_verdict,
    clamp_callback_data,
    decode_calldata,
    extract_command_and_url,
    get_chat_region,
    get_live_telemetry,
    get_network_status,
    inspect_rpc_tx,
    lookup_merkle_proof,
    normalize_bot_token,
    parse_telegram_command,
    process_update,
    set_chat_region,
    validate_target_url,
)


def test_telegram_command_and_url_extraction() -> None:
    assert extract_command_and_url("/start") == ("start", None)
    assert extract_command_and_url("/help@VantageGuardBot") == ("help", None)
    assert extract_command_and_url("/check@VantageGuardBot https://app.uniswap.org") == (
        "check",
        "https://app.uniswap.org",
    )
    assert extract_command_and_url("Check https://claim-drop.example/mint asap") == (
        "check",
        "https://claim-drop.example/mint",
    )
    assert extract_command_and_url("hello everyone") == ("none", None)

    parsed_scan = parse_telegram_command("/scan https://app.uniswap.org APAC-SG")
    assert parsed_scan["command"] == "check"
    assert parsed_scan["url"] == "https://app.uniswap.org"
    assert parsed_scan["region"] == "APAC-SG"

    parsed_tx = parse_telegram_command("/tx eth_sendTransaction https://dapp.example 0x095ea7b30000")
    assert parsed_tx["command"] == "tx"
    assert parsed_tx["args"] == ["eth_sendTransaction", "https://dapp.example", "0x095ea7b30000"]

    parsed_rpc = parse_telegram_command("/rpc permit2 https://arb-airdrop-claim.xyz")
    assert parsed_rpc["command"] == "tx"
    assert parsed_rpc["args"] == ["permit2", "https://arb-airdrop-claim.xyz"]

    assert parse_telegram_command("/merkle arb-airdrop-claim.xyz")["command"] == "merkle"
    assert parse_telegram_command("/status")["command"] == "status"
    assert parse_telegram_command("/region EU-DE")["region"] == "EU-DE"


def test_telegram_ssrf_and_punycode_validation() -> None:
    for bad in (
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/secret",
        "http://192.168.0.1/",
        "http://localhost:3000",
        "https://user:pass@app.uniswap.org/",
        "file:///etc/passwd",
    ):
        res = validate_target_url(bad)
        assert res["ok"] is False, f"Expected {bad} to be blocked"

    idn = validate_target_url("https://xn--unswap-bwa.example/claim")
    assert idn["ok"] is True
    assert idn["has_punycode"] is True


def test_telegram_two_step_check_scan_and_422_never_says_gateway_offline() -> None:
    # 1. DNS rebinding to loopback must fail closed
    blocked = asyncio.run(
        check_url_verdict(
            "https://rebind.example/",
            lookup_fn=lambda _host: ["127.0.0.1"],
        )
    )
    assert blocked["verdict"] == "BLOCKED"
    assert "\u2014" not in blocked["reply_text"]

    # 2. Static heuristic detects drainer hooks when gateway is offline
    def static_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="<script>permitTransferFrom(); setApprovalForAll(true); eth_signTypedData_v4();</script>",
        )

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(static_handler)) as static_client:
            drainer = await check_url_verdict(
                "https://drain.example/claim",
                client=static_client,
                lookup_fn=lambda _host: ["93.184.216.34"],
            )
            assert drainer["verdict"] == "HIGH RISK DRAINER"
            assert "Mode: Static Heuristic Guard (Gateway Offline)" in drainer["reply_text"]
            assert "\u2014" not in drainer["reply_text"]

        # 3. Two-step GET /v1/check (miss) -> POST /v1/scan (live consensus)
        seen_paths = []

        def gw_two_step(request: httpx.Request) -> httpx.Response:
            seen_paths.append((request.method, request.url.path))
            assert request.headers.get("x-api-key") == "vtk_demo_123"
            if request.url.path == "/v1/check":
                return httpx.Response(
                    200,
                    json={"blocked": False, "cached": False, "verdict": "UNKNOWN_UNSCANNED"},
                )
            assert request.url.path == "/v1/scan"
            body = json.loads(request.content.decode("utf-8"))
            assert body["target_region"] == "APAC-SG"
            return httpx.Response(
                200,
                json={
                    "is_cloaked": False,
                    "status_class": "clean",
                    "cloaking_delta": 0.0,
                    "drainer_signals": [],
                    "execution_mode": "validator_consensus",
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(gw_two_step)) as gw_client:
            live = await check_url_verdict(
                "https://app.uniswap.org/",
                region="APAC-SG",
                gateway_url="https://gw.example",
                api_key="vtk_demo_123",
                client=gw_client,
            )
            assert live["verdict"] == "SAFE"
            assert seen_paths == [("GET", "/v1/check"), ("POST", "/v1/scan")]
            assert "Mode: Live Gateway Consensus" in live["reply_text"]
            assert "Region: APAC-SG" in live["reply_text"]
            assert live["reply_markup"]["inline_keyboard"][0][0]["text"] == "Open in Workbench"
            assert live["reply_markup"]["inline_keyboard"][1][0]["text"] == "Re-scan APAC-SG"
            assert live["reply_markup"]["inline_keyboard"][1][1]["text"] == "Re-scan EU-DE"
            assert live["reply_markup"]["inline_keyboard"][2][0]["text"] == "Live NetUID 682"

        # A page that only the gateway or only cloud miners opened is never called safe
        cloud_only = {"diff": {"regional_vantage": {"opened_from_home_network": False}}}
        for seen_by in (
            {"execution_mode": "single_host_canary"},
            {"execution_mode": "validator_consensus", "consensus_slash24_count": 2, **cloud_only},
        ):
            body = {"is_cloaked": False, "status_class": "clean", **seen_by}
            transport = httpx.MockTransport(lambda _request, body=body: httpx.Response(200, json=body))
            async with httpx.AsyncClient(transport=transport) as gw_client:
                alone = await check_url_verdict(
                    "https://app.uniswap.org/", gateway_url="https://gw.example", client=gw_client
                )
            assert alone["verdict"] == "UNVERIFIED"
            assert "not confirmed safe" in alone["reply_text"]
            assert "Consensus" not in alone["reply_text"]

        # 4. Cached hit on GET /v1/check returns immediately without POST /v1/scan
        check_hit_paths = []

        def gw_cache_hit(request: httpx.Request) -> httpx.Response:
            check_hit_paths.append(request.url.path)
            return httpx.Response(
                200,
                json={
                    "blocked": True,
                    "cached": True,
                    "verdict": "BLOCKED_CLOAKED_DRAINER",
                    "cloaking_delta": 0.91,
                    "drainer_signals": ["Permit2"],
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(gw_cache_hit)) as hit_client:
            hit = await check_url_verdict(
                "https://evil-cached.example/claim",
                gateway_url="https://gw.example",
                client=hit_client,
            )
            assert hit["verdict"] == "HIGH RISK DRAINER"
            assert check_hit_paths == ["/v1/check"]
            assert "Gateway Offline" not in hit["reply_text"]

        # 5. HTTP 422 on unknown nxdomain NEVER says "Gateway Offline"
        def gw_422(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/check":
                return httpx.Response(200, json={"blocked": False, "cached": False, "verdict": "UNKNOWN_UNSCANNED"})
            return httpx.Response(422, json={"detail": "DNS resolution failed for nx-test.example"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(gw_422)) as c422:
            res_422 = await check_url_verdict(
                "https://nx-test.example/claim",
                gateway_url="https://gw.example",
                client=c422,
            )
            assert res_422["verdict"] == "POLICY BLOCKED"
            assert res_422["mode"] == "gateway_policy_422"
            assert "HTTP 422" in res_422["reply_text"]
            assert "Gateway Offline" not in res_422["reply_text"]

            # Verified demo threat fixture when DNS-sinkholed (422) matches cleanly
            demo_422 = await check_url_verdict(
                "https://arb-airdrop-claim.xyz/permit2",
                gateway_url="https://gw.example",
                client=c422,
            )
            assert demo_422["verdict"] == "HIGH RISK DRAINER"
            assert demo_422["mode"] == "gateway_policy_422_demo_match"
            assert "Permit2" in demo_422["reply_text"]
            assert "Gateway Offline" not in demo_422["reply_text"]

    asyncio.run(_run())


def test_telegram_tx_merkle_status_region_and_callback_queries() -> None:
    def multi_gw_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/rpc":
            body = json.loads(request.content.decode("utf-8"))
            if body["method"] == "solana_signTransaction":
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "allowed": False,
                        "blocked": True,
                        "verdict": "BLOCKED",
                        "error": {"code": -32000, "message": "SPL SetAuthority drain blocked"},
                        "reasons": ["SPL SetAuthority drain blocked"],
                        "tier_executed": "tier0_local_sim",
                        "simulation": {"mode": "litesvm", "reverted": False},
                        "state_diff": [{"asset": "USDC", "delta": "-100% authority transfer"}],
                        "intent_mismatch": {"detected": True, "summary": "Drains SPL token authority"},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "allowed": False,
                    "blocked": True,
                    "verdict": "BLOCKED",
                    "error": {"code": -32000, "message": "Permit2 spender mismatch"},
                    "reasons": ["Permit2 spender mismatch"],
                    "tier_executed": "tier0_local_sim",
                    "simulation": {"mode": "revm", "reverted": False},
                    "state_diff": [{"asset": "USDC", "delta": "-100% uint160.max"}],
                    "intent_mismatch": {"detected": True, "summary": "Unlimited Permit2 spend"},
                },
            )
        if path == "/v1/merkle/latest":
            return httpx.Response(
                200,
                json={"epoch": 28, "root": "0x" + "ab" * 32, "leaf_count": 4},
            )
        if path == "/v1/merkle/proof":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("domain") == "unknown-clean.example":
                return httpx.Response(404, json={"detail": "Not found"})
            return httpx.Response(
                200,
                json={
                    "verified": True,
                    "epoch": 28,
                    "root": "0x" + "ab" * 32,
                    "leaf_count": 4,
                    "leaf": "0x" + "cd" * 32,
                    "proof": ["0x" + "11" * 32, "0x" + "22" * 32],
                },
            )
        if path == "/v1/network/health":
            return httpx.Response(
                200,
                json={
                    "status": "ok",
                    "engine": "vantage-rs",
                    "netuid": 682,
                    "epoch": 28,
                    "finney_block": 8616539,
                    "miner_count": 6,
                    "execution_mode": "validator_consensus",
                },
            )
        if path.startswith("/bot123:abc/"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, json={"detail": "unknown"})

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(multi_gw_handler)) as client:
            # /tx with revm
            tx_evm = await inspect_rpc_tx(
                ["permit2", "https://arb-airdrop-claim.xyz"],
                region="EU-DE",
                gateway_url="https://gw.example",
                client=client,
            )
            assert tx_evm["blocked"] is True
            assert tx_evm["rpc_code"] == -32000
            assert "JSON-RPC -32000" in tx_evm["reply_text"]
            assert "Simulation: revm" in tx_evm["reply_text"]
            assert "State Diff:" in tx_evm["reply_text"]
            assert "Intent Mismatch:" in tx_evm["reply_text"]

            # /tx with litesvm
            tx_sol = await inspect_rpc_tx(
                ["solana_signTransaction", "https://jup-airdrop-claim.net", "AQIDBA=="],
                gateway_url="https://gw.example",
                client=client,
            )
            assert tx_sol["simulation_mode"] == "litesvm"
            assert "Simulation: litesvm" in tx_sol["reply_text"]

            # /merkle verified + 404
            m_ok = await lookup_merkle_proof(
                "https://arb-airdrop-claim.xyz/permit2",
                gateway_url="https://gw.example",
                client=client,
            )
            assert m_ok["verdict"] == "VERIFIED"
            assert REGISTRY_CONTRACT_ADDRESS in m_ok["reply_text"]
            assert "0x" + "ab" * 32 in m_ok["reply_text"]

            m_miss = await lookup_merkle_proof(
                "unknown-clean.example",
                gateway_url="https://gw.example",
                client=client,
            )
            assert m_miss["verdict"] == "NOT_IN_EPOCH"
            assert REGISTRY_CONTRACT_ADDRESS in m_miss["reply_text"]

            # /status
            st = await get_network_status(
                chat_region="EU-GB",
                gateway_url="https://gw.example",
                client=client,
            )
            assert st["verdict"] == "ONLINE"
            assert "NetUID 682" in st["reply_text"]
            assert REGISTRY_CONTRACT_ADDRESS in st["reply_text"]
            for reg in CANONICAL_REGIONS:
                assert reg in st["reply_text"]

            # /region persists per chat
            r_set = await process_update(
                {"message": {"message_id": 11, "chat": {"id": 777}, "text": "/region LATAM-BR"}},
                gateway_url="https://gw.example",
                client=client,
            )
            assert r_set["verdict"] == "REGION_SET"
            assert get_chat_region(777) == "LATAM-BR"

            r_bad = await process_update(
                {"message": {"message_id": 12, "chat": {"id": 777}, "text": "/region MARS-01"}},
                gateway_url="https://gw.example",
                client=client,
            )
            assert r_bad["verdict"] == "INVALID_REGION"
            assert get_chat_region(777) == "LATAM-BR"

            # callback_query handling (region switch + merkle proof + answerCallbackQuery)
            cb_reg = await process_update(
                {
                    "callback_query": {
                        "id": "cb_1",
                        "data": "region:EU-GB",
                        "from": {"id": 777},
                        "message": {"chat": {"id": 777}},
                    }
                },
                bot_token="123:abc",
                gateway_url="https://gw.example",
                client=client,
            )
            assert cb_reg["command"] == "callback_query"
            assert cb_reg["verdict"] == "REGION_SET"
            assert cb_reg["telegram_sent"] is True
            assert get_chat_region(777) == "EU-GB"

            cb_merkle = await process_update(
                {
                    "callback_query": {
                        "id": "cb_2",
                        "data": "merkle:arb-airdrop-claim.xyz",
                        "from": {"id": 777},
                        "message": {"chat": {"id": 777}},
                    }
                },
                bot_token="123:abc",
                gateway_url="https://gw.example",
                client=client,
            )
            assert cb_merkle["verdict"] == "VERIFIED"
            assert REGISTRY_CONTRACT_ADDRESS in cb_merkle["reply_text"]
            assert "\u2014" not in cb_merkle["reply_text"]

            # Clean up chat state
            set_chat_region(777, "APAC-ID")

    asyncio.run(_run())


def test_telegram_process_update_dispatches_send_message_with_inline_keyboard() -> None:
    sent_payloads = []

    def tg_handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(tg_handler)) as client:
            res = await process_update(
                {"message": {"message_id": 7, "chat": {"id": 999}, "text": "/start"}},
                bot_token="123:abc",
                client=client,
            )
            assert res["ok"] is True
            assert res["command"] == "start"
            assert res["telegram_sent"] is True
            assert len(sent_payloads) == 1
            payload = sent_payloads[0][1]
            assert payload["chat_id"] == 999
            assert "/tx" in payload["text"]
            assert "/merkle" in payload["text"]
            assert "/status" in payload["text"]
            assert "/region" in payload["text"]
            assert "reply_markup" in payload
            assert len(payload["reply_markup"]["inline_keyboard"]) >= 2
            assert "\u2014" not in payload["text"]

    asyncio.run(_run())


def test_telegram_phishing_telemetry_checktx_and_zero_typing_hub() -> None:
    assert str(FINNEY_REFERENCE_BLOCK) in FINNEY_EXPLORER_URL
    assert DEFAULT_GATEWAY_URL == "https://48-193-41-41.sslip.io"

    dec = decode_calldata("0x30f28b7a")
    assert dec["verdict"] == "HIGH_RISK"
    assert "Permit2.permitTransferFrom" in dec["reply_text"]

    def gw_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/check":
            return httpx.Response(200, json={"blocked": False, "cached": False, "verdict": "UNKNOWN_UNSCANNED"})
        if path == "/v1/scan":
            body = json.loads(request.content.decode("utf-8"))
            assert body["live_probe"] is True
            return httpx.Response(
                200,
                json={
                    "is_cloaked": False,
                    "status_class": "phishing_risk",
                    "cloaking_delta": 0.0,
                    "risk_score": 0.85,
                    "drainer_signals": ["brand_impersonation:moonpay", "free_host_crypto_lure:gitbook.io"],
                    "execution_mode": "live_probe",
                },
            )
        if path == "/v1/telemetry":
            return httpx.Response(
                200,
                json={
                    "netuid": 682,
                    "epoch": 28,
                    "block_number": 8655986,
                    "execution_mode": "validator_consensus",
                    "miners": [
                        {"uid": 6, "region": "APAC-ID", "yuma_weight": 0.9679, "latency_ms": 40},
                        {"uid": 7, "region": "APAC-SG", "yuma_weight": 0.0321, "latency_ms": 50},
                    ],
                },
            )
        if path == "/health":
            return httpx.Response(200, json={"status": "ok", "netuid": 682, "engine": "vantage-rs"})
        return httpx.Response(200, json={"status": "ok"})

    async def _run() -> None:
        # Offline static phishing heuristic catches non-cloaked phishing lures
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200, text="<html><head><title>Moonpay Login</title></head><body>Wallet</body></html>"
                )
            )
        ) as offline_client:
            static_phish = await check_url_verdict(
                "https://portal-moonpay-----cdn.gitbook.io",
                client=offline_client,
                lookup_fn=lambda _h: ["93.184.216.34"],
            )
            assert static_phish["verdict"] == "HIGH RISK PHISHING"
            assert "\u2014" not in static_phish["reply_text"]

        async with httpx.AsyncClient(transport=httpx.MockTransport(gw_handler)) as client:
            live_phish = await check_url_verdict(
                "https://portal-moonpay-----cdn.gitbook.io",
                region="APAC-ID",
                gateway_url="https://gw.example",
                client=client,
            )
            assert live_phish["verdict"] == "HIGH RISK PHISHING"
            assert "brand_impersonation:moonpay" in live_phish["reply_text"]

            tel = await get_live_telemetry(
                chat_region="APAC-ID",
                gateway_url="https://gw.example",
                client=client,
            )
            assert tel["verdict"] == "ONLINE"
            assert "UID 6 (APAC-ID)" in tel["reply_text"]
            assert "8655986" in tel["reply_text"]

            # Zero-typing Menu + button labels + bare 0x hex + ForceReply
            menu_res = await process_update(
                {"message": {"message_id": 50, "chat": {"id": 910}, "text": "Menu"}},
                gateway_url="https://gw.example",
                client=client,
            )
            assert menu_res["command"] == "menu"
            assert menu_res["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "menu:scan"

            preset_res = await process_update(
                {
                    "callback_query": {
                        "id": "cb_scan_1",
                        "data": "scan_preset:moonpay",
                        "from": {"id": 910},
                        "message": {"chat": {"id": 910}},
                    }
                },
                gateway_url="https://gw.example",
                client=client,
            )
            assert preset_res["verdict"] == "HIGH RISK PHISHING"

            rescan_res = await process_update(
                {
                    "callback_query": {
                        "id": "cb_rescan_1",
                        "data": "rescan:EU-DE",
                        "from": {"id": 910},
                        "message": {"chat": {"id": 910}, "text": preset_res["reply_text"]},
                    }
                },
                gateway_url="https://gw.example",
                client=client,
            )
            assert rescan_res["verdict"] == "HIGH RISK PHISHING"

            hex_res = await process_update(
                {"message": {"message_id": 51, "chat": {"id": 910}, "text": "0xfb0f3ee1"}},
                gateway_url="https://gw.example",
                client=client,
            )
            assert hex_res["command"] == "checktx"
            assert "Seaport.fulfillBasicOrder" in hex_res["reply_text"]

            prompt_res = await process_update(
                {
                    "callback_query": {
                        "id": "cb_p_1",
                        "data": "prompt:scan",
                        "from": {"id": 910},
                        "message": {"chat": {"id": 910}},
                    }
                },
                gateway_url="https://gw.example",
                client=client,
            )
            assert prompt_res["reply_markup"]["force_reply"] is True

            reply_res = await process_update(
                {
                    "message": {
                        "message_id": 52,
                        "chat": {"id": 910},
                        "text": "exodue.com",
                        "reply_to_message": {"text": prompt_res["reply_text"]},
                    }
                },
                gateway_url="https://gw.example",
                client=client,
            )
            assert reply_res["command"] == "check"
            assert reply_res["verdict"] == "HIGH RISK PHISHING"

    asyncio.run(_run())


def test_telegram_token_normalization_reply_retry_and_callback_data_byte_limits() -> None:
    assert normalize_bot_token('  "bot123456:ABC-xyz"  ') == "123456:ABC-xyz"
    assert normalize_bot_token("'123456:ABC-xyz'") == "123456:ABC-xyz"
    assert normalize_bot_token('""') == ""

    long_domain = ("a" * 110) + ".example.com"
    unicode_domain = ("\u8d28\u62bc" * 20) + ".example.com"
    keyboards = [
        build_menu_keyboard("APAC-ID"),
        build_scan_presets_keyboard(),
        build_checktx_presets_keyboard(),
        build_merkle_presets_keyboard(),
        build_region_picker_keyboard("EU-DE"),
        build_inline_keyboard(target_url="https://arb-airdrop-claim.xyz", domain="arb-airdrop-claim.xyz"),
        build_inline_keyboard(target_url=f"https://{long_domain}/", domain=long_domain),
        build_inline_keyboard(target_url=f"https://{unicode_domain}/", domain=unicode_domain),
    ]
    for kb in keyboards:
        for row in kb["inline_keyboard"]:
            for btn in row:
                if "callback_data" in btn:
                    byte_len = len(btn["callback_data"].encode("utf-8"))
                    assert 1 <= byte_len <= 64

    clamped = clamp_callback_data(f"merkle:{unicode_domain}", 64)
    assert 1 <= len(clamped.encode("utf-8")) <= 64

    calls = []

    def retry_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.telegram.org/bot123:secret/sendMessage"
        payload = json.loads(request.content.decode("utf-8"))
        calls.append(payload)
        if len(calls) == 1:
            assert payload["reply_to_message_id"] == 99
            return httpx.Response(
                400,
                json={"ok": False, "error_code": 400, "description": "Bad Request: message to be replied not found"},
            )
        assert "reply_to_message_id" not in payload
        return httpx.Response(200, json={"ok": True})

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(retry_handler)) as client:
            res = await process_update(
                {"message": {"message_id": 99, "chat": {"id": 500}, "text": "/start"}},
                bot_token='  "bot123:secret"  ',
                client=client,
            )
            assert res["telegram_sent"] is True
            assert len(calls) == 2

    asyncio.run(_run())
