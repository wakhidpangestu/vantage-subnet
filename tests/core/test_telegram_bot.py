from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from integrations.telegram.bot import (
    check_url_verdict,
    extract_command_and_url,
    process_update,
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


def test_telegram_static_and_live_gateway_verdicts() -> None:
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

    async def _run_static_and_live() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(static_handler)) as static_client:
            drainer = await check_url_verdict(
                "https://drain.example/claim",
                client=static_client,
                lookup_fn=lambda _host: ["93.184.216.34"],
            )
            assert drainer["verdict"] == "HIGH RISK DRAINER"
            assert "Mode: Static Heuristic Guard (Gateway Offline)" in drainer["reply_text"]
            assert "\u2014" not in drainer["reply_text"]

        def gw_handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/v1/scan"
            assert request.headers.get("x-api-key") == "vtk_demo_123"
            return httpx.Response(
                200,
                content=json.dumps(
                    {
                        "is_cloaked": False,
                        "status_class": "clean",
                        "cloaking_delta": 0.0,
                        "drainer_signals": [],
                    }
                ).encode("utf-8"),
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(gw_handler)) as gw_client:
            live = await check_url_verdict(
                "https://app.uniswap.org/",
                gateway_url="https://gw.example",
                api_key="vtk_demo_123",
                client=gw_client,
            )
            assert live["verdict"] == "SAFE"
            assert "Mode: Live Gateway Consensus" in live["reply_text"]
            assert "\u2014" not in live["reply_text"]

    asyncio.run(_run_static_and_live())


def test_telegram_process_update_dispatches_send_message() -> None:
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
            assert sent_payloads[0][1]["chat_id"] == 999
            assert "/check" in sent_payloads[0][1]["text"]

    asyncio.run(_run())
