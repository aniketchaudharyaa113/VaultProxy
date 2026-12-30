"""Failing-first tests for Final Round Tasks 3 (agent-safe preset) and 4 (opt-in reply scan)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import build_parser, cmd_init
from vaultproxy.config import Settings, settings
from vaultproxy.server import app

USER_PAN = "ABCPB1234F"
FRESH_REPLY_SECRET = "gh" + "p_" + "9kM2nP5qR8sT1vW4xY7zA0bC3dE6fG9hJ2kL"


def _mock_send(resp: httpx.Response):
    async def _send(self: Any, req: httpx.Request, **kwargs: Any) -> httpx.Response:
        return resp

    return _send


def test_agent_safe_preset_writes_safe_defaults_without_changing_global_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Global defaults must remain unchanged silently.
    assert Settings.model_fields["VAULT_SCAN_REPLIES"].default is False
    assert Settings.model_fields["VAULT_DESTINATION_POLICY"].default == ""
    assert Settings.model_fields["VAULT_DESTINATION_RESTORE_TRUSTED"].default is False
    assert Settings.model_fields["VAULT_DESTINATION_STRICT_ARGS"].default is False

    monkeypatch.chdir(tmp_path)
    parser = build_parser()
    args = parser.parse_args(["init", "--preset", "agent-safe"])
    assert cmd_init(args) == 0

    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    for expected in (
        "VAULT_PROFILE=production",
        "VAULT_TOOL_POLICY=allowlist",
        "VAULT_TOOL_ALLOWLIST=",
        "VAULT_DESTINATION_POLICY=allowlist",
        "VAULT_DESTINATION_RESTORE_TRUSTED=false",
        "VAULT_DESTINATION_STRICT_ARGS=true",
        "VAULT_SCAN_REPLIES=true",
        "NON_TEXT_POLICY=block",
        "STRICT_MODE=true",
        "VAULT_LOCALES=in,us,uk,ca,au,sg,br,es,cn,eu,global",
    ):
        assert expected in env_text, f"Missing {expected!r} in generated .env:\n{env_text}"


@pytest.mark.parametrize(
    "route,stream",
    [
        ("/v1/chat/completions", False),
        ("/v1/chat/completions", True),
        ("/openai/deployments/gpt-4o/chat/completions", False),
        ("/openai/deployments/gpt-4o/chat/completions", True),
        ("/v1/responses", False),
        ("/v1/responses", True),
        ("/v1/messages", False),
        ("/v1/messages", True),
    ],
)
def test_opt_in_reply_scan_masks_fresh_secret_without_remasking_user_value(
    route: str, stream: bool, caplog: pytest.LogCaptureFixture
) -> None:
    reply_text = f"Your PAN is [PAN_1]. Also leaked key {FRESH_REPLY_SECRET} from model."
    if "responses" in route:
        if stream:
            sse = (
                f'event: response.output_item.added\ndata: {json.dumps({"type":"response.output_item.added","output_index":0,"item":{"id":"m1","type":"message","role":"assistant","content":[{"type":"output_text","text":""}]}})}\n\n'
                + "".join(
                    f'event: response.output_text.delta\ndata: {json.dumps({"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":reply_text[i:i+5]})}\n\n'
                    for i in range(0, len(reply_text), 5)
                )
                + f'event: response.output_text.done\ndata: {json.dumps({"type":"response.output_text.done","item_id":"m1","output_index":0,"content_index":0,"text":reply_text})}\n\n'
                + f'event: response.completed\ndata: {json.dumps({"type":"response.completed","response":{"id":"r1","output":[{"id":"m1","type":"message","role":"assistant","content":[{"type":"output_text","text":reply_text}]}]}})}\n\n'
            ).encode()
            resp = httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
        else:
            resp = httpx.Response(200, json={"id": "r1", "object": "response", "output": [{"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": reply_text}]}]})
        req_body: dict[str, Any] = {"model": "gpt-4o", "input": f"Check PAN {USER_PAN}", "stream": stream}
    elif "messages" in route:
        if stream:
            sse = (
                'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","role":"assistant","content":[]}}\n\n'
                'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                + "".join(
                    f'event: content_block_delta\ndata: {json.dumps({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":reply_text[i:i+5]}})}\n\n'
                    for i in range(0, len(reply_text), 5)
                )
                + 'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
                + 'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            ).encode()
            resp = httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
        else:
            resp = httpx.Response(200, json={"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": reply_text}]})
        req_body = {"model": "claude-sonnet-4-20250514", "max_tokens": 64, "messages": [{"role": "user", "content": f"Check PAN {USER_PAN}"}], "stream": stream}
    else:
        if stream:
            sse = (
                "".join(
                    f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"content":reply_text[i:i+5]},"finish_reason":None}]})}\n\n'
                    for i in range(0, len(reply_text), 5)
                )
                + 'data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
                + "data: [DONE]\n\n"
            ).encode()
            resp = httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
        else:
            resp = httpx.Response(200, json={"id": "c1", "object": "chat.completion", "model": "gpt-4o", "choices": [{"index": 0, "message": {"role": "assistant", "content": reply_text}, "finish_reason": "stop"}]})
        req_body = {"model": "gpt-4o", "messages": [{"role": "user", "content": f"Check PAN {USER_PAN}"}], "stream": stream}

    client = TestClient(app)
    with (
        caplog.at_level(logging.DEBUG),
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
        patch("httpx.AsyncClient.send", _mock_send(resp)),
    ):
        res = client.post(route, json=req_body)

    assert res.status_code == 200
    assert FRESH_REPLY_SECRET not in res.text
    assert "[REDACTED_SECRET]" in res.text
    assert USER_PAN in res.text
    assert FRESH_REPLY_SECRET not in caplog.text
    assert USER_PAN not in caplog.text


def test_reply_scan_off_by_default_and_handles_plain_text_error_when_on() -> None:
    err_body = f"Upstream error echoing key {FRESH_REPLY_SECRET}"
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", False),
        patch("httpx.AsyncClient.send", _mock_send(httpx.Response(502, text=err_body))),
    ):
        res_off = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
    assert FRESH_REPLY_SECRET in res_off.text

    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
        patch("httpx.AsyncClient.send", _mock_send(httpx.Response(502, text=err_body))),
    ):
        res_on = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]})
    assert FRESH_REPLY_SECRET not in res_on.text
    assert "[REDACTED_SECRET]" in res_on.text
