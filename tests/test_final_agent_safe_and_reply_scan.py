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


def test_reply_scan_sync_json_content_string_and_placeholder_bang() -> None:
    user_secret = "gh" + "o_" + "3aB4cD5eF6gH7iJ8kL9mN0pQ1rS2tU3vW4xY"
    json_reply = json.dumps({"leaked": FRESH_REPLY_SECRET, "mine": "[SECRET_1]!"})
    resp = httpx.Response(
        200,
        json={
            "id": "c1",
            "object": "chat.completion",
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": json_reply}, "finish_reason": "stop"}],
        },
    )
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
        patch("httpx.AsyncClient.send", _mock_send(resp)),
    ):
        res = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"My key is {user_secret}"}]},
        )
    assert res.status_code == 200
    assert FRESH_REPLY_SECRET not in res.text
    parsed_content = json.loads(res.json()["choices"][0]["message"]["content"])
    assert parsed_content["leaked"] == "[REDACTED_SECRET]"
    assert parsed_content["mine"] == f"{user_secret}!"

    # Plain-text placeholder followed by '!' must also restore cleanly
    resp_bang = httpx.Response(
        200,
        json={
            "id": "c2",
            "object": "chat.completion",
            "model": "gpt-4o",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "The secret is [SECRET_1]!"}, "finish_reason": "stop"}],
        },
    )
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
        patch("httpx.AsyncClient.send", _mock_send(resp_bang)),
    ):
        res_bang = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"My key is {user_secret}"}]},
        )
    assert res_bang.json()["choices"][0]["message"]["content"] == f"The secret is {user_secret}!"


def test_reply_scan_sse_error_events_reasoning_refusal_role_and_multichoice() -> None:
    client = TestClient(app)
    half1 = FRESH_REPLY_SECRET[:8]
    half2 = FRESH_REPLY_SECRET[8:]

    # 1. Chat SSE: role preserved, reasoning_content & refusal scanned, multi-choice isolated, error event & raw line scanned
    chat_sse = (
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":None}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":1,"delta":{"content":half1},"finish_reason":None}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":1,"delta":{"content":half2},"finish_reason":None}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":1,"delta":{"reasoning_content":f"think {FRESH_REPLY_SECRET}"},"finish_reason":None}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":1,"delta":{"refusal":f"no {FRESH_REPLY_SECRET}"},"finish_reason":"stop"}]})}\n\n'
        f'data: {json.dumps({"error":{"message":f"Upstream key {FRESH_REPLY_SECRET}"}})}\n\n'
        f"raw-line leaked {FRESH_REPLY_SECRET}\n\n"
        "data: [DONE]\n\n"
    ).encode()

    # 2. Responses SSE: event: error scanned
    resp_sse = (
        f'event: error\ndata: {json.dumps({"type":"error","message":f"Bad key {FRESH_REPLY_SECRET}"})}\n\n'
    ).encode()

    # 3. Anthropic SSE: content_block_start.content_block.text and event: error scanned
    anth_sse = (
        f'event: content_block_start\ndata: {json.dumps({"type":"content_block_start","index":0,"content_block":{"type":"text","text":half1}})}\n\n'
        f'event: content_block_delta\ndata: {json.dumps({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":half2}})}\n\n'
        'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
        f'event: error\ndata: {json.dumps({"type":"error","error":{"type":"api_error","message":f"Key {FRESH_REPLY_SECRET}"}})}\n\n'
    ).encode()

    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
    ):
        with patch("httpx.AsyncClient.send", _mock_send(httpx.Response(200, headers={"content-type": "text/event-stream"}, content=chat_sse))):
            r_chat = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "stream": True})
        assert FRESH_REPLY_SECRET not in r_chat.text
        assert half2 not in r_chat.text
        assert '"role": "assistant"' in r_chat.text

        with patch("httpx.AsyncClient.send", _mock_send(httpx.Response(200, headers={"content-type": "text/event-stream"}, content=resp_sse))):
            r_resp = client.post("/v1/responses", json={"model": "gpt-4o", "input": "hi", "stream": True})
        assert FRESH_REPLY_SECRET not in r_resp.text
        assert "[REDACTED_SECRET]" in r_resp.text

        with patch("httpx.AsyncClient.send", _mock_send(httpx.Response(200, headers={"content-type": "text/event-stream"}, content=anth_sse))):
            r_anth = client.post("/v1/messages", json={"model": "claude-sonnet-4-20250514", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}], "stream": True})
        assert FRESH_REPLY_SECRET not in r_anth.text
        assert half2 not in r_anth.text


def test_reply_scan_sse_buffer_capped_by_max_response_bytes() -> None:
    big = "A" * 2048
    chat_sse = (
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"content":big},"finish_reason":None}]})}\n\n'
        f'data: {json.dumps({"id":"c1","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"content":FRESH_REPLY_SECRET},"finish_reason":"stop"}]})}\n\n'
        "data: [DONE]\n\n"
    ).encode()
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_SCAN_REPLIES", True),
        patch.object(settings, "MAX_RESPONSE_BYTES", 512),
        patch("httpx.AsyncClient.send", _mock_send(httpx.Response(200, headers={"content-type": "text/event-stream"}, content=chat_sse))),
    ):
        res = client.post("/v1/chat/completions", json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "stream": True})
    assert FRESH_REPLY_SECRET not in res.text
    assert "response_too_large" in res.text or "limit" in res.text.lower()

