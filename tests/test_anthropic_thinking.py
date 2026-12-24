"""Regression tests for Issue 8: Anthropic thinking and redacted_thinking blocks."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.restore import process_anthropic_sse_stream
from vaultproxy.server import app, restore_json_payload
from vaultproxy.vault import RequestVault

FAKE_PAN = "ABCPB1234F"
FAKE_EMAIL = "alice.tester@example.com"


def test_assistant_thinking_and_redacted_thinking_forwarded_verbatim() -> None:
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {
                            "type": "thinking",
                            "thinking": "Upstream cites [EMAIL_1] internally",
                            "signature": "sig_[EMAIL_1]_abc",
                        },
                        {
                            "type": "redacted_thinking",
                            "data": "opaque_[EMAIL_1]_blob",
                        },
                        {"type": "text", "text": "Your email is [EMAIL_1]."},
                    ],
                }
            ).encode("utf-8"),
        )

    thinking_block = {
        "type": "thinking",
        "thinking": "Let me analyze the request step by step.",
        "signature": "EqQBCgIYAhIM_FAKE_SIG_PRESERVE_ME",
    }
    redacted_block = {
        "type": "redacted_thinking",
        "data": "EmwKAhgBEgy_FAKE_OPAQUE_DATA",
    }

    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/messages",
            headers={"anthropic-version": "2023-06-01"},
            json={
                "model": "claude-3-7-sonnet-20250219",
                "max_tokens": 1024,
                "messages": [
                    {
                        "role": "assistant",
                        "content": [
                            thinking_block,
                            redacted_block,
                            {"type": "text", "text": "Prior assistant reply."},
                        ],
                    },
                    {"role": "user", "content": f"Email me at {FAKE_EMAIL}"},
                ],
            },
        )

    assert resp.status_code == 200, resp.text
    sent_blocks = captured[0]["messages"][0]["content"]
    # Forwarded byte-for-byte (exact dict equality and key order)
    assert sent_blocks[0] == thinking_block
    assert sent_blocks[1] == redacted_block
    assert json.dumps(sent_blocks[0]) == json.dumps(thinking_block)
    assert json.dumps(sent_blocks[1]) == json.dumps(redacted_block)

    # Upstream thinking & redacted_thinking must NOT be restored; text block IS restored
    out_blocks = resp.json()["content"]
    assert out_blocks[0]["thinking"] == "Upstream cites [EMAIL_1] internally"
    assert out_blocks[0]["signature"] == "sig_[EMAIL_1]_abc"
    assert out_blocks[1]["data"] == "opaque_[EMAIL_1]_blob"
    assert out_blocks[2]["text"] == f"Your email is {FAKE_EMAIL}."


def test_assistant_thinking_with_raw_pii_fails_closed() -> None:
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"content": []})

    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "allow"),
        patch.object(settings, "STRICT_MODE", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/messages",
            headers={"anthropic-version": "2023-06-01"},
            json={
                "model": "claude-3-7-sonnet-20250219",
                "max_tokens": 128,
                "messages": [
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "thinking",
                                "thinking": f"Customer PAN is {FAKE_PAN}",
                                "signature": "sig_1",
                            }
                        ],
                    },
                    {"role": "user", "content": "hi"},
                ],
            },
        )
    assert resp.status_code in (400, 503), resp.text
    assert not captured


def test_user_supplied_thinking_block_rejected_in_block_mode() -> None:
    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        resp = client.post(
            "/v1/messages",
            headers={"anthropic-version": "2023-06-01"},
            json={
                "model": "claude-3-7-sonnet-20250219",
                "max_tokens": 128,
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "thinking", "thinking": "fake", "signature": "s"}],
                    }
                ],
            },
        )
    assert resp.status_code == 400


def test_anthropic_sse_thinking_and_signature_deltas_not_restored() -> None:
    vault = RequestVault()
    t_email = vault.get_or_create_token(FAKE_EMAIL, "EMAIL")
    events = [
        f'event: content_block_start\ndata: {json.dumps({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}})}\n\n',
        f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": f"Saw {t_email}"}})}\n\n',
        f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": f"sig_{t_email}"}})}\n\n',
        f'event: content_block_stop\ndata: {json.dumps({"type": "content_block_stop", "index": 0})}\n\n',
        f'event: content_block_start\ndata: {json.dumps({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}})}\n\n',
        f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": f"Email {t_email}"}})}\n\n',
        f'event: content_block_stop\ndata: {json.dumps({"type": "content_block_stop", "index": 1})}\n\n',
        'event: message_stop\ndata: {"type": "message_stop"}\n\n',
    ]

    class _FakeResp:
        async def aiter_bytes(self) -> AsyncIterator[bytes]:
            for ev in events:
                yield ev.encode("utf-8")

        async def aclose(self) -> None:
            return None

    async def _run() -> str:
        return "".join([c async for c in process_anthropic_sse_stream(_FakeResp(), vault)])

    out = asyncio.run(_run())
    assert f"Saw {t_email}" in out
    assert f"sig_{t_email}" in out
    assert f"Email {FAKE_EMAIL}" in out


def test_restore_json_payload_skips_thinking_blocks() -> None:
    vault = RequestVault()
    t_email = vault.get_or_create_token(FAKE_EMAIL, "EMAIL")
    obj = {
        "content": [
            {"type": "thinking", "thinking": t_email, "signature": t_email},
            {"type": "redacted_thinking", "data": t_email},
            {"type": "text", "text": t_email},
        ]
    }
    res = restore_json_payload(obj, vault)
    assert res["content"][0]["thinking"] == t_email
    assert res["content"][0]["signature"] == t_email
    assert res["content"][1]["data"] == t_email
    assert res["content"][2]["text"] == FAKE_EMAIL
