"""Tests for Task 1.9: query-string forwarding, /v1/messages/count_tokens, and Anthropic gateway compatibility."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app


def _mock_response(captured: list[httpx.Request], body: dict, status: int = 200):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            status,
            headers={"content-type": "application/json"},
            content=json.dumps(body).encode("utf-8"),
        )

    return _send


def test_messages_forwards_query_string_and_beta_headers() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com/v1"),
        patch("httpx.AsyncClient.send", side_effect=_mock_response(captured, {"id": "msg_1", "content": [{"type": "text", "text": "ok"}]})),
    ):
        resp = client.post(
            "/v1/messages?beta=true",
            headers={
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "interleaved-thinking-2025-05-14,unknown-future-beta-2099",
            },
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "PAN ABCPB1234F"}],
            },
        )
    assert resp.status_code == 200
    assert len(captured) == 1
    assert str(captured[0].url) == "https://api.anthropic.com/v1/messages?beta=true"
    assert captured[0].headers.get("anthropic-version") == "2023-06-01"
    assert (
        captured[0].headers.get("anthropic-beta")
        == "interleaved-thinking-2025-05-14,unknown-future-beta-2099"
    )
    assert b"ABCPB1234F" not in captured[0].content


def test_messages_count_tokens_masks_and_forwards_query() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    prod_tok = "fake_prod_" + "gateway_token_12345678901234"
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "VAULT_AUTH_TOKEN", prod_tok),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com/v1"),
        patch("httpx.AsyncClient.send", side_effect=_mock_response(captured, {"input_tokens": 42})),
    ):
        resp = client.post(
            "/v1/messages/count_tokens?beta=true",
            headers={
                "x-api-key": prod_tok,
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "token-counting-2024-11-01",
            },
            json={
                "model": "claude-sonnet-4-5",
                "messages": [{"role": "user", "content": "My PAN is ABCPB1234F"}],
            },
        )
    assert resp.status_code == 200
    assert resp.json() == {"input_tokens": 42}
    assert len(captured) == 1
    assert str(captured[0].url) == "https://api.anthropic.com/v1/messages/count_tokens?beta=true"
    assert b"ABCPB1234F" not in captured[0].content
    assert b"[PAN_1]" in captured[0].content
    assert captured[0].headers.get("anthropic-beta") == "token-counting-2024-11-01"


def test_other_routes_forward_query_string_and_preserve_upstream_errors() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    err_body = {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.openai.com/v1"),
        patch("httpx.AsyncClient.send", side_effect=_mock_response(captured, err_body, status=429)),
    ):
        r1 = client.get("/v1/models?limit=10")
        assert r1.status_code == 429
        assert r1.json() == err_body
        assert str(captured[-1].url) == "https://api.openai.com/v1/models?limit=10"

        r2 = client.post(
            "/v1/chat/completions?foo=bar",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r2.status_code == 429
        # Unknown query params are dropped (Phase 1 fix: prevents leaking query secrets upstream).
        assert str(captured[-1].url) == "https://api.openai.com/v1/chat/completions"

        r3 = client.post(
            "/v1/responses?api-version=2025",
            json={"model": "gpt-4.1", "input": [{"role": "user", "content": "hi"}]},
        )
        assert r3.status_code == 429
        assert str(captured[-1].url) == "https://api.openai.com/v1/responses?api-version=2025"

        r4 = client.post(
            "/v1/embeddings?trace=1",
            json={"model": "text-embedding-3-small", "input": "hello"},
        )
        assert r4.status_code == 429
        assert str(captured[-1].url) == "https://api.openai.com/v1/embeddings"
