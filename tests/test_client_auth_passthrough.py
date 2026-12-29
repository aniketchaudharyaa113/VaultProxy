"""Tests for Task 1.8: opt-in client auth pass-through and separate VaultProxy auth header."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from vaultproxy.config import Settings, settings
from vaultproxy.server import app

VAULT_TOK = "fake_vault_auth_" + "token_12345678901234567890"
CLIENT_OPENAI_KEY = "sk-" + "client_fake_" + "1234567890abcdefghij"
CLIENT_ANTHROPIC_KEY = "sk-ant-" + "client_fake_" + "1234567890abcdef"
UPSTREAM_KEY = "sk-" + "server_upstream_" + "9999999999abcdefgh"


def _mock_ok_chat(captured: list[httpx.Request]):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
            ).encode("utf-8"),
        )

    return _send


def _mock_ok_anthropic(captured: list[httpx.Request]):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"id": "msg_1", "content": [{"type": "text", "text": "ok"}]}
            ).encode("utf-8"),
        )

    return _send


def test_default_mode_never_forwards_client_auth() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", False),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {CLIENT_OPENAI_KEY}", "x-api-key": CLIENT_ANTHROPIC_KEY},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
    assert "authorization" not in captured[0].headers
    assert "x-api-key" not in captured[0].headers


def test_passthrough_forwards_authorization_and_x_api_key_when_no_upstream_key() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {CLIENT_OPENAI_KEY}"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
    assert captured[0].headers.get("authorization") == f"Bearer {CLIENT_OPENAI_KEY}"

    captured_anth: list[httpx.Request] = []
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok_anthropic(captured_anth)),
    ):
        resp2 = client.post(
            "/v1/messages",
            headers={"x-api-key": CLIENT_ANTHROPIC_KEY, "anthropic-version": "2023-06-01"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi"}],
            },
        )
    assert resp2.status_code == 200
    assert captured_anth[0].headers.get("x-api-key") == CLIENT_ANTHROPIC_KEY


def test_passthrough_ignored_when_upstream_api_key_is_set() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", UPSTREAM_KEY),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {CLIENT_OPENAI_KEY}", "x-api-key": CLIENT_ANTHROPIC_KEY},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
    assert captured[0].headers.get("authorization") == f"Bearer {UPSTREAM_KEY}"
    assert "x-api-key" not in captured[0].headers


def test_passthrough_with_vault_auth_uses_separate_header_and_never_forwards_it() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", VAULT_TOK),
        patch.object(settings, "VAULT_AUTH_HEADER", "x-vault-auth-token"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok_chat(captured)),
    ):
        # Sending only client Authorization (no separate VaultProxy header) -> 401
        r1 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {CLIENT_OPENAI_KEY}"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r1.status_code == 401
        assert not captured

        # Putting VaultProxy token in Authorization instead of separate header -> 401
        r2 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {VAULT_TOK}"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r2.status_code == 401
        assert not captured

        # Valid separate header + client upstream key -> 200, client key forwarded, vault header stripped
        r3 = client.post(
            "/v1/chat/completions",
            headers={
                "X-Vault-Auth-Token": VAULT_TOK,
                "Authorization": f"Bearer {CLIENT_OPENAI_KEY}",
            },
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r3.status_code == 200
        assert captured[0].headers.get("authorization") == f"Bearer {CLIENT_OPENAI_KEY}"
        assert "x-vault-auth-token" not in captured[0].headers
        assert VAULT_TOK not in str(captured[0].headers)

        # Even if client sends VaultProxy token inside Authorization too, strip it defensively
        captured.clear()
        r4 = client.post(
            "/v1/chat/completions",
            headers={
                "X-Vault-Auth-Token": VAULT_TOK,
                "Authorization": f"Bearer {VAULT_TOK}",
            },
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r4.status_code == 200
        assert "authorization" not in captured[0].headers
        assert "x-vault-auth-token" not in captured[0].headers


def test_vault_auth_header_cannot_be_authorization_or_x_api_key() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, VAULT_AUTH_HEADER="authorization")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, VAULT_AUTH_HEADER="x-api-key")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, VAULT_AUTH_HEADER="api-key")
