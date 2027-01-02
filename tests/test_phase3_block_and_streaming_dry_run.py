"""Phase 3 tests: block mode on Responses, Messages, Azure, and embeddings, plus streaming --dry-run.

All synthetic tokens are built via string concatenation.
"""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app

FAKE_KEY = "ghp_" + "9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hJ2kL"
FAKE_EMAIL = "alice@example.com"


def _mock_json_upstream(captured: list[httpx.Request], payload: dict[str, object]):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )

    return _send


def _mock_sse_upstream(captured: list[httpx.Request], sse_text: str):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=sse_text.encode("utf-8"),
        )

    return _send


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (
            "/v1/responses",
            {"model": "gpt-4o", "input": f"Send key {FAKE_KEY}"},
        ),
        (
            "/v1/messages",
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": f"Send key {FAKE_KEY}"}],
            },
        ),
        (
            "/openai/deployments/gpt4o-dev/chat/completions?api-version=2024-10-21",
            {"messages": [{"role": "user", "content": f"Send key {FAKE_KEY}"}]},
        ),
        (
            "/v1/embeddings",
            {"model": "text-embedding-3-small", "input": f"Send key {FAKE_KEY}"},
        ),
    ],
)
def test_block_mode_refuses_secret_before_upstream_across_routes(
    path: str,
    body: dict[str, object],
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", False),
        patch.object(settings, "VAULT_BLOCK_TYPES", "SECRET"),
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_json_upstream(captured, {"ok": True})),
    ):
        resp = client.post(path, json=body)

    assert resp.status_code == 400
    assert not captured, f"Upstream was unexpectedly called for {path}"
    assert FAKE_KEY not in resp.text
    assert "SECRET" in resp.text
    out = capsys.readouterr().out
    assert "blocked:" in out
    assert "1 secret" in out
    assert FAKE_KEY not in out


@pytest.mark.parametrize(
    ("path", "body", "sse_text"),
    [
        (
            "/v1/chat/completions",
            {
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": f"key {FAKE_KEY} email {FAKE_EMAIL}"}],
            },
            'data: {"choices":[{"index":0,"delta":{"content":"raw [SECRET_1] ok"}}]}\n\ndata: [DONE]\n\n',
        ),
        (
            "/v1/responses",
            {
                "model": "gpt-4o",
                "stream": True,
                "input": f"key {FAKE_KEY} email {FAKE_EMAIL}",
            },
            'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"raw [SECRET_1] ok"}\n\ndata: [DONE]\n\n',
        ),
        (
            "/v1/messages",
            {
                "model": "claude-sonnet-4-5",
                "max_tokens": 64,
                "stream": True,
                "messages": [{"role": "user", "content": f"key {FAKE_KEY} email {FAKE_EMAIL}"}],
            },
            'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"raw [SECRET_1] ok"}}\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n',
        ),
    ],
)
def test_streaming_dry_run_forwards_unmodified_and_warns(
    path: str,
    body: dict[str, object],
    sse_text: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", True),
        patch.object(settings, "VAULT_BLOCK_TYPES", "SECRET"),
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_sse_upstream(captured, sse_text)),
    ):
        resp = client.post(path, json=body)

    assert resp.status_code == 200
    assert resp.headers.get("x-vault-dry-run") == "true"
    assert "NOTHING IS PROTECTED" in resp.headers.get("x-vault-warning", "")
    report = json.loads(resp.headers["x-vault-report"])
    assert report["dry_run"] is True
    assert report["blocked_types"] == {"SECRET": 1}

    # Exact raw request body left unmodified
    outbound = captured[0].content.decode("utf-8")
    assert FAKE_KEY in outbound
    assert FAKE_EMAIL in outbound

    # Upstream SSE body passed through untouched (no placeholder restoration attempt)
    assert resp.text == sse_text

    # One plain stdout warning line with counts only, never raw values
    out = capsys.readouterr().out
    assert "dry-run (NOTHING IS PROTECTED): would block 1 secret" in out
    assert FAKE_KEY not in out
    assert FAKE_EMAIL not in out
