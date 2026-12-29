"""Phase 5 tests: /v1/responses, Anthropic /v1/messages, Azure OpenAI, and Presidio backend."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.detectors.presidio_backend import (
    PresidioBackendError,
    run_presidio_detectors,
)
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.server import app

FAKE_PAN = "ABCPB1234F"
FAKE_EMAIL = "alice.tester@example.com"
FAKE_SECRET = "AK" + "IAIOSFODNN7EXAMPLE"


def _streaming_response(events: list[str]) -> httpx.Response:
    body = "".join(events).encode("utf-8")
    return httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        content=body,
    )


def test_openai_responses_non_streaming_and_leak_check() -> None:
    captured: list[tuple[str, dict[str, str], dict[str, object]]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(
            (str(req.url), dict(req.headers), json.loads(req.content.decode("utf-8")))
        )
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "resp_1",
                    "output": [
                        {
                            "type": "message",
                            "content": [
                                {"type": "output_text", "text": "Got [PAN_1] and [EMAIL_1]"}
                            ],
                        }
                    ],
                }
            ).encode("utf-8"),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "UPSTREAM_BASE_URL", "http://upstream.test/v1"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "instructions": "Be concise.",
                "input": [
                    {
                        "role": "user",
                        "content": f"PAN {FAKE_PAN}, email {FAKE_EMAIL}",
                    },
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": json.dumps({"pan": "ABC\u200bPB1234F"}),
                    },
                ],
            },
        )
    assert resp.status_code == 200
    url, _, sent_body = captured[0]
    assert url == "http://upstream.test/v1/responses"
    sent_str = json.dumps(sent_body)
    assert FAKE_PAN not in sent_str
    assert FAKE_EMAIL not in sent_str
    assert "\\u200b" not in sent_str
    assert "placeholder" in str(sent_body.get("instructions", "")).lower()
    assert FAKE_PAN in resp.text
    assert FAKE_EMAIL in resp.text


def test_openai_responses_streaming_restore() -> None:
    sse_events = [
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"PAN is [PA"}\n\n',
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"N_1] done"}\n\n',
        'event: response.completed\ndata: {"type":"response.completed","response":{"output":[]}}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _streaming_response(sse_events)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "stream": True,
                "input": f"Check PAN {FAKE_PAN}",
            },
        )
    assert resp.status_code == 200
    assert FAKE_PAN in resp.text
    assert "[PAN_1]" not in resp.text


def test_anthropic_messages_headers_leak_and_streaming_restore() -> None:
    captured: list[tuple[str, dict[str, str], dict[str, object]]] = []
    sse_events = [
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Key [SEC"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"RET_1] ok"}}\n\n',
        'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n',
        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(
            (str(req.url), dict(req.headers), json.loads(req.content.decode("utf-8")))
        )
        return _streaming_response(sse_events)

    client = TestClient(app)
    with (
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com"),
        patch.object(settings, "UPSTREAM_API_KEY", "fake-anthropic-upstream-key"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/messages",
            headers={"anthropic-version": "2023-06-01", "x-api-key": "client-key-should-not-leak"},
            json={
                "model": "claude-3-5-sonnet-20241022",
                "system": "You help users.",
                "stream": True,
                "messages": [
                    {"role": "user", "content": f"Check AWS key {FAKE_SECRET}"}
                ],
            },
        )
    assert resp.status_code == 200
    url, hdrs, sent_body = captured[0]
    assert url == "https://api.anthropic.com/v1/messages"
    assert hdrs.get("x-api-key") == "fake-anthropic-upstream-key"
    assert hdrs.get("anthropic-version") == "2023-06-01"
    # Anthropic forbids role=system inside messages; instruction must go in top-level system.
    msgs = sent_body["messages"]
    assert isinstance(msgs, list) and all(m["role"] != "system" for m in msgs)
    assert "placeholder" in str(sent_body.get("system", "")).lower()
    assert FAKE_SECRET not in json.dumps(sent_body)
    assert FAKE_SECRET in resp.text
    assert "[SECRET_1]" not in resp.text


def test_azure_openai_deployment_route_and_streaming() -> None:
    captured: list[tuple[str, dict[str, str], dict[str, object]]] = []
    sse_events = [
        'data: {"choices":[{"index":0,"delta":{"content":"Email [EM"}}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"AIL_1]"}}]}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(
            (str(req.url), dict(req.headers), json.loads(req.content.decode("utf-8")))
        )
        return _streaming_response(sse_events)

    client = TestClient(app)
    with (
        patch.object(settings, "UPSTREAM_BASE_URL", "https://myres.openai.azure.com"),
        patch.object(settings, "UPSTREAM_API_KEY", "fake-azure-key"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/openai/deployments/gpt4o-deploy/chat/completions?api-version=2024-06-01",
            json={
                "stream": True,
                "messages": [{"role": "user", "content": f"Email {FAKE_EMAIL}"}],
            },
        )
    assert resp.status_code == 200
    url, hdrs, sent_body = captured[0]
    assert url == "https://myres.openai.azure.com/openai/deployments/gpt4o-deploy/chat/completions?api-version=2024-06-01"
    assert hdrs.get("api-key") == "fake-azure-key"
    assert FAKE_EMAIL not in json.dumps(sent_body)
    assert FAKE_EMAIL in resp.text


def test_production_route_filter_permits_new_routes() -> None:
    prod_token = "a_very_long_secure_vault_production_token_123456"
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "VAULT_AUTH_TOKEN", prod_token),
    ):
        for path in (
            "/v1/responses",
            "/v1/messages",
            "/openai/deployments/my-model/chat/completions",
        ):
            # Missing token returns 401 (route allowed), NOT 404 (route blocked).
            assert client.post(path, json={}).status_code == 401


def test_route_scoped_client_auth_headers_constant_time_and_never_forwarded(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client_token = "vault_client_secret_token_for_auth_tests_987654"
    wrong_token = "vault_client_WRONG_token_for_auth_tests_000000"
    captured_headers: list[dict[str, str]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured_headers.append({k.lower(): v for k, v in req.headers.items()})
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "msg-1",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
                    "content": [{"type": "text", "text": "ok"}],
                }
            ).encode("utf-8"),
        )

    client = TestClient(app)
    with (
        caplog.at_level("DEBUG"),
        patch.object(settings, "VAULT_AUTH_TOKEN", client_token),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        # /v1/messages accepts x-api-key and Bearer, rejects api-key / wrong / missing / conflicting Bearer
        assert (
            client.post(
                "/v1/messages",
                headers={"x-api-key": client_token},
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/messages",
                headers={"Authorization": f"Bearer {client_token}"},
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/messages",
                headers={"x-api-key": wrong_token},
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/v1/messages",
                headers={"api-key": client_token},
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/v1/messages",
                headers={"Authorization": f"Bearer {wrong_token}", "x-api-key": client_token},
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/v1/messages",
                json={"model": "claude-3-5-sonnet-20241022", "messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )

        # Azure route accepts api-key and Bearer, rejects x-api-key / wrong / missing / conflicting Bearer
        azure_path = "/openai/deployments/gpt4o-deploy/chat/completions?api-version=2024-06-01"
        assert (
            client.post(
                azure_path,
                headers={"api-key": client_token},
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                azure_path,
                headers={"Authorization": f"Bearer {client_token}"},
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 200
        )
        assert (
            client.post(
                azure_path,
                headers={"api-key": wrong_token},
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                azure_path,
                headers={"x-api-key": client_token},
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                azure_path,
                headers={"Authorization": f"Bearer {wrong_token}", "api-key": client_token},
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                azure_path,
                json={"messages": [{"role": "user", "content": "hi"}]},
            ).status_code
            == 401
        )

        # OpenAI routes accept Bearer only, never x-api-key or api-key
        for path in ("/v1/chat/completions", "/v1/responses"):
            assert (
                client.post(
                    path,
                    headers={"x-api-key": client_token},
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                ).status_code
                == 401
            )
            assert (
                client.post(
                    path,
                    headers={"api-key": client_token},
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                ).status_code
                == 401
            )

    assert len(captured_headers) == 4
    for hdrs in captured_headers:
        assert client_token not in json.dumps(hdrs)
        assert "x-api-key" not in hdrs
        assert "api-key" not in hdrs
        assert "authorization" not in hdrs
    assert client_token not in caplog.text
    assert wrong_token not in caplog.text


def test_presidio_backend_optional_and_strict_fail_closed() -> None:
    # Off by default -> returns []
    assert run_presidio_detectors("Alice Test lives in Seattle") == []

    # Missing package under STRICT_MODE=True -> raises PresidioBackendError
    with (
        patch.object(settings, "PRESIDIO_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.dict(sys.modules, {"presidio_analyzer": None}),
        patch("vaultproxy.detectors.presidio_backend._ANALYZER_ENGINE", None),
    ):
        with pytest.raises(PresidioBackendError):
            run_presidio_detectors("Alice Test lives in Seattle")

    # Mocked AnalyzerEngine works cleanly when enabled
    class _FakeAnalyzer:
        def analyze(self, text: str, language: str = "en") -> list[object]:
            idx = text.index("Alice Test")
            return [
                SimpleNamespace(
                    start=idx,
                    end=idx + len("Alice Test"),
                    entity_type="PERSON",
                    score=0.88,
                )
            ]

    with (
        patch.object(settings, "PRESIDIO_ENABLED", True),
        patch("vaultproxy.detectors.presidio_backend._ANALYZER_ENGINE", _FakeAnalyzer()),
    ):
        spans = run_rule_detectors("Contact Alice Test today", locales="in,global")
        assert any(s.type == "NAME" and s.start == 8 and s.end == 18 for s in spans)
