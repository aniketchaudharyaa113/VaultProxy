"""Regression tests for Phase 1 confirmed security and robustness bugs."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import shutil
import threading
from collections.abc import Iterator
from http.server import HTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import build_parser, cmd_run
from vaultproxy.config import settings
from vaultproxy.server import app

REPO_ROOT = Path(__file__).resolve().parent.parent


def _mock_ok(captured: list[httpx.Request]) -> Any:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "model": "gpt-4o",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            ).encode("utf-8"),
        )

    return _send


def _client() -> TestClient:
    return TestClient(app, base_url="http://127.0.0.1:8000")


def test_query_string_drops_secrets_and_unknown_params_keeps_known() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    secret = "sk" + "-" + "proj-secret1234567890abcdef"
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.example.test/v1"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        r_secret = client.post(
            f"/v1/chat/completions?api_key={secret}&foo=bar",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_secret.status_code == 200
        assert secret not in str(captured[-1].url)
        assert "api_key" not in str(captured[-1].url)
        assert "foo=" not in str(captured[-1].url)

        r_beta = client.post(
            f"/v1/messages?beta=true&token={secret}",
            json={"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_beta.status_code == 200
        assert str(captured[-1].url) == "https://api.example.test/v1/messages?beta=true"

        r_az = client.post(
            f"/openai/deployments/dep/chat/completions?api-version=2024-06-01&debug={secret}",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_az.status_code == 200
        assert (
            str(captured[-1].url)
            == "https://api.example.test/v1/openai/deployments/dep/chat/completions?api-version=2024-06-01"
        )

        # Secret stuffed into an allowed key name must still be dropped.
        r_stuffed = client.get(f"/v1/models?limit=10&after={secret}")
        assert r_stuffed.status_code == 200
        assert str(captured[-1].url) == "https://api.example.test/v1/models?limit=10"


def test_host_origin_sec_fetch_and_content_type_checks() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_ALLOWED_HOSTS", ""),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        # Foreign Host (DNS rebinding)
        r_host = client.post("/v1/chat/completions", headers={"Host": "evil.example"}, json=payload)
        assert r_host.status_code == 403

        # Foreign Origin
        r_origin = client.post(
            "/v1/chat/completions",
            headers={"Origin": "https://evil.example"},
            json=payload,
        )
        assert r_origin.status_code == 403

        # Opaque null Origin
        r_null_origin = client.post(
            "/v1/chat/completions",
            headers={"Origin": "null"},
            json=payload,
        )
        assert r_null_origin.status_code == 403

        # Cross-port local Origin (malicious localhost web app)
        r_cross_port = client.post(
            "/v1/chat/completions",
            headers={"Origin": "http://127.0.0.1:3000"},
            json=payload,
        )
        assert r_cross_port.status_code == 403

        # Same-origin local request allowed
        r_same = client.post(
            "/v1/chat/completions",
            headers={"Origin": "http://127.0.0.1:8000"},
            json=payload,
        )
        assert r_same.status_code == 200

        # Sec-Fetch-Site: cross-site rejected
        r_sfs = client.post(
            "/v1/chat/completions",
            headers={"Sec-Fetch-Site": "cross-site"},
            json=payload,
        )
        assert r_sfs.status_code == 403

        # Non-JSON Content-Type rejected (prevents CORS simple POSTs)
        for bad_ct in ("text/plain", "application/x-www-form-urlencoded", None):
            hdrs = {"Content-Type": bad_ct} if bad_ct is not None else {}
            r_ct = client.post(
                "/v1/chat/completions",
                headers=hdrs,
                content=json.dumps(payload),
            )
            assert r_ct.status_code == 415

        # JSON with charset allowed
        r_utf8 = client.post(
            "/v1/chat/completions",
            headers={"Content-Type": "application/json; charset=utf-8"},
            content=json.dumps(payload),
        )
        assert r_utf8.status_code == 200

        # Health liveness routes remain reachable with container/pod Host header
        assert client.get("/health", headers={"Host": "10.0.0.9:8000"}).status_code == 200
        assert client.get("/healthz", headers={"Host": "10.0.0.9:8000"}).status_code == 200

        # None of the blocked requests reached upstream (only r_same and r_utf8)
        assert len(captured) == 2


def test_allowed_hosts_setting_supports_docker_and_team_hosts() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_ALLOWED_HOSTS", "vaultproxy.internal, 10.0.0.5:8000"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        assert (
            client.post(
                "/v1/chat/completions",
                headers={"Host": "vaultproxy.internal:8000"},
                json=payload,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/chat/completions",
                headers={"Host": "10.0.0.5:8000"},
                json=payload,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/chat/completions",
                headers={"Host": "10.0.0.5:9999"},
                json=payload,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/chat/completions",
                headers={"Host": "evil.example"},
                json=payload,
            ).status_code
            == 403
        )


def test_run_refuses_non_loopback_bind_without_auth_when_upstream_key_set(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_key = "sk" + "-" + "fake-upstream-key-123456"
    with (
        patch("uvicorn.run") as mock_uv,
        patch.dict("os.environ", {"UPSTREAM_BASE_URL": "https://api.openai.com/v1"}, clear=False),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "UPSTREAM_API_KEY", fake_key),
        patch.object(settings, "VAULT_ALLOW_UNAUTH_BIND", False),
    ):
        for host in ("0.0.0.0", "::", "192.168.1.25"):
            args = build_parser().parse_args(["run", "--host", host])
            assert cmd_run(args) == 1
        assert not mock_uv.called
        assert "VAULT_AUTH_TOKEN" in capsys.readouterr().err

        # Explicit CLI override permits it with a warning
        override_args = build_parser().parse_args(
            ["run", "--host", "0.0.0.0", "--allow-unauthenticated-bind"]
        )
        assert cmd_run(override_args) == 0
        assert mock_uv.called

    # Auth token configured permits non-loopback bind
    with (
        patch("uvicorn.run") as mock_uv,
        patch.dict("os.environ", {"UPSTREAM_BASE_URL": "https://api.openai.com/v1"}, clear=False),
        patch.object(settings, "VAULT_AUTH_TOKEN", "fake_vault_auth_token_1234567890"),
        patch.object(settings, "UPSTREAM_API_KEY", fake_key),
    ):
        args = build_parser().parse_args(["run", "--host", "0.0.0.0"])
        assert cmd_run(args) == 0
        assert mock_uv.called


@pytest.mark.parametrize(
    "raw_body",
    [
        "null",
        "[]",
        '"hello"',
        "123",
        "[" * 1200 + "1" + "]" * 1200,
        '{"a":' * 1200 + '"x"' + "}" * 1200,
    ],
)
@pytest.mark.parametrize(
    "route",
    ["/v1/chat/completions", "/v1/embeddings", "/v1/responses", "/v1/messages"],
)
def test_null_non_object_and_deep_json_return_400(raw_body: str, route: str) -> None:
    client = _client()
    with patch.object(settings, "GEMMA_BACKEND", "off"):
        resp = client.post(
            route,
            headers={"Content-Type": "application/json"},
            content=raw_body,
        )
    assert resp.status_code == 400


def test_docs_and_openapi_disabled_by_default() -> None:
    client = _client()
    with patch.object(settings, "VAULT_PROFILE", "development"):
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def _load_paste_safe() -> Any:
    spec = importlib.util.spec_from_file_location(
        "paste_safe_phase1", REPO_ROOT / "examples" / "paste_safe.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def paste_safe_srv(monkeypatch: pytest.MonkeyPatch) -> Iterator[int]:
    mod = _load_paste_safe()
    server = HTTPServer(("127.0.0.1", 0), mod.Handler)
    port = int(server.server_port)
    monkeypatch.setattr(mod, "PORT", port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_paste_safe_missing_vision_or_pdf_gives_install_hint(
    paste_safe_srv: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, package: str | None = None) -> Any:
        if name in ("PIL", "rapidocr_onnxruntime", "pypdf", "pypdfium2"):
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)
    monkeypatch.setattr(shutil, "which", lambda _cmd: None)

    for fname in ("sample.png", "sample.pdf"):
        body = json.dumps(
            {"name": fname, "data": base64.b64encode(b"fake-bytes").decode()}
        ).encode()
        conn = http.client.HTTPConnection("127.0.0.1", paste_safe_srv, timeout=10)
        try:
            conn.putrequest("POST", "/hide", skip_host=True)
            conn.putheader("Host", f"127.0.0.1:{paste_safe_srv}")
            conn.putheader("X-Paste-Safe", "1")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            resp = conn.getresponse()
            data = json.loads(resp.read())
        finally:
            conn.close()
        assert resp.status == 400
        assert "vaultproxy[vision,pdf]" in data["error"]
        assert "VisionOcrError" not in data["error"]
