"""Failing-first tests for Phase 1: `vaultproxy start`, unconfigured `run`, and loopback-only key forwarding."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import build_parser, cmd_run, main
from vaultproxy.config import reload_settings, settings
from vaultproxy.server import _build_upstream_headers, app

FAKE_CLIENT_KEY = "sk-" + "client_phase1_" + "abcdefghij1234567890"


def _reset_env_and_settings(saved_env: dict[str, str | None]) -> None:
    for k, v in saved_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    reload_settings()


@pytest.mark.parametrize(
    ("provider", "expected_upstream", "expected_client_line", "expected_passthrough"),
    [
        (
            "openai",
            "https://api.openai.com/v1",
            "OPENAI_BASE_URL=http://127.0.0.1:8123/v1",
            True,
        ),
        (
            "anthropic",
            "https://api.anthropic.com/v1",
            "ANTHROPIC_BASE_URL=http://127.0.0.1:8123",
            True,
        ),
        (
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "OPENAI_BASE_URL=http://127.0.0.1:8123/v1",
            True,
        ),
        (
            "openrouter",
            "https://openrouter.ai/api/v1",
            "OPENAI_BASE_URL=http://127.0.0.1:8123/v1",
            True,
        ),
        (
            "ollama",
            "http://127.0.0.1:11434/v1",
            "OPENAI_BASE_URL=http://127.0.0.1:8123/v1",
            False,
        ),
    ],
)
def test_start_configures_provider_loopback_without_dotenv_and_prints_copy_line(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    provider: str,
    expected_upstream: str,
    expected_client_line: str,
    expected_passthrough: bool,
) -> None:
    # Empty directory — no .env file at all.
    monkeypatch.chdir(tmp_path)
    keys = (
        "UPSTREAM_BASE_URL",
        "UPSTREAM_API_KEY",
        "PASS_THROUGH_CLIENT_AUTH",
        "VAULT_AUTH_TOKEN",
        "VAULT_PROFILE",
        "VAULT_ALLOWED_HOSTS",
        "VAULT_IGNORE_DOTENV",
        "VAULT_SERVER_BIND_HOST",
        "STRICT_MODE",
    )
    saved = {k: os.environ.get(k) for k in keys}
    for k in keys:
        monkeypatch.delenv(k, raising=False)
    observed: dict[str, object] = {}

    def _fake_uvicorn(target: str, **kwargs: object) -> None:
        observed["target"] = target
        observed["host"] = kwargs.get("host")
        observed["port"] = kwargs.get("port")
        observed["workers"] = kwargs.get("workers")
        observed["upstream"] = settings.UPSTREAM_BASE_URL
        observed["upstream_key"] = settings.UPSTREAM_API_KEY
        observed["passthrough"] = settings.PASS_THROUGH_CLIENT_AUTH
        observed["vault_token"] = settings.VAULT_AUTH_TOKEN
        observed["allowed_hosts"] = settings.VAULT_ALLOWED_HOSTS
        observed["bind_host_env"] = os.environ.get("VAULT_SERVER_BIND_HOST")

    try:
        with patch("uvicorn.run", side_effect=_fake_uvicorn):
            rc = main(["start", "--provider", provider, "--port", "8123"])
    finally:
        _reset_env_and_settings(saved)

    out = capsys.readouterr().out
    assert rc == 0
    assert observed["host"] == "127.0.0.1"
    assert observed["port"] == 8123
    assert observed["workers"] == 1
    assert observed["upstream"] == expected_upstream
    assert observed["upstream_key"] == ""
    assert observed["passthrough"] is expected_passthrough
    assert observed["vault_token"] == ""
    assert observed["allowed_hosts"] == ""
    assert observed["bind_host_env"] == "127.0.0.1"
    assert expected_client_line in out
    if provider == "anthropic":
        assert "ANTHROPIC_BASE_URL=http://127.0.0.1:8123/v1" not in out


def test_start_ignores_dotenv_in_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_cwd = Path.cwd()
    monkeypatch.chdir(tmp_path)
    leaked_env_key = "sk-" + "dotenv_should_be_ignored_" + "1234567890"
    (tmp_path / ".env").write_text(
        f"UPSTREAM_API_KEY={leaked_env_key}\nVAULT_ALLOWED_HOSTS=*\nVAULT_PROFILE=production\n",
        encoding="utf-8",
    )
    keys = (
        "UPSTREAM_BASE_URL",
        "UPSTREAM_API_KEY",
        "PASS_THROUGH_CLIENT_AUTH",
        "VAULT_AUTH_TOKEN",
        "VAULT_PROFILE",
        "VAULT_ALLOWED_HOSTS",
        "VAULT_IGNORE_DOTENV",
        "VAULT_SERVER_BIND_HOST",
    )
    saved = {k: os.environ.get(k) for k in keys}
    for k in keys:
        monkeypatch.delenv(k, raising=False)
    try:
        with patch("uvicorn.run"):
            rc = main(["start", "--provider", "openai", "--port", "8124"])
        assert rc == 0
        assert settings.UPSTREAM_API_KEY == ""
        assert settings.VAULT_ALLOWED_HOSTS == ""
        assert settings.VAULT_PROFILE == "development"
    finally:
        os.chdir(orig_cwd)
        _reset_env_and_settings(saved)


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "::", "192.168.1.50", "example.com"])
def test_start_refuses_non_loopback_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_host: str,
) -> None:
    monkeypatch.chdir(tmp_path)
    with patch("uvicorn.run") as mock_uv:
        rc = main(["start", "--provider", "openai", "--host", bad_host])
    assert rc == 1
    assert not mock_uv.called
    err = capsys.readouterr().err.lower()
    assert "loopback" in err


def test_unconfigured_run_explains_missing_upstream_and_fix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UPSTREAM_BASE_URL", raising=False)
    with patch("uvicorn.run") as mock_uv:
        rc = main(["run"])
    assert rc == 1
    assert not mock_uv.called
    err = capsys.readouterr().err
    assert "UPSTREAM_BASE_URL" in err
    assert "vaultproxy start --provider" in err
    assert "vaultproxy init" in err


def test_run_refuses_non_loopback_when_passthrough_enabled_even_with_override(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with (
        patch("uvicorn.run") as mock_uv,
        patch.dict("os.environ", {"UPSTREAM_BASE_URL": "https://api.openai.com/v1"}, clear=False),
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", "fake_vault_auth_token_1234567890"),
    ):
        args = build_parser().parse_args(
            [
                "run",
                "--host",
                "0.0.0.0",
                "--allow-unauthenticated-bind",
            ]
        )
        rc = cmd_run(args)
    assert rc == 1
    assert not mock_uv.called
    err = capsys.readouterr().err.lower()
    assert "loopback" in err


def test_server_never_forwards_client_key_when_not_loopback() -> None:
    req_headers = {"authorization": f"Bearer {FAKE_CLIENT_KEY}", "x-api-key": FAKE_CLIENT_KEY}
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.dict(os.environ, {"VAULT_SERVER_BIND_HOST": "0.0.0.0"}, clear=False),
    ):
        hdrs = _build_upstream_headers(req_headers, server_host="127.0.0.1")
    assert "authorization" not in hdrs
    assert "x-api-key" not in hdrs

    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.dict(os.environ, {"VAULT_SERVER_BIND_HOST": "127.0.0.1"}, clear=False),
    ):
        hdrs_non_loop_sock = _build_upstream_headers(req_headers, server_host="0.0.0.0")
    assert "authorization" not in hdrs_non_loop_sock
    assert "x-api-key" not in hdrs_non_loop_sock

    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.dict(os.environ, {"VAULT_SERVER_BIND_HOST": "127.0.0.1"}, clear=False),
    ):
        hdrs_ok = _build_upstream_headers(req_headers, server_host="127.0.0.1")
    assert hdrs_ok.get("authorization") == f"Bearer {FAKE_CLIENT_KEY}"
    assert hdrs_ok.get("x-api-key") == FAKE_CLIENT_KEY


def test_server_route_blocks_client_key_forwarding_on_non_loopback_env() -> None:
    captured: list[httpx.Request] = []

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]},
        )

    client = TestClient(app)
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.dict(os.environ, {"VAULT_SERVER_BIND_HOST": "0.0.0.0"}, clear=False),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {FAKE_CLIENT_KEY}"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
    assert "authorization" not in captured[0].headers
