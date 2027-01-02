"""Failing-first tests for Phase 2: one-line summary, --dry-run, exact allowlist, and block mode.

All synthetic tokens are built via string concatenation.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import main
from vaultproxy.config import Settings, reload_settings, settings
from vaultproxy.detectors.registry import clear_detection_cache, run_rule_detectors
from vaultproxy.server import app

FAKE_KEY = "ghp_" + "9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hJ2kL"
FAKE_PAN = "ABCPB1234F"
FAKE_EMAIL = "alice@example.com"
FAKE_ALLOW_KEY = "public_demo_" + "key_123456"


def _mock_echo_chat(captured: list[httpx.Request]):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        import json as _json

        body = _json.loads(req.content.decode("utf-8"))
        user_msg = body["messages"][-1]["content"]
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": user_msg},
                        "finish_reason": "stop",
                    }
                ]
            },
        )

    return _send


def test_one_plain_line_per_request_no_raw_values(capsys: pytest.CaptureFixture[str]) -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", False),
        patch.object(settings, "VAULT_BLOCK_TYPES", ""),
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_echo_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": f"Email {FAKE_EMAIL}, backup bob@example.com, key {FAKE_KEY}",
                    }
                ],
            },
        )
    assert resp.status_code == 200
    out = capsys.readouterr().out
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "masked:" in lines[0]
    assert "2 email" in lines[0]
    assert "1 secret" in lines[0]
    assert FAKE_EMAIL not in out
    assert "bob@example.com" not in out
    assert FAKE_KEY not in out


def test_dry_run_sends_unmodified_and_warns_loudly(capsys: pytest.CaptureFixture[str]) -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", True),
        patch.object(settings, "VAULT_BLOCK_TYPES", "SECRET"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_echo_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": f"PAN {FAKE_PAN} key {FAKE_KEY}"}],
            },
        )
    assert resp.status_code == 200
    sent_text = captured[0].content.decode("utf-8")
    assert FAKE_PAN in sent_text
    assert FAKE_KEY in sent_text
    assert resp.headers.get("x-vault-dry-run") == "true"
    assert "NOTHING IS PROTECTED" in resp.headers.get("x-vault-warning", "")
    out = capsys.readouterr().out
    assert "dry-run" in out.lower()
    assert "NOTHING IS PROTECTED" in out
    assert "would block" in out.lower()
    assert FAKE_PAN not in out
    assert FAKE_KEY not in out


def test_request_cannot_enable_dry_run_or_allowlist_or_disable_block() -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", False),
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", ""),
        patch.object(settings, "VAULT_BLOCK_TYPES", "SECRET"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_echo_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions?dry_run=true&allowlist=" + FAKE_KEY,
            headers={
                "X-Vault-Dry-Run": "true",
                "X-Vault-Allowlist": FAKE_KEY,
                "X-Vault-Block-Types": "",
            },
            json={
                "model": "gpt-4o",
                "dry_run": True,
                "messages": [{"role": "user", "content": f"key {FAKE_KEY}"}],
            },
        )
    assert resp.status_code == 400
    assert not captured
    assert FAKE_KEY not in resp.text


def test_production_profile_refuses_dry_run() -> None:
    with pytest.raises(Exception, match="VAULT_DRY_RUN"):
        Settings(
            _env_file=None,
            VAULT_PROFILE="production",
            VAULT_AUTH_TOKEN="a" * 32,
            VAULT_DRY_RUN=True,
        )


def test_allowlist_matches_exact_values_only_including_json_and_homoglyphs() -> None:
    clear_detection_cache()
    with patch.object(settings, "VAULT_ALLOWLIST_EXACT", FAKE_EMAIL):
        # Exact match skipped
        assert run_rule_detectors(f"Send to {FAKE_EMAIL}") == []
        # Homoglyph (Cyrillic 'а') must NOT match exact ASCII allowlist
        spoof = "\u0430" + FAKE_EMAIL[1:]
        assert any(s.type == "EMAIL" for s in run_rule_detectors(f"Send to {spoof}"))
        # Zero-width char inside must NOT match exact allowlist
        zw = "al\u200bice@example.com"
        assert any(s.type == "EMAIL" for s in run_rule_detectors(f"Send to {zw}"))
        # Substring/superstring must NOT match
        assert any(s.type == "EMAIL" for s in run_rule_detectors("alice@example.com.org"))

    # JSON sensitive-key value exact allowlist check via full route
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", FAKE_ALLOW_KEY),
        patch.object(settings, "VAULT_DRY_RUN", False),
        patch.object(settings, "VAULT_BLOCK_TYPES", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_echo_chat(captured)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": "check",
                        "meta": {"api_key": FAKE_ALLOW_KEY, "other_key": FAKE_ALLOW_KEY + "9"},
                    }
                ],
            },
        )
    assert resp.status_code == 200
    sent = captured[0].content.decode("utf-8")
    assert FAKE_ALLOW_KEY + '"' in sent
    assert FAKE_ALLOW_KEY + "9" not in sent


def test_block_mode_refuses_chosen_types_and_masks_others(
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: list[httpx.Request] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_DRY_RUN", False),
        patch.object(settings, "VAULT_BLOCK_TYPES", "SECRET,CARD"),
        patch.object(settings, "VAULT_ALLOWLIST_EXACT", ""),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_echo_chat(captured)),
    ):
        # Email only is NOT blocked (still masked)
        r_ok = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"hi {FAKE_EMAIL}"}]},
        )
        assert r_ok.status_code == 200
        assert FAKE_EMAIL not in captured[0].content.decode("utf-8")
        assert "masked: 1 email" in capsys.readouterr().out

        # Secret IS blocked before upstream is called
        captured.clear()
        r_blk = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": f"leak {FAKE_KEY} and {FAKE_EMAIL}"}],
            },
        )
        assert r_blk.status_code == 400
        assert not captured
        assert FAKE_KEY not in r_blk.text
        assert FAKE_EMAIL not in r_blk.text
        assert "SECRET" in r_blk.text
        blk_out = capsys.readouterr().out
        assert "blocked:" in blk_out
        assert "1 secret" in blk_out
        assert FAKE_KEY not in blk_out


def test_start_ignores_dotenv_for_dry_run_allowlist_and_block_types_and_shows_banner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    orig_cwd = Path.cwd()
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        f"VAULT_DRY_RUN=true\nVAULT_ALLOWLIST_EXACT={FAKE_KEY}\nVAULT_BLOCK_TYPES=all\n",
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
        "VAULT_DRY_RUN",
        "VAULT_ALLOWLIST_EXACT",
        "VAULT_BLOCK_TYPES",
    )
    saved = {k: os.environ.get(k) for k in keys}
    # Even ambient env vars must not enable dry-run or allowlist for `vaultproxy start`
    monkeypatch.setenv("VAULT_DRY_RUN", "true")
    monkeypatch.setenv("VAULT_ALLOWLIST_EXACT", FAKE_KEY)
    monkeypatch.setenv("VAULT_BLOCK_TYPES", "all")
    try:
        with patch("uvicorn.run"):
            rc = main(["start", "--provider", "openai", "--port", "8125"])
        assert rc == 0
        assert settings.VAULT_DRY_RUN is False
        assert settings.VAULT_ALLOWLIST_EXACT == ""
        assert settings.VAULT_BLOCK_TYPES == ""
        out_default = capsys.readouterr().out
        assert "NOTHING IS PROTECTED" not in out_default

        # Explicit opt-in flags show loud banner warnings with NO raw allowlist values
        allow_file = tmp_path / "allow.txt"
        allow_file.write_text(f"# comment\n{FAKE_ALLOW_KEY}\n", encoding="utf-8")
        with patch("uvicorn.run"):
            rc2 = main(
                [
                    "start",
                    "--provider",
                    "openai",
                    "--port",
                    "8126",
                    "--dry-run",
                    "--allowlist",
                    FAKE_EMAIL,
                    "--allowlist-file",
                    str(allow_file),
                    "--block-types",
                    "SECRET,CARD",
                ]
            )
        assert rc2 == 0
        assert settings.VAULT_DRY_RUN is True
        assert FAKE_EMAIL in settings.VAULT_ALLOWLIST_EXACT
        assert FAKE_ALLOW_KEY in settings.VAULT_ALLOWLIST_EXACT
        assert settings.VAULT_BLOCK_TYPES == "CARD,SECRET"
        out_flags = capsys.readouterr().out
        assert "NOTHING IS PROTECTED" in out_flags
        assert "2 exact value(s)" in out_flags
        assert "weakens protection" in out_flags.lower()
        assert FAKE_EMAIL not in out_flags
        assert FAKE_ALLOW_KEY not in out_flags
        assert "CARD,SECRET" in out_flags
    finally:
        os.chdir(orig_cwd)
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        reload_settings()
