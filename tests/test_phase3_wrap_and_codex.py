"""Failing-first tests for Phase 3 live-test fixes:
1. `vaultproxy wrap codex` ChatGPT-login detection (no token read/print), host guard, header allowlist.
2. `vaultproxy wrap` flags accepted before OR after <agent>, never silently ignored, respecting `--`.
3. Clean HTTP 426 response for Responses WebSocket upgrade attempts (keeping HTTP POST fallback).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import main
from vaultproxy.config import settings
from vaultproxy.content_inspector import (
    UninspectableContentError,
    inspect_request_content,
)
from vaultproxy.masking import MaskingEngine
from vaultproxy.server import _build_upstream_headers, _filter_query_string, app
from vaultproxy.vault import RequestVault
from vaultproxy.wrap import (
    _detect_codex_login_mode,
    _is_allowed_chatgpt_upstream,
    run_wrapped_agent,
)

FAKE_SECRET_SENTINEL = "sk-" + "must_never_be_printed_" + "9988776655"


def test_detect_codex_login_mode_without_reading_or_printing_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CODEX_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    # ChatGPT login mode
    auth_chatgpt = tmp_path / "chatgpt_auth.json"
    auth_chatgpt.write_text(
        json.dumps(
            {
                "auth_mode": "chatgpt",
                "tokens": {"access_token": FAKE_SECRET_SENTINEL, "refresh_token": "rt_secret"},
            }
        ),
        encoding="utf-8",
    )
    assert _detect_codex_login_mode(auth_path=auth_chatgpt) == "chatgpt"
    captured = capsys.readouterr()
    assert FAKE_SECRET_SENTINEL not in captured.out + captured.err

    # API key login mode
    auth_apikey = tmp_path / "apikey_auth.json"
    auth_apikey.write_text(
        json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": FAKE_SECRET_SENTINEL}),
        encoding="utf-8",
    )
    assert _detect_codex_login_mode(auth_path=auth_apikey) == "apikey"

    # Unknown/corrupt auth.json must fail closed as "unknown"
    auth_unknown = tmp_path / "unknown_auth.json"
    auth_unknown.write_text(json.dumps({"auth_mode": "mystery_oauth"}), encoding="utf-8")
    assert _detect_codex_login_mode(auth_path=auth_unknown) == "unknown"

    auth_corrupt = tmp_path / "corrupt_auth.json"
    auth_corrupt.write_text("{not valid json", encoding="utf-8")
    assert _detect_codex_login_mode(auth_path=auth_corrupt) == "unknown"

    # CODEX_API_KEY env overrides auth.json
    monkeypatch.setenv("CODEX_API_KEY", FAKE_SECRET_SENTINEL)
    assert _detect_codex_login_mode(auth_path=auth_chatgpt) == "apikey"


def test_chatgpt_host_allowlist_and_wrap_codex_routing_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _is_allowed_chatgpt_upstream("https://chatgpt.com/backend-api/codex") is True
    assert _is_allowed_chatgpt_upstream("https://chatgpt.com/backend-api/codex/") is True
    assert _is_allowed_chatgpt_upstream("https://api.openai.com/v1") is False
    assert _is_allowed_chatgpt_upstream("https://evil.example/backend-api/codex") is False
    assert _is_allowed_chatgpt_upstream("https://chatgpt.com.evil.example/backend-api/codex") is False
    assert _is_allowed_chatgpt_upstream("http://chatgpt.com/backend-api/codex") is False
    assert _is_allowed_chatgpt_upstream("https://chatgpt.com/other") is False
    assert _is_allowed_chatgpt_upstream("http://127.0.0.1:9999/backend-api/codex") is False
    assert (
        _is_allowed_chatgpt_upstream(
            "http://127.0.0.1:9999/backend-api/codex", allow_loopback=True
        )
        is True
    )
    assert (
        _is_allowed_chatgpt_upstream(
            "https://evil.example/backend-api/codex", allow_loopback=True
        )
        is False
    )

    codex_home = tmp_path / "codex_home"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps({"auth_mode": "chatgpt", "tokens": {"access_token": FAKE_SECRET_SENTINEL}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    monkeypatch.delenv("CODEX_API_KEY", raising=False)
    monkeypatch.delenv("VAULT_ALLOW_LOOPBACK_UPSTREAM", raising=False)

    # Non-chatgpt.com upstream MUST be rejected with clear API-key guidance
    rc = run_wrapped_agent(
        "codex",
        ["exec", "hi"],
        upstream="https://evil.example/backend-api/codex",
        command_override="python3",
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "chatgpt.com" in err
    assert "API key" in err or "OPENAI_API_KEY" in err
    assert FAKE_SECRET_SENTINEL not in err

    # Unknown auth_mode MUST fail closed with API-key guidance
    (codex_home / "auth.json").write_text(json.dumps({"auth_mode": "weird"}), encoding="utf-8")
    rc2 = run_wrapped_agent("codex", ["exec", "hi"], command_override="python3")
    assert rc2 == 2
    err2 = capsys.readouterr().err
    assert "API key" in err2 or "OPENAI_API_KEY" in err2


def test_server_blocks_chatgpt_token_to_non_chatgpt_host() -> None:
    hdrs_in = {
        "authorization": f"Bearer {FAKE_SECRET_SENTINEL}",
        "chatgpt-account-id": "acct-fake-1",
        "originator": "codex_cli_rs",
    }
    # Allowed to https://chatgpt.com/backend-api/codex
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.dict(os.environ, {"VAULT_CHATGPT_HOST_ONLY": "1"}, clear=False),
    ):
        ok_hdrs = _build_upstream_headers(
            hdrs_in,
            extra_header_allowlist=("chatgpt-account-id", "originator"),
            server_host="127.0.0.1",
            target_upstream_url="https://chatgpt.com/backend-api/codex/responses",
        )
        assert ok_hdrs.get("authorization") == f"Bearer {FAKE_SECRET_SENTINEL}"
        assert ok_hdrs.get("chatgpt-account-id") == "acct-fake-1"
        assert ok_hdrs.get("originator") == "codex_cli_rs"

        # Blocked to non-chatgpt.com host
        bad_hdrs = _build_upstream_headers(
            hdrs_in,
            extra_header_allowlist=("chatgpt-account-id", "originator"),
            server_host="127.0.0.1",
            target_upstream_url="https://evil.example/backend-api/codex/responses",
        )
        assert "authorization" not in bad_hdrs
        assert "chatgpt-account-id" not in bad_hdrs
        assert "originator" not in bad_hdrs


@pytest.mark.parametrize("position", ["before", "after"])
def test_wrap_accepts_all_protection_flags_before_and_after_agent_and_respects_double_dash(
    tmp_path: Path, position: str
) -> None:
    env_file = tmp_path / "app.env"
    env_file.write_text("SVC_TOK=cobalt_quartz_9941_maple\n", encoding="utf-8")
    allow_file = tmp_path / "allow.txt"
    allow_file.write_text("public_demo_key_123\n", encoding="utf-8")

    vp_flags = [
        "--upstream", "https://api.anthropic.com/v1",
        "--block-types", "SECRET,CARD",
        "--dry-run",
        "--allowlist", "alice@example.com",
        "--allowlist-file", str(allow_file),
        "--protect-env", str(env_file),
        "--strict",
        "--port", "8765",
    ]
    if position == "before":
        argv = ["wrap", *vp_flags, "claude", "--", "--dry-run", "--block-types", "raw-agent-arg"]
    else:
        argv = ["wrap", "claude", *vp_flags, "--", "--dry-run", "--block-types", "raw-agent-arg"]

    with patch("vaultproxy.wrap.run_wrapped_agent", return_value=0) as mock_wrap:
        rc = main(argv)

    assert rc == 0
    assert mock_wrap.call_count == 1
    call_args, call_kwargs = mock_wrap.call_args
    assert call_args[0] == "claude"
    # Everything after `--` passes verbatim to the agent, nothing before `--` leaks to it
    assert call_args[1] == ["--dry-run", "--block-types", "raw-agent-arg"]
    assert call_kwargs["upstream"] == "https://api.anthropic.com/v1"
    assert call_kwargs["block_types"] == "CARD,SECRET"
    assert call_kwargs["dry_run"] is True
    assert call_kwargs["protect_env"] == str(env_file)
    assert call_kwargs["strict"] is True
    assert call_kwargs["port"] == 8765
    assert "alice@example.com" in call_kwargs["allowlist_exact"]
    assert "public_demo_key_123" in call_kwargs["allowlist_exact"]


def test_wrap_rejects_duplicate_or_missing_value_flags_after_agent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("vaultproxy.wrap.run_wrapped_agent") as mock_wrap:
        assert (
            main(["wrap", "--upstream", "https://a.example/v1", "claude", "--upstream", "https://b.example/v1"])
            == 2
        )
        assert main(["wrap", "claude", "--block-types"]) == 2
        assert main(["wrap", "--block-types", "SECRET", "claude", "--block-types", "CARD"]) == 2
        assert main(["wrap", "claude", "--port", "notanint"]) == 2
        assert not mock_wrap.called
    err = capsys.readouterr().err
    assert err


def test_responses_websocket_upgrade_returns_clean_426() -> None:
    client = TestClient(app)
    resp = client.get(
        "/v1/responses",
        headers={"Connection": "Upgrade", "Upgrade": "websocket"},
    )
    assert resp.status_code == 426
    body = resp.json()
    assert body["error"]["code"] == "websocket_not_supported"
    assert "POST /v1/responses" in body["error"]["message"]


def test_models_query_filter_allows_client_version_and_drops_secrets() -> None:
    assert _filter_query_string("client_version=0.177.4") == "client_version=0.177.4"
    assert (
        _filter_query_string("client_version=0.177.4-alpha.1")
        == "client_version=0.177.4-alpha.1"
    )
    # Secrets, keys, and suspicious values must be dropped
    assert _filter_query_string(f"client_version={FAKE_SECRET_SENTINEL}") == ""
    assert _filter_query_string("client_version=1.2.3-AKIAIOSFODNN7EXAMPLE") == ""
    assert _filter_query_string(f"api_key={FAKE_SECRET_SENTINEL}&client_version=0.177.4") == (
        "client_version=0.177.4"
    )
    # Very long numeric segments (e.g., card-like) must be dropped
    assert _filter_query_string("client_version=4111.1111.1111.1111") == ""


def test_responses_uninspectable_top_level_item_omission_uses_message_wrapper() -> None:
    import asyncio

    payload = {
        "model": "gpt-5",
        "input": [{"type": "future_codex_item", "payload": "hello"}],
    }
    vault = RequestVault()
    # In development allow mode, omission placeholder MUST be a valid message item,
    # never a bare top-level {"type": "input_text", ...}.
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "NON_TEXT_POLICY", "allow"),
        patch.object(settings, "STRICT_MODE", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        insp = asyncio.run(inspect_request_content(payload, vault, route_style="responses"))
    assert len(insp.body_json["input"]) == 1
    item = insp.body_json["input"][0]
    assert item["type"] == "message"
    assert item["role"] == "user"
    assert isinstance(item["content"], list)
    assert item["content"][0]["type"] == "input_text"
    assert "omitted" in item["content"][0]["text"]

    # In production block mode, unknown top-level items still fail closed (HTTP 400).
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        with pytest.raises(UninspectableContentError) as exc_info:
            asyncio.run(inspect_request_content(payload, RequestVault(), route_style="responses"))
    assert exc_info.value.status_code == 400


def test_responses_codex_input_item_types_inspected_and_masked() -> None:
    import asyncio

    fake_pan = "ABCPB1234F"
    enc_blob = "gAAAAAB_OPAQUE_ABCPB1234F_AGENT=="
    payload = {
        "model": "gpt-5",
        "input": [
            {
                "type": "additional_tools",
                "tools": [{"type": "function", "name": "lookup", "description": f"pan {fake_pan}"}],
            },
            {
                "type": "agent_message",
                "author": "root",
                "recipient": "worker",
                "content": [{"type": "input_text", "text": f"Check {fake_pan}"}],
                "encrypted_content": enc_blob,
            },
            {
                "type": "apply_patch_call",
                "call_id": "ap_1",
                "operation": {"type": "update_file", "path": "a.txt", "diff": f"+{fake_pan}"},
            },
            {
                "type": "apply_patch_call_output",
                "call_id": "ap_1",
                "status": "completed",
                "output": f"Patched {fake_pan}",
            },
        ],
    }
    vault = RequestVault()
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        insp = asyncio.run(inspect_request_content(payload, vault, route_style="responses"))
        masked, *_ = asyncio.run(
            MaskingEngine(vault).mask_payload(insp.body_json, inject_system_in_messages=False)
        )
    items = masked["input"]
    assert [it["type"] for it in items] == [
        "additional_tools",
        "agent_message",
        "apply_patch_call",
        "apply_patch_call_output",
    ]
    assert fake_pan not in items[0]["tools"][0]["description"]
    assert fake_pan not in items[1]["content"][0]["text"]
    assert items[1]["encrypted_content"] == enc_blob
    assert fake_pan not in items[2]["operation"]["diff"]
    assert fake_pan not in items[3]["output"]

    # Nested uninspectable block inside agent_message.content must still fail closed.
    bad_payload = {
        "model": "gpt-5",
        "input": [
            {
                "type": "agent_message",
                "content": [{"type": "future_nested_widget", "data": "x"}],
            }
        ],
    }
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        with pytest.raises(UninspectableContentError) as exc_info:
            asyncio.run(inspect_request_content(bad_payload, RequestVault(), route_style="responses"))
    assert exc_info.value.status_code == 400
