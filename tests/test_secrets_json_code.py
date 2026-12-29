"""Tests for Task 1.1: secrets in parsed JSON payloads and JS/quoted assignments."""

from __future__ import annotations

import asyncio
import json

from vaultproxy.api import mask
from vaultproxy.masking import MaskingEngine
from vaultproxy.restore import restore_text
from vaultproxy.vault import RequestVault


def test_json_tool_result_masks_sensitive_key_values() -> None:
    fake_pw = "hunter2" + "hunter2"
    fake_api = "my_custom_" + "api_val_998877"
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": json.dumps(
                    {
                        "password": fake_pw,
                        "apiKey": fake_api,
                        "nested": {"db_pass": "s3cr3t" + "_pass_42"},
                        "ok": True,
                        "tokens": 1234,
                        "prompt_tokens": 512,
                        "key": "id",
                    }
                ),
            }
        ],
    }
    vault = RequestVault()
    masked, *_ = asyncio.run(MaskingEngine(vault).mask_payload(payload))
    tool_msg = next(m for m in masked["messages"] if m["role"] == "tool")
    tool_out = json.loads(tool_msg["content"])

    assert tool_out["password"] != fake_pw
    assert tool_out["password"].startswith("[SECRET_")
    assert tool_out["apiKey"] != fake_api
    assert tool_out["apiKey"].startswith("[SECRET_")
    assert tool_out["nested"]["db_pass"].startswith("[SECRET_")
    assert tool_out["ok"] is True
    assert tool_out["tokens"] == 1234
    assert tool_out["prompt_tokens"] == 512
    assert tool_out["key"] == "id"

    assert restore_text(tool_out["password"], vault) == fake_pw
    assert restore_text(tool_out["apiKey"], vault) == fake_api


def test_json_direct_dict_and_tool_schema_not_masked() -> None:
    fake_secret = "direct_" + "json_secret_555"
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "client_secret": fake_secret,
                        "has_password": False,
                        "total_tokens": 4200,
                        "key": "id",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "password": {"type": "string", "description": "User password"},
                                "api_key": {"type": "string"},
                            },
                            "required": ["password"],
                        },
                    }
                ),
            }
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "login",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "password": {"type": "string", "default": "placeholder_value"},
                            "apiKey": {"type": "string", "description": "API key"},
                        },
                    },
                },
            }
        ],
    }
    vault = RequestVault()
    # Note: user message content is a JSON string (not parsed unless tool/args/output),
    # so raw text detection handles it too!
    masked, *_ = asyncio.run(MaskingEngine(vault).mask_payload(payload))
    user_msg = next(m for m in masked["messages"] if m["role"] == "user")
    msg_content = user_msg["content"]
    assert fake_secret not in msg_content
    assert '"has_password": false' in msg_content
    assert '"total_tokens": 4200' in msg_content
    assert '"key": "id"' in msg_content
    assert '"description": "User password"' in msg_content
    # Tool schema definition must remain untouched
    assert masked["tools"] == payload["tools"]


def test_raw_text_quoted_kv_and_js_assignments() -> None:
    fake_js_key = "fake_js_" + "apikey_987654"
    fake_let_pw = "fake_let_" + "password_1234"
    fake_var_tok = "fake_var_" + "token_abcdef"
    fake_json_pw = "hunter2" + "hunter2"

    samples = [
        (f'const apiKey = "{fake_js_key}";', fake_js_key),
        (f"let dbPassword = '{fake_let_pw}';", fake_let_pw),
        (f'var authToken = "{fake_var_tok}"', fake_var_tok),
        (f'export const secretKey = "{fake_js_key}";', fake_js_key),
        (f'response: {{"password": "{fake_json_pw}"}}', fake_json_pw),
        (f"config = {{'client_secret': '{fake_let_pw}'}}", fake_let_pw),
    ]
    for text, secret in samples:
        masked, vault = mask(text)
        assert secret not in masked, f"Leaked in: {text!r} -> {masked!r}"
        assert "[SECRET_" in masked, f"Expected [SECRET_n] for: {text!r} -> {masked!r}"
        assert restore_text(masked, vault) == text


def test_raw_text_does_not_mask_benign_kv_or_schema() -> None:
    benign = [
        '{"key": "id"}',
        '{"key": "name"}',
        '{"password": true}',
        '{"tokens": 1234}',
        '{"prompt_tokens": "512"}',
        '{"token_count": "42"}',
        '{"password": "string"}',
        '{"api_key": "string"}',
        '{"type": "password"}',
        'const maxTokens = 1024;',
        'const hasPassword = false;',
    ]
    for text in benign:
        masked, vault = mask(text)
        assert masked == text, f"False positive on {text!r} -> {masked!r}"
        assert not vault.has_tokens


def test_json_function_call_output_and_arguments_masked() -> None:
    fake_pw = "tool_out_" + "pw_abc123"
    fake_tok = "arg_tok_" + "xyz987"
    payload = {
        "model": "gpt-4.1",
        "input": [
            {
                "type": "function_call",
                "name": "auth",
                "arguments": json.dumps({"auth_token": fake_tok, "retries": 3}),
            },
            {
                "type": "function_call_output",
                "call_id": "fc_1",
                "output": json.dumps({"password": fake_pw, "key": "id"}),
            },
        ],
    }
    vault = RequestVault()
    masked, *_ = asyncio.run(MaskingEngine(vault).mask_payload(payload))
    args = json.loads(masked["input"][0]["arguments"])
    out = json.loads(masked["input"][1]["output"])
    assert args["auth_token"].startswith("[SECRET_")
    assert args["retries"] == 3
    assert out["password"].startswith("[SECRET_")
    assert out["key"] == "id"
