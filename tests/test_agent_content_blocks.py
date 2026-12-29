"""Tests for Task 1.6: Anthropic and OpenAI agent content blocks and opaque field protection."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import pytest

from vaultproxy.config import settings
from vaultproxy.content_inspector import (
    UninspectableContentError,
    inspect_request_content,
)
from vaultproxy.masking import MaskingEngine
from vaultproxy.restore import _restore_nested_strings_gated
from vaultproxy.vault import RequestVault


def _run_pipeline(payload: dict, *, route_style: str, production: bool = True) -> dict:
    profile = "production" if production else "development"
    policy = "block" if production else "allow"
    vault = RequestVault()
    with (
        patch.object(settings, "VAULT_PROFILE", profile),
        patch.object(settings, "NON_TEXT_POLICY", policy),
        patch.object(settings, "STRICT_MODE", production),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        insp = asyncio.run(
            inspect_request_content(payload, vault, route_style=route_style)
        )
        masked, *_ = asyncio.run(
            MaskingEngine(vault).mask_payload(
                insp.body_json, inject_system_in_messages=False
            )
        )
    return masked


def test_anthropic_server_tool_use_and_web_search_tool_result_inspected_and_masked() -> None:
    fake_pan = "ABCPB1234F"
    fake_email = "alice@example.com"
    encrypted_blob = "ENC_OPAQUE_ABCPB1234F_DO_NOT_TOUCH_SIG=="
    encrypted_idx = "IDX_OPAQUE_alice@example.com_DO_NOT_TOUCH=="
    sig_blob = "SIG_OPAQUE_ABCPB1234F_DO_NOT_TOUCH=="

    payload = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 256,
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "server_tool_use",
                        "id": "srvtoolu_1",
                        "name": "web_search",
                        "input": {"query": f"lookup {fake_pan}"},
                    },
                    {
                        "type": "web_search_tool_result",
                        "tool_use_id": "srvtoolu_1",
                        "content": [
                            {
                                "type": "web_search_result",
                                "title": f"Result for {fake_email}",
                                "url": "https://example.com/result",
                                "encrypted_content": encrypted_blob,
                            }
                        ],
                    },
                    {
                        "type": "text",
                        "text": f"Found info for {fake_pan}",
                        "citations": [
                            {
                                "type": "web_search_result_location",
                                "url": "https://example.com/result",
                                "cited_text": f"Quote with {fake_email}",
                                "encrypted_index": encrypted_idx,
                                "signature": sig_blob,
                            }
                        ],
                    },
                ],
            }
        ],
    }

    masked = _run_pipeline(payload, route_style="anthropic", production=True)
    blocks = masked["messages"][0]["content"]
    assert blocks[0]["type"] == "server_tool_use"
    assert fake_pan not in blocks[0]["input"]["query"]
    assert "[PAN_" in blocks[0]["input"]["query"]

    assert blocks[1]["type"] == "web_search_tool_result"
    ws_res = blocks[1]["content"][0]
    assert fake_email not in ws_res["title"]
    assert "[EMAIL_" in ws_res["title"]
    # Encrypted field MUST NEVER be altered
    assert ws_res["encrypted_content"] == encrypted_blob

    cite = blocks[2]["citations"][0]
    assert fake_email not in cite["cited_text"]
    assert cite["encrypted_index"] == encrypted_idx
    assert cite["signature"] == sig_blob


def test_anthropic_additional_server_and_mcp_blocks_supported() -> None:
    fake_email = "bob@example.org"
    payload = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 256,
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "code_execution_tool_result",
                        "tool_use_id": "srvtoolu_2",
                        "content": {
                            "type": "code_execution_result",
                            "stdout": f"email={fake_email}",
                            "stderr": "",
                            "return_code": 0,
                        },
                    },
                    {
                        "type": "bash_code_execution_tool_result",
                        "tool_use_id": "srvtoolu_3",
                        "content": {
                            "type": "bash_code_execution_result",
                            "stdout": f"user {fake_email}",
                            "stderr": "",
                            "return_code": 0,
                        },
                    },
                    {
                        "type": "mcp_tool_use",
                        "id": "mcptoolu_1",
                        "name": "search",
                        "server_name": "docs",
                        "input": {"q": fake_email},
                    },
                    {
                        "type": "mcp_tool_result",
                        "tool_use_id": "mcptoolu_1",
                        "is_error": False,
                        "content": [{"type": "text", "text": f"hit {fake_email}"}],
                    },
                    {
                        "type": "advisor_tool_result",
                        "tool_use_id": "srvtoolu_4",
                        "content": {
                            "type": "advisor_redacted_result",
                            "encrypted_content": "OPAQUE_ADV_bob@example.org",
                        },
                    },
                ],
            }
        ],
    }

    masked = _run_pipeline(payload, route_style="anthropic", production=True)
    blocks = masked["messages"][0]["content"]
    assert blocks[0]["type"] == "code_execution_tool_result"
    assert fake_email not in blocks[0]["content"]["stdout"]
    assert blocks[1]["type"] == "bash_code_execution_tool_result"
    assert fake_email not in blocks[1]["content"]["stdout"]
    assert blocks[2]["type"] == "mcp_tool_use"
    assert fake_email not in blocks[2]["input"]["q"]
    assert blocks[3]["type"] == "mcp_tool_result"
    assert fake_email not in blocks[3]["content"][0]["text"]
    assert blocks[4]["content"]["encrypted_content"] == "OPAQUE_ADV_bob@example.org"


def test_openai_responses_agent_items_supported_and_encrypted_untouched() -> None:
    fake_pan = "ABCPB1234F"
    enc_reasoning = "gAAAAAB_OPAQUE_ABCPB1234F_REASONING=="
    payload = {
        "model": "gpt-4.1",
        "input": [
            {
                "type": "web_search_call",
                "id": "ws_1",
                "status": "completed",
                "action": {"type": "search", "query": f"pan {fake_pan}"},
            },
            {
                "type": "file_search_call",
                "id": "fs_1",
                "queries": [f"find {fake_pan}"],
                "results": [{"text": f"match {fake_pan}"}],
            },
            {
                "type": "code_interpreter_call",
                "id": "ci_1",
                "code": f"print('{fake_pan}')",
                "outputs": [{"type": "logs", "logs": f"out {fake_pan}"}],
            },
            {
                "type": "mcp_call",
                "id": "mcp_1",
                "server_label": "srv",
                "name": "lookup",
                "arguments": json.dumps({"pan": fake_pan}),
                "output": f"found {fake_pan}",
            },
            {
                "type": "reasoning",
                "id": "rs_1",
                "summary": [{"type": "summary_text", "text": f"checking {fake_pan}"}],
                "encrypted_content": enc_reasoning,
            },
            {
                "type": "compaction",
                "id": "cmp_1",
                "encrypted_content": enc_reasoning,
            },
        ],
    }

    masked = _run_pipeline(payload, route_style="responses", production=True)
    items = masked["input"]
    assert fake_pan not in items[0]["action"]["query"]
    assert fake_pan not in items[1]["queries"][0]
    assert fake_pan not in items[1]["results"][0]["text"]
    assert fake_pan not in items[2]["code"]
    assert fake_pan not in items[2]["outputs"][0]["logs"]
    assert fake_pan not in items[3]["arguments"]
    assert fake_pan not in items[3]["output"]
    assert fake_pan not in items[4]["summary"][0]["text"]
    assert items[4]["encrypted_content"] == enc_reasoning
    assert items[5]["encrypted_content"] == enc_reasoning


def test_unknown_block_type_still_fails_closed() -> None:
    payload = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 64,
        "messages": [
            {"role": "assistant", "content": [{"type": "future_unknown_block", "text": "hi"}]}
        ],
    }
    with pytest.raises(UninspectableContentError) as exc_info:
        _run_pipeline(payload, route_style="anthropic", production=True)
    assert exc_info.value.status_code == 400


def test_restore_never_modifies_encrypted_or_signature_fields() -> None:
    vault = RequestVault()
    tok = vault.get_or_create_token("ABCPB1234F", "PAN")
    obj = {
        "content": [
            {
                "type": "web_search_tool_result",
                "content": [
                    {
                        "type": "web_search_result",
                        "title": f"Owner {tok}",
                        "encrypted_content": f"ENC_{tok}",
                        "signature": f"SIG_{tok}",
                        "encrypted_index": f"IDX_{tok}",
                    }
                ],
            }
        ]
    }
    restored, _ = _restore_nested_strings_gated(obj, vault)
    res = restored["content"][0]["content"][0]
    assert res["title"] == "Owner ABCPB1234F"
    assert res["encrypted_content"] == f"ENC_{tok}"
    assert res["signature"] == f"SIG_{tok}"
    assert res["encrypted_index"] == f"IDX_{tok}"
