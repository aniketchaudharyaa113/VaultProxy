"""Regression tests ensuring routing/ID fields skip context/heuristic masking while still masking known-format secrets."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.server import app


def _fake_sk() -> str:
    return "sk" + "-" + "proj-" + "ROUTING0123456789abcdef01"


def _fake_akia() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def _fake_ghp() -> str:
    return "gh" + "p_" + "9mN2pQ5rS8tU1vW4xY7zA0bC3dE6fG9hJ2kL"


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


def test_routing_and_id_fields_not_masked_by_context_or_slm() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Explain recursion."}],
        "prompt_cache_key": "session-2027-01-03-abc",
        "safety_identifier": "user_hash_9821abc",
        "previous_response_id": "resp_67c8a9b0c1d2e3f4",
        "idempotency_key": "idem-2027-01-03-xyz",
        "routing_key": "us-east-1-primary",
        "partition_key": "tenant-alpha",
        "thread_id": "thread_abc123",
        "assistant_id": "asst_abc123",
        "run_id": "run_abc123",
        "conversation": "conv_abc123def456",
        "client_request_id": "req-2027-01-03",
        "correlation_id": "corr-99887766",
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "span_id": "00f067aa0ba902b7",
        "metadata": {
            "cache_key": "v1-home",
            "session_id": "sess-abc-123",
            "trace_id": "tr-987",
        },
    }

    async def _spurious_slm(text: str) -> tuple[list[Span], bool, bool]:
        # Simulate an SLM falsely tagging the routing ID if sent to SLM.
        spans: list[Span] = []
        idx = text.find("session-2027-01-03-abc")
        if idx != -1:
            spans.append(Span(idx, idx + len("session-2027-01-03-abc"), "SECRET", 0.9, "slm"))
        return spans, False, True

    with (
        patch.object(settings, "GEMMA_BACKEND", "ollama"),
        patch("vaultproxy.masking.run_gemma_detection", side_effect=_spurious_slm),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        resp = client.post("/v1/chat/completions", json=payload)

    assert resp.status_code == 200
    sent = json.loads(captured[-1].content.decode("utf-8"))
    assert sent == payload


@pytest.mark.parametrize(
    "field,secret_val",
    [
        ("prompt_cache_key", _fake_sk()),
        ("safety_identifier", _fake_akia()),
        ("previous_response_id", _fake_ghp()),
        ("prompt_cache_key", "ABCPB1234F"),
        ("safety_identifier", "alice@example.com"),
        ("previous_response_id", "4111111111111111"),
    ],
)
def test_routing_and_id_fields_still_mask_known_format_secrets(
    field: str, secret_val: str
) -> None:
    captured: list[httpx.Request] = []
    client = _client()
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hi"}],
        field: secret_val,
    }
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 200
    sent_raw = captured[-1].content.decode("utf-8")
    assert secret_val not in sent_raw


def test_realistic_openai_responses_and_anthropic_requests_unchanged() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    openai_chat = {
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are a helpful coding assistant."},
            {"role": "user", "content": "Explain binary search briefly."},
        ],
        "prompt_cache_key": "session-2027-01-03-abc",
        "prompt_cache_retention": "24h",
        "safety_identifier": "user_hash_9821abc",
        "user": "acct-user-42",
        "service_tier": "auto",
        "reasoning_effort": "medium",
        "verbosity": "low",
        "store": False,
        "stream": False,
        "stream_options": {"include_usage": True},
        "parallel_tool_calls": True,
        "tool_choice": "auto",
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "answer",
                "strict": True,
                "schema": {
                    "type": "object",
                    "properties": {"summary": {"type": "string"}},
                    "required": ["summary"],
                    "additionalProperties": False,
                },
            },
        },
        "logit_bias": {"50256": -100, "12345": 2},
        "metadata": {"session_id": "sess-abc-123", "trace_id": "tr-987", "tenant": "acme", "cache_key": "v1-home"},
        "stop": ["\nEND", "STOP"],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "lookup_docs",
                    "description": "Search API reference docs by keyword.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "api_key": {"type": "string", "description": "Optional filter key name"},
                            "max_tokens": {"type": "integer"},
                            "query": {"type": "string"},
                        },
                        "required": ["query"],
                    },
                },
            }
        ],
        "modalities": ["text"],
        "prediction": {"type": "content", "content": "short draft"},
        "web_search_options": {"search_context_size": "medium"},
    }
    openai_responses = {
        "model": "gpt-4.1",
        "input": [{"role": "user", "content": [{"type": "input_text", "text": "Summarize this note."}]}],
        "instructions": "Be concise and clear.",
        "previous_response_id": "resp_67c8a9b0c1d2e3f4",
        "conversation": "conv_abc123def456",
        "prompt": {"id": "pmpt_abc123", "version": "3"},
        "prompt_cache_key": "resp-cache-2027-01-03",
        "safety_identifier": "safety_user_001",
        "reasoning": {"effort": "high", "summary": "concise"},
        "text": {"format": {"type": "text"}},
        "truncation": "auto",
        "service_tier": "default",
        "include": ["reasoning.encrypted_content"],
        "max_output_tokens": 1024,
        "store": True,
        "background": False,
        "metadata": {"request_id": "req-123", "workflow": "triage"},
    }
    anthropic_messages = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "system": [{"type": "text", "text": "You are a concise assistant.", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": "Write a haiku about clouds.",
                        "cache_control": {"type": "ephemeral", "ttl": "1h"},
                    }
                ],
            }
        ],
        "thinking": {"type": "enabled", "budget_tokens": 2048},
        "metadata": {"user_id": "user_2d3f4a5b6c7d"},
        "service_tier": "auto",
        "stop_sequences": ["\n\nHuman:", "DONE"],
        "tool_choice": {"type": "auto", "disable_parallel_tool_use": False},
        "container": {"id": "cnt_01abc123def456"},
        "mcp_servers": [{"type": "url", "url": "https://example.com/mcp", "name": "docs"}],
        "context_management": {"edits": [{"type": "clear_tool_uses_20250919"}]},
        "output_config": {"effort": "medium"},
    }

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        for route, body in (
            ("/v1/chat/completions", openai_chat),
            ("/v1/responses", openai_responses),
            ("/v1/messages", anthropic_messages),
        ):
            r = client.post(route, json=body)
            assert r.status_code == 200
            sent = json.loads(captured[-1].content.decode("utf-8"))
            assert sent == body, f"Normal request mutated on {route}: {sent}"
