"""Streaming restore tests for /v1/responses, /v1/messages, and Azure OpenAI."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app

FAKE_PAN = "ABCPB1234F"
FAKE_EMAIL = "alice.tester@example.com"


class _ChunkedByteStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _stream_resp(events: list[str], byte_step: int = 0) -> httpx.Response:
    raw = "".join(events).encode("utf-8")
    if byte_step > 0:
        chunks = [raw[i : i + byte_step] for i in range(0, len(raw), byte_step)]
    else:
        chunks = [ev.encode("utf-8") for ev in events]
    return httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=_ChunkedByteStream(chunks),
    )


def _parse_sse_events(body: str) -> list[tuple[str | None, str]]:
    """Parse SSE blocks into (event_name, data_str) pairs."""
    parsed: list[tuple[str | None, str]] = []
    for block in body.split("\n\n"):
        if not block.strip():
            continue
        ev_name: str | None = None
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                assert ev_name is None, f"Duplicate event line in SSE block: {block!r}"
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            parsed.append((ev_name, "\n".join(data_lines)))
    return parsed


def test_responses_sse_split_3_chunks_and_done_framing() -> None:
    # Split [PAN_1] across 3 chunks, followed by event: response.output_text.done
    events = [
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"Hi [P"}\n\n',
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"AN_"}\n\n',
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":"1]!"}\n\n',
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"m1","output_index":0,"content_index":0,"delta":" tail [EMA"}\n\n',
        'event: response.output_text.done\ndata: {"type":"response.output_text.done","item_id":"m1","output_index":0,"content_index":0,"text":"Hi [PAN_1]! tail [EMAIL_1]"}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _stream_resp(events)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/responses",
            json={"model": "gpt-4.1", "stream": True, "input": f"{FAKE_PAN} and {FAKE_EMAIL}"},
        )

    assert resp.status_code == 200
    assert FAKE_PAN in resp.text
    assert FAKE_EMAIL in resp.text
    assert "[PAN_1]" not in resp.text
    assert "[EMAIL_1]" not in resp.text

    # Ensure every event: label matches the JSON payload's "type" (no interleaved framing bug).
    for ev_name, data_str in _parse_sse_events(resp.text):
        if data_str == "[DONE]":
            continue
        obj = json.loads(data_str)
        if ev_name is not None:
            assert ev_name == obj.get("type"), f"Mismatched SSE event={ev_name!r} vs type={obj.get('type')!r}"


def test_responses_sse_split_function_call_arguments() -> None:
    events = [
        'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","item_id":"fc1","output_index":0,"content_index":0,"delta":"{\\"pan\\": \\"[PA"}\n\n',
        'event: response.function_call_arguments.delta\ndata: {"type":"response.function_call_arguments.delta","item_id":"fc1","output_index":0,"content_index":0,"delta":"N_1]\\"}"}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _stream_resp(events)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/responses",
            json={"model": "gpt-4.1", "stream": True, "input": f"PAN {FAKE_PAN}"},
        )
    assert resp.status_code == 200
    assert FAKE_PAN in resp.text
    assert "[PAN_1]" not in resp.text


def test_anthropic_sse_split_1char_and_input_json_framing() -> None:
    events = [
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"["}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"P"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"A"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"N"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"_"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"1"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"]"}}\n\n',
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"email\\":\\"[EMA"}}\n\n',
        'event: content_block_stop\ndata: {"type":"content_block_stop","index":1}\n\n',
        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _stream_resp(events, byte_step=7)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/messages",
            headers={"anthropic-version": "2023-06-01"},
            json={
                "model": "claude-3-5-sonnet-20241022",
                "max_tokens": 64,
                "stream": True,
                "messages": [{"role": "user", "content": f"{FAKE_PAN} and {FAKE_EMAIL}"}],
            },
        )
    assert resp.status_code == 200
    assert FAKE_PAN in resp.text
    assert "[PAN_1]" not in resp.text

    for ev_name, data_str in _parse_sse_events(resp.text):
        obj = json.loads(data_str)
        if ev_name is not None:
            assert ev_name == obj.get("type"), f"Mismatched SSE event={ev_name!r} vs type={obj.get('type')!r}"


def test_azure_sse_split_tool_call_arguments_and_text() -> None:
    events = [
        'data: {"choices":[{"index":0,"delta":{"content":"PAN=[P"}}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"AN"}}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"_1]"}}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"e\\":\\"[EM"}}]}}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"AIL_1]\\"}"}}]}}]}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _stream_resp(events, byte_step=11)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/openai/deployments/fake-deploy/chat/completions?api-version=2024-06-01",
            json={
                "stream": True,
                "messages": [{"role": "user", "content": f"{FAKE_PAN} {FAKE_EMAIL}"}],
            },
        )
    assert resp.status_code == 200
    assert FAKE_PAN in resp.text
    assert FAKE_EMAIL in resp.text
    assert "[PAN_1]" not in resp.text
    assert "[EMAIL_1]" not in resp.text
