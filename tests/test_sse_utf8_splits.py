"""Regression tests for Issue 3: split multi-byte UTF-8 characters across SSE chunks."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator

import pytest

from vaultproxy.restore import (
    process_anthropic_sse_stream,
    process_responses_sse_stream,
    process_sse_stream,
)
from vaultproxy.vault import RequestVault


class _FakeStreamResp:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        for c in self._chunks:
            yield c

    async def aclose(self) -> None:
        self.closed = True


def _split_at_every_pos(raw: bytes, split_idx: int) -> list[bytes]:
    return [raw[:split_idx], raw[split_idx:]]


SAMPLES = [
    ("hindi", "मेरा पैन ABCPB1234F है"),
    ("bengali", "আমার নাম রাজেশ 😊"),
    ("emoji", "Hello 🔐🇮🇳🚀 world"),
]


@pytest.mark.parametrize("lang,text", SAMPLES)
@pytest.mark.parametrize("processor", ["chat", "responses", "anthropic"])
def test_sse_split_at_every_utf8_byte_position(lang: str, text: str, processor: str) -> None:
    if processor == "chat":
        sse = f'data: {json.dumps({"choices": [{"index": 0, "delta": {"content": text}}]}, ensure_ascii=False)}\n\ndata: [DONE]\n\n'
    elif processor == "responses":
        sse = f'event: response.output_text.delta\ndata: {json.dumps({"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": text}, ensure_ascii=False)}\n\ndata: [DONE]\n\n'
    else:
        sse = f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}, ensure_ascii=False)}\n\nevent: message_stop\ndata: {{"type": "message_stop"}}\n\n'

    raw = sse.encode("utf-8")

    async def _run() -> None:
        for split_idx in range(1, len(raw)):
            resp = _FakeStreamResp(_split_at_every_pos(raw, split_idx))
            vault = RequestVault()
            if processor == "chat":
                out = "".join([c async for c in process_sse_stream(resp, None, vault, "m")])
            elif processor == "responses":
                out = "".join([c async for c in process_responses_sse_stream(resp, vault)])
            else:
                out = "".join([c async for c in process_anthropic_sse_stream(resp, vault)])
            assert "\ufffd" not in out, f"{processor}/{lang} corrupted at byte {split_idx}: {out!r}"
            # Re-parse JSON payloads to verify exact original Unicode text survived.
            found = False
            for line in out.splitlines():
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    continue
                obj = json.loads(payload)
                if text in json.dumps(obj, ensure_ascii=False):
                    found = True
                    break
            assert found, f"{processor}/{lang} missing text at split {split_idx}: {out!r}"

    asyncio.run(_run())
