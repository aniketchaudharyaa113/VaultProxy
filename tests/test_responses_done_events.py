"""Regression tests for Issue 7: all Responses .done events and response.completed restored."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator

from vaultproxy.restore import process_responses_sse_stream
from vaultproxy.vault import RequestVault


class _FakeStreamResp:
    def __init__(self, events: list[str]) -> None:
        self._events = events

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        for ev in self._events:
            yield ev.encode("utf-8")

    async def aclose(self) -> None:
        return None


def test_responses_sse_restores_output_item_done_other_done_and_completed() -> None:
    vault = RequestVault()
    t_pan = vault.get_or_create_token("ABCPB1234F", "PAN")
    t_secret = vault.get_or_create_token('v"1\n2', "SECRET")

    events = [
        "event: response.output_item.done\n"
        f'data: {json.dumps({"type": "response.output_item.done", "output_index": 0, "item": {"type": "function_call", "name": "lookup", "arguments": json.dumps({"pan": t_pan, "sec": t_secret})}})}\n\n',
        "event: response.content_part.done\n"
        f'data: {json.dumps({"type": "response.content_part.done", "item_id": "m1", "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": f"PAN={t_pan}"}})}\n\n',
        "event: response.completed\n"
        f'data: {json.dumps({"type": "response.completed", "response": {"output": [{"type": "function_call", "arguments": json.dumps({"pan": t_pan, "sec": t_secret})}]}})}\n\n',
        "data: [DONE]\n\n",
    ]

    async def _run() -> str:
        return "".join([c async for c in process_responses_sse_stream(_FakeStreamResp(events), vault)])

    out = asyncio.run(_run())
    assert t_pan not in out
    assert t_secret not in out

    parsed_blocks = []
    for block in out.split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload != "[DONE]":
                    parsed_blocks.append(json.loads(payload))

    item_done = next(o for o in parsed_blocks if o["type"] == "response.output_item.done")
    assert json.loads(item_done["item"]["arguments"]) == {"pan": "ABCPB1234F", "sec": 'v"1\n2'}

    part_done = next(o for o in parsed_blocks if o["type"] == "response.content_part.done")
    assert part_done["part"]["text"] == "PAN=ABCPB1234F"

    completed = next(o for o in parsed_blocks if o["type"] == "response.completed")
    assert json.loads(completed["response"]["output"][0]["arguments"]) == {
        "pan": "ABCPB1234F",
        "sec": 'v"1\n2',
    }
