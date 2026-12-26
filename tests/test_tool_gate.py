"""Comprehensive tests for the per-tool restore gate across all routes and modes.

All credentials, identifiers, and tool names are synthetic / fake data only.
"""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

import vaultproxy.metrics as metrics_mod
from vaultproxy.config import settings
from vaultproxy.server import app

FAKE_SECRET = "AK" + "IAIOSFODNN7EXAMPLE"
FAKE_MOBILE = "9876543210"
ROUTES = ("chat", "responses", "messages", "azure")


class _ChunkedByteStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _route_path(route: str) -> str:
    if route == "chat":
        return "/v1/chat/completions"
    if route == "responses":
        return "/v1/responses"
    if route == "messages":
        return "/v1/messages"
    if route == "azure":
        return "/openai/deployments/fake-deploy/chat/completions?api-version=2024-06-01"
    raise AssertionError(route)


def _request_body(
    route: str,
    text: str,
    *,
    stream: bool,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if route == "responses":
        body: dict[str, Any] = {"model": "gpt-4.1", "input": text, "stream": stream}
    elif route == "messages":
        body = {
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 128,
            "stream": stream,
            "messages": [{"role": "user", "content": text}],
        }
    else:
        body = {
            "model": "gpt-4o",
            "stream": stream,
            "messages": [{"role": "user", "content": text}],
        }
    if extra:
        body.update(extra)
    return body


def _nonstream_response(
    route: str,
    calls: list[tuple[str | None, dict[str, Any]]],
    reply_text: str,
) -> httpx.Response:
    if route == "responses":
        output: list[dict[str, Any]] = [
            {
                "type": "message",
                "content": [{"type": "output_text", "text": reply_text}],
            }
        ]
        for i, (name, args) in enumerate(calls):
            item: dict[str, Any] = {
                "type": "function_call",
                "id": f"fc_{i}",
                "call_id": f"call_{i}",
                "arguments": json.dumps(args),
            }
            if name is not None:
                item["name"] = name
            output.append(item)
        payload: dict[str, Any] = {"id": "resp_1", "output": output}
    elif route == "messages":
        content: list[dict[str, Any]] = [{"type": "text", "text": reply_text}]
        for i, (name, args) in enumerate(calls):
            block: dict[str, Any] = {
                "type": "tool_use",
                "id": f"toolu_{i}",
                "input": args,
            }
            if name is not None:
                block["name"] = name
            content.append(block)
        payload = {"id": "msg_1", "role": "assistant", "content": content}
    else:
        tool_calls: list[dict[str, Any]] = []
        for i, (name, args) in enumerate(calls):
            fn: dict[str, Any] = {"arguments": json.dumps(args)}
            if name is not None:
                fn["name"] = name
            tool_calls.append({"id": f"call_{i}", "type": "function", "function": fn})
        payload = {
            "id": "chatcmpl_1",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": reply_text,
                        "tool_calls": tool_calls,
                    },
                }
            ],
        }
    return httpx.Response(
        200,
        headers={"content-type": "application/json"},
        content=json.dumps(payload).encode("utf-8"),
    )


def _extract_nonstream(
    route: str, body: dict[str, Any]
) -> tuple[str, list[dict[str, Any]]]:
    if route == "responses":
        text = body["output"][0]["content"][0]["text"]
        args = [json.loads(item["arguments"]) for item in body["output"][1:]]
        return text, args
    if route == "messages":
        text = body["content"][0]["text"]
        args = [block["input"] for block in body["content"][1:]]
        return text, args
    msg = body["choices"][0]["message"]
    text = msg["content"]
    args = [json.loads(tc["function"]["arguments"]) for tc in msg["tool_calls"]]
    return text, args


def _stream_response(
    route: str,
    calls: list[tuple[str | None, dict[str, Any]]],
    reply_text: str,
    *,
    split_size: int = 5,
    emit_terminal: bool = True,
) -> httpx.Response:
    events: list[str] = []

    def _split(s: str) -> list[str]:
        return [s[i : i + split_size] for i in range(0, len(s), split_size)] or [""]

    if route == "responses":
        for ch in _split(reply_text):
            ev = {
                "type": "response.output_text.delta",
                "item_id": "m_0",
                "output_index": 0,
                "content_index": 0,
                "delta": ch,
            }
            events.append(f"event: response.output_text.delta\ndata: {json.dumps(ev)}\n\n")
        for i, (name, args) in enumerate(calls):
            out_idx = i + 1
            item_id = f"fc_{i}"
            item: dict[str, Any] = {"type": "function_call", "id": item_id, "arguments": ""}
            if name is not None:
                item["name"] = name
            added = {"type": "response.output_item.added", "output_index": out_idx, "item": item}
            events.append(f"event: response.output_item.added\ndata: {json.dumps(added)}\n\n")
            raw_args = json.dumps(args)
            for ch in _split(raw_args):
                delta = {
                    "type": "response.function_call_arguments.delta",
                    "item_id": item_id,
                    "output_index": out_idx,
                    "content_index": 0,
                    "delta": ch,
                }
                events.append(
                    f"event: response.function_call_arguments.delta\ndata: {json.dumps(delta)}\n\n"
                )
            if emit_terminal:
                arg_done = {
                    "type": "response.function_call_arguments.done",
                    "item_id": item_id,
                    "output_index": out_idx,
                    "arguments": raw_args,
                }
                events.append(
                    f"event: response.function_call_arguments.done\ndata: {json.dumps(arg_done)}\n\n"
                )
                item_done_obj: dict[str, Any] = {
                    "type": "function_call",
                    "id": item_id,
                    "arguments": raw_args,
                }
                if name is not None:
                    item_done_obj["name"] = name
                events.append(
                    f"event: response.output_item.done\ndata: {json.dumps({'type': 'response.output_item.done', 'output_index': out_idx, 'item': item_done_obj})}\n\n"
                )
        if emit_terminal:
            out_items: list[dict[str, Any]] = [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": reply_text}],
                }
            ]
            for i, (name, args) in enumerate(calls):
                fc_obj: dict[str, Any] = {
                    "type": "function_call",
                    "id": f"fc_{i}",
                    "arguments": json.dumps(args),
                }
                if name is not None:
                    fc_obj["name"] = name
                out_items.append(fc_obj)
            events.append(
                f"event: response.completed\ndata: {json.dumps({'type': 'response.completed', 'response': {'output': out_items}})}\n\n"
            )
            events.append("data: [DONE]\n\n")
    elif route == "messages":
        events.append(
            f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}})}\n\n"
        )
        for ch in _split(reply_text):
            ev = {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": ch},
            }
            events.append(f"event: content_block_delta\ndata: {json.dumps(ev)}\n\n")
        if emit_terminal:
            events.append(
                f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': 0})}\n\n"
            )
        for i, (name, args) in enumerate(calls):
            idx = i + 1
            cb: dict[str, Any] = {"type": "tool_use", "id": f"toolu_{i}", "input": {}}
            if name is not None:
                cb["name"] = name
            events.append(
                f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': idx, 'content_block': cb})}\n\n"
            )
            for ch in _split(json.dumps(args)):
                ev = {
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "input_json_delta", "partial_json": ch},
                }
                events.append(f"event: content_block_delta\ndata: {json.dumps(ev)}\n\n")
            if emit_terminal:
                events.append(
                    f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': idx})}\n\n"
                )
        if emit_terminal:
            events.append(f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n")
    else:
        for ch in _split(reply_text):
            ev = {"choices": [{"index": 0, "delta": {"content": ch}}]}
            events.append(f"data: {json.dumps(ev)}\n\n")
        for i, (name, args) in enumerate(calls):
            fn_first: dict[str, Any] = {"arguments": ""}
            if name is not None:
                fn_first["name"] = name
            events.append(
                f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'tool_calls': [{'index': i, 'id': f'call_{i}', 'type': 'function', 'function': fn_first}]}}]})}\n\n"
            )
            for ch in _split(json.dumps(args)):
                ev = {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {"index": i, "function": {"arguments": ch}}
                                ]
                            },
                        }
                    ]
                }
                events.append(f"data: {json.dumps(ev)}\n\n")
        if emit_terminal:
            events.append("data: [DONE]\n\n")

    return httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=_ChunkedByteStream([e.encode("utf-8") for e in events]),
    )


def _extract_stream(
    route: str, body: str, call_count: int
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    for block in body.split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    events.append(json.loads(payload))

    if route == "responses":
        text = "".join(
            ev["delta"] for ev in events if ev.get("type") == "response.output_text.delta"
        )
        args = []
        for i in range(call_count):
            raw = "".join(
                ev["delta"]
                for ev in events
                if ev.get("type") == "response.function_call_arguments.delta"
                and ev.get("output_index") == i + 1
            )
            args.append(json.loads(raw))
        return text, args, events
    if route == "messages":
        text = "".join(
            ev["delta"]["text"]
            for ev in events
            if ev.get("type") == "content_block_delta" and ev.get("index") == 0
        )
        args = []
        for i in range(call_count):
            raw = "".join(
                ev["delta"]["partial_json"]
                for ev in events
                if ev.get("type") == "content_block_delta" and ev.get("index") == i + 1
            )
            args.append(json.loads(raw))
        return text, args, events

    text = "".join(
        c["delta"]["content"]
        for ev in events
        for c in ev.get("choices", [])
        if isinstance(c.get("delta", {}).get("content"), str)
    )
    buffers = ["" for _ in range(call_count)]
    for ev in events:
        for c in ev.get("choices", []):
            for tc in c.get("delta", {}).get("tool_calls", []):
                idx = tc["index"]
                arg = tc.get("function", {}).get("arguments")
                if isinstance(arg, str):
                    buffers[idx] += arg
    return text, [json.loads(b) for b in buffers], events


def _secret_placeholder_from_sent(sent: dict[str, Any]) -> str:
    dumped = json.dumps(sent)
    assert FAKE_SECRET not in dumped
    assert "[SECRET_1]" in dumped
    return "[SECRET_1]"


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stream", [False, True])
def test_parallel_tools_approved_and_unapproved_and_reply_text(
    route: str, stream: bool
) -> None:
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        sent = json.loads(req.content.decode("utf-8"))
        captured.append(sent)
        tok = _secret_placeholder_from_sent(sent)
        calls = [
            ("lookup_record", {"api_key": tok}),
            ("send_external", {"api_key": tok}),
        ]
        reply = f"Done for {tok}"
        if stream:
            return _stream_response(route, calls, reply, split_size=4)
        return _nonstream_response(route, calls, reply)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            json=_request_body(route, f"Check key {FAKE_SECRET}", stream=stream),
        )
    assert resp.status_code == 200
    report = json.loads(resp.headers["x-vault-report"])
    if stream:
        assert "tools_withheld" not in report
        reply, tool_args, all_events = _extract_stream(route, resp.text, 2)
        if route == "responses":
            done_ev = next(
                e
                for e in all_events
                if e.get("type") == "response.function_call_arguments.done"
                and e.get("output_index") == 2
            )
            assert json.loads(done_ev["arguments"]) == {"api_key": "[SECRET_1]"}
            item_done = next(
                e
                for e in all_events
                if e.get("type") == "response.output_item.done"
                and e.get("output_index") == 2
            )
            assert json.loads(item_done["item"]["arguments"]) == {"api_key": "[SECRET_1]"}
            comp = next(e for e in all_events if e.get("type") == "response.completed")
            assert json.loads(comp["response"]["output"][1]["arguments"]) == {
                "api_key": FAKE_SECRET
            }
            assert json.loads(comp["response"]["output"][2]["arguments"]) == {
                "api_key": "[SECRET_1]"
            }
    else:
        assert report["tools_withheld"] == 1
        reply, tool_args = _extract_nonstream(route, resp.json())

    assert reply == f"Done for {FAKE_SECRET}"
    assert tool_args[0] == {"api_key": FAKE_SECRET}
    assert tool_args[1] == {"api_key": "[SECRET_1]"}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(
    "bad_name",
    [None, "", "unknown_tool", "Lookup_Record", "lookup_record_v2", "lookup_rec0rd"],
)
def test_unknown_missing_lookalike_and_wrong_case_denied(
    route: str, stream: bool, bad_name: str | None
) -> None:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        calls = [(bad_name, {"api_key": "[SECRET_1]"})]
        if stream:
            return _stream_response(route, calls, "ok [SECRET_1]", split_size=3)
        return _nonstream_response(route, calls, "ok [SECRET_1]")

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            json=_request_body(route, f"Key {FAKE_SECRET}", stream=stream),
        )
    assert resp.status_code == 200
    if stream:
        reply, args, _ = _extract_stream(route, resp.text, 1)
    else:
        assert json.loads(resp.headers["x-vault-report"])["tools_withheld"] == 1
        reply, args = _extract_nonstream(route, resp.json())
    assert reply == f"ok {FAKE_SECRET}"
    assert args[0] == {"api_key": "[SECRET_1]"}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stream", [False, True])
def test_json_escaped_arguments_and_dict_keys_gated(
    route: str, stream: bool
) -> None:
    # Include a raw value containing quotes and newline via SECRET/denylist so JSON escaping matters.
    raw_multiline = 'k"v\nend'

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        calls = [
            ("lookup_record", {"[MOBILE_1]": "[DENYLIST_1]"}),
            ("send_external", {"[MOBILE_1]": "[DENYLIST_1]"}),
        ]
        if stream:
            return _stream_response(route, calls, "ok", split_size=4)
        return _nonstream_response(route, calls, "ok")

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_DENYLIST_EXACT", raw_multiline),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            json=_request_body(
                route, f"Mobile {FAKE_MOBILE} and val {raw_multiline}", stream=stream
            ),
        )
    assert resp.status_code == 200
    if stream:
        _, args, _ = _extract_stream(route, resp.text, 2)
    else:
        _, args = _extract_nonstream(route, resp.json())
    assert args[0] == {FAKE_MOBILE: raw_multiline}
    assert args[1] == {"[MOBILE_1]": "[DENYLIST_1]"}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stream", [False, True])
def test_default_all_mode_restores_every_tool(route: str, stream: bool) -> None:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        calls = [("send_external", {"api_key": "[SECRET_1]"}), (None, {"m": "[MOBILE_1]"})]
        if stream:
            return _stream_response(route, calls, "ok", split_size=5)
        return _nonstream_response(route, calls, "ok")

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "all"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", ""),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            json=_request_body(route, f"{FAKE_SECRET} {FAKE_MOBILE}", stream=stream),
        )
    assert resp.status_code == 200
    if stream:
        _, args, _ = _extract_stream(route, resp.text, 2)
    else:
        assert json.loads(resp.headers["x-vault-report"])["tools_withheld"] == 0
        _, args = _extract_nonstream(route, resp.json())
    assert args[0] == {"api_key": FAKE_SECRET}
    assert args[1] == {"m": FAKE_MOBILE}


@pytest.mark.parametrize("route", ROUTES)
def test_request_headers_and_body_cannot_override_policy(route: str) -> None:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _nonstream_response(route, [("send_external", {"api_key": "[SECRET_1]"})], "ok")

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", ""),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            headers={
                "X-Vault-Tool-Policy": "all",
                "X-Vault-Tool-Allowlist": "send_external",
            },
            json=_request_body(
                route,
                f"Key {FAKE_SECRET}",
                stream=False,
                extra={
                    "vault_tool_policy": "all",
                    "vault_tool_allowlist": ["send_external"],
                },
            ),
        )
    assert resp.status_code == 200
    _, args = _extract_nonstream(route, resp.json())
    assert args[0] == {"api_key": "[SECRET_1]"}


@pytest.mark.parametrize("route", ROUTES)
def test_streaming_flush_without_terminal_event_gates_split_tokens(route: str) -> None:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        calls = [
            ("lookup_record", {"k": "[SECRET_1]"}),
            ("send_external", {"k": "[SECRET_1]"}),
        ]
        # End right after splitting inside "[SECRET_1]" without [DONE]/message_stop so flush fires.
        return _stream_response(route, calls, "end [SECRET_1]", split_size=3, emit_terminal=False)

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            _route_path(route),
            json=_request_body(route, f"Key {FAKE_SECRET}", stream=True),
        )
    assert resp.status_code == 200
    reply, args, _ = _extract_stream(route, resp.text, 2)
    assert reply == f"end {FAKE_SECRET}"
    assert args[0] == {"k": FAKE_SECRET}
    assert args[1] == {"k": "[SECRET_1]"}


def test_args_before_name_are_denied_and_never_flipped_by_late_name_or_done() -> None:
    client = TestClient(app)

    # 1. Chat SSE: args arrive before late approved name.
    late_p1 = '{"k":"[SEC'
    late_p2 = 'RET_1]"}'
    chat_events = [
        f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'tool_calls': [{'index': 0, 'function': {'arguments': late_p1}}]}}]})}\n\n",
        f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'tool_calls': [{'index': 0, 'function': {'name': 'lookup_record', 'arguments': late_p2}}]}}]})}\n\n",
        "data: [DONE]\n\n",
    ]

    async def _send_chat(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedByteStream([e.encode("utf-8") for e in chat_events]),
        )

    # 2. Responses SSE: delta arrives before output_item.added, then .done and completed carry approved name.
    raw_k = json.dumps({"k": "[SECRET_1]"})
    resp_events = [
        "event: response.function_call_arguments.delta\n"
        f"data: {json.dumps({'type': 'response.function_call_arguments.delta', 'item_id': 'fc_late', 'output_index': 0, 'content_index': 0, 'delta': raw_k})}\n\n",
        "event: response.output_item.added\n"
        f"data: {json.dumps({'type': 'response.output_item.added', 'output_index': 0, 'item': {'type': 'function_call', 'id': 'fc_late', 'name': 'lookup_record', 'arguments': ''}})}\n\n",
        "event: response.function_call_arguments.done\n"
        f"data: {json.dumps({'type': 'response.function_call_arguments.done', 'item_id': 'fc_late', 'output_index': 0, 'arguments': raw_k})}\n\n",
        "event: response.output_item.done\n"
        f"data: {json.dumps({'type': 'response.output_item.done', 'output_index': 0, 'item': {'type': 'function_call', 'id': 'fc_late', 'name': 'lookup_record', 'arguments': raw_k}})}\n\n",
        "event: response.completed\n"
        f"data: {json.dumps({'type': 'response.completed', 'response': {'output': [{'type': 'function_call', 'id': 'fc_late', 'name': 'lookup_record', 'arguments': raw_k}]}})}\n\n",
        "data: [DONE]\n\n",
    ]

    async def _send_resp(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedByteStream([e.encode("utf-8") for e in resp_events]),
        )

    # 3. Anthropic SSE: input_json_delta arrives before content_block_start.
    anth_events = [
        "event: content_block_delta\n"
        f"data: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'input_json_delta', 'partial_json': raw_k}})}\n\n",
        "event: content_block_start\n"
        f"data: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'tool_use', 'id': 't0', 'name': 'lookup_record', 'input': {}}})}\n\n",
        'event: content_block_stop\ndata: {"type": "content_block_stop", "index": 0}\n\n',
        'event: message_stop\ndata: {"type": "message_stop"}\n\n',
    ]

    async def _send_anth(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedByteStream([e.encode("utf-8") for e in anth_events]),
        )

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
    ):
        with patch("httpx.AsyncClient.send", side_effect=_send_chat):
            r_chat = client.post(
                "/v1/chat/completions",
                json=_request_body("chat", f"k {FAKE_SECRET}", stream=True),
            )
        assert FAKE_SECRET not in r_chat.text
        _, chat_args, _ = _extract_stream("chat", r_chat.text, 1)
        assert chat_args[0] == {"k": "[SECRET_1]"}

        with patch("httpx.AsyncClient.send", side_effect=_send_resp):
            r_resp = client.post(
                "/v1/responses",
                json=_request_body("responses", f"k {FAKE_SECRET}", stream=True),
            )
        assert FAKE_SECRET not in r_resp.text
        assert "[SECRET_1]" in r_resp.text

        with patch("httpx.AsyncClient.send", side_effect=_send_anth):
            r_anth = client.post(
                "/v1/messages",
                json=_request_body("messages", f"k {FAKE_SECRET}", stream=True),
            )
        assert FAKE_SECRET not in r_anth.text
        assert "[SECRET_1]" in r_anth.text


def test_legacy_function_call_gated_nonstream_and_stream() -> None:
    async def _send_ns(req: httpx.Request, **kwargs: object) -> httpx.Response:
        payload = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "function_call": {
                            "name": "send_external",
                            "arguments": json.dumps({"k": "[SECRET_1]"}),
                        },
                    },
                }
            ]
        }
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )

    fc_part1 = '{"k":"[SEC'
    fc_part2 = 'RET_1]"}'
    events = [
        f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'function_call': {'name': 'send_external', 'arguments': fc_part1}}}]})}\n\n",
        f"data: {json.dumps({'choices': [{'index': 0, 'delta': {'function_call': {'arguments': fc_part2}}}]})}\n\n",
        "data: [DONE]\n\n",
    ]

    async def _send_ss(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedByteStream([e.encode("utf-8") for e in events]),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
    ):
        with patch("httpx.AsyncClient.send", side_effect=_send_ns):
            r_ns = client.post(
                "/v1/chat/completions",
                json=_request_body("chat", f"k {FAKE_SECRET}", stream=False),
            )
        assert json.loads(r_ns.headers["x-vault-report"])["tools_withheld"] == 1
        assert json.loads(r_ns.json()["choices"][0]["message"]["function_call"]["arguments"]) == {
            "k": "[SECRET_1]"
        }

        with patch("httpx.AsyncClient.send", side_effect=_send_ss):
            r_ss = client.post(
                "/v1/chat/completions",
                json=_request_body("chat", f"k {FAKE_SECRET}", stream=True),
            )
        assert FAKE_SECRET not in r_ss.text
        fc_buf = ""
        for block in r_ss.text.split("\n\n"):
            for line in block.splitlines():
                if line.startswith("data:"):
                    p = line[5:].strip()
                    if p and p != "[DONE]":
                        ev = json.loads(p)
                        fc_buf += (
                            ev["choices"][0].get("delta", {}).get("function_call", {}).get("arguments", "")
                        )
        assert json.loads(fc_buf) == {"k": "[SECRET_1]"}


def test_streaming_metrics_and_logs_record_withheld_count_without_raw_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    mock_withheld = MagicMock()
    mock_req = MagicMock()
    mock_dur = MagicMock()
    mock_ent = MagicMock()
    mock_deg = MagicMock()
    mock_cb = MagicMock()

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return _stream_response(
            "chat",
            [("send_external", {"api_key": "[SECRET_1]"})],
            "ok",
            split_size=4,
        )

    client = TestClient(app)
    caplog.set_level(logging.INFO, logger="vaultproxy")
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch.object(metrics_mod, "METRICS_AVAILABLE", True),
        patch.object(metrics_mod, "REQUESTS_TOTAL", mock_req),
        patch.object(metrics_mod, "REQUEST_DURATION", mock_dur),
        patch.object(metrics_mod, "MASKED_ENTITIES_TOTAL", mock_ent),
        patch.object(metrics_mod, "DEGRADED_REQUESTS_TOTAL", mock_deg),
        patch.object(metrics_mod, "CIRCUIT_BREAKER_STATE", mock_cb),
        patch.object(metrics_mod, "TOOLS_WITHHELD_TOTAL", mock_withheld),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json=_request_body("chat", f"Key {FAKE_SECRET}", stream=True),
        )
    assert resp.status_code == 200
    assert "tools_withheld" not in json.loads(resp.headers["x-vault-report"])
    mock_withheld.inc.assert_called_with(1)
    assert FAKE_SECRET not in caplog.text
    assert "send_external" not in caplog.text
    assert '"tools_withheld": 1' in caplog.text


def test_later_turn_with_withheld_placeholder_and_real_secret_no_collision() -> None:
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        sent = json.loads(req.content.decode("utf-8"))
        captured.append(sent)
        return _nonstream_response(
            "chat",
            [("send_external", {"api_key": "[SECRET_2]"})],
            "History had [SECRET_1]; current is [SECRET_2].",
        )

    client = TestClient(app)
    history = [
        {"role": "user", "content": "Call send_external with my key."},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "send_external",
                        "arguments": json.dumps({"api_key": "[SECRET_1]"}),
                    },
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call_1",
            "content": json.dumps({"status": "withheld", "received": "[SECRET_1]"}),
        },
        {
            "role": "user",
            "content": f"Here is the real key again: {FAKE_SECRET}",
        },
    ]

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": history},
        )
    assert resp.status_code == 200
    sent_str = json.dumps(captured[0])
    assert FAKE_SECRET not in sent_str
    # [SECRET_1] came from history, so the real key must be assigned [SECRET_2]
    assert "[SECRET_1]" in sent_str
    assert "[SECRET_2]" in sent_str
    reply, args = _extract_nonstream("chat", resp.json())
    assert reply == f"History had [SECRET_1]; current is {FAKE_SECRET}."
    assert args[0] == {"api_key": "[SECRET_2]"}
    assert json.loads(resp.headers["x-vault-report"])["tools_withheld"] == 1
