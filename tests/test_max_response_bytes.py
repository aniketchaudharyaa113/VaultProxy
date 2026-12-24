"""Hardening tests for Issue 12: bounded non-streaming upstream response reading."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app


class _OversizedStream(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, count: int) -> None:
        self._chunk = chunk
        self._count = count
        self.chunks_yielded = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            self.chunks_yielded += 1
            yield self._chunk

    async def aclose(self) -> None:
        return None


def test_non_streaming_upstream_response_enforces_max_response_bytes() -> None:
    stream = _OversizedStream(b"x" * 64, 10)  # 640 bytes total

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=stream,
        )

    client = TestClient(app)
    with (
        patch.object(settings, "MAX_RESPONSE_BYTES", 200),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 502, f"Expected 502, got {resp.status_code}: {resp.text}"
    assert stream.chunks_yielded < 10, "Should stop reading once limit is exceeded"


def test_models_and_embeddings_enforce_max_response_bytes() -> None:
    async def _send_cl(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": "5000"},
            stream=_OversizedStream(b"a" * 500, 10),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "MAX_RESPONSE_BYTES", 200),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send_cl),
    ):
        assert client.get("/v1/models").status_code == 502
        assert (
            client.post("/v1/embeddings", json={"model": "m", "input": "hi"}).status_code
            == 502
        )
        assert (
            client.post("/v1/responses", json={"model": "m", "input": "hi"}).status_code
            == 502
        )


def test_small_non_streaming_response_still_succeeds() -> None:
    async def _send_ok(req: httpx.Request, **kwargs: object) -> httpx.Response:
        body = json.dumps(
            {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "application/json"}, content=body)

    client = TestClient(app)
    with (
        patch.object(settings, "MAX_RESPONSE_BYTES", 4096),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send_ok),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
    assert resp.status_code == 200
