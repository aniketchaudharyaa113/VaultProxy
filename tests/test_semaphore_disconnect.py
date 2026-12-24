"""Hardening tests for Issue 10: semaphore release on disconnect before stream iteration."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from unittest.mock import patch

import httpx

from vaultproxy.config import settings
from vaultproxy.server import app, get_concurrency_semaphore


class _SlowStream(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b'data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}\n\n'
        yield b"data: [DONE]\n\n"

    async def aclose(self) -> None:
        return None


def test_semaphore_released_when_client_disconnects_before_stream_iterated() -> None:
    """Call the ASGI app directly, simulate http.disconnect before body iteration,
    and verify the concurrency semaphore slot is not leaked."""

    async def _run(path: str, payload: dict[str, object]) -> int:
        # Force a fresh semaphore bound to this event loop with limit=1
        import vaultproxy.server as srv

        srv._concurrency_semaphore = None
        srv._concurrency_loop = None

        async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SlowStream(),
            )

        sent_body = json.dumps(payload).encode("utf-8")
        req_sent = False

        async def _receive() -> dict[str, object]:
            nonlocal req_sent
            if not req_sent:
                req_sent = True
                return {"type": "http.request", "body": sent_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def _send(message: dict[str, object]) -> None:
            # Abort immediately after response headers, simulating client disconnect
            # before the streaming generator is iterated.
            if message["type"] == "http.response.start":
                raise asyncio.CancelledError("client disconnected before body")

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
        }

        with (
            patch.object(settings, "MAX_CONCURRENT_REQUESTS", 1),
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch("httpx.AsyncClient.send", side_effect=_mock_send),
        ):
            try:
                await app(scope, _receive, _send)
            except asyncio.CancelledError:
                pass
            sem = get_concurrency_semaphore()
            return sem._value

    val_chat = asyncio.run(
        _run(
            "/v1/chat/completions",
            {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
    )
    assert val_chat == 1, f"chat semaphore leaked: _value={val_chat}"

    val_resp = asyncio.run(
        _run("/v1/responses", {"model": "gpt-4.1", "stream": True, "input": "hi"})
    )
    assert val_resp == 1, f"responses semaphore leaked: _value={val_resp}"


def test_semaphore_released_exactly_once_on_normal_stream() -> None:
    from fastapi.testclient import TestClient

    import vaultproxy.server as srv

    srv._concurrency_semaphore = None
    srv._concurrency_loop = None

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_SlowStream(),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "MAX_CONCURRENT_REQUESTS", 1),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert resp.status_code == 200
        assert srv._concurrency_semaphore is not None
        assert srv._concurrency_semaphore._value == 1
