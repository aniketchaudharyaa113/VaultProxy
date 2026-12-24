"""Regression tests for Issue 1: Responses function_call_output.output inspection."""

from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.config import settings
from vaultproxy.server import app

FAKE_PAN = "ABCPB1234F"


def _png_uri(text: str = f"PAN: {FAKE_PAN}") -> str:
    raw = make_synthetic_doc_image([text])
    return f"data:image/png;base64,{base64.b64encode(raw).decode('ascii')}"


def _ok_responses_send(captured: list[dict[str, Any]]):
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"id": "r1", "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}]}
            ).encode("utf-8"),
        )

    return _send


@pytest.mark.parametrize(
    "output_val",
    [
        [{"type": "input_image", "image_url": _png_uri()}],
        {"type": "input_image", "image_url": _png_uri()},
        {"nested": {"type": "input_image", "image_url": _png_uri()}},
        {"items": [{"type": "input_file", "filename": "a.bin", "file_data": "data:application/octet-stream;base64,QUJDUUIxMjM0Rg=="}]},
        [{"type": "unknown_widget", "raw": FAKE_PAN}],
    ],
)
def test_responses_function_call_output_blocked_under_block_policy(output_val: Any) -> None:
    captured: list[dict[str, Any]] = []
    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "VISION_ENABLED", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_ok_responses_send(captured)),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": output_val,
                    }
                ],
            },
        )
    assert resp.status_code == 400, f"Expected 400, got {resp.status_code}; captured={bool(captured)}"
    assert not captured


def test_responses_function_call_output_list_image_masked_when_vision_enabled() -> None:
    captured: list[dict[str, Any]] = []
    client = TestClient(app)
    img_uri = _png_uri()
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_ok_responses_send(captured)),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": [{"type": "input_image", "image_url": img_uri}],
                    }
                ],
            },
        )
    assert resp.status_code == 200, resp.text
    sent_uri = captured[0]["input"][0]["output"][0]["image_url"]
    assert sent_uri != img_uri
    report = json.loads(resp.headers["x-vault-report"])
    assert report["vision"]["masked_entities"].get("PAN", 0) >= 1


def test_responses_function_call_output_unknown_omitted_in_allow_mode() -> None:
    captured: list[dict[str, Any]] = []
    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "NON_TEXT_POLICY", "allow"),
        patch.object(settings, "STRICT_MODE", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_ok_responses_send(captured)),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": [{"type": "weird_part", "raw": FAKE_PAN}],
                    }
                ],
            },
        )
    assert resp.status_code == 200
    assert FAKE_PAN not in json.dumps(captured[0])
    report = json.loads(resp.headers["x-vault-report"])
    assert report["degraded"] is True
    assert resp.headers.get("x-vault-warning")


def test_responses_reasoning_summary_blocks_image() -> None:
    captured: list[dict[str, Any]] = []
    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "VISION_ENABLED", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_ok_responses_send(captured)),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "input": [
                    {
                        "type": "reasoning",
                        "id": "rs_1",
                        "summary": [{"type": "input_image", "image_url": _png_uri()}],
                    }
                ],
            },
        )
    assert resp.status_code == 400
    assert not captured


def test_responses_function_call_output_string_still_masked() -> None:
    captured: list[dict[str, Any]] = []
    client = TestClient(app)
    with (
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_ok_responses_send(captured)),
    ):
        resp = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": json.dumps({"pan": FAKE_PAN}),
                    }
                ],
            },
        )
    assert resp.status_code == 200
    assert FAKE_PAN not in json.dumps(captured[0])
