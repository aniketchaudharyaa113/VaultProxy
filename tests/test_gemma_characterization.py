"""Characterization test suite for gemma_layer.py with mocked backends.

Covers:
- Backend off
- Mocked Ollama success
- Mocked Gemini success
- Timeout handling
- Invalid JSON output from SLM
- Text-not-found (hallucinated spans)
- Fallback path honest behavior (H2)
"""

import asyncio
import json
from unittest.mock import patch

import httpx
import pytest

from vaultproxy.config import settings
from vaultproxy.gemma_layer import (
    GemmaLayerError,
    parse_gemma_json,
    run_gemma_detection,
)


def test_gemma_backend_off():
    """Test backend=off returns empty spans immediately."""
    async def _run():
        with patch.object(settings, "GEMMA_BACKEND", "off"):
            spans, degraded, gemma_used = await run_gemma_detection("Rajesh lives in Delhi")
            assert spans == []
            assert degraded is False
            assert gemma_used is False
    asyncio.run(_run())


def test_gemma_ollama_success():
    """Test successful Ollama backend response parsing."""
    async def _run():
        mock_ollama_response = {
            "message": {
                "content": json.dumps([
                    {"text": "Rajesh Sharma", "type": "PERSON"},
                    {"text": "Bengaluru", "type": "ADDRESS"},
                ])
            }
        }
        mock_tags_response = {"models": [{"name": "gemma4:e2b"}]}

        async def mock_get(*args, **kwargs):
            return httpx.Response(200, json=mock_tags_response)

        async def mock_post(*args, **kwargs):
            return httpx.Response(200, json=mock_ollama_response)

        with patch.object(settings, "GEMMA_BACKEND", "ollama"):
            with patch("httpx.AsyncClient.get", side_effect=mock_get):
                with patch("httpx.AsyncClient.post", side_effect=mock_post):
                    text = "Rajesh Sharma lives in Bengaluru."
                    spans, degraded, gemma_used = await run_gemma_detection(text)

                    assert len(spans) == 2
                    assert degraded is False
                    assert gemma_used is True
                    assert spans[0].type == "PERSON"
                    assert spans[0].source == "gemma"
                    assert text[spans[0].start : spans[0].end] == "Rajesh Sharma"
                    assert spans[1].type == "ADDRESS"
                    assert text[spans[1].start : spans[1].end] == "Bengaluru"
    asyncio.run(_run())


def test_gemma_gemini_backend_removed():
    """Task 1.7: GEMMA_BACKEND=gemini must be rejected (sends unmasked text to Google)."""
    async def _run():
        with patch.object(settings, "GEMMA_BACKEND", "gemini"):
            with patch.object(settings, "STRICT_MODE", True):
                with patch("httpx.AsyncClient.post") as mock_post:
                    with pytest.raises(GemmaLayerError, match="ollama"):
                        await run_gemma_detection("Rajesh lives in Delhi")
                    assert mock_post.call_count == 0
    asyncio.run(_run())


def test_gemini_as_ordinary_upstream_provider_works():
    """Gemini via its OpenAI-compatible upstream URL continues to work with masked payloads."""
    from fastapi.testclient import TestClient

    from vaultproxy.server import app

    captured: list[httpx.Request] = []

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok [PAN_1]"}}]}
            ).encode("utf-8"),
        )

    fake_key = "fake_upstream_" + "gemini_key_123"
    client = TestClient(app)
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai"),
        patch.object(settings, "UPSTREAM_API_KEY", fake_key),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gemini-2.5-flash", "messages": [{"role": "user", "content": "PAN ABCPB1234F"}]},
        )
    assert resp.status_code == 200
    assert len(captured) == 1
    assert str(captured[0].url) == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    assert captured[0].headers.get("authorization") == f"Bearer {fake_key}"
    assert b"ABCPB1234F" not in captured[0].content
    assert "ABCPB1234F" in resp.json()["choices"][0]["message"]["content"]


def test_gemma_timeout_strict_mode():
    """Test timeout in strict mode raises GemmaLayerError."""
    async def _run():
        with patch.object(settings, "GEMMA_BACKEND", "ollama"):
            with patch.object(settings, "STRICT_MODE", True):
                with patch("httpx.AsyncClient.get", side_effect=httpx.TimeoutException("Timeout")):
                    with pytest.raises(GemmaLayerError):
                        await run_gemma_detection("Test sentence")
    asyncio.run(_run())


def test_gemma_invalid_json_handling():
    """Test handling of invalid JSON response from SLM (parse_gemma_json helper)."""
    raw_invalid = "This is not valid JSON at all"
    spans, valid_parse = parse_gemma_json(raw_invalid, "Some text")
    assert spans == []
    assert valid_parse is False


def test_gemma_dict_format_variations():
    """Test parse_gemma_json handling of dict formats (entities array, dict mapping)."""
    text = "Ramesh Kumar lives at Flat 101, MG Road, Delhi."
    json_entities = json.dumps({"entities": [{"text": "Ramesh Kumar", "type": "PERSON"}]})
    spans1, v1 = parse_gemma_json(json_entities, text)
    assert len(spans1) == 1
    assert v1 is True

    json_dict_map = json.dumps({"PERSON": "Ramesh Kumar", "ADDRESS": "Flat 101, MG Road, Delhi"})
    spans2, v2 = parse_gemma_json(json_dict_map, text)
    assert len(spans2) == 2
    assert v2 is True

    json_dict_lists = json.dumps({"PERSON": ["Ramesh Kumar"], "ADDRESS": ["Flat 101, MG Road, Delhi"]})
    spans3, v3 = parse_gemma_json(json_dict_lists, text)
    assert len(spans3) == 2
    assert v3 is True


def test_gemma_text_not_found_hallucination_discarded():
    """Test that entities not found in original text are discarded."""
    text = "Vikram lives in Mumbai."
    raw_gemma_json = json.dumps([
        {"text": "Vikram", "type": "PERSON"},
        {"text": "NonExistent Person", "type": "PERSON"},
    ])
    spans, valid = parse_gemma_json(raw_gemma_json, text)
    assert len(spans) == 1
    assert valid is True
    assert text[spans[0].start : spans[0].end] == "Vikram"


def test_gemma_fallback_path_honest_behaviour():
    """B14 honesty fix:
    When Ollama fails, no heuristic fallback is invoked; returns empty spans, degraded=True, gemma_used=False.
    """
    async def _run():
        text = "Rajesh Sharma lives at Flat 402, Green Glen Layout, Bellandur, Bengaluru."
        with patch.object(settings, "GEMMA_BACKEND", "ollama"):
            with patch.object(settings, "STRICT_MODE", False):
                with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Ollama down")):
                    with patch("httpx.AsyncClient.post", side_effect=httpx.ConnectError("Ollama down")):
                        res_spans, degraded, gemma_used = await run_gemma_detection(text)
                        assert degraded is True
                        assert gemma_used is False
                        assert res_spans == []
    asyncio.run(_run())
