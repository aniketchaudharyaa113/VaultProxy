"""Regression tests for Phase 1 hardening fixes across restore, config, server, demo API, CLI, and detectors."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import anyio
import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from vaultproxy.cli import _tag, cmd_run
from vaultproxy.config import Settings, build_upstream_url, settings
from vaultproxy.detectors.aadhaar import detect_aadhaar
from vaultproxy.detectors.mobile import detect_mobile
from vaultproxy.detectors.pan import detect_pan
from vaultproxy.detectors.upi import detect_upi
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.restore import process_sse_stream
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.vision.pipeline import VisionClientError, decode_image_data_uri


def test_sse_flushes_buffered_tool_call_args_and_eof_line_without_newline():
    async def _run() -> None:
        vault = RequestVault()
        tok = vault.get_or_create_token("ABCPB1234F", "PAN")

        # Chunk splits [PAN_1] across delta chunks, then [DONE] flushes held arg tail
        async def tool_chunks():
            c1 = {
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {"index": 0, "function": {"arguments": f'{{"pan":"{tok[:4]}'}}
                            ]
                        },
                    }
                ]
            }
            yield f"data: {json.dumps(c1)}\n\n".encode()
            # Also include null delta and malformed JSON to confirm graceful handling
            yield b'data: {"choices":[{"index":0,"delta":null}]}\n\n'
            yield b"data: {not-valid-json\n\n"
            yield b"data: [DONE]\n\n"

        mock_resp = AsyncMock()
        mock_resp.aiter_bytes = tool_chunks
        mock_resp.aclose = AsyncMock()

        out = "".join(
            [c async for c in process_sse_stream(mock_resp, AsyncMock(), vault, "gpt-4o")]
        )
        assert tok[:4] in out
        assert "tool_calls" in out
        assert "data: [DONE]" in out
        assert mock_resp.aclose.called

        # Trailing data line at EOF without newline must not be dropped
        async def eof_no_newline():
            last = {"choices": [{"index": 0, "delta": {"content": f"PAN={tok}"}}]}
            yield f"data: {json.dumps(last)}".encode()

        mock_eof = AsyncMock()
        mock_eof.aiter_bytes = eof_no_newline
        mock_eof.aclose = AsyncMock()

        eof_out = "".join(
            [c async for c in process_sse_stream(mock_eof, AsyncMock(), vault, "gpt-4o")]
        )
        assert "ABCPB1234F" in eof_out
        assert mock_eof.aclose.called

    anyio.run(_run)


def test_build_upstream_url_and_positive_settings_validators():
    assert build_upstream_url("http://localhost:8001", "models") == "http://localhost:8001/v1/models"
    assert build_upstream_url("https://api.openai.com/v1", "chat/completions") == "https://api.openai.com/v1/chat/completions"
    assert build_upstream_url("https://v1.example.com", "models") == "https://v1.example.com/v1/models"
    assert build_upstream_url("https://proxy.example.com/custom/v1/", "/chat/completions") == "https://proxy.example.com/custom/v1/chat/completions"

    with pytest.raises(ValidationError):
        Settings(_env_file=None, MAX_BODY_BYTES=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, MAX_CONCURRENT_REQUESTS=-1)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, REQUEST_TIMEOUT_SECONDS=0.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, GEMMA_TIMEOUT_SECONDS=-2.0)


def test_gemma_empty_candidates_handled_without_index_error():
    async def _run() -> None:
        fake_resp = httpx.Response(
            200,
            json={"candidates": []},
        )
        with patch.object(settings, "GEMMA_BACKEND", "gemini"), patch.object(
            settings, "GEMINI_API_KEY", "test-key-redacted"
        ), patch.object(settings, "STRICT_MODE", True), patch(
            "httpx.AsyncClient.post", new_callable=AsyncMock, return_value=fake_resp
        ):
            from vaultproxy.gemma_layer import circuit_breaker

            circuit_breaker.record_success()
            with pytest.raises(GemmaLayerError) as exc_info:
                await run_gemma_detection("Sample input text")
            assert "test-key-redacted" not in str(exc_info.value)
            circuit_breaker.record_success()

    anyio.run(_run)


def test_demo_routes_refused_in_production_even_if_demo_mode_flag_patched():
    client = TestClient(app)
    with patch.object(settings, "VAULT_PROFILE", "production"), patch.object(
        settings, "DEMO_MODE", True
    ):
        assert client.get("/demo").status_code == 404
        assert client.get("/demo/last").status_code == 404
        assert client.get("/demo/status").status_code == 404
        assert client.post("/demo/analyze", json={"text": "hi"}).status_code == 404


def test_demo_run_gemma_used_false_on_simulated_timeout_and_bad_upstream_json():
    client = TestClient(app)
    mock_bad_json = httpx.Response(200, content=b"not json", headers={"content-type": "text/plain"})
    mock_ok = httpx.Response(
        200,
        json={"choices": [{"message": {"content": "Reply [PAN_1]"}}]},
    )

    with patch.object(settings, "DEMO_MODE", True), patch.object(
        settings, "VAULT_PROFILE", "development"
    ), patch.object(settings, "UPSTREAM_BASE_URL", "http://mock.local/v1"):
        with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_ok) as mock_post:
            res = client.post(
                "/demo/run",
                json={
                    "text": "PAN ABCPB1234F",
                    "proxy": True,
                    "use_gemma": True,
                    "strict": False,
                    "simulate_timeout": True,
                },
            )
            assert res.status_code == 200
            body = res.json()
            assert body["receipt"]["degraded"] is True
            assert body["receipt"]["gemma_used"] is False
            # Must not produce /v1/v1/chat/completions
            called_url = mock_post.call_args[0][0]
            assert called_url == "http://mock.local/v1/chat/completions"

        with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_bad_json):
            bad_res = client.post(
                "/demo/run",
                json={"text": "hello", "proxy": True, "stream": False},
            )
            assert bad_res.status_code == 502


def test_server_security_headers_and_401_request_id():
    client = TestClient(app)
    with patch.object(settings, "VAULT_AUTH_TOKEN", "x" * 32):
        res = client.get("/v1/models")
        assert res.status_code == 401
        assert "x-request-id" in res.headers
        assert res.headers.get("x-content-type-options") == "nosniff"


def test_detectors_hardened_formats_and_serial_false_positive_fix():
    # Mobile: hyphenated alphanumeric serial must not match
    assert detect_mobile("Hardware model serial PROD-9988776655-REV2 recorded.") == []
    assert len(detect_mobile("Call +91 98765 43210 or 98765-43210.")) == 2

    # Aadhaar: dotted and NBSP supported, mixed separators rejected
    assert len(detect_aadhaar("UID 3675.9834.1203")) == 1
    assert len(detect_aadhaar("UID 3675\u00a09834\u00a01203")) == 1
    assert detect_aadhaar("UID 3675.9834-1203") == []

    # PAN: lowercase accepted
    assert len(detect_pan("pan abcpb1234f")) == 1
    assert detect_pan("bad abcxx1234f") == []

    # UPI: expanded handles without shadowing email domains
    assert len(detect_upi("pay demo@apl or merchant@sbi.")) == 2
    assert detect_upi("mail user@sbi.co.in") == []


def test_cli_validation_and_plain_tag_without_tty(capsys):
    import argparse

    assert _tag("PASS") == "[PASS]"

    bad_upstream = argparse.Namespace(
        upstream="ftp://invalid.local", strict=False, workers=1, host="127.0.0.1", port=8000
    )
    assert cmd_run(bad_upstream) == 1
    assert "Invalid --upstream URL" in capsys.readouterr().err

    bad_workers = argparse.Namespace(
        upstream=None, strict=False, workers=0, host="127.0.0.1", port=8000
    )
    assert cmd_run(bad_workers) == 1
    assert "--workers must be >= 1" in capsys.readouterr().err


def test_vision_decode_invalid_base64_raises_400_client_error():
    with pytest.raises(VisionClientError) as exc_info:
        decode_image_data_uri("data:image/png;base64,!!!not-valid-base64!!!")
    assert exc_info.value.status_code == 400
