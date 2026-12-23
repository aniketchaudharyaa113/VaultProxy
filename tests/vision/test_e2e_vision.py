"""End-to-end integration and regression tests for Antardhan vision masking."""

from __future__ import annotations

import base64
import json
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from demo.mock_upstream import app as mock_upstream_app
from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.config import Settings, settings
from vaultproxy.health import LAST_MASKED_REQUEST
from vaultproxy.server import app
from vaultproxy.vision.ocr import VisionOcrError, extract_text
from vaultproxy.vision.pipeline import encode_png_data_uri


def _forward_to_mock_upstream():
    """Route proxy's outbound httpx.AsyncClient.send directly to demo/mock_upstream.py."""
    transport = httpx.ASGITransport(app=mock_upstream_app)

    async def _send(req: httpx.Request, **kwargs):
        return await transport.handle_async_request(req)

    return _send


def test_vision_default_off_regression():
    """With VISION_ENABLED=False (default), production/block policy still rejects images unchanged."""
    fresh = Settings(_env_file=None)
    assert fresh.VISION_ENABLED is False

    client = TestClient(app)
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "My PAN is ABCPB1234F"},
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw)}},
                ],
            }
        ],
    }

    with patch.object(settings, "VISION_ENABLED", False), patch.object(
        settings, "NON_TEXT_POLICY", "block"
    ):
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 400

    # Text-only request with VISION_ENABLED=False must not have 'vision' in X-Vault-Report
    with patch.object(settings, "VISION_ENABLED", False), patch.object(
        settings, "GEMMA_BACKEND", "off"
    ), patch("httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()):
        text_resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "My PAN is ABCPB1234F"}],
            },
        )
        assert text_resp.status_code == 200
        report = json.loads(text_resp.headers["x-vault-report"])
        assert "vision" not in report
        assert "ABCPB1234F" in text_resp.json()["choices"][0]["message"]["content"]


def test_vision_e2e_proxy_to_mock_upstream_and_restore():
    """Full end-to-end test: image in -> masked image to mock_upstream -> restored response."""
    client = TestClient(app)
    LAST_MASKED_REQUEST.clear()

    raw_img = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
        ]
    )
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Extract IDs for mobile 9876543210:"},
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw_img)}},
                ],
            }
        ],
        "stream": False,
    }

    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "GEMMA_BACKEND", "off"
    ), patch.object(settings, "DEMO_MODE", True), patch(
        "httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()
    ):
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 200

        # 1. Verify X-Vault-Report includes vision telemetry alongside existing fields
        report = json.loads(resp.headers["x-vault-report"])
        assert report["masked"]["PAN"] == 1
        assert report["masked"]["AADHAAR"] == 1
        assert report["masked"]["MOBILE"] == 1
        assert "vision" in report
        assert report["vision"]["images_processed"] == 1
        assert report["vision"]["masked_entities"] == {"PAN": 1, "AADHAAR": 1}

        # 2. Verify client received restored original values from mock_upstream reply
        reply = resp.json()["choices"][0]["message"]["content"]
        assert "ABCPB1234F" in reply
        assert "3675 9834 1203" in reply
        assert "9876543210" in reply

        # 3. Verify via /demo/last that upstream NEVER saw raw values (neither in text nor image)
        last_resp = client.get("/demo/last")
        assert last_resp.status_code == 200
        upstream_seen = last_resp.json()
        upstream_str = json.dumps(upstream_seen)
        assert "ABCPB1234F" not in upstream_str
        assert "3675 9834 1203" not in upstream_str
        assert "9876543210" not in upstream_str
        assert "[MOBILE_1]" in upstream_str

        # Also inspect the actual masked image bytes sent to upstream
        user_parts = upstream_seen["messages"][-1]["content"]
        img_url = next(
            p["image_url"]["url"] for p in user_parts if p.get("type") == "image_url"
        )
        assert img_url != encode_png_data_uri(raw_img)
        masked_b64 = img_url.split(";base64,", 1)[1]
        masked_bytes = base64.b64decode(masked_b64)
        upstream_img_text = " ".join(seg[0] for seg in extract_text(masked_bytes))
        assert "ABCPB1234F" not in upstream_img_text
        assert "367598341203" not in upstream_img_text.replace(" ", "")
        assert "[PAN_1]" in upstream_img_text
        assert "[AADHAAR_1]" in upstream_img_text


def test_vision_e2e_streaming_restore():
    """End-to-end streaming SSE test: image tokens restored across streamed chunks."""
    client = TestClient(app)
    raw_img = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
        ]
    )
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Read IDs:"},
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw_img)}},
                ],
            }
        ],
        "stream": True,
    }

    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "GEMMA_BACKEND", "off"
    ), patch("httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()):
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 200
        assert "x-vault-report" in resp.headers
        report = json.loads(resp.headers["x-vault-report"])
        assert report["vision"]["images_processed"] == 1
        assert report["vision"]["masked_entities"] == {"PAN": 1, "AADHAAR": 1}

        chunks_text = []
        for line in resp.text.splitlines():
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            data = json.loads(line[6:])
            delta = data.get("choices", [{}])[0].get("delta", {})
            if "content" in delta:
                chunks_text.append(delta["content"])
        restored = "".join(chunks_text)
        assert "ABCPB1234F" in restored
        assert "3675 9834 1203" in restored
        assert "[PAN_1]" not in restored
        assert "[AADHAAR_1]" not in restored


def test_vision_shared_vault_deduplicates_text_and_image_tokens():
    """If the same PAN appears in image and text, both share [PAN_1]."""
    client = TestClient(app)
    raw_img = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Confirm PAN ABCPB1234F"},
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw_img)}},
                ],
            }
        ],
    }
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "GEMMA_BACKEND", "off"
    ), patch("httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()):
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 200
        report = json.loads(resp.headers["x-vault-report"])
        assert report["masked"]["PAN"] == 1
        assert "[PAN_1]" not in resp.json()["choices"][0]["message"]["content"]
        assert "ABCPB1234F" in resp.json()["choices"][0]["message"]["content"]


def test_vision_fail_closed_on_ocr_error_and_remote_url():
    client = TestClient(app)
    raw_img = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": encode_png_data_uri(raw_img)}}],
            }
        ],
    }

    # 1. OCR failure in STRICT_MODE=True -> 503, nothing sent upstream
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "STRICT_MODE", True
    ), patch(
        "vaultproxy.vision.pipeline.extract_ocr_lines_with_orientation",
        side_effect=VisionOcrError("OCR crashed"),
    ), patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 503
        assert mock_send.call_count == 0

    # 2. OCR failure in STRICT_MODE=False with dev/allow policy -> degraded, raw image NOT forwarded
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "STRICT_MODE", False
    ), patch.object(settings, "VAULT_PROFILE", "development"), patch.object(
        settings, "NON_TEXT_POLICY", "allow"
    ), patch(
        "vaultproxy.vision.pipeline.extract_ocr_lines_with_orientation",
        side_effect=VisionOcrError("OCR crashed"),
    ), patch("httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()):
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 200
        report = json.loads(resp.headers["x-vault-report"])
        assert report["degraded"] is True
        assert "image omitted" in resp.json()["choices"][0]["message"]["content"].lower()

    # 3. Remote URL rejected when VISION_ENABLED=True -> 400
    remote_payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": "https://example.com/id.png"}}],
            }
        ],
    }
    with patch.object(settings, "VISION_ENABLED", True), patch(
        "httpx.AsyncClient.send", new_callable=AsyncMock
    ) as mock_send:
        resp = client.post("/v1/chat/completions", json=remote_payload)
        assert resp.status_code == 400
        assert mock_send.call_count == 0

    # 4. Oversized image exceeds VISION_MAX_IMAGE_BYTES -> 413
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "VISION_MAX_IMAGE_BYTES", 50
    ), patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 413
        assert mock_send.call_count == 0
