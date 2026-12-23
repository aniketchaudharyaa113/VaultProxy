"""Unit and integration tests for vaultproxy.vision.verify."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from tests.vision.helpers import make_synthetic_doc_image
from tests.vision.test_e2e_vision import _forward_to_mock_upstream
from vaultproxy.config import settings
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import detect_entities
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import VisionOcrError
from vaultproxy.vision.pipeline import encode_png_data_uri
from vaultproxy.vision.verify import verify_masked_image


def test_verify_masked_image_zero_leak_on_properly_masked_image():
    raw = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
        ]
    )
    entities = detect_entities(raw)
    vault = RequestVault()
    masked_bytes, _, masked_values = mask_image(raw, entities, vault)

    result = verify_masked_image(masked_bytes, masked_values)
    assert result.total_masked == 2
    assert result.recovered == 0
    assert result.residual_leak_rate == 0.0


def test_verify_masked_image_detects_real_partial_and_full_leaks():
    # Self-attack against unmasked image must compute real non-zero leak rate
    raw = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
        ]
    )
    entities = detect_entities(raw)
    assert len(entities) == 2

    # Mask ONLY the first entity -> 1 recovered out of 2 -> 0.5 leak rate
    vault = RequestVault()
    partial_bytes, _, _ = mask_image(raw, [entities[0]], vault)
    partial_res = verify_masked_image(
        partial_bytes, [entities[0].text, entities[1].text]
    )
    assert partial_res.total_masked == 2
    assert partial_res.recovered == 1
    assert partial_res.residual_leak_rate == 0.5

    # Empty masked_values -> 0.0 without division by zero
    empty_res = verify_masked_image(raw, [])
    assert empty_res.total_masked == 0
    assert empty_res.recovered == 0
    assert empty_res.residual_leak_rate == 0.0


def test_verify_errors_and_leaks_fail_closed_in_strict_mode():
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw)}}
                ],
            }
        ],
    }
    client = TestClient(app)

    # 1. Verifier throws error in STRICT_MODE=True -> 503 fail closed
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "VISION_REDACT_FACES", False
    ), patch.object(
        settings, "VISION_SELF_VERIFY", True
    ), patch.object(settings, "STRICT_MODE", True), patch(
        "vaultproxy.vision.pipeline.verify_masked_image",
        side_effect=VisionOcrError("verifier crashed"),
    ), patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        resp = client.post("/v1/chat/completions", json=payload)
        assert resp.status_code == 503
        assert mock_send.call_count == 0

    # 2. Verifier reports residual leak > 0 in STRICT_MODE=True -> 503 fail closed
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "VISION_REDACT_FACES", False
    ), patch.object(
        settings, "VISION_SELF_VERIFY", True
    ), patch.object(settings, "STRICT_MODE", True), patch(
        "vaultproxy.vision.pipeline.mask_image",
        return_value=(raw, {"PAN": 1}, ["ABCPB1234F"]),
    ), patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        resp_leak = client.post("/v1/chat/completions", json=payload)
        assert resp_leak.status_code == 503
        assert "residual leak" in resp_leak.json()["detail"].lower()
        assert mock_send.call_count == 0

    # 3. Non-strict mode reports actual non-zero residual_leak_rate in X-Vault-Report
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "VISION_SELF_VERIFY", True
    ), patch.object(settings, "STRICT_MODE", False), patch.object(
        settings, "GEMMA_BACKEND", "off"
    ), patch(
        "vaultproxy.vision.pipeline.mask_image",
        return_value=(raw, {"PAN": 1}, ["ABCPB1234F"]),
    ), patch("httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()):
        resp_nonstrict = client.post("/v1/chat/completions", json=payload)
        assert resp_nonstrict.status_code == 200
        report = json.loads(resp_nonstrict.headers["x-vault-report"])
        assert report["vision"]["residual_leak_rate"] == 1.0
