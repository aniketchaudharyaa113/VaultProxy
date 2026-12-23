"""Failing-first tests for finish-and-ship fixes:
- 90/180/270-degree rotated image OCR & masking + strict-mode unreadable block
- Face redaction never skipping silently (503 in strict mode, degraded otherwise)
- Detector probes: newline-split Aadhaar, 91-prefixed mobile, dotted mobile
"""

from __future__ import annotations

import base64
import io
import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageFilter

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.config import settings
from vaultproxy.detectors.aadhaar import detect_aadhaar
from vaultproxy.detectors.mobile import detect_mobile
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.merge import merge_spans
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.vision.ocr import extract_text
from vaultproxy.vision.pipeline import (
    VisionSecurityError,
    encode_png_data_uri,
    process_image_bytes,
)


def _rotate_png(raw: bytes, degrees_ccw: int) -> bytes:
    img = Image.open(io.BytesIO(raw)).convert("RGB")
    rotated = img.rotate(degrees_ccw, expand=True, fillcolor=(255, 255, 255))
    buf = io.BytesIO()
    rotated.save(buf, format="PNG")
    return buf.getvalue()


@pytest.mark.parametrize("degrees", [90, 180, 270])
def test_rotated_images_90_180_270_ocrd_and_masked(degrees: int) -> None:
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F", "Aadhaar: 3675 9834 1203"])
    rotated_bytes = _rotate_png(raw, degrees)

    vault = RequestVault()
    res = process_image_bytes(
        rotated_bytes,
        vault,
        ocr_backend="rapidocr",
        qr_scan=False,
        self_verify=True,
        strict_mode=False,
        redact_faces=False,
        redact_signatures=False,
        redact_qr=False,
    )
    assert res.masked_entities.get("PAN", 0) == 1
    assert res.masked_entities.get("AADHAAR", 0) == 1
    assert res.residual_leak_rate == 0.0

    # Rotating masked output back to upright must expose zero raw values to OCR.
    unrotated_masked = _rotate_png(res.masked_image_bytes, (360 - degrees) % 360)
    ocr_after = " ".join(seg[0] for seg in extract_text(unrotated_masked))
    assert "ABCPB1234F" not in ocr_after
    assert "367598341203" not in ocr_after.replace(" ", "")


def test_unreadable_image_blocked_in_strict_mode() -> None:
    # Heavily blurred non-blank image cannot be read reliably at any 90-degree orientation.
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    img = Image.open(io.BytesIO(raw)).convert("RGB").filter(ImageFilter.GaussianBlur(radius=12))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    unreadable = buf.getvalue()

    with pytest.raises(VisionSecurityError, match="reliably"):
        process_image_bytes(
            unreadable,
            RequestVault(),
            ocr_backend="rapidocr",
            qr_scan=False,
            self_verify=True,
            strict_mode=True,
            redact_faces=False,
            redact_signatures=False,
            redact_qr=False,
        )


def test_face_redaction_never_skips_silently() -> None:
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": encode_png_data_uri(raw)}}],
            }
        ],
    }
    client = TestClient(app)

    # 1. Strict mode: must block with HTTP 503 and forward nothing upstream
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "VISION_REDACT_FACES", True),
        patch.object(settings, "STRICT_MODE", True),
        patch("vaultproxy.vision.redact._find_haar_cascade_path", return_value=None),
        patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send,
    ):
        resp_strict = client.post("/v1/chat/completions", json=payload)
        assert resp_strict.status_code == 503
        assert "face" in resp_strict.json()["detail"].lower()
        assert mock_send.call_count == 0

    # 2. Non-strict mode: must report degraded=true and face_redaction='unavailable'
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
            ).encode("utf-8"),
        )

    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "VISION_REDACT_FACES", True),
        patch.object(settings, "STRICT_MODE", False),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("vaultproxy.vision.redact._find_haar_cascade_path", return_value=None),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp_dev = client.post("/v1/chat/completions", json=payload)
        assert resp_dev.status_code == 200
        report = json.loads(resp_dev.headers["x-vault-report"])
        assert report["degraded"] is True
        assert report["vision"]["face_redaction"] == "unavailable"
        assert "face" in resp_dev.headers.get("x-vault-warning", "").lower()

    # Confirm image itself was still masked even in degraded non-strict mode
    assert report["vision"]["masked_entities"].get("PAN", 0) == 1
    _ = base64.b64encode(raw)


def test_detector_probe_misses_closed_without_fps() -> None:
    aad = "36759834120" + str(generate_verhoeff("36759834120"))
    # 1. Newline-split Aadhaar
    nl_aad = f"{aad[:4]}\n{aad[4:8]}\n{aad[8:]}"
    assert len(detect_aadhaar(nl_aad)) == 1
    # Hard negative: invalid Verhoeff across newlines
    assert detect_aadhaar("3675\n9834\n1209") == []
    # Hard negative: blank line separating numbers
    assert detect_aadhaar(f"{aad[:4]}\n\n{aad[4:8]}\n\n{aad[8:]}") == []

    # 2. 91-prefixed mobile (without '+')
    assert len(detect_mobile("call 919830012345")) == 1
    assert len(detect_mobile("call 91 98300 12345")) == 1
    # Hard negative: Verhoeff-valid 12-digit Aadhaar starting with 91[6-9] must stay AADHAAR!
    aad_91_prefix = "91876543210"
    aad_91 = aad_91_prefix + str(generate_verhoeff(aad_91_prefix))
    merged = merge_spans(run_rule_detectors(f"ID {aad_91}", locales="in,global"))
    assert [s.type for s in merged] == ["AADHAAR"]

    # 3. Dotted mobile
    assert len(detect_mobile("call 98300.12345")) == 1
    # Hard negatives: decimal floats, currencies, versions, serials
    assert detect_mobile("Price Rs.98300.12345 total") == []
    assert detect_mobile("Amount INR 98300.12345 due") == []
    assert detect_mobile("Float 98300.123456 value") == []
    assert detect_mobile("Version 9.8300.12345 tag") == []
    assert detect_mobile("Hardware PROD-9988776655-REV2 ok") == []
