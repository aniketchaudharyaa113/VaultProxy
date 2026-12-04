"""Unit and integration tests for vaultproxy.vision.qr_scan."""

from __future__ import annotations

import json
from io import BytesIO
from unittest.mock import patch

import qrcode
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from tests.vision.helpers import load_test_font, make_synthetic_doc_image
from tests.vision.test_e2e_vision import _forward_to_mock_upstream
from vaultproxy.config import settings
from vaultproxy.server import app
from vaultproxy.vision.pipeline import encode_png_data_uri
from vaultproxy.vision.qr_scan import analyze_qr_payload, scan_qr_codes


def _make_qr_doc_image(payload_text: str, label: str = "SAMPLE QR TEST") -> bytes:
    qr_img = qrcode.make(payload_text).convert("RGB")
    canvas = Image.new("RGB", (max(600, qr_img.width + 80), qr_img.height + 100), "white")
    draw = ImageDraw.Draw(canvas)
    draw.text((24, 16), label, fill="black", font=load_test_font(24))
    canvas.paste(qr_img, (40, 64))
    buf = BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def test_qr_scan_clean_http_and_upi_payloads():
    clean_url = _make_qr_doc_image("https://example.com/verify/sample")
    findings = scan_qr_codes(clean_url)
    assert len(findings) == 1
    assert findings[0].payload_type == "url"
    assert findings[0].suspicious is False
    assert findings[0].reasons == []

    upi_qr = _make_qr_doc_image("upi://pay?pa=sampleuser@oksbi&pn=Sample")
    upi_findings = scan_qr_codes(upi_qr)
    assert len(upi_findings) == 1
    assert upi_findings[0].payload_type == "upi"
    assert upi_findings[0].suspicious is False
    # Serialized report must include payload_type and omit raw UPI ID
    report_dict = upi_findings[0].to_report_dict()
    assert report_dict["payload_type"] == "upi"
    assert "sampleuser@oksbi" not in json.dumps(report_dict)


def test_qr_scan_flags_suspicious_schemes_redirects_and_nested_urls():
    # 1. Non-http(s) scheme
    js_qr = _make_qr_doc_image("javascript:alert(1)")
    js_findings = scan_qr_codes(js_qr)
    assert len(js_findings) == 1
    assert js_findings[0].suspicious is True
    assert "non_http_scheme" in js_findings[0].reasons

    # 2. Excessive encoding / redir===
    redir_finding = analyze_qr_payload(
        "https://example.com/bounce?redir===aHR0cDovL2V2aWwuZXhhbXBsZQ%253D%253D"
    )
    assert redir_finding.suspicious is True
    assert "excessive_encoding" in redir_finding.reasons
    assert "redirect_parameter" in redir_finding.reasons

    # 3. Nested URL payload
    nested_finding = analyze_qr_payload(
        "https://example.com/go?next=https://other.example/steal"
    )
    assert nested_finding.suspicious is True
    assert "nested_payload" in nested_finding.reasons


def test_qr_scan_cv2_fallback_when_pyzbar_missing():
    raw = _make_qr_doc_image("https://example.com/fallback")
    with patch("vaultproxy.vision.qr_scan._decode_with_pyzbar", side_effect=ImportError("no libzbar")):
        findings = scan_qr_codes(raw)
        assert len(findings) == 1
        assert findings[0].payload_type == "url"
        assert findings[0].suspicious is False


def test_qr_scan_plain_image_returns_empty_and_proxy_reports_flags():
    clean_img = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    assert scan_qr_codes(clean_img) == []

    qr_img = _make_qr_doc_image("file:///etc/passwd")
    client = TestClient(app)
    with patch.object(settings, "VISION_ENABLED", True), patch.object(
        settings, "VISION_QR_SCAN", True
    ), patch.object(settings, "GEMMA_BACKEND", "off"), patch(
        "httpx.AsyncClient.send", side_effect=_forward_to_mock_upstream()
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "image_url", "image_url": {"url": encode_png_data_uri(qr_img)}}
                        ],
                    }
                ],
            },
        )
        assert resp.status_code == 200
        report = json.loads(resp.headers["x-vault-report"])
        qr_flags = report["vision"]["qr_flags"]
        assert len(qr_flags) == 1
        assert qr_flags[0]["payload_type"] == "uri"
        assert qr_flags[0]["suspicious"] is True
        assert "non_http_scheme" in qr_flags[0]["reasons"]
