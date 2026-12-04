"""Unit tests for vaultproxy.vision.ocr."""

from __future__ import annotations

from io import BytesIO
from unittest.mock import patch

import pytest
from PIL import Image, ImageDraw

from tests.vision.helpers import load_test_font, make_synthetic_doc_image
from vaultproxy.vision.ocr import VisionOcrError, extract_ocr_lines, extract_text


def test_ocr_extract_text_synthetic_png():
    raw = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
        ]
    )
    segments = extract_text(raw)
    assert len(segments) >= 2
    combined = " ".join(text for text, _bbox, _conf in segments)
    assert "ABCPB1234F" in combined
    assert "3675" in combined

    for text, bbox, conf in segments:
        assert isinstance(text, str) and text
        assert len(bbox) == 4
        x1, y1, x2, y2 = bbox
        assert 0 <= x1 < x2 <= 960
        assert 0 <= y1 < y2
        assert 0.0 <= conf <= 1.0


def test_ocr_handles_rgba_transparent_png():
    img = Image.new("RGBA", (600, 160), (255, 255, 255, 0))
    draw = ImageDraw.Draw(img)
    draw.text((24, 48), "SAMPLE TEST PAN ABCPB1234F", fill=(0, 0, 0, 255), font=load_test_font(28))
    buf = BytesIO()
    img.save(buf, format="PNG")

    segments = extract_text(buf.getvalue())
    combined = " ".join(seg[0] for seg in segments)
    assert "ABCPB1234F" in combined


def test_ocr_extract_lines_includes_char_boxes():
    raw = make_synthetic_doc_image(["Email: test@example.com"])
    lines = extract_ocr_lines(raw)
    matching = [line for line in lines if "test@example.com" in line.text]
    assert matching
    assert len(matching[0].char_boxes) == len(matching[0].text)


def test_ocr_fails_closed_on_invalid_bytes():
    with pytest.raises(VisionOcrError):
        extract_text(b"not-an-image")

    with pytest.raises(VisionOcrError):
        extract_text(b"")


def test_ocr_missing_tesseract_raises_vision_ocr_error():
    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    with patch("vaultproxy.vision.ocr.shutil.which", return_value=None):
        with pytest.raises(VisionOcrError, match="Tesseract"):
            extract_text(raw, backend="tesseract")
