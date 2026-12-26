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


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "WEBP", "BMP"])
def test_decode_image_rgb_allows_supported_formats(fmt: str) -> None:
    from vaultproxy.vision.ocr import decode_image_rgb

    img = Image.new("RGB", (32, 32), (255, 255, 255))
    buf = BytesIO()
    img.save(buf, format=fmt)
    decoded = decode_image_rgb(buf.getvalue())
    assert decoded.mode == "RGB"
    assert decoded.size == (32, 32)


def test_decode_image_rgb_rejects_fpx_eps_tiff_and_wmf() -> None:
    from vaultproxy.vision.ocr import decode_image_rgb

    # Valid TIFF image (must still be rejected by formats allowlist)
    tiff_buf = BytesIO()
    Image.new("RGB", (16, 16), (255, 255, 255)).save(tiff_buf, format="TIFF")
    tiff_bytes = tiff_buf.getvalue()

    # EPS (PostScript / Ghostscript trigger header)
    eps_bytes = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 16 16\nshowpage\n"

    # FPX (OLE2 compound-document magic header probed by FpxImagePlugin)
    fpx_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512

    # WMF (Aldus placeable metafile magic header probed by WmfImagePlugin)
    wmf_bytes = b"\xd7\xcd\xc6\x9a" + b"\x00" * 32

    for _label, payload in (
        ("TIFF", tiff_bytes),
        ("EPS", eps_bytes),
        ("FPX", fpx_bytes),
        ("WMF", wmf_bytes),
    ):
        with pytest.raises(VisionOcrError, match="Failed to decode image bytes"):
            decode_image_rgb(payload)
        with pytest.raises(VisionOcrError):
            extract_text(payload)


def test_build_redacted_pdf_bytes_rejects_non_png() -> None:
    from vaultproxy.vision.pdf import build_redacted_pdf_bytes

    tiff_buf = BytesIO()
    Image.new("RGB", (16, 16), (255, 255, 255)).save(tiff_buf, format="TIFF")
    with pytest.raises(OSError):
        build_redacted_pdf_bytes([tiff_buf.getvalue()])
