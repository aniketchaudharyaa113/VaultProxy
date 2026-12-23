"""OCR label-value joining tests across font sizes, labels, separators, and entity types."""

from __future__ import annotations

from io import BytesIO

import pytest
from PIL import Image, ImageDraw

from tests.vision.helpers import load_test_font
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.vault import RequestVault
from vaultproxy.vision.pipeline import process_image_bytes

AADHAAR_DIGITS = "36759834120" + str(generate_verhoeff("36759834120"))
AADHAAR_SPACED = f"{AADHAAR_DIGITS[:4]} {AADHAAR_DIGITS[4:8]} {AADHAAR_DIGITS[8:]}"


def _render_line(text: str, font_size: int, size: tuple[int, int] = (1200, 500)) -> bytes:
    img = Image.new("RGB", size, "white")
    draw = ImageDraw.Draw(img)
    draw.text((40, 200), text, fill="black", font=load_test_font(font_size))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.mark.parametrize("font_size", [18, 24, 32, 48])
@pytest.mark.parametrize("sep", [" ", ": ", " - ", ":"])
def test_ocr_pan_label_not_missed_across_sizes_and_separators(font_size: int, sep: str) -> None:
    raw = _render_line(f"PAN{sep}ABCPB1234F", font_size=font_size)
    vault = RequestVault()
    res = process_image_bytes(
        raw,
        vault,
        qr_scan=False,
        self_verify=True,
        strict_mode=False,
        redact_faces=False,
        redact_signatures=False,
        redact_qr=False,
    )
    assert res.masked_entities.get("PAN", 0) >= 1, (
        f"Missed PAN at {font_size}px sep={sep!r}; ocr={res.ocr_text!r}"
    )
    assert res.residual_leak_rate == 0.0


@pytest.mark.parametrize(
    "text,expected_type",
    [
        ("PAN ABCPB1234F", "PAN"),
        (f"AADHAAR {AADHAAR_SPACED}", "AADHAAR"),
        ("GSTIN 27AAPFU0939F1ZV", "GSTIN"),
        ("MOBILE 9876543210", "MOBILE"),
        ("EMAIL alice.tester@example.com", "EMAIL"),
        ("IFSC SBIN0001234", "IFSC"),
        ("UPI alice@okaxis", "UPI_ID"),
        ("CARD 4111 1111 1111 1111", "CARD"),
        ("EPIC DLH0123456", "EPIC"),
    ],
)
def test_ocr_32px_1200x500_all_default_entity_types(text: str, expected_type: str) -> None:
    raw = _render_line(text, font_size=32, size=(1200, 500))
    vault = RequestVault()
    res = process_image_bytes(
        raw,
        vault,
        qr_scan=False,
        self_verify=True,
        strict_mode=False,
        redact_faces=False,
        redact_signatures=False,
        redact_qr=False,
    )
    assert res.masked_entities.get(expected_type, 0) >= 1, (
        f"Missed {expected_type} for {text!r}; ocr={res.ocr_text!r}, masked={res.masked_entities}"
    )
    assert res.residual_leak_rate == 0.0


def test_ocr_plain_words_do_not_false_positive() -> None:
    raw = _render_line("PANDA SPANISH COMPANY CARDINAL IDENTIFY", font_size=32)
    vault = RequestVault()
    res = process_image_bytes(
        raw,
        vault,
        qr_scan=False,
        self_verify=False,
        strict_mode=False,
        redact_faces=False,
        redact_signatures=False,
        redact_qr=False,
    )
    assert res.masked_entities == {}, f"Unexpected FPs: {res.masked_entities} ocr={res.ocr_text!r}"
