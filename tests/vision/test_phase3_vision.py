"""Phase 3 tests: label redaction, SLM-over-OCR, QR blackout, signatures, faces, PDF, async concurrency."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import threading
import time
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from tests.vision.helpers import load_test_font, make_synthetic_doc_image
from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import (
    detect_entities_in_lines,
    detect_labeled_entities_in_lines,
)
from vaultproxy.vision.ocr import OcrLine, extract_text, resolve_ocr_langs
from vaultproxy.vision.pdf import decode_pdf_data_uri, process_pdf_bytes_async
from vaultproxy.vision.pipeline import (
    encode_png_data_uri,
    process_image_bytes,
    process_payload_images_async,
)
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.redact import detect_faces, detect_signatures


def _build_minimal_text_pdf(text: str) -> bytes:
    """Create a valid minimal single-page PDF with an extractable text layer."""
    safe = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 50 700 Td ({safe}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _build_image_only_pdf(img_bytes: bytes) -> bytes:
    """Wrap an image into a scanned-style PDF with no text layer."""
    img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


def test_label_based_detection_name_address_dob_father() -> None:
    lines = [
        OcrLine("Name: Asha Test User", (20, 40, 420, 72), 0.99),
        OcrLine("Father's Name: Vikram Sample", (20, 90, 500, 122), 0.99),
        OcrLine("DOB: 15/08/1992", (20, 140, 260, 172), 0.99),
        OcrLine("Address: 42 Sample Street", (20, 190, 440, 222), 0.99),
        OcrLine("Indiranagar, Bengaluru 560038", (20, 232, 460, 264), 0.99),
        OcrLine("PAN: ABCPB1234F", (20, 290, 320, 322), 0.99),
    ]
    ents = detect_labeled_entities_in_lines(lines)
    by_type: dict[str, list[str]] = {}
    for e in ents:
        by_type.setdefault(e.entity_type, []).append(e.text)

    assert "Asha Test User" in by_type["NAME"]
    assert "Vikram Sample" in by_type["NAME"]
    assert "15/08/1992" in by_type["DOB"]
    assert "42 Sample Street" in by_type["ADDRESS"]
    assert "Indiranagar, Bengaluru 560038" in by_type["ADDRESS"]
    assert all("ABCPB1234F" not in e.text for e in ents)


def test_slm_spans_mapped_onto_ocr_boxes() -> None:
    lines = [
        OcrLine("Holder Asha Test User", (20, 40, 400, 70), 0.98),
        OcrLine("City Mumbai Maharashtra", (20, 90, 420, 120), 0.98),
    ]
    full_text = "\n".join(ln.text for ln in lines)
    name_start = full_text.index("Asha Test User")
    slm = [Span(name_start, name_start + len("Asha Test User"), "NAME", "gemma", 0.95)]
    ents = detect_entities_in_lines(lines, slm_spans=slm)
    assert any(e.entity_type == "NAME" and e.text == "Asha Test User" for e in ents)


def test_qr_code_blackout_on_id_card() -> None:
    qrcode = pytest.importorskip("qrcode")
    img = Image.new("RGB", (640, 320), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = load_test_font(size=24)
    draw.text((24, 30), "SAMPLE ID CARD", fill=(0, 0, 0), font=font)
    draw.text((24, 90), "Name: Asha Test User", fill=(0, 0, 0), font=font)
    draw.text((24, 150), "PAN: ABCPB1234F", fill=(0, 0, 0), font=font)

    qr = qrcode.make("https://example.com/verify?id=FAKE12345").convert("RGB").resize((180, 180))
    img.paste(qr, (420, 80))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw_bytes = buf.getvalue()

    assert len(scan_qr_codes(raw_bytes)) >= 1
    vault = RequestVault()
    res = process_image_bytes(
        raw_bytes,
        vault,
        qr_scan=True,
        redact_qr=True,
        label_redaction=True,
        self_verify=True,
    )
    assert res.masked_entities.get("QR", 0) >= 1
    assert res.masked_entities.get("NAME", 0) >= 1
    assert res.masked_entities.get("PAN", 0) >= 1
    assert scan_qr_codes(res.masked_image_bytes) == []


def test_signature_redaction_near_label() -> None:
    img = Image.new("RGB", (600, 300), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = load_test_font(size=22)
    # Draw synthetic cursive signature strokes above the label.
    pts = [(60, 165), (95, 130), (130, 175), (170, 135), (210, 170), (260, 145), (300, 160)]
    draw.line(pts, fill=(10, 10, 40), width=4)
    draw.text((60, 200), "Signature:", fill=(0, 0, 0), font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    raw_bytes = buf.getvalue()

    lines = [OcrLine("Signature:", (60, 200, 175, 228), 0.99)]
    sigs = detect_signatures(raw_bytes, lines)
    assert len(sigs) == 1
    assert sigs[0].entity_type == "SIGNATURE"


def test_face_detection_graceful_when_cascade_missing() -> None:
    raw = make_synthetic_doc_image(["Name: Sample User"])
    with patch("vaultproxy.vision.redact._find_haar_cascade_path", return_value=None):
        assert detect_faces(raw) == []


def test_resolve_ocr_langs_by_locale() -> None:
    assert resolve_ocr_langs("", backend="tesseract", locales="in,global") == ["eng", "hin"]
    assert resolve_ocr_langs("", backend="tesseract", locales="es,cn") == ["eng", "chi_sim", "spa"]
    assert resolve_ocr_langs("eng+fra", backend="tesseract", locales="in") == ["eng", "fra"]
    assert resolve_ocr_langs("", backend="easyocr", locales="in,br") == ["en", "pt", "hi"]


def test_pdf_text_layer_and_scanned_page_masking() -> None:
    # 1. Text-layer PDF
    text_pdf = _build_minimal_text_pdf("Customer PAN ABCPB1234F Email alice@example.com")
    uri = "data:application/pdf;base64," + base64.b64encode(text_pdf).decode("ascii")
    assert decode_pdf_data_uri(uri).startswith(b"%PDF")

    vault = RequestVault()
    parts, degraded, _ = asyncio.run(process_pdf_bytes_async(text_pdf, vault))
    assert not degraded
    assert len(parts) == 1
    assert parts[0]["type"] == "text"
    assert "[PAN_1]" in parts[0]["text"]
    assert "[EMAIL_1]" in parts[0]["text"]
    assert "ABCPB1234F" not in parts[0]["text"]

    # 2. Scanned (image-only) PDF
    sample_png = make_synthetic_doc_image(["PAN: ABCPB1234F", "Name: Asha Test"])
    scanned_pdf = _build_image_only_pdf(sample_png)
    vault2 = RequestVault()
    parts2, _, _ = asyncio.run(process_pdf_bytes_async(scanned_pdf, vault2))
    assert len(parts2) == 1
    assert parts2[0]["type"] == "image_url"
    masked_png = base64.b64decode(parts2[0]["image_url"]["url"].split(";base64,", 1)[1])
    ocr_after = " ".join(seg[0] for seg in extract_text(masked_png))
    assert "ABCPB1234F" not in ocr_after


def test_pdf_route_e2e_via_chat_completions() -> None:
    pdf_bytes = _build_minimal_text_pdf("Invoice PAN ABCPB1234F")
    pdf_uri = "data:application/pdf;base64," + base64.b64encode(pdf_bytes).decode("ascii")
    captured: list[dict[str, object]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "Saw [PAN_1]"}}]}
            ).encode("utf-8"),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Summarize PDF:"},
                            {"type": "file", "file": {"filename": "doc.pdf", "file_data": pdf_uri}},
                        ],
                    }
                ],
            },
        )
    assert resp.status_code == 200
    assert "ABCPB1234F" in resp.json()["choices"][0]["message"]["content"]
    assert "ABCPB1234F" not in json.dumps(captured[0])
    assert "[PAN_1]" in json.dumps(captured[0])


def test_async_vision_offloads_off_event_loop_and_limits_concurrency() -> None:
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

    lock = threading.Lock()
    active = 0
    max_active = 0
    worker_threads: set[int] = set()
    main_thread = threading.get_ident()

    def _fake_process(*args: object, **kwargs: object) -> object:
        nonlocal active, max_active
        from vaultproxy.vision.pipeline import VisionImageResult

        with lock:
            active += 1
            max_active = max(max_active, active)
            worker_threads.add(threading.get_ident())
        time.sleep(0.08)
        with lock:
            active -= 1
        return VisionImageResult(
            masked_image_bytes=raw,
            masked_entities={"PAN": 1},
            residual_leak_rate=0.0,
            total_masked=1,
            recovered=0,
            qr_flags=[],
            injection_flags=[],
        )

    async def _run_many() -> None:
        with (
            patch.object(settings, "VISION_CONCURRENCY_LIMIT", 2),
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch("vaultproxy.vision.pipeline.process_image_bytes", side_effect=_fake_process),
        ):
            await asyncio.gather(
                *(process_payload_images_async(payload, RequestVault()) for _ in range(5))
            )

    asyncio.run(_run_many())
    assert main_thread not in worker_threads
    assert max_active <= 2


def test_async_vision_runs_slm_over_ocr_text() -> None:
    raw = make_synthetic_doc_image(["Hello Asha Test"])
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": encode_png_data_uri(raw)}}],
            }
        ],
    }
    mock_gemma = AsyncMock(return_value=([Span(0, 4, "NAME", "gemma", 0.9)], False, True))
    with (
        patch.object(settings, "GEMMA_BACKEND", "ollama"),
        patch.object(settings, "VISION_SELF_VERIFY", False),
        patch.object(settings, "VISION_REDACT_FACES", False),
        patch("vaultproxy.vision.pipeline.run_gemma_detection", mock_gemma),
    ):
        _, report, degraded, gemma_used = asyncio.run(
            process_payload_images_async(payload, RequestVault())
        )
    assert mock_gemma.call_count == 1
    assert gemma_used is True
    assert not degraded
    assert report is not None


def test_detect_abbreviated_two_column_multiline_addresses() -> None:
    lines = [
        OcrLine(text="Perm. Add.:", bbox=(40, 108, 175, 130), confidence=0.95),
        # Slightly higher vertically than label (slight photo tilt!)
        OcrLine(text="House No. 12, Example Para,", bbox=(240, 96, 560, 118), confidence=0.95),
        OcrLine(text="Example Town, Example State - 100001", bbox=(240, 124, 590, 146), confidence=0.95),
        OcrLine(text="Pres. Add.:", bbox=(40, 180, 175, 202), confidence=0.95),
        OcrLine(text="Example Campus Block B", bbox=(240, 178, 520, 200), confidence=0.95),
        OcrLine(text="Example City - 200002", bbox=(240, 206, 480, 228), confidence=0.95),
        OcrLine(text="Date of Issue : July 1, 2026", bbox=(240, 260, 560, 282), confidence=0.95),
        OcrLine(text="Valid Upto : May 31, 2029", bbox=(240, 290, 540, 312), confidence=0.95),
    ]
    ents = detect_entities_in_lines(lines, include_labels=True)
    addr_texts = {e.text for e in ents if e.entity_type == "ADDRESS"}
    assert "House No. 12, Example Para," in addr_texts
    assert "Example Town, Example State - 100001" in addr_texts
    assert "Example Campus Block B" in addr_texts
    assert "Example City - 200002" in addr_texts
    assert not any("July 1, 2026" in e.text for e in ents)
    assert not any("May 31, 2029" in e.text for e in ents)


def test_detect_inline_abbreviated_address_label() -> None:
    lines = [
        OcrLine(text="Perm. Add.: House No. 42, Example Road", bbox=(40, 100, 540, 122), confidence=0.95),
        OcrLine(text="Example District - 300003", bbox=(40, 128, 360, 150), confidence=0.95),
        OcrLine(text="Date of Issue : July 1, 2026", bbox=(40, 158, 360, 180), confidence=0.95),
    ]
    ents = detect_entities_in_lines(lines, include_labels=True)
    addr_texts = {e.text for e in ents if e.entity_type == "ADDRESS"}
    assert "House No. 42, Example Road" in addr_texts
    assert "Example District - 300003" in addr_texts
    assert not any("July 1, 2026" in e.text for e in ents)


def test_detect_bilingual_stacked_next_line_labels_pan_layout() -> None:
    lines = [
        OcrLine(text="Permanent Account Number Card", bbox=(160, 140, 400, 162), confidence=0.95),
        OcrLine(text="ABCPB1234F", bbox=(190, 170, 320, 194), confidence=0.98),
        OcrLine(text="/Name", bbox=(40, 230, 115, 250), confidence=0.92),
        OcrLine(text="FAKE FIRST HOLDER", bbox=(40, 254, 210, 274), confidence=0.96),
        OcrLine(text="TT/Father'sName", bbox=(40, 290, 175, 310), confidence=0.89),
        OcrLine(text="FAKE FATHER HOLDER", bbox=(40, 314, 215, 334), confidence=0.95),
        OcrLine(text="04022019", bbox=(420, 296, 490, 314), confidence=0.90),
        OcrLine(text="Date of Birth", bbox=(40, 355, 130, 374), confidence=0.94),
        OcrLine(text="01/01/1995", bbox=(40, 378, 135, 398), confidence=0.96),
        OcrLine(text="T&R/Signature", bbox=(270, 355, 385, 376), confidence=0.91),
    ]
    ents = detect_entities_in_lines(lines, include_labels=True)
    found = {(e.entity_type, e.text) for e in ents}
    assert ("PAN", "ABCPB1234F") in found
    assert ("NAME", "FAKE FIRST HOLDER") in found
    assert ("NAME", "FAKE FATHER HOLDER") in found
    assert ("DOB", "01/01/1995") in found
    assert not any(e.text == "04022019" for e in ents)
    assert not any("Signature" in e.text for e in ents)
