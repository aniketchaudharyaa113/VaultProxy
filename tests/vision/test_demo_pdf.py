"""Tests for PDF upload support in /demo/vision-run and demo console (Task 5)."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter

from demo.mock_upstream import app as mock_upstream_app
from vaultproxy.config import settings
from vaultproxy.server import app
from vaultproxy.vision.ocr import extract_ocr_lines
from vaultproxy.vision.pdf import MAX_PDF_PAGES
from vaultproxy.vision.qr_scan import scan_qr_codes

client = TestClient(app)


def _pdf_data_uri(pdf_bytes: bytes) -> str:
    return "data:application/pdf;base64," + base64.b64encode(pdf_bytes).decode("ascii")


def _load_font(size: int = 34) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def _make_text_pdf_bytes(text: str) -> bytes:
    """Create a valid 1-page PDF with an embedded selectable text layer."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 14 Tf 40 720 Td ({escaped}) Tj ET".encode("latin-1")
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def _make_scanned_image_bytes(text: str, qr_payload: str | None = None) -> bytes:
    """Create a crisp synthetic RGB image containing text and optional QR code."""
    img = Image.new("RGB", (1200, 420), "white")
    draw = ImageDraw.Draw(img)
    font = _load_font(36)
    draw.text((40, 60), "SAMPLE SCANNED DOCUMENT", fill="black", font=font)
    draw.text((40, 140), text, fill="black", font=font)
    if qr_payload:
        import qrcode

        qr_img = qrcode.make(qr_payload).convert("RGB").resize((240, 240))
        img.paste(qr_img, (900, 120))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_scanned_pdf_bytes(text: str, qr_payload: str | None = None) -> bytes:
    png_bytes = _make_scanned_image_bytes(text, qr_payload=qr_payload)
    pil_img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    buf = io.BytesIO()
    pil_img.save(buf, format="PDF", resolution=150.0)
    return buf.getvalue()


def _make_text_plus_embedded_image_qr_pdf_bytes(
    layer_text: str,
    image_text: str,
    qr_payload: str,
) -> bytes:
    """Build a 1-page PDF carrying both a selectable text layer and an embedded image+QR."""
    img_bytes = _make_scanned_image_bytes(image_text, qr_payload=qr_payload)
    img = Image.open(io.BytesIO(img_bytes)).convert("RGB").resize((600, 210))
    raw_rgb = img.tobytes()
    escaped = layer_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = (
        f"BT /F1 14 Tf 40 720 Td ({escaped}) Tj ET\n"
        f"q 400 0 0 140 40 500 cm /Im0 Do Q\n"
    ).encode("latin-1")
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> /XObject << /Im0 6 0 R >> >> "
            b"/Contents 4 0 R >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"6 0 obj\n<< /Type /XObject /Subtype /Image /Width {img.width} "
            f"/Height {img.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 "
            f"/Length {len(raw_rgb)} >>\nstream\n".encode("ascii")
            + raw_rgb
            + b"\nendstream\nendobj\n"
        ),
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def _merge_pdfs(*pdf_blobs: bytes) -> bytes:
    writer = PdfWriter()
    for blob in pdf_blobs:
        reader = PdfReader(io.BytesIO(blob))
        for page in reader.pages:
            writer.add_page(page)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _make_blank_multipage_pdf(page_count: int) -> bytes:
    writer = PdfWriter()
    for _ in range(page_count):
        writer.add_blank_page(width=200, height=200)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _make_capturing_mock_send(captured: list[dict]):
    transport = httpx.ASGITransport(app=mock_upstream_app)

    async def _route_to_mock(self, req: httpx.Request, **kwargs):
        if req.method == "POST":
            captured.append(json.loads(req.content.decode("utf-8")))
        resp = await transport.handle_async_request(req)
        await resp.aread()
        return resp

    return _route_to_mock


def test_demo_vision_run_text_pdf():
    # Use a real-looking local part (generic sample@example.com is kept by VAULT_KEEP_DOC_EXAMPLES=True).
    pdf_bytes = _make_text_pdf_bytes(
        "Customer PAN is ABCPB1234F and email is maya.kapoor@example.com."
    )
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "prompt": "Summarize the PDF",
                "proxy": True,
                "vision_enabled": True,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["content_kind"] == "pdf"
    assert len(body["pdf_pages"]) == 1
    page = body["pdf_pages"][0]
    assert page["page"] == 1
    assert page["mode"] == "text"
    assert "[PAN_1]" in page["masked_text"]
    assert "[EMAIL_1]" in page["masked_text"]
    assert "ABCPB1234F" not in page["masked_text"]
    assert "maya.kapoor@example.com" not in page["masked_text"]
    assert body["receipt"]["vision"]["masked_entities"]["PAN"] == 1
    assert body["receipt"]["vision"]["masked_entities"]["EMAIL"] == 1
    assert len(captured) == 1
    upstream_raw = json.dumps(captured[0])
    assert "ABCPB1234F" not in upstream_raw
    assert "maya.kapoor@example.com" not in upstream_raw
    assert "data:application/pdf" not in upstream_raw
    assert "ABCPB1234F" in body["restored_reply"]


def test_demo_vision_run_scanned_pdf():
    pdf_bytes = _make_scanned_pdf_bytes("PAN ABCPB1234F")
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "prompt": "Read scanned PDF",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": True,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["content_kind"] == "pdf"
    assert len(body["pdf_pages"]) == 1
    page = body["pdf_pages"][0]
    assert page["page"] == 1
    assert page["mode"] == "image"
    assert page["image_data_uri"].startswith("data:image/png;base64,")
    assert body["receipt"]["vision"]["images_processed"] == 1
    assert body["receipt"]["vision"]["masked_entities"].get("PAN", 0) >= 1

    masked_png = base64.b64decode(page["image_data_uri"].split(",", 1)[1])
    reocr_text = " ".join(line.text for line in extract_ocr_lines(masked_png))
    assert "ABCPB1234F" not in reocr_text
    assert len(captured) == 1
    assert "ABCPB1234F" not in json.dumps(captured[0])


def test_demo_vision_run_multipage_mixed_pdf():
    text_page = _make_text_pdf_bytes(
        "Statement for PAN ABCPB1234F and email alice@example.com."
    )
    scanned_page = _make_scanned_pdf_bytes("PAN XYZPB5678G")
    mixed_pdf = _merge_pdfs(text_page, scanned_page)
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(mixed_pdf),
                "prompt": "Summarize both pages",
                "proxy": True,
                "vision_enabled": True,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["content_kind"] == "pdf"
    assert len(body["pdf_pages"]) == 2
    assert body["pdf_pages"][0]["mode"] == "text"
    assert body["pdf_pages"][1]["mode"] == "image"
    assert "ABCPB1234F" not in body["pdf_pages"][0]["masked_text"]
    assert "alice@example.com" not in body["pdf_pages"][0]["masked_text"]
    assert body["receipt"]["vision"]["images_processed"] == 1
    assert body["receipt"]["vision"]["masked_entities"].get("PAN", 0) >= 2
    assert body["receipt"]["vision"]["masked_entities"].get("EMAIL", 0) == 1

    upstream_raw = json.dumps(captured[0])
    assert "ABCPB1234F" not in upstream_raw
    assert "XYZPB5678G" not in upstream_raw
    assert "alice@example.com" not in upstream_raw
    page2_png = base64.b64decode(body["pdf_pages"][1]["image_data_uri"].split(",", 1)[1])
    assert "XYZPB5678G" not in " ".join(line.text for line in extract_ocr_lines(page2_png))


def test_demo_vision_run_text_pdf_embedded_image_and_qr_never_forwarded():
    qr_payload = "https://evil-phish.example/steal?token=FAKEQR123"
    pdf_bytes = _make_text_plus_embedded_image_qr_pdf_bytes(
        "Invoice for customer PAN ABCPB1234F and email bob@example.com",
        "PAN XYZPB5678G",
        qr_payload,
    )
    # Confirm the fixture actually embeds a scannable QR on page 1 before upload
    from vaultproxy.vision.pdf import render_pdf_page_png

    rendered_page = render_pdf_page_png(pdf_bytes, 0)
    assert any(f.payload_type for f in scan_qr_codes(rendered_page))

    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "prompt": "Check this invoice PDF",
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "redact_qr": True,
                "strict": True,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert len(captured) == 1
    upstream_raw = json.dumps(captured[0])
    # Embedded image + QR on the text page must never be forwarded upstream
    assert "image_url" not in upstream_raw
    assert "data:application/pdf" not in upstream_raw
    assert "data:image/" not in upstream_raw
    assert "FAKEQR123" not in upstream_raw
    assert "evil-phish.example" not in upstream_raw
    assert "XYZPB5678G" not in upstream_raw
    assert "ABCPB1234F" not in upstream_raw
    assert "bob@example.com" not in upstream_raw
    assert "FAKEQR123" not in json.dumps(body)
    assert len(body["receipt"]["vision"]["qr_flags"]) >= 1
    assert body["receipt"]["vision"]["masked_entities"].get("QR", 0) >= 1


def test_demo_vision_run_text_pdf_qr_blocked_by_policy():
    clean_qr_pdf = _make_text_plus_embedded_image_qr_pdf_bytes(
        "Sample Admit Card for Student One, Course IT101, Term 2026.",
        "SAMPLE DOC",
        "https://example.com/verify/FAKE12345",
    )
    susp_qr_pdf = _make_text_plus_embedded_image_qr_pdf_bytes(
        "Sample Admit Card for Student Two, Course IT102, Term 2026.",
        "SAMPLE DOC",
        "javascript:alert(1)",
    )
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        # 1. block policy blocks even clean QR inside a text-layer PDF
        res_block = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(clean_qr_pdf),
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "qr_policy": "block",
                "strict": False,
            },
        )
        assert res_block.status_code == 503, res_block.text
        assert "QR" in res_block.json()["detail"]

        # 2. block_suspicious blocks suspicious QR inside a text-layer PDF
        res_susp = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(susp_qr_pdf),
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "qr_policy": "block_suspicious",
                "strict": False,
            },
        )
        assert res_susp.status_code == 503, res_susp.text
        assert "QR" in res_susp.json()["detail"]

        # 3. strict mode blocks suspicious QR even under redact policy
        res_strict = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(susp_qr_pdf),
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "qr_policy": "redact",
                "strict": True,
            },
        )
        assert res_strict.status_code == 503, res_strict.text

        # 4. redact policy on clean QR reports it in qr_flags and strips image from output
        res_red = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(clean_qr_pdf),
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "qr_policy": "redact",
                "strict": False,
            },
        )
        assert res_red.status_code == 200, res_red.text
        body = res_red.json()
        assert len(body["receipt"]["vision"]["qr_flags"]) == 1
        assert body["receipt"]["vision"]["qr_flags"][0]["page"] == 1
        assert body["receipt"]["vision"]["masked_entities"].get("QR") == 1
        assert "image_url" not in json.dumps(captured[-1])


def test_demo_vision_run_broken_pdf_and_limits():
    with patch.object(settings, "DEMO_MODE", True):
        not_pdf = _pdf_data_uri(b"not-a-pdf-at-all")
        res_not_pdf = client.post(
            "/demo/vision-run",
            json={"image_data_uri": not_pdf, "strict": False},
        )
        assert res_not_pdf.status_code == 400

        corrupt_pdf = _pdf_data_uri(b"%PDF-1.4\ncorrupt garbage without trailer")
        res_corrupt = client.post(
            "/demo/vision-run",
            json={"image_data_uri": corrupt_pdf, "strict": True},
        )
        assert res_corrupt.status_code in (400, 503)

        too_many_pages = _pdf_data_uri(_make_blank_multipage_pdf(MAX_PDF_PAGES + 1))
        res_pages = client.post(
            "/demo/vision-run",
            json={"image_data_uri": too_many_pages, "strict": False},
        )
        assert res_pages.status_code == 413

        with patch.object(settings, "VISION_MAX_IMAGE_BYTES", 512):
            oversized = _pdf_data_uri(_make_text_pdf_bytes("A" * 600))
            res_big = client.post(
                "/demo/vision-run",
                json={"image_data_uri": oversized, "strict": False},
            )
            assert res_big.status_code == 413


def test_demo_vision_run_pdf_missing_support_clear_error():
    pdf_bytes = _make_text_pdf_bytes("Customer PAN is ABCPB1234F.")
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("vaultproxy.vision.pdf._extract_text_pages_pypdf", return_value=None),
        patch("vaultproxy.vision.pdf.shutil.which", return_value=None),
    ):
        res = client.post(
            "/demo/vision-run",
            json={"image_data_uri": _pdf_data_uri(pdf_bytes), "strict": False},
        )
    assert res.status_code == 503
    detail = res.json()["detail"].lower()
    assert "vaultproxy[pdf]" in detail or "poppler" in detail


def test_demo_vision_run_pdf_reuses_process_pdf_bytes_async():
    import vaultproxy.vision.pdf as pdf_mod

    pdf_bytes = _make_text_pdf_bytes("Customer PAN is ABCPB1234F.")
    captured: list[dict] = []
    spy = AsyncMock(wraps=pdf_mod.process_pdf_bytes_async)
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("vaultproxy.vision.pdf.process_pdf_bytes_async", spy),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={"image_data_uri": _pdf_data_uri(pdf_bytes), "strict": False},
        )
    assert res.status_code == 200
    assert spy.await_count == 1


def test_demo_vision_run_pdf_vision_off_blocked():
    pdf_bytes = _make_text_pdf_bytes("Customer PAN is ABCPB1234F.")
    with patch.object(settings, "DEMO_MODE", True):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "proxy": True,
                "vision_enabled": False,
                "strict": True,
            },
        )
    assert res.status_code == 400


def test_demo_console_accepts_pdf_uploads():
    html = Path("demo/console/index.html").read_text(encoding="utf-8")
    js = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(Path("demo/console").glob("*.js"))
    )
    assert "application/pdf" in html
    assert ".pdf" in html
    assert "application/pdf" in js
    assert "pdf_pages" in js
    assert "vDownloadMaskedPdfBtn" in html
    assert "vDownloadMaskedPdfBtn" in js
    assert "masked_pdf_data_uri" in js


def test_demo_vision_run_text_pdf_returns_redacted_visual_and_downloadable_pdf():
    from vaultproxy.vision.pdf import extract_pdf_text_pages, render_pdf_page_png

    pdf_bytes = _make_text_plus_embedded_image_qr_pdf_bytes(
        "Student Name: Fake Student, PAN ABCPB1234F, email bob@example.com",
        "PAN XYZPB5678G",
        "https://example.com/verify/FAKEQR999",
    )
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "prompt": "Summarize document",
                "proxy": True,
                "vision_enabled": True,
                "qr_scan": True,
                "redact_qr": True,
                "qr_policy": "redact",
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()

    # Every text-layer page now exposes a redacted PNG preview alongside masked text
    page1 = body["pdf_pages"][0]
    assert page1["image_data_uri"].startswith("data:image/png;base64,")
    assert page1["bytes"] > 0
    page1_png = base64.b64decode(page1["image_data_uri"].split(",", 1)[1])
    assert scan_qr_codes(page1_png) == []
    assert "ABCPB1234F" not in page1["masked_text"]
    assert "bob@example.com" not in page1["masked_text"]
    assert "Fake Student" not in page1["masked_text"]

    # Downloadable flattened PDF has zero selectable original text layer and zero QR codes
    assert body["masked_pdf_data_uri"].startswith("data:application/pdf;base64,")
    assert body["masked_pdf_bytes"] > 0
    redacted_pdf = base64.b64decode(body["masked_pdf_data_uri"].split(",", 1)[1])
    assert redacted_pdf.startswith(b"%PDF")
    reader = PdfReader(io.BytesIO(redacted_pdf))
    assert len(reader.pages) == 1
    assert extract_pdf_text_pages(redacted_pdf) == [""]
    rerendered = render_pdf_page_png(redacted_pdf, 0)
    assert scan_qr_codes(rerendered) == []
    assert b"FAKEQR999" not in redacted_pdf


def test_demo_vision_run_multipage_pdf_builds_multipage_redacted_pdf():
    text_page = _make_text_pdf_bytes(
        "Statement for PAN ABCPB1234F and email alice@example.com."
    )
    scanned_page = _make_scanned_pdf_bytes("PAN XYZPB5678G")
    mixed_pdf = _merge_pdfs(text_page, scanned_page)
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(mixed_pdf),
                "proxy": True,
                "vision_enabled": True,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert len(body["pdf_pages"]) == 2
    assert body["pdf_pages"][0]["image_data_uri"].startswith("data:image/png;base64,")
    assert body["pdf_pages"][1]["image_data_uri"].startswith("data:image/png;base64,")
    redacted_pdf = base64.b64decode(body["masked_pdf_data_uri"].split(",", 1)[1])
    reader = PdfReader(io.BytesIO(redacted_pdf))
    assert len(reader.pages) == 2


def _make_two_column_name_pdf_bytes() -> bytes:
    """Create a 1-page PDF with 2-column label/value layout like an admit card (fake data)."""
    content = (
        b"BT /F1 12 Tf 50 700 Td (Student's Name) Tj ET\n"
        b"BT /F1 12 Tf 220 700 Td (: Fake Student Name) Tj ET\n"
        b"BT /F1 12 Tf 50 680 Td (Guardian's Name) Tj ET\n"
        b"BT /F1 12 Tf 220 680 Td (: Fake Guardian Name) Tj ET\n"
        b"BT /F1 12 Tf 50 620 Td (Course Name) Tj ET\n"
        b"BT /F1 12 Tf 220 620 Td (Exam Date) Tj ET\n"
    )
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def test_two_column_ocr_pairs_bare_label_with_same_row_value():
    from vaultproxy.vision.detect import detect_labeled_entities_in_lines
    from vaultproxy.vision.ocr import OcrLine

    lines = [
        OcrLine(text="Student's Name", bbox=(40, 100, 180, 122), confidence=0.95),
        OcrLine(text=": Fake Student One", bbox=(260, 100, 460, 122), confidence=0.95),
        OcrLine(text="Guardian's Name", bbox=(40, 130, 190, 152), confidence=0.95),
        OcrLine(text=":", bbox=(250, 130, 260, 152), confidence=0.95),
        OcrLine(text="Fake Guardian Two", bbox=(270, 130, 470, 152), confidence=0.95),
        OcrLine(text="DOB", bbox=(40, 160, 100, 182), confidence=0.95),
        OcrLine(text=": 01/01/2000", bbox=(260, 160, 390, 182), confidence=0.95),
        OcrLine(text="Course Name", bbox=(40, 210, 160, 232), confidence=0.95),
        OcrLine(text="Exam Date", bbox=(260, 210, 380, 232), confidence=0.95),
    ]
    ents = detect_labeled_entities_in_lines(lines)
    found = {(e.entity_type, e.text) for e in ents}
    assert ("NAME", "Fake Student One") in found
    assert ("NAME", "Fake Guardian Two") in found
    assert ("DOB", "01/01/2000") in found
    assert not any(e.text == "Exam Date" for e in ents)


def test_demo_vision_run_two_column_text_pdf_blacks_out_names_in_visual_preview():
    from vaultproxy.vision.pdf import render_pdf_page_png

    pdf_bytes = _make_two_column_name_pdf_bytes()
    captured: list[dict] = []
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", True),
        patch("httpx.AsyncClient.send", _make_capturing_mock_send(captured)),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": _pdf_data_uri(pdf_bytes),
                "proxy": True,
                "vision_enabled": True,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    page1 = body["pdf_pages"][0]
    assert "Fake Student Name" not in page1["masked_text"]
    assert "Fake Guardian Name" not in page1["masked_text"]

    masked_png = base64.b64decode(page1["image_data_uri"].split(",", 1)[1])
    reocr = " ".join(line.text for line in extract_ocr_lines(masked_png))
    assert "Fake Student Name" not in reocr
    assert "Fake Guardian Name" not in reocr
    assert "ExamDate" in reocr.replace(" ", "")

    redacted_pdf = base64.b64decode(body["masked_pdf_data_uri"].split(",", 1)[1])
    pdf_reocr = " ".join(
        line.text for line in extract_ocr_lines(render_pdf_page_png(redacted_pdf, 0))
    )
    assert "Fake Student Name" not in pdf_reocr
    assert "Fake Guardian Name" not in pdf_reocr
