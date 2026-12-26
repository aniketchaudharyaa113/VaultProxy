"""PDF inspection and masking (text layer + scanned page OCR fallback).

Uses optional ``pypdf`` / ``pypdfium2`` when installed (``vaultproxy[pdf]``),
and falls back cleanly to system ``pdftotext`` / ``pdftoppm`` (Poppler) if
present. Fails closed with ``VisionOcrError`` when no PDF extractor is available.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import io
import logging
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.gemma_layer import run_gemma_detection
from vaultproxy.merge import merge_spans
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import (
    _LABEL_PATTERNS,
    VisionEntity,
    _span_to_bbox,
    detect_entities_in_lines,
)
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import (
    VisionError,
    VisionOcrError,
    decode_image_rgb,
    extract_ocr_lines,
)
from vaultproxy.vision.pipeline import (
    VisionClientError,
    VisionReport,
    VisionSecurityError,
    encode_png_data_uri,
    process_image_bytes,
)
from vaultproxy.vision.qr_scan import QrScanFinding, scan_qr_codes
from vaultproxy.vision.redact import detect_signatures, qr_findings_to_entities
from vaultproxy.vision.verify import verify_masked_image

logger = logging.getLogger("vaultproxy.vision.pdf")

_PDF_DATA_URI_RE = re.compile(
    r"^data:application/pdf;base64,(?P<data>.+)$",
    re.DOTALL | re.IGNORECASE,
)
MAX_PDF_PAGES = 20
_MIN_TEXT_LAYER_CHARS = 12


@dataclass
class PdfPageResult:
    """Masked representation of a single PDF page."""

    page_number: int
    mode: str  # "text" | "ocr"
    masked_text: str = ""
    masked_image_bytes: bytes | None = None
    masked_counts: dict[str, int] = field(default_factory=dict)


def is_pdf_data_uri(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith("data:application/pdf;base64,")


def encode_pdf_data_uri(pdf_bytes: bytes) -> str:
    """Encode PDF bytes as a base64 data URI."""
    return "data:application/pdf;base64," + base64.b64encode(pdf_bytes).decode("ascii")


def build_redacted_pdf_bytes(page_pngs: list[bytes]) -> bytes:
    """Assemble redacted page PNGs into a flattened image-only PDF.

    Produces a brand-new rasterized PDF with no original selectable text layer,
    no original embedded XObjects/QR codes, and no original PDF metadata.
    """
    if not page_pngs:
        raise VisionClientError("No redacted PDF pages available to build PDF.", status_code=400)
    from PIL import Image

    rgb_pages: list[Image.Image] = []
    try:
        for png in page_pngs:
            with Image.open(io.BytesIO(png), formats=("PNG",)) as img:
                rgb_pages.append(img.convert("RGB"))
        buf = io.BytesIO()
        rgb_pages[0].save(
            buf,
            format="PDF",
            save_all=True,
            append_images=rgb_pages[1:],
            resolution=150.0,
        )
        return buf.getvalue()
    finally:
        for page in rgb_pages:
            page.close()


def _detect_label_spans_in_text(text: str) -> list[Span]:
    """Reuse vision label patterns line-by-line on selectable PDF text layers."""
    spans: list[Span] = []
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        line = raw_line.rstrip("\r\n")
        for entity_type, pattern in _LABEL_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            vs, ve = match.start("val"), match.end("val")
            segment = line[vs:ve]
            stripped = segment.strip()
            if len(stripped) < 2:
                continue
            lead = len(segment) - len(segment.lstrip())
            trail = len(segment) - len(segment.rstrip())
            spans.append(
                Span(
                    start=offset + vs + lead,
                    end=offset + ve - trail,
                    type=entity_type,
                    source="label",
                    score=0.9,
                )
            )
            break
        offset += len(raw_line)
    return spans


def _match_vault_values_in_lines(
    ocr_lines: list[Any],
    vault: RequestVault,
) -> list[VisionEntity]:
    """Ensure every value already redacted in the PDF text layer is also boxed visually."""
    matched: list[VisionEntity] = []
    if not vault.value_to_token:
        return matched

    targets: list[tuple[str, str, str]] = []
    for raw_val, token in vault.value_to_token.items():
        if token.startswith("[QR_") or token.startswith("[SIGNATURE_"):
            continue
        cleaned = raw_val.strip()
        if len(cleaned) < 3:
            continue
        compact = re.sub(r"\s+", "", cleaned).lower()
        if len(compact) < 3:
            continue
        etype = token.strip("[]").rsplit("_", 1)[0]
        targets.append((cleaned, compact, etype))

    for line in ocr_lines:
        ltext = line.text
        if not ltext:
            continue
        norm_chars: list[str] = []
        orig_indices: list[int] = []
        for idx, ch in enumerate(ltext):
            if not ch.isspace():
                norm_chars.append(ch.lower())
                orig_indices.append(idx)
        norm_line = "".join(norm_chars)
        if not norm_line:
            continue
        for cleaned, compact, etype in targets:
            pos = norm_line.find(compact)
            while pos != -1:
                orig_start = orig_indices[pos]
                orig_end = orig_indices[pos + len(compact) - 1] + 1
                span = Span(
                    start=orig_start,
                    end=orig_end,
                    type=etype,
                    source="vault_sync",
                    score=1.0,
                )
                bbox = _span_to_bbox(span, ltext, line.bbox, line.char_boxes)
                matched.append(
                    VisionEntity(
                        text=cleaned,
                        entity_type=etype,
                        bbox=bbox,
                        confidence=line.confidence,
                    )
                )
                pos = norm_line.find(compact, pos + len(compact))
    return matched


def _redact_text_page_visual(
    page_png: bytes,
    vault: RequestVault,
    qr_findings: list[QrScanFinding],
    *,
    label_redaction: bool,
    redact_qr: bool,
    redact_signatures: bool,
    self_verify: bool,
    strict_mode: bool,
) -> tuple[bytes, dict[str, int], float]:
    """Render opaque redaction boxes over a PDF page PNG reusing mask_image."""
    ocr_lines = extract_ocr_lines(
        page_png,
        backend=settings.VISION_OCR_BACKEND,
        langs=settings.VISION_OCR_LANGS or None,
    )
    entities = detect_entities_in_lines(ocr_lines, include_labels=label_redaction)
    for synced in _match_vault_values_in_lines(ocr_lines, vault):
        sb = synced.bbox
        overlaps = any(
            sb[0] < e.bbox[2]
            and sb[2] > e.bbox[0]
            and sb[1] < e.bbox[3]
            and sb[3] > e.bbox[1]
            and e.entity_type == synced.entity_type
            for e in entities
        )
        if not overlaps:
            entities.append(synced)
    img = decode_image_rgb(page_png)
    if redact_signatures:
        entities.extend(detect_signatures(page_png, ocr_lines))
    qr_entities = []
    if redact_qr and qr_findings:
        qr_entities = qr_findings_to_entities(qr_findings, img.width, img.height)
        if len(qr_entities) < len(qr_findings) and strict_mode:
            raise VisionSecurityError(
                "QR code detected in PDF without bounding box; cannot redact safely under STRICT_MODE."
            )
        entities.extend(qr_entities)

    masked_png, entity_counts, _ = mask_image(page_png, entities, vault)
    residual_rate = 0.0
    text_values = [ent.text for ent in entities if ent.entity_type not in ("QR", "SIGNATURE")]
    if self_verify and text_values:
        ver = verify_masked_image(
            masked_png,
            text_values,
            backend=settings.VISION_OCR_BACKEND,
        )
        residual_rate = ver.residual_leak_rate
    if self_verify and redact_qr and qr_entities:
        surviving = scan_qr_codes(masked_png)
        if surviving:
            residual_rate = max(residual_rate, 1.0)
            if strict_mode:
                raise VisionSecurityError(
                    "QR code in PDF remained readable after redaction under STRICT_MODE."
                )
    return masked_png, entity_counts, residual_rate


def decode_pdf_data_uri(url: str, max_bytes: int | None = None) -> bytes:
    """Decode and size-check an inline base64 PDF data URI."""
    match = _PDF_DATA_URI_RE.match(url.strip())
    if not match:
        raise VisionClientError(
            "Only inline data:application/pdf;base64,... PDF URIs are supported locally.",
            status_code=400,
        )
    b64_payload = re.sub(r"\s+", "", match.group("data"))
    limit = settings.VISION_MAX_IMAGE_BYTES if max_bytes is None else max_bytes
    if (len(b64_payload) * 3) // 4 > limit + 4:
        raise VisionClientError(
            f"PDF size exceeds VISION_MAX_IMAGE_BYTES ({limit} bytes).",
            status_code=413,
        )
    try:
        raw = base64.b64decode(b64_payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VisionClientError("Invalid base64 PDF payload.", status_code=400) from exc
    if not raw.startswith(b"%PDF"):
        raise VisionClientError("Payload is not a valid PDF document.", status_code=400)
    if len(raw) > limit:
        raise VisionClientError(
            f"Decoded PDF size ({len(raw)} bytes) exceeds VISION_MAX_IMAGE_BYTES ({limit} bytes).",
            status_code=413,
        )
    return raw


def _extract_text_pages_pypdf(pdf_bytes: bytes) -> list[str] | None:
    try:
        import io

        from pypdf import PdfReader  # type: ignore[import-not-found, unused-ignore]
        from pypdf.errors import (  # type: ignore[import-not-found, unused-ignore]
            EmptyFileError,
            PdfReadError,
        )
    except ImportError:
        return None
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if len(reader.pages) > MAX_PDF_PAGES:
            raise VisionClientError(
                f"PDF exceeds maximum supported pages ({MAX_PDF_PAGES}).",
                status_code=413,
            )
        return [(page.extract_text() or "").strip() for page in reader.pages]
    except VisionClientError:
        raise
    except (PdfReadError, EmptyFileError, ValueError, KeyError, OSError, EOFError) as exc:
        raise VisionClientError(
            f"Corrupt or unreadable PDF document ({type(exc).__name__}).",
            status_code=400,
        ) from exc


def _poppler_page_count(pdf_bytes: bytes) -> int | None:
    if shutil.which("pdfinfo") is None:
        return None
    with tempfile.TemporaryDirectory(prefix="vp_pdf_info_") as tmpdir:
        pdf_path = Path(tmpdir) / "input.pdf"
        pdf_path.write_bytes(pdf_bytes)
        res = subprocess.run(
            ["pdfinfo", str(pdf_path)],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            return None
        match = re.search(
            r"(?m)^Pages:\s*(\d+)\s*$",
            res.stdout.decode("utf-8", errors="replace"),
        )
        if match:
            return int(match.group(1))
    return None


def _extract_text_pages_poppler(pdf_bytes: bytes) -> list[str] | None:
    if shutil.which("pdftotext") is None:
        return None
    page_count = _poppler_page_count(pdf_bytes)
    if page_count is not None and page_count > MAX_PDF_PAGES:
        raise VisionClientError(
            f"PDF exceeds maximum supported pages ({MAX_PDF_PAGES}).",
            status_code=413,
        )
    with tempfile.TemporaryDirectory(prefix="vp_pdf_") as tmpdir:
        pdf_path = Path(tmpdir) / "input.pdf"
        pdf_path.write_bytes(pdf_bytes)
        res = subprocess.run(
            ["pdftotext", "-layout", str(pdf_path), "-"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise VisionOcrError("pdftotext failed to parse PDF.")
        full = res.stdout.decode("utf-8", errors="replace")
        pages = [p.strip() for p in full.split("\x0c")]
        if pages and pages[-1] == "":
            pages.pop()
        if page_count is not None and len(pages) < page_count:
            pages.extend([""] * (page_count - len(pages)))
        if len(pages) > MAX_PDF_PAGES:
            raise VisionClientError(
                f"PDF exceeds maximum supported pages ({MAX_PDF_PAGES}).",
                status_code=413,
            )
        return pages


def _render_pdf_page_png_pypdfium(pdf_bytes: bytes, page_idx: int) -> bytes | None:
    try:
        import io

        import pypdfium2 as pdfium  # type: ignore[import-not-found, import-untyped, unused-ignore]
    except ImportError:
        return None
    doc = pdfium.PdfDocument(pdf_bytes)
    try:
        if page_idx >= len(doc):
            return None
        page = doc[page_idx]
        bitmap = page.render(scale=2.0)
        pil_img = bitmap.to_pil()
        buf = io.BytesIO()
        pil_img.save(buf, format="PNG")
        return buf.getvalue()
    finally:
        doc.close()


def _render_pdf_page_png_poppler(pdf_bytes: bytes, page_idx: int) -> bytes | None:
    if shutil.which("pdftoppm") is None:
        return None
    page_num = page_idx + 1
    with tempfile.TemporaryDirectory(prefix="vp_pdf_img_") as tmpdir:
        pdf_path = Path(tmpdir) / "input.pdf"
        out_prefix = Path(tmpdir) / "page"
        pdf_path.write_bytes(pdf_bytes)
        res = subprocess.run(
            [
                "pdftoppm",
                "-png",
                "-r",
                "150",
                "-f",
                str(page_num),
                "-l",
                str(page_num),
                str(pdf_path),
                str(out_prefix),
            ],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            raise VisionOcrError("pdftoppm failed to render PDF page.")
        matches = sorted(Path(tmpdir).glob("page*.png"))
        if not matches:
            return None
        return matches[0].read_bytes()


def render_pdf_page_png(pdf_bytes: bytes, page_idx: int) -> bytes:
    """Render a 0-indexed PDF page to PNG bytes via pypdfium2 or pdftoppm."""
    png = _render_pdf_page_png_pypdfium(pdf_bytes, page_idx)
    if png is not None:
        return png
    png = _render_pdf_page_png_poppler(pdf_bytes, page_idx)
    if png is not None:
        return png
    raise VisionOcrError(
        "No PDF renderer available. Install 'vaultproxy[pdf]' or poppler-utils (pdftoppm)."
    )


def extract_pdf_text_pages(pdf_bytes: bytes) -> list[str]:
    """Extract per-page text layers from PDF via pypdf or pdftotext."""
    pages = _extract_text_pages_pypdf(pdf_bytes)
    if pages is not None:
        return pages
    pages = _extract_text_pages_poppler(pdf_bytes)
    if pages is not None:
        return pages
    raise VisionOcrError(
        "No PDF text extractor available. Install 'vaultproxy[pdf]' or poppler-utils (pdftotext)."
    )


async def process_pdf_bytes_async(
    pdf_bytes: bytes,
    vault: RequestVault,
    *,
    report: VisionReport | None = None,
    strict_mode: bool | None = None,
    self_verify: bool | None = None,
    qr_scan: bool | None = None,
    redact_qr: bool | None = None,
    qr_policy: str | None = None,
    redact_visual_previews: bool = False,
    page_results: list[PdfPageResult] | None = None,
) -> tuple[list[dict[str, Any]], bool, bool]:
    """Inspect a PDF (text layer and scanned page OCR fallback) and return safe content parts.

    Returns ``(content_parts, degraded, gemma_used)``.
    """
    eff_strict = settings.STRICT_MODE if strict_mode is None else strict_mode
    eff_verify = settings.VISION_SELF_VERIFY if self_verify is None else self_verify
    eff_qr_scan = settings.VISION_QR_SCAN if qr_scan is None else qr_scan
    eff_redact_qr = settings.VISION_REDACT_QR if redact_qr is None else redact_qr
    eff_qr_policy = settings.VISION_QR_POLICY if qr_policy is None else qr_policy

    text_pages = extract_pdf_text_pages(pdf_bytes)
    if not text_pages:
        # Render page 0 as a scanned image when pdftotext yields no form-feed pages.
        text_pages = [""]

    parts: list[dict[str, Any]] = []
    any_degraded = False
    any_gemma_used = False

    for page_text in text_pages:
        vault.reserve_existing_tokens(page_text)

    for idx, page_text in enumerate(text_pages):
        page_num = idx + 1
        if len(page_text) >= _MIN_TEXT_LAYER_CHARS:
            page_png: bytes | None = None
            qr_findings: list[QrScanFinding] = []
            if eff_qr_scan or eff_qr_policy != "redact" or redact_visual_previews:
                try:
                    page_png = await asyncio.to_thread(
                        render_pdf_page_png, pdf_bytes, idx
                    )
                except (VisionOcrError, VisionError) as exc:
                    if eff_strict or eff_qr_policy != "redact":
                        raise
                    logger.warning(
                        "Skipping visual/QR inspection on PDF page %d (%s)",
                        page_num,
                        type(exc).__name__,
                    )
                    any_degraded = True
                if page_png is not None and (eff_qr_scan or eff_qr_policy != "redact"):
                    qr_findings = await asyncio.to_thread(scan_qr_codes, page_png)
                    if qr_findings:
                        if report is not None:
                            for finding in qr_findings:
                                report.qr_flags.append(
                                    {"page": page_num, **finding.to_report_dict()}
                                )
                        has_suspicious_qr = any(f.suspicious for f in qr_findings)
                        if eff_qr_policy == "block":
                            raise VisionSecurityError(
                                f"QR code detected in PDF page {page_num} and restricted by VISION_QR_POLICY=block."
                            )
                        if eff_qr_policy == "block_suspicious" and has_suspicious_qr:
                            raise VisionSecurityError(
                                f"Suspicious QR code detected in PDF page {page_num} and restricted by VISION_QR_POLICY=block_suspicious."
                            )
                        if eff_strict and has_suspicious_qr:
                            raise VisionSecurityError(
                                f"Suspicious QR code detected in PDF page {page_num} under STRICT_MODE."
                            )

            rule_spans = run_rule_detectors(page_text)
            label_spans = (
                _detect_label_spans_in_text(page_text)
                if redact_visual_previews and settings.VISION_LABEL_REDACTION
                else []
            )
            gemma_spans, deg, gem = await run_gemma_detection(page_text)
            any_degraded = any_degraded or deg
            any_gemma_used = any_gemma_used or gem
            merged = merge_spans(rule_spans + label_spans + gemma_spans)
            masked_text = vault.mask_text(page_text, merged)

            page_counts: dict[str, int] = {}
            for sp in merged:
                page_counts[sp.type] = page_counts.get(sp.type, 0) + 1
            if qr_findings:
                page_counts["QR"] = page_counts.get("QR", 0) + len(qr_findings)

            masked_preview_bytes: bytes | None = None
            if redact_visual_previews and page_png is not None:
                (
                    masked_preview_bytes,
                    vis_counts,
                    vis_leak_rate,
                ) = await asyncio.to_thread(
                    _redact_text_page_visual,
                    page_png,
                    vault,
                    qr_findings,
                    label_redaction=settings.VISION_LABEL_REDACTION,
                    redact_qr=eff_redact_qr,
                    redact_signatures=settings.VISION_REDACT_SIGNATURES,
                    self_verify=eff_verify,
                    strict_mode=eff_strict,
                )
                for etype, cnt in vis_counts.items():
                    page_counts[etype] = max(page_counts.get(etype, 0), cnt)
                if report is not None:
                    report.residual_leak_rate = max(
                        report.residual_leak_rate, vis_leak_rate
                    )

            if report is not None:
                for etype, cnt in page_counts.items():
                    report.masked_entities[etype] = (
                        report.masked_entities.get(etype, 0) + cnt
                    )
            if page_results is not None:
                page_results.append(
                    PdfPageResult(
                        page_number=page_num,
                        mode="text",
                        masked_text=masked_text,
                        masked_image_bytes=masked_preview_bytes,
                        masked_counts=page_counts,
                    )
                )
            parts.append(
                {
                    "type": "text",
                    "text": f"[PDF page {page_num} text]\n{masked_text}",
                }
            )
        else:
            # Scanned / image-only page: render to PNG and run full vision pipeline off the event loop.
            png_bytes = await asyncio.to_thread(render_pdf_page_png, pdf_bytes, idx)
            res = await asyncio.to_thread(
                process_image_bytes,
                png_bytes,
                vault,
                ocr_backend=settings.VISION_OCR_BACKEND,
                qr_scan=eff_qr_scan,
                self_verify=eff_verify,
                strict_mode=eff_strict,
                label_redaction=settings.VISION_LABEL_REDACTION,
                redact_faces=settings.VISION_REDACT_FACES,
                redact_signatures=settings.VISION_REDACT_SIGNATURES,
                redact_qr=eff_redact_qr,
                qr_policy=eff_qr_policy,
                ocr_langs=settings.VISION_OCR_LANGS or None,
            )
            if report is not None:
                report.images_processed += 1
                report.residual_leak_rate = max(
                    report.residual_leak_rate, res.residual_leak_rate
                )
                for etype, cnt in res.masked_entities.items():
                    report.masked_entities[etype] = (
                        report.masked_entities.get(etype, 0) + cnt
                    )
                for qflag in res.qr_flags:
                    report.qr_flags.append({"page": page_num, **qflag})
                for iflag in res.injection_flags:
                    report.injection_flags.append({"page": page_num, **iflag})
            if page_results is not None:
                page_results.append(
                    PdfPageResult(
                        page_number=page_num,
                        mode="ocr",
                        masked_image_bytes=res.masked_image_bytes,
                        masked_counts=dict(res.masked_entities),
                    )
                )
            parts.append(
                {
                    "type": "image_url",
                    "image_url": {"url": encode_png_data_uri(res.masked_image_bytes)},
                }
            )

    return parts, any_degraded, any_gemma_used
