"""Orchestration pipeline for Antardhan vision masking on OpenAI payloads."""

from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import detect_entities_in_lines
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import (
    VisionError,
    VisionOcrError,
    decode_image_rgb,
    extract_ocr_lines_with_orientation,
    rotate_image_bytes_ccw,
)
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.redact import (
    detect_faces_with_status,
    detect_signatures,
    qr_findings_to_entities,
)
from vaultproxy.vision.verify import verify_masked_image

logger = logging.getLogger("vaultproxy.vision.pipeline")

_DATA_URI_RE = re.compile(
    r"^data:image/(?P<fmt>[a-zA-Z0-9.+-]+);base64,(?P<data>.+)$",
    re.DOTALL | re.IGNORECASE,
)

_NON_TEXT_VERIFY_TYPES = frozenset({"QR", "FACE", "SIGNATURE"})

_vision_semaphore: asyncio.Semaphore | None = None
_vision_loop: asyncio.AbstractEventLoop | None = None


def get_vision_semaphore() -> asyncio.Semaphore:
    """Return a per-event-loop semaphore capping concurrent vision/PDF inspections."""
    global _vision_semaphore, _vision_loop
    try:
        loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if _vision_semaphore is None or _vision_loop != loop:
        _vision_semaphore = asyncio.Semaphore(max(1, settings.VISION_CONCURRENCY_LIMIT))
        _vision_loop = loop
    return _vision_semaphore


class VisionSecurityError(VisionError):
    """Raised when vision inspection must fail closed (e.g. strict mode injection/leak)."""


class VisionClientError(VisionError):
    """Raised when client supplies an invalid, oversized, or uninspectable image URL."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class VisionReport:
    """Structured telemetry appended under X-Vault-Report['vision']."""

    images_processed: int = 0
    masked_entities: dict[str, int] = field(default_factory=dict)
    residual_leak_rate: float = 0.0
    qr_flags: list[dict[str, Any]] = field(default_factory=list)
    injection_flags: list[dict[str, Any]] = field(default_factory=list)
    face_redaction: str = "disabled"  # "disabled" | "ok" | "unavailable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "images_processed": self.images_processed,
            "masked_entities": dict(self.masked_entities),
            "residual_leak_rate": round(self.residual_leak_rate, 4),
            "qr_flags": list(self.qr_flags),
            "injection_flags": list(self.injection_flags),
            "face_redaction": self.face_redaction,
        }


@dataclass
class VisionImageResult:
    """Result of masking and inspecting a single image."""

    masked_image_bytes: bytes
    masked_entities: dict[str, int]
    residual_leak_rate: float
    total_masked: int
    recovered: int
    qr_flags: list[dict[str, Any]]
    injection_flags: list[dict[str, Any]]
    ocr_text: str = ""
    face_redaction: str = "disabled"
    degraded: bool = False
    rotation_ccw: int = 0


def decode_image_data_uri(url: str, max_bytes: int | None = None) -> bytes:
    """Decode and size-check an inline base64 image data URI."""
    if not isinstance(url, str) or not url.strip():
        raise VisionClientError("Empty image_url value.", status_code=400)

    match = _DATA_URI_RE.match(url.strip())
    if not match:
        raise VisionClientError(
            "Remote or non-base64 image URLs cannot be inspected locally when VISION_ENABLED=true; provide a data:image/...;base64,... URI.",
            status_code=400,
        )

    b64_payload = re.sub(r"\s+", "", match.group("data"))
    limit = settings.VISION_MAX_IMAGE_BYTES if max_bytes is None else max_bytes
    approx_bytes = (len(b64_payload) * 3) // 4
    if approx_bytes > limit + 4:
        raise VisionClientError(
            f"Image size exceeds VISION_MAX_IMAGE_BYTES ({limit} bytes).",
            status_code=413,
        )

    try:
        raw = base64.b64decode(b64_payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VisionClientError("Invalid base64 image payload.", status_code=400) from exc

    if len(raw) > limit:
        raise VisionClientError(
            f"Decoded image size ({len(raw)} bytes) exceeds VISION_MAX_IMAGE_BYTES ({limit} bytes).",
            status_code=413,
        )
    if not raw:
        raise VisionClientError("Decoded image payload is empty.", status_code=400)
    return raw


def encode_png_data_uri(image_bytes: bytes) -> str:
    """Encode PNG bytes as a data URI for upstream OpenAI multimodal payloads."""
    b64 = base64.b64encode(image_bytes).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _extract_pdf_uri_from_part(part: dict[str, Any]) -> str | None:
    """Return inline PDF data URI from a ``file`` or ``image_url`` part, or None."""
    ptype = part.get("type")
    if ptype == "file":
        file_obj = part.get("file")
        if isinstance(file_obj, dict):
            for key in ("file_data", "url"):
                val = file_obj.get(key)
                if (
                    isinstance(val, str)
                    and val.strip().lower().startswith("data:application/pdf;base64,")
                ):
                    return val
    elif ptype == "image_url":
        img_obj = part.get("image_url")
        val = (
            img_obj.get("url")
            if isinstance(img_obj, dict)
            else (img_obj if isinstance(img_obj, str) else None)
        )
        if (
            isinstance(val, str)
            and val.strip().lower().startswith("data:application/pdf;base64,")
        ):
            return val
    return None


def has_inline_pdf_parts(obj: Any) -> bool:
    """Return True if payload contains any inline base64 PDF content part."""
    if isinstance(obj, dict):
        if _extract_pdf_uri_from_part(obj) is not None:
            return True
        return any(has_inline_pdf_parts(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_inline_pdf_parts(item) for item in obj)
    return False


def has_non_inspectable_non_text_parts(obj: Any) -> bool:
    """Return True if payload contains ``input_audio`` or non-PDF ``file`` parts."""
    if isinstance(obj, dict):
        ptype = obj.get("type")
        if ptype == "input_audio":
            return True
        if ptype == "file" and _extract_pdf_uri_from_part(obj) is None:
            return True
        return any(has_non_inspectable_non_text_parts(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_non_inspectable_non_text_parts(item) for item in obj)
    return False


def process_image_bytes(
    image_bytes: bytes,
    vault: RequestVault,
    *,
    ocr_backend: str | None = None,
    qr_scan: bool = True,
    self_verify: bool = True,
    strict_mode: bool = False,
    label_redaction: bool = False,
    redact_faces: bool = False,
    redact_signatures: bool = False,
    redact_qr: bool = False,
    qr_policy: str | None = None,
    ocr_langs: str | None = None,
    slm_spans: list[Span] | None = None,
    preextracted_lines: list[Any] | None = None,
    rotation_ccw: int = 0,
    ocr_reliable: bool = True,
) -> VisionImageResult:
    """Run the full Antardhan vision pipeline on raw image bytes."""
    if preextracted_lines is not None:
        lines = preextracted_lines
        applied_deg = rotation_ccw
        is_reliable = ocr_reliable
    else:
        lines, applied_deg, is_reliable = extract_ocr_lines_with_orientation(
            image_bytes, backend=ocr_backend, langs=ocr_langs
        )

    if strict_mode and not is_reliable:
        raise VisionSecurityError(
            "Image text could not be inspected reliably under STRICT_MODE."
        )

    work_bytes = (
        rotate_image_bytes_ccw(image_bytes, applied_deg)
        if applied_deg % 360 != 0
        else image_bytes
    )

    full_ocr_text = "\n".join(line.text for line in lines)
    vault.reserve_existing_tokens(full_ocr_text)

    injection_findings = scan_prompt_injection(full_ocr_text)
    injection_flags = [flag.to_report_dict() for flag in injection_findings]
    if strict_mode and injection_flags:
        raise VisionSecurityError(
            "Potential prompt injection detected in image under STRICT_MODE."
        )

    entities = detect_entities_in_lines(
        lines,
        include_labels=label_redaction,
        slm_spans=slm_spans,
    )

    qr_flags: list[dict[str, Any]] = []
    qr_entities = []
    effective_qr_policy = (
        settings.VISION_QR_POLICY if qr_policy is None else qr_policy
    ).strip().lower()
    visual_entities = []
    face_status = "disabled"
    img_degraded = not is_reliable

    if qr_scan or redact_qr or effective_qr_policy != "redact":
        qr_findings = scan_qr_codes(work_bytes)
        qr_flags = [finding.to_report_dict() for finding in qr_findings]
        if qr_findings:
            has_suspicious_qr = any(f.suspicious for f in qr_findings)
            if effective_qr_policy == "block":
                raise VisionSecurityError(
                    "QR code detected and restricted by VISION_QR_POLICY=block."
                )
            if effective_qr_policy == "block_suspicious" and has_suspicious_qr:
                raise VisionSecurityError(
                    "Suspicious QR code detected and restricted by VISION_QR_POLICY=block_suspicious."
                )
            if strict_mode and has_suspicious_qr:
                raise VisionSecurityError(
                    "Suspicious QR code detected in image under STRICT_MODE."
                )
        if redact_qr and qr_findings:
            img = decode_image_rgb(work_bytes)
            qr_entities = qr_findings_to_entities(qr_findings, img.width, img.height)
            if len(qr_entities) < len(qr_findings):
                if strict_mode:
                    raise VisionSecurityError(
                        "QR code detected without bounding box; cannot redact safely under STRICT_MODE."
                    )
                img_degraded = True
    if redact_faces:
        face_ents, face_available = detect_faces_with_status(work_bytes)
        if not face_available:
            if strict_mode:
                raise VisionSecurityError(
                    "Face redaction is enabled but no face detector is available under STRICT_MODE."
                )
            face_status = "unavailable"
            img_degraded = True
        else:
            face_status = "ok"
            visual_entities.extend(face_ents)

    if redact_signatures:
        visual_entities.extend(detect_signatures(work_bytes, lines))

    all_entities = [*entities, *qr_entities, *visual_entities]
    masked_upright_bytes, entity_counts, masked_values = mask_image(
        work_bytes, all_entities, vault
    )

    # Verify only OCR-readable text entities against re-OCR (exclude QR/FACE/SIGNATURE keys).
    text_masked_values = [
        ent.text for ent in all_entities if ent.entity_type not in _NON_TEXT_VERIFY_TYPES
    ]
    residual_leak_rate = 0.0
    recovered = 0
    if self_verify and text_masked_values:
        verification = verify_masked_image(
            masked_upright_bytes, text_masked_values, backend=ocr_backend
        )
        residual_leak_rate = verification.residual_leak_rate
        recovered = verification.recovered
        if strict_mode and residual_leak_rate > 0.0:
            raise VisionSecurityError(
                f"Vision self-verification detected residual leak rate {residual_leak_rate:.2f} under STRICT_MODE."
            )

    if self_verify and redact_qr and qr_entities:
        surviving_qrs = scan_qr_codes(masked_upright_bytes)
        if surviving_qrs:
            recovered += len(surviving_qrs)
            total_checked = max(len(text_masked_values) + len(qr_entities), 1)
            residual_leak_rate = recovered / total_checked
            if strict_mode:
                raise VisionSecurityError(
                    "QR code remained readable after redaction under STRICT_MODE."
                )

    masked_bytes = (
        rotate_image_bytes_ccw(masked_upright_bytes, (360 - applied_deg) % 360)
        if applied_deg % 360 != 0
        else masked_upright_bytes
    )

    total_checked_count = len(text_masked_values) + len(qr_entities)
    return VisionImageResult(
        masked_image_bytes=masked_bytes,
        masked_entities=entity_counts,
        residual_leak_rate=residual_leak_rate,
        total_masked=total_checked_count if total_checked_count else len(masked_values),
        recovered=recovered,
        qr_flags=qr_flags,
        injection_flags=injection_flags,
        ocr_text=full_ocr_text,
        face_redaction=face_status,
        degraded=img_degraded,
        rotation_ccw=applied_deg,
    )


def _merge_image_result(
    report: VisionReport,
    img_idx: int,
    res: VisionImageResult,
) -> tuple[int, int]:
    report.images_processed += 1
    for etype, cnt in res.masked_entities.items():
        report.masked_entities[etype] = report.masked_entities.get(etype, 0) + cnt
    for flag in res.qr_flags:
        report.qr_flags.append({"image_index": img_idx, **flag})
    for flag in res.injection_flags:
        report.injection_flags.append({"image_index": img_idx, **flag})
    if res.face_redaction == "unavailable":
        report.face_redaction = "unavailable"
    elif res.face_redaction == "ok" and report.face_redaction == "disabled":
        report.face_redaction = "ok"
    return res.total_masked, res.recovered


def process_payload_images(
    body_json: dict[str, Any],
    vault: RequestVault,
) -> tuple[dict[str, Any], VisionReport | None, bool]:
    """Synchronously inspect and mask all image parts in an OpenAI payload."""
    updated = copy.deepcopy(body_json)
    report = VisionReport()
    degraded = False
    total_masked = 0
    total_recovered = 0

    def _walk(obj: Any) -> Any:
        nonlocal degraded, total_masked, total_recovered
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, dict):
            if obj.get("type") == "image_url":
                img_field = obj.get("image_url")
                url_str = (
                    img_field.get("url", "")
                    if isinstance(img_field, dict)
                    else (img_field if isinstance(img_field, str) else "")
                )
                raw_bytes = decode_image_data_uri(url_str)
                img_idx = report.images_processed
                try:
                    res = process_image_bytes(
                        raw_bytes,
                        vault,
                        ocr_backend=settings.VISION_OCR_BACKEND,
                        qr_scan=settings.VISION_QR_SCAN,
                        self_verify=settings.VISION_SELF_VERIFY,
                        strict_mode=settings.STRICT_MODE,
                        label_redaction=settings.VISION_LABEL_REDACTION,
                        redact_faces=settings.VISION_REDACT_FACES,
                        redact_signatures=settings.VISION_REDACT_SIGNATURES,
                        redact_qr=settings.VISION_REDACT_QR,
                        qr_policy=settings.VISION_QR_POLICY,
                        ocr_langs=settings.VISION_OCR_LANGS or None,
                    )
                except (VisionSecurityError, VisionClientError):
                    raise
                except Exception as exc:
                    logger.warning(
                        "Vision processing error on image %d (%s); strict=%s policy=%s",
                        img_idx,
                        type(exc).__name__,
                        settings.STRICT_MODE,
                        settings.effective_non_text_policy,
                    )
                    if (
                        settings.STRICT_MODE
                        or settings.effective_non_text_policy == "block"
                    ):
                        if isinstance(exc, VisionError):
                            raise
                        raise VisionOcrError(
                            f"Vision processing failed: {type(exc).__name__}"
                        ) from exc
                    degraded = True
                    report.images_processed += 1
                    return {
                        "type": "text",
                        "text": "[Image omitted: vision inspection failed]",
                    }

                tm, tr = _merge_image_result(report, img_idx, res)
                degraded = degraded or res.degraded
                total_masked += tm
                total_recovered += tr

                new_part = dict(obj)
                new_uri = encode_png_data_uri(res.masked_image_bytes)
                if isinstance(img_field, dict):
                    new_img_field = dict(img_field)
                    new_img_field["url"] = new_uri
                    new_part["image_url"] = new_img_field
                else:
                    new_part["image_url"] = {"url": new_uri}
                return new_part

            return {k: _walk(v) for k, v in obj.items()}
        return obj

    updated = _walk(updated)
    if report.images_processed == 0:
        return updated, None, degraded

    report.residual_leak_rate = (
        (total_recovered / total_masked) if total_masked > 0 else 0.0
    )
    return updated, report, degraded


async def process_payload_images_async(
    body_json: dict[str, Any],
    vault: RequestVault,
) -> tuple[dict[str, Any], VisionReport | None, bool, bool]:
    """Asynchronously inspect images and inline PDFs off the event loop with bounded concurrency.

    Returns:
        (updated_payload, vision_report_or_none, degraded, gemma_used)
    """
    updated = copy.deepcopy(body_json)
    report = VisionReport()
    degraded = False
    gemma_used = False
    total_masked = 0
    total_recovered = 0
    sem = get_vision_semaphore()

    async def _handle_image_part(obj: dict[str, Any]) -> dict[str, Any]:
        nonlocal degraded, gemma_used, total_masked, total_recovered
        img_field = obj.get("image_url")
        url_str = (
            img_field.get("url", "")
            if isinstance(img_field, dict)
            else (img_field if isinstance(img_field, str) else "")
        )
        raw_bytes = decode_image_data_uri(url_str)
        img_idx = report.images_processed
        async with sem:
            try:
                slm_spans: list[Span] | None = None
                pre_lines = None
                rot_ccw = 0
                ocr_ok = True
                if settings.GEMMA_BACKEND.lower() != "off":
                    pre_lines, rot_ccw, ocr_ok = await asyncio.to_thread(
                        extract_ocr_lines_with_orientation,
                        raw_bytes,
                        settings.VISION_OCR_BACKEND,
                        langs=settings.VISION_OCR_LANGS or None,
                    )
                    full_ocr = "\n".join(line.text for line in pre_lines)
                    if full_ocr.strip():
                        try:
                            s_spans, s_deg, s_used = await run_gemma_detection(full_ocr)
                            slm_spans = s_spans
                            degraded = degraded or s_deg
                            gemma_used = gemma_used or s_used
                        except GemmaLayerError as gle:
                            if settings.STRICT_MODE:
                                raise VisionSecurityError(
                                    f"SLM inspection failed on image OCR text: {gle}"
                                ) from gle
                            degraded = True

                res = await asyncio.to_thread(
                    process_image_bytes,
                    raw_bytes,
                    vault,
                    ocr_backend=settings.VISION_OCR_BACKEND,
                    qr_scan=settings.VISION_QR_SCAN,
                    self_verify=settings.VISION_SELF_VERIFY,
                    strict_mode=settings.STRICT_MODE,
                    label_redaction=settings.VISION_LABEL_REDACTION,
                    redact_faces=settings.VISION_REDACT_FACES,
                    redact_signatures=settings.VISION_REDACT_SIGNATURES,
                    redact_qr=settings.VISION_REDACT_QR,
                    qr_policy=settings.VISION_QR_POLICY,
                    ocr_langs=settings.VISION_OCR_LANGS or None,
                    slm_spans=slm_spans,
                    preextracted_lines=pre_lines,
                    rotation_ccw=rot_ccw,
                    ocr_reliable=ocr_ok,
                )
            except (VisionSecurityError, VisionClientError):
                raise
            except Exception as exc:
                logger.warning(
                    "Vision processing error on image %d (%s); strict=%s policy=%s",
                    img_idx,
                    type(exc).__name__,
                    settings.STRICT_MODE,
                    settings.effective_non_text_policy,
                )
                if (
                    settings.STRICT_MODE
                    or settings.effective_non_text_policy == "block"
                ):
                    if isinstance(exc, VisionError):
                        raise
                    raise VisionOcrError(
                        f"Vision processing failed: {type(exc).__name__}"
                    ) from exc
                degraded = True
                report.images_processed += 1
                return {
                    "type": "text",
                    "text": "[Image omitted: vision inspection failed]",
                }

        tm, tr = _merge_image_result(report, img_idx, res)
        degraded = degraded or res.degraded
        total_masked += tm
        total_recovered += tr

        new_part = dict(obj)
        new_uri = encode_png_data_uri(res.masked_image_bytes)
        if isinstance(img_field, dict):
            new_img_field = dict(img_field)
            new_img_field["url"] = new_uri
            new_part["image_url"] = new_img_field
        else:
            new_part["image_url"] = {"url": new_uri}
        return new_part

    async def _handle_pdf_part(pdf_uri: str) -> list[dict[str, Any]]:
        nonlocal degraded, gemma_used
        from vaultproxy.vision.pdf import decode_pdf_data_uri, process_pdf_bytes_async

        raw_pdf = decode_pdf_data_uri(pdf_uri)
        async with sem:
            try:
                pdf_parts, p_deg, p_gem = await process_pdf_bytes_async(
                    raw_pdf, vault, report=report
                )
                degraded = degraded or p_deg
                gemma_used = gemma_used or p_gem
                return pdf_parts
            except (VisionSecurityError, VisionClientError):
                raise
            except Exception as exc:
                logger.warning(
                    "PDF processing error (%s); strict=%s policy=%s",
                    type(exc).__name__,
                    settings.STRICT_MODE,
                    settings.effective_non_text_policy,
                )
                if (
                    settings.STRICT_MODE
                    or settings.effective_non_text_policy == "block"
                ):
                    if isinstance(exc, VisionError):
                        raise
                    raise VisionOcrError(
                        f"PDF processing failed: {type(exc).__name__}"
                    ) from exc
                degraded = True
                return [{"type": "text", "text": "[PDF omitted: inspection failed]"}]

    async def _walk_list(items: list[Any]) -> list[Any]:
        out: list[Any] = []
        for item in items:
            if isinstance(item, dict):
                pdf_uri = _extract_pdf_uri_from_part(item)
                if pdf_uri is not None:
                    out.extend(await _handle_pdf_part(pdf_uri))
                    continue
                if item.get("type") == "image_url":
                    out.append(await _handle_image_part(item))
                    continue
                out.append(await _walk_dict(item))
            elif isinstance(item, list):
                out.append(await _walk_list(item))
            else:
                out.append(item)
        return out

    async def _walk_dict(obj: dict[str, Any]) -> dict[str, Any]:
        res: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(v, list):
                res[k] = await _walk_list(v)
            elif isinstance(v, dict):
                if v.get("type") == "image_url" and _extract_pdf_uri_from_part(v) is None:
                    res[k] = await _handle_image_part(v)
                else:
                    res[k] = await _walk_dict(v)
            else:
                res[k] = v
        return res

    updated = await _walk_dict(updated)
    if report.images_processed == 0 and not report.masked_entities and not degraded:
        return updated, None, degraded, gemma_used

    report.residual_leak_rate = (
        (total_recovered / total_masked) if total_masked > 0 else 0.0
    )
    return updated, report, degraded, gemma_used
