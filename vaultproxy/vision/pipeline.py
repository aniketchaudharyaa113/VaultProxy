"""Orchestration pipeline for Antardhan vision masking on OpenAI payloads."""

from __future__ import annotations

import base64
import binascii
import copy
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from vaultproxy.config import settings
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import detect_entities_in_lines
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import VisionError, VisionOcrError, extract_ocr_lines
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.verify import verify_masked_image

logger = logging.getLogger("vaultproxy.vision.pipeline")

_DATA_URI_RE = re.compile(
    r"^data:image/(?P<fmt>[a-zA-Z0-9.+-]+);base64,(?P<data>.+)$",
    re.DOTALL | re.IGNORECASE,
)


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "images_processed": self.images_processed,
            "masked_entities": dict(self.masked_entities),
            "residual_leak_rate": round(self.residual_leak_rate, 4),
            "qr_flags": list(self.qr_flags),
            "injection_flags": list(self.injection_flags),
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
    # Quick upper-bound check before allocating full decoded buffer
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


def process_image_bytes(
    image_bytes: bytes,
    vault: RequestVault,
    *,
    ocr_backend: str | None = None,
    qr_scan: bool = True,
    self_verify: bool = True,
    strict_mode: bool = False,
) -> VisionImageResult:
    """Run the full Antardhan vision pipeline on raw image bytes."""
    lines = extract_ocr_lines(image_bytes, backend=ocr_backend)
    full_ocr_text = "\n".join(line.text for line in lines)

    injection_findings = scan_prompt_injection(full_ocr_text)
    injection_flags = [flag.to_report_dict() for flag in injection_findings]
    if strict_mode and injection_flags:
        raise VisionSecurityError(
            "Potential prompt injection detected in image under STRICT_MODE."
        )

    entities = detect_entities_in_lines(lines)
    masked_bytes, entity_counts, masked_values = mask_image(image_bytes, entities, vault)

    qr_flags: list[dict[str, Any]] = []
    if qr_scan:
        qr_findings = scan_qr_codes(image_bytes)
        qr_flags = [finding.to_report_dict() for finding in qr_findings]

    residual_leak_rate = 0.0
    recovered = 0
    if self_verify and masked_values:
        verification = verify_masked_image(
            masked_bytes, masked_values, backend=ocr_backend
        )
        residual_leak_rate = verification.residual_leak_rate
        recovered = verification.recovered
        if strict_mode and residual_leak_rate > 0.0:
            raise VisionSecurityError(
                f"Vision self-verification detected residual leak rate {residual_leak_rate:.2f} under STRICT_MODE."
            )

    return VisionImageResult(
        masked_image_bytes=masked_bytes,
        masked_entities=entity_counts,
        residual_leak_rate=residual_leak_rate,
        total_masked=len(masked_values),
        recovered=recovered,
        qr_flags=qr_flags,
        injection_flags=injection_flags,
        ocr_text=full_ocr_text,
    )


def process_payload_images(
    body_json: dict[str, Any],
    vault: RequestVault,
) -> tuple[dict[str, Any], VisionReport | None, bool]:
    """Inspect and mask all image parts in an OpenAI chat completions payload.

    Returns:
        (updated_payload, vision_report_or_none, degraded)
    """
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
                    # Non-strict degraded mode: never silently forward unmasked image!
                    degraded = True
                    report.images_processed += 1
                    return {
                        "type": "text",
                        "text": "[Image omitted: vision inspection failed]",
                    }

                report.images_processed += 1
                for etype, cnt in res.masked_entities.items():
                    report.masked_entities[etype] = (
                        report.masked_entities.get(etype, 0) + cnt
                    )
                total_masked += res.total_masked
                total_recovered += res.recovered
                for flag in res.qr_flags:
                    report.qr_flags.append({"image_index": img_idx, **flag})
                for flag in res.injection_flags:
                    report.injection_flags.append({"image_index": img_idx, **flag})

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
