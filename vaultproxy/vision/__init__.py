"""Antardhan vision masking module for VaultProxy."""

from vaultproxy.vision.detect import (
    VisionEntity,
    detect_entities,
    detect_entities_in_lines,
    detect_entities_in_segments,
)
from vaultproxy.vision.injection_scan import InjectionFlag, scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import (
    BoundingBox,
    OcrLine,
    OcrSegment,
    VisionError,
    VisionOcrError,
    extract_ocr_lines,
    extract_text,
)
from vaultproxy.vision.pipeline import (
    VisionClientError,
    VisionImageResult,
    VisionReport,
    VisionSecurityError,
    has_inline_pdf_parts,
    has_non_inspectable_non_text_parts,
    process_image_bytes,
    process_payload_images,
    process_payload_images_async,
)
from vaultproxy.vision.qr_scan import QrScanFinding, scan_qr_codes
from vaultproxy.vision.verify import VerificationResult, verify_masked_image

__all__ = [
    "BoundingBox",
    "InjectionFlag",
    "OcrLine",
    "OcrSegment",
    "QrScanFinding",
    "VerificationResult",
    "VisionClientError",
    "VisionEntity",
    "VisionError",
    "VisionImageResult",
    "VisionOcrError",
    "VisionReport",
    "VisionSecurityError",
    "detect_entities",
    "detect_entities_in_lines",
    "detect_entities_in_segments",
    "extract_ocr_lines",
    "extract_text",
    "has_inline_pdf_parts",
    "has_non_inspectable_non_text_parts",
    "mask_image",
    "process_image_bytes",
    "process_payload_images",
    "process_payload_images_async",
    "scan_prompt_injection",
    "scan_qr_codes",
    "verify_masked_image",
]
