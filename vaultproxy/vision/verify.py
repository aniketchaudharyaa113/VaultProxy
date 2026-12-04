"""Self-verification pass re-running OCR on masked images to measure residual leak rate."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vaultproxy.detectors.indic import normalize_indic_digits
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.vision.ocr import extract_ocr_lines


@dataclass(frozen=True)
class VerificationResult:
    """Result of running self-attack OCR verification against masked image bytes."""

    total_masked: int
    recovered: int
    residual_leak_rate: float


def _is_value_recovered(
    orig_val: str,
    lower_norm: str,
    compact_norm: str,
    digits_stream: str,
    redetected_values: set[str],
) -> bool:
    val_norm = normalize_indic_digits(orig_val)
    val_lower = val_norm.lower()
    val_compact = re.sub(r"\s+", "", val_lower)
    val_digits = re.sub(r"\D", "", val_norm)

    if val_lower and val_lower in lower_norm:
        return True
    if len(val_compact) >= 6 and val_compact in compact_norm:
        return True
    if len(val_digits) >= 10 and val_digits in digits_stream:
        return True
    if val_lower in redetected_values:
        return True
    return False


def verify_masked_image(
    masked_image_bytes: bytes,
    masked_values: list[str],
    backend: str | None = None,
) -> VerificationResult:
    """Re-run OCR on masked image and measure fraction of original values recovered."""
    total_masked = len(masked_values)
    if total_masked == 0:
        return VerificationResult(
            total_masked=0,
            recovered=0,
            residual_leak_rate=0.0,
        )

    lines = extract_ocr_lines(masked_image_bytes, backend=backend)
    raw_joined = "\n".join(line.text for line in lines)
    norm_text = normalize_indic_digits(raw_joined)
    lower_norm = norm_text.lower()
    compact_norm = re.sub(r"\s+", "", lower_norm)
    digits_stream = re.sub(r"\D", "", norm_text)

    redetected_spans = run_rule_detectors(norm_text)
    redetected_values = {
        norm_text[s.start : s.end].lower() for s in redetected_spans
    }

    recovered = 0
    for val in masked_values:
        if _is_value_recovered(
            val, lower_norm, compact_norm, digits_stream, redetected_values
        ):
            recovered += 1

    leak_rate = recovered / total_masked
    return VerificationResult(
        total_masked=total_masked,
        recovered=recovered,
        residual_leak_rate=leak_rate,
    )
