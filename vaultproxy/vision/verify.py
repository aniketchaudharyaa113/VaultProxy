"""Self-verification pass re-running OCR on masked images to measure residual leak rate."""

from dataclasses import dataclass


@dataclass(frozen=True)
class VerificationResult:
    """Result of running self-attack OCR verification against masked image bytes."""

    total_masked: int
    recovered: int
    residual_leak_rate: float


def verify_masked_image(
    masked_image_bytes: bytes,
    masked_values: list[str],
    backend: str | None = None,
) -> VerificationResult:
    """Re-run OCR on masked image and measure fraction of original values recovered."""
    raise NotImplementedError("Vision self-verification is not yet implemented.")
