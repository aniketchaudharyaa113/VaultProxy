"""OCR wrapper for Antardhan vision masking."""

from dataclasses import dataclass

BoundingBox = tuple[int, int, int, int]
OcrSegment = tuple[str, BoundingBox, float]


class VisionError(Exception):
    """Base exception for vision pipeline failures."""


class VisionOcrError(VisionError):
    """Raised when the OCR backend cannot initialize or fails on an image."""


@dataclass(frozen=True)
class OcrLine:
    """Internal OCR line preserving optional character-level boxes for localization."""

    text: str
    bbox: BoundingBox
    confidence: float
    char_boxes: tuple[BoundingBox, ...] = ()


def extract_ocr_lines(image_bytes: bytes, backend: str | None = None) -> list[OcrLine]:
    """Extract OCR lines with optional character bounding boxes from image bytes."""
    raise NotImplementedError("OCR extraction is not yet implemented.")


def extract_text(image_bytes: bytes, backend: str | None = None) -> list[OcrSegment]:
    """Extract text segments as (text, (x1, y1, x2, y2), confidence) tuples."""
    return [(line.text, line.bbox, line.confidence) for line in extract_ocr_lines(image_bytes, backend=backend)]
