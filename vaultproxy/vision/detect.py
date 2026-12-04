"""Sensitive entity detection over OCR segments reusing VaultProxy rule detectors."""

from dataclasses import dataclass

from vaultproxy.vision.ocr import BoundingBox, OcrLine, OcrSegment


@dataclass(frozen=True)
class VisionEntity:
    """A sensitive entity detected inside an image with pixel bounding box."""

    text: str
    entity_type: str
    bbox: BoundingBox
    confidence: float = 1.0


def detect_entities_in_segments(segments: list[OcrSegment]) -> list[VisionEntity]:
    """Run existing rule detectors over (text, bbox, confidence) OCR segments."""
    raise NotImplementedError("Vision segment detection is not yet implemented.")


def detect_entities_in_lines(lines: list[OcrLine]) -> list[VisionEntity]:
    """Run existing rule detectors over OcrLine items using char-level boxes when present."""
    raise NotImplementedError("Vision line detection is not yet implemented.")


def detect_entities(image_bytes: bytes, backend: str | None = None) -> list[VisionEntity]:
    """Run OCR and existing rule detectors on image bytes."""
    raise NotImplementedError("Vision detection is not yet implemented.")
