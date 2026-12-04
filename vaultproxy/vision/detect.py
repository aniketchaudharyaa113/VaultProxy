"""Sensitive entity detection over OCR segments reusing VaultProxy rule detectors."""

from __future__ import annotations

from dataclasses import dataclass

from vaultproxy.detectors import Span
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.vision.ocr import BoundingBox, OcrLine, OcrSegment, extract_ocr_lines


@dataclass(frozen=True)
class VisionEntity:
    """A sensitive entity detected inside an image with pixel bounding box."""

    text: str
    entity_type: str
    bbox: BoundingBox
    confidence: float = 1.0


def _span_to_bbox(
    span: Span,
    text: str,
    line_bbox: BoundingBox,
    char_boxes: tuple[BoundingBox, ...],
) -> BoundingBox:
    if char_boxes and len(char_boxes) == len(text):
        sub_boxes = char_boxes[span.start : span.end]
        if sub_boxes:
            return (
                min(b[0] for b in sub_boxes),
                min(b[1] for b in sub_boxes),
                max(b[2] for b in sub_boxes),
                max(b[3] for b in sub_boxes),
            )

    x1, y1, x2, y2 = line_bbox
    total_len = max(len(text), 1)
    width = max(x2 - x1, 1)
    sub_x1 = x1 + int(round(width * (span.start / total_len)))
    sub_x2 = x1 + int(round(width * (span.end / total_len)))
    sub_x1 = max(x1, min(x2 - 1 if x2 > x1 else x1, sub_x1))
    sub_x2 = max(sub_x1 + 1, min(x2, sub_x2)) if x2 > x1 else sub_x1 + 1
    return (sub_x1, y1, sub_x2, y2)


def detect_entities_in_lines(lines: list[OcrLine]) -> list[VisionEntity]:
    """Run existing rule detectors over OcrLine items using char-level boxes when present."""
    entities: list[VisionEntity] = []
    for line in lines:
        if not line.text:
            continue
        spans = merge_spans(run_rule_detectors(line.text))
        for span in spans:
            val = line.text[span.start : span.end]
            bbox = _span_to_bbox(span, line.text, line.bbox, line.char_boxes)
            entities.append(
                VisionEntity(
                    text=val,
                    entity_type=span.type,
                    bbox=bbox,
                    confidence=line.confidence,
                )
            )
    return entities


def detect_entities_in_segments(segments: list[OcrSegment]) -> list[VisionEntity]:
    """Run existing rule detectors over (text, bbox, confidence) OCR segments."""
    lines = [
        OcrLine(text=text, bbox=bbox, confidence=conf)
        for text, bbox, conf in segments
    ]
    return detect_entities_in_lines(lines)


def detect_entities(image_bytes: bytes, backend: str | None = None) -> list[VisionEntity]:
    """Run OCR and existing rule detectors on image bytes."""
    lines = extract_ocr_lines(image_bytes, backend=backend)
    return detect_entities_in_lines(lines)
