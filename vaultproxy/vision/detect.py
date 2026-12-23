"""Sensitive entity detection over OCR segments (rules, labels, and SLM spans)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vaultproxy.detectors import Span
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.vision.ocr import BoundingBox, OcrLine, OcrSegment, extract_ocr_lines

# Label-based patterns used ONLY inside the vision/OCR pipeline so names,
# addresses, and DOBs on ID cards/forms are redacted even when the SLM is off.
_LABEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "NAME",
        re.compile(
            r"(?i)\b(?:father'?s?\s*name|mother'?s?\s*name|spouse'?s?\s*name|"
            r"full\s*name|holder'?s?\s*name|card\s*holder|name|s/o|d/o|w/o|c/o|care\s+of)"
            r"\s*[:\-]\s*(?P<val>.+)$"
        ),
    ),
    (
        "DOB",
        re.compile(
            r"(?i)\b(?:date\s*of\s*birth|d\.?\s*o\.?\s*b\.?|birth\s*date|dob)"
            r"\s*[:\-]?\s*(?P<val>\d{1,4}[\-/.\s](?:\d{1,2}|[A-Za-z]{3,9})[\-/.\s]\d{2,4})"
        ),
    ),
    (
        "ADDRESS",
        re.compile(
            r"(?i)\b(?:permanent\s+address|residential\s+address|address|addr)"
            r"\s*[:\-]\s*(?P<val>.+)$"
        ),
    ),
)

_STOP_LABEL_RE = re.compile(
    r"(?i)^\s*(?:pan|aadhaar|uid|gstin|epic|voter|passport|mobile|phone|tel|"
    r"email|ifsc|upi|dob|d\.?o\.?b|date\s*of\s*birth|name|father|mother|spouse|"
    r"gender|sex|signature|sign|issued|valid|account|card|ssn|nino|nhs|iban|vat|"
    r"sample|document|not\s+a\s+real)\b"
)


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


def detect_labeled_entities_in_lines(lines: list[OcrLine]) -> list[VisionEntity]:
    """Detect labeled Name, Address (including 1-2 continuation lines), and DOB fields."""
    entities: list[VisionEntity] = []
    skip_indices: set[int] = set()

    for idx, line in enumerate(lines):
        if idx in skip_indices or not line.text:
            continue
        text = line.text
        for entity_type, pattern in _LABEL_PATTERNS:
            match = pattern.search(text)
            if not match:
                continue
            val_start, val_end = match.start("val"), match.end("val")
            raw_val = text[val_start:val_end].strip()
            # Trim leading/trailing whitespace accurately inside the span.
            lead = len(text[val_start:val_end]) - len(text[val_start:val_end].lstrip())
            trail = len(text[val_start:val_end]) - len(text[val_start:val_end].rstrip())
            val_start += lead
            val_end -= trail
            if len(raw_val) < 2 or val_end <= val_start:
                continue
            span = Span(start=val_start, end=val_end, type=entity_type, source="label", score=0.9)
            bbox = _span_to_bbox(span, text, line.bbox, line.char_boxes)
            entities.append(
                VisionEntity(
                    text=text[val_start:val_end],
                    entity_type=entity_type,
                    bbox=bbox,
                    confidence=line.confidence,
                )
            )

            # Capture up to 2 continuation lines immediately below an "Address:" label.
            if entity_type == "ADDRESS":
                prev_bbox = line.bbox
                line_h = max(prev_bbox[3] - prev_bbox[1], 14)
                for offset in (1, 2):
                    nxt_idx = idx + offset
                    if nxt_idx >= len(lines):
                        break
                    nxt = lines[nxt_idx]
                    if not nxt.text.strip() or _STOP_LABEL_RE.match(nxt.text):
                        break
                    if any(pat.search(nxt.text) for _, pat in _LABEL_PATTERNS):
                        break
                    v_gap = nxt.bbox[1] - prev_bbox[3]
                    if v_gap < -4 or v_gap > line_h * 1.8:
                        break
                    skip_indices.add(nxt_idx)
                    entities.append(
                        VisionEntity(
                            text=nxt.text.strip(),
                            entity_type="ADDRESS",
                            bbox=nxt.bbox,
                            confidence=nxt.confidence,
                        )
                    )
                    prev_bbox = nxt.bbox
            break

    return entities


def map_text_spans_to_lines(
    full_text_spans: list[Span],
    lines: list[OcrLine],
) -> list[VisionEntity]:
    """Map character spans computed over ``"\\n".join(line.text for line in lines)`` to boxes."""
    if not full_text_spans or not lines:
        return []

    line_ranges: list[tuple[int, int, OcrLine]] = []
    cursor = 0
    for line in lines:
        start = cursor
        end = start + len(line.text)
        line_ranges.append((start, end, line))
        cursor = end + 1  # '\n'

    entities: list[VisionEntity] = []
    for sp in full_text_spans:
        for l_start, l_end, line in line_ranges:
            if not line.text:
                continue
            ov_start = max(sp.start, l_start)
            ov_end = min(sp.end, l_end)
            if ov_end <= ov_start:
                continue
            rel_start = ov_start - l_start
            rel_end = ov_end - l_start
            sub_val = line.text[rel_start:rel_end].strip()
            if not sub_val:
                continue
            rel_span = Span(
                start=rel_start,
                end=rel_end,
                type=sp.type,
                source=sp.source,
                score=sp.score,
            )
            bbox = _span_to_bbox(rel_span, line.text, line.bbox, line.char_boxes)
            entities.append(
                VisionEntity(
                    text=line.text[rel_start:rel_end],
                    entity_type=sp.type,
                    bbox=bbox,
                    confidence=line.confidence,
                )
            )
    return entities


def detect_entities_in_lines(
    lines: list[OcrLine],
    *,
    include_labels: bool = False,
    slm_spans: list[Span] | None = None,
) -> list[VisionEntity]:
    """Run rule detectors (plus optional label & SLM detectors) over OcrLine items."""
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

    if include_labels:
        entities.extend(detect_labeled_entities_in_lines(lines))

    if slm_spans:
        entities.extend(map_text_spans_to_lines(slm_spans, lines))

    # Deduplicate overlapping boxes keeping rule detections first, then longer spans.
    seen: list[VisionEntity] = []
    for ent in sorted(
        entities,
        key=lambda e: (
            1 if e.entity_type not in ("NAME", "ADDRESS", "DOB") else 0,
            len(e.text),
        ),
        reverse=True,
    ):
        a = ent.bbox
        overlaps_same = any(
            a[0] < s.bbox[2]
            and a[2] > s.bbox[0]
            and a[1] < s.bbox[3]
            and a[3] > s.bbox[1]
            and (
                s.text == ent.text
                or ent.text in s.text
                or s.entity_type == ent.entity_type
            )
            for s in seen
        )
        if not overlaps_same:
            seen.append(ent)
    return seen


def detect_entities_in_segments(segments: list[OcrSegment]) -> list[VisionEntity]:
    """Run existing rule detectors over (text, bbox, confidence) OCR segments."""
    lines = [
        OcrLine(text=text, bbox=bbox, confidence=conf)
        for text, bbox, conf in segments
    ]
    return detect_entities_in_lines(lines)


def detect_entities(
    image_bytes: bytes,
    backend: str | None = None,
    *,
    include_labels: bool = False,
    langs: str | None = None,
) -> list[VisionEntity]:
    """Run OCR and entity detectors on image bytes."""
    lines = extract_ocr_lines(image_bytes, backend=backend, langs=langs)
    return detect_entities_in_lines(lines, include_labels=include_labels)
