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
            r"(?i)\b(?:(?:permanent|perm|residential|res|present|pres|correspondence|corr)"
            r"\.?\s+(?:address|addr\.?|add\.?)|address|addr\.?|add\.)"
            r"\s*[:\-]\s*(?P<val>.+)$"
        ),
    ),
)

_STOP_LABEL_RE = re.compile(
    r"(?i)^\s*(?:pan|aadhaar|uid|gstin|epic|voter|passport|mobile|phone|tel|"
    r"email|ifsc|upi|dob|d\.?o\.?b|date\s*of\s*(?:birth|issue)|issue\s*date|"
    r"valid\s*(?:upto|thru|until)|expiry|expires|perm\.?\s*add|pres\.?\s*add|"
    r"res\.?\s*add|corr\.?\s*add|name|father|mother|spouse|"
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


# Bare left-column labels paired with a separate right-column value OcrLine on the same row.
# Tightly anchored so table headers like "Course Name" / "Exam Date" do not match.
_BARE_LABEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "NAME",
        re.compile(
            r"(?i)^(?:(?:student|guardian|father|mother|spouse|candidate|holder|applicant)"
            r"(?:['’]?s)?\s+name|full\s+name|card\s+holder(?:\s+name)?|name|"
            r"s/o|d/o|w/o|c/o|care\s+of)\s*[:\-–—]?$"
        ),
    ),
    (
        "DOB",
        re.compile(
            r"(?i)^(?:date\s*of\s*birth|d\.?\s*o\.?\s*b\.?|birth\s*date|dob)\s*[:\-–—]?$"
        ),
    ),
    (
        "ADDRESS",
        re.compile(
            r"(?i)^(?:(?:permanent|perm|residential|res|present|pres|correspondence|corr)"
            r"\.?\s+(?:address|addr\.?|add\.?)|address|addr\.?|add\.)\s*[:\-–—]?$"
        ),
    ),
)
_BARE_SEP_RE = re.compile(r"^[:\-–—|.]+$")
_LEADING_SEP_RE = re.compile(r"^[:\-–—|\s]+")
_DATE_VAL_RE = re.compile(
    r"\d{1,4}[\-/.\s](?:\d{1,2}|[A-Za-z]{3,9})[\-/.\s]\d{2,4}"
)

# Bilingual / stacked labels where the value sits on the line DIRECTLY BELOW the label
# (e.g. Indian PAN cards: "नाम / Name" -> next line, "पिता का नाम / Father'sName" -> next line,
# "जन्म की तारीख / Date of Birth" -> next line).
_STACKED_LABEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "NAME",
        re.compile(
            r"(?i)(?:^|/)\s*(?:father'?s?\s*name|mother'?s?\s*name|spouse'?s?\s*name|"
            r"guardian'?s?\s*name|student'?s?\s*name|holder'?s?\s*name|full\s*name|name)"
            r"\s*[:\-–—]?$"
        ),
    ),
    (
        "DOB",
        re.compile(
            r"(?i)(?:^|/|\s)(?:date\s*of\s*birth|d\.?\s*o\.?\s*b\.?|birth\s*date|"
            r"of\s*birth|dob)\s*[:\-–—]?$"
        ),
    ),
)


def _find_below_value_entity(
    label_idx: int,
    lines: list[OcrLine],
    entity_type: str,
) -> tuple[int, VisionEntity] | None:
    label = lines[label_idx]
    lx1, ly1, lx2, ly2 = label.bbox
    line_h = max(ly2 - ly1, 12)
    label_w = max(lx2 - lx1, 30)

    candidates: list[tuple[float, float, int, OcrLine]] = []
    for j, nxt in enumerate(lines):
        if j == label_idx or not nxt.text.strip():
            continue
        nx1, ny1, nx2, ny2 = nxt.bbox
        v_gap = ny1 - ly2
        if v_gap < -4 or v_gap > line_h * 1.8:
            continue
        x_dx = abs(nx1 - lx1)
        x_overlap = min(lx2, nx2) - max(lx1, nx1)
        if x_dx > max(65, int(label_w * 0.95)) and x_overlap <= 0:
            continue
        candidates.append((float(max(v_gap, 0)), float(x_dx), j, nxt))

    candidates.sort(key=lambda item: (item[0], item[1]))
    for _, _, j, nxt in candidates:
        val = nxt.text.strip()
        if not val or _BARE_SEP_RE.match(val):
            continue
        if _STOP_LABEL_RE.match(val):
            continue
        if any(pat.search(val) for _, pat in _LABEL_PATTERNS):
            continue
        if any(bp.match(val) for _, bp in _BARE_LABEL_PATTERNS):
            continue
        if any(sp.search(val) for _, sp in _STACKED_LABEL_PATTERNS):
            continue
        if entity_type == "DOB":
            m_date = _DATE_VAL_RE.search(val)
            if not m_date:
                continue
            ds, de = m_date.start(), m_date.end()
            span = Span(start=ds, end=de, type="DOB", source="label", score=0.9)
            bbox = _span_to_bbox(span, nxt.text, nxt.bbox, nxt.char_boxes)
            return (
                j,
                VisionEntity(
                    text=nxt.text[ds:de],
                    entity_type="DOB",
                    bbox=bbox,
                    confidence=nxt.confidence,
                ),
            )
        if entity_type == "NAME":
            alpha_count = sum(1 for ch in val if ch.isalpha())
            if alpha_count < 2 or _DATE_VAL_RE.search(val):
                continue
            return (
                j,
                VisionEntity(
                    text=val,
                    entity_type="NAME",
                    bbox=nxt.bbox,
                    confidence=nxt.confidence,
                ),
            )
    return None


def _find_same_row_value_entities(
    label_idx: int,
    lines: list[OcrLine],
    entity_type: str,
) -> list[tuple[int, VisionEntity]]:
    label = lines[label_idx]
    lx1, ly1, lx2, ly2 = label.bbox
    line_h = max(ly2 - ly1, 12)
    line_cy = (ly1 + ly2) / 2.0

    # Allow slight tilt on handheld photos where the right-column value sits slightly higher/lower.
    v_tol = max(line_h * 0.90, 12.0)
    right_candidates: list[tuple[int, OcrLine, float]] = []
    for j, other in enumerate(lines):
        if j == label_idx or not other.text.strip():
            continue
        ox1, oy1, ox2, oy2 = other.bbox
        if ox1 < lx2 - 8:
            continue
        other_cy = (oy1 + oy2) / 2.0
        dy = abs(other_cy - line_cy)
        if dy <= v_tol:
            right_candidates.append((j, other, dy))

    right_candidates.sort(key=lambda item: (item[1].bbox[0] // 40, item[2], item[1].bbox[0]))
    for j, other, _ in right_candidates:
        raw = other.text
        stripped = raw.strip()
        if not stripped or _BARE_SEP_RE.match(stripped):
            continue
        lead_match = _LEADING_SEP_RE.match(raw)
        val_start = lead_match.end() if lead_match else 0
        val_end = len(raw.rstrip())
        if val_end <= val_start:
            continue
        val = raw[val_start:val_end]
        if len(val) < 2:
            continue
        if entity_type == "DOB" and not re.search(r"\d", val):
            continue
        if _STOP_LABEL_RE.match(val):
            continue
        span = Span(start=val_start, end=val_end, type=entity_type, source="label", score=0.9)
        bbox = _span_to_bbox(span, raw, other.bbox, other.char_boxes)
        results: list[tuple[int, VisionEntity]] = [
            (
                j,
                VisionEntity(
                    text=val,
                    entity_type=entity_type,
                    bbox=bbox,
                    confidence=other.confidence,
                ),
            )
        ]
        # Capture up to 2 right-column continuation lines beneath a two-column Address value.
        if entity_type == "ADDRESS":
            col_x = other.bbox[0]
            col_w = max(other.bbox[2] - other.bbox[0], 40)
            prev_bbox = other.bbox
            used: set[int] = {label_idx, j}
            for _ in range(2):
                best_nxt: tuple[int, OcrLine] | None = None
                best_gap = float("inf")
                for k, nxt in enumerate(lines):
                    if k in used or not nxt.text.strip():
                        continue
                    if _STOP_LABEL_RE.match(nxt.text):
                        continue
                    if any(pat.search(nxt.text) for _, pat in _LABEL_PATTERNS):
                        continue
                    if any(bp.match(nxt.text.strip()) for _, bp in _BARE_LABEL_PATTERNS):
                        continue
                    if abs(nxt.bbox[0] - col_x) > max(80, int(col_w * 0.5)):
                        continue
                    v_gap = nxt.bbox[1] - prev_bbox[3]
                    if -4 <= v_gap <= line_h * 1.8 and v_gap < best_gap:
                        best_gap = v_gap
                        best_nxt = (k, nxt)
                if best_nxt is None:
                    break
                k_idx, nxt_line = best_nxt
                used.add(k_idx)
                results.append(
                    (
                        k_idx,
                        VisionEntity(
                            text=nxt_line.text.strip(),
                            entity_type="ADDRESS",
                            bbox=nxt_line.bbox,
                            confidence=nxt_line.confidence,
                        ),
                    )
                )
                prev_bbox = nxt_line.bbox
        return results
    return []


def detect_labeled_entities_in_lines(lines: list[OcrLine]) -> list[VisionEntity]:
    """Detect labeled Name, Address (including 1-2 continuation lines), and DOB fields."""
    entities: list[VisionEntity] = []
    skip_indices: set[int] = set()

    for idx, line in enumerate(lines):
        if idx in skip_indices or not line.text:
            continue
        text = line.text
        matched_single = False
        for entity_type, pattern in _LABEL_PATTERNS:
            match = pattern.search(text)
            if not match:
                continue
            matched_single = True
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

        if matched_single:
            continue

        stripped_line = text.strip()
        matched_bare = False
        for entity_type, bare_pat in _BARE_LABEL_PATTERNS:
            if not bare_pat.match(stripped_line):
                continue
            paired_list = _find_same_row_value_entities(idx, lines, entity_type)
            if paired_list:
                matched_bare = True
                for val_idx, val_ent in paired_list:
                    skip_indices.add(val_idx)
                    entities.append(val_ent)
                break
        if matched_bare:
            continue

        for entity_type, stacked_pat in _STACKED_LABEL_PATTERNS:
            if not stacked_pat.search(stripped_line):
                continue
            below = _find_below_value_entity(idx, lines, entity_type)
            if below is not None:
                val_idx, val_ent = below
                skip_indices.add(val_idx)
                entities.append(val_ent)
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


_OCR_GLUED_LABELS: tuple[str, ...] = (
    "AADHAARNO", "AADHARNO", "AADHAAR", "AADHAR", "UIDAI", "UID",
    "PANNO", "PAN", "GSTIN", "GSTNO", "GST",
    "VOTERID", "EPICNO", "EPIC", "PASSPORTNO", "PASSPORT", "PPNO",
    "MOBILENO", "MOBILE", "MOB", "PHONENO", "PHONE", "TEL", "CELL", "CONTACT",
    "EMAILID", "EMAIL", "MAIL", "IFSC", "UPIID", "UPI", "VPA",
    "CREDITCARD", "DEBITCARD", "CARDNO", "CARD", "CC",
    "ACCOUNTNO", "ACCTNO", "IBAN", "SSN", "ITIN", "EIN", "NINO", "NHS",
    "SIN", "TFN", "NRIC", "FIN", "CPF", "CNPJ", "DNI", "NIE", "VAT",
    "IDNO", "ID", "NUMBER", "NUM", "NO",
)
_OCR_GLUED_LABEL_RE = re.compile(
    r"(?i)(?:^|[\s,;:|/(\[])(?P<lbl>"
    + "|".join(re.escape(lbl) for lbl in _OCR_GLUED_LABELS)
    + r")(?P<sep>[:\-=.\s#]*)(?=[A-Za-z0-9+])"
)


def _detect_glued_ocr_label_entities(line: OcrLine) -> list[VisionEntity]:
    """OCR-only fallback when OCR drops whitespace between a field label and its value.

    Strictly anchored at span start == 0 after a known label so plain-text detector
    rules stay untouched and ordinary words (e.g. ``PANDA``, ``CARDINAL``) cannot match.
    """
    text = line.text
    if not text:
        return []
    entities: list[VisionEntity] = []
    for match in _OCR_GLUED_LABEL_RE.finditer(text):
        sep = match.group("sep")
        if sep and any(ch.isspace() for ch in sep):
            # Whitespace already present; standard detector pass handles it.
            continue
        val_start = match.end()
        if val_start >= len(text):
            continue
        suffix = text[val_start:]
        for sp in merge_spans(run_rule_detectors(suffix)):
            if sp.start != 0:
                continue
            orig_span = Span(
                start=val_start + sp.start,
                end=val_start + sp.end,
                type=sp.type,
                source="ocr_label_split",
                score=sp.score,
            )
            val = text[orig_span.start : orig_span.end]
            bbox = _span_to_bbox(orig_span, text, line.bbox, line.char_boxes)
            entities.append(
                VisionEntity(
                    text=val,
                    entity_type=orig_span.type,
                    bbox=bbox,
                    confidence=line.confidence,
                )
            )
    return entities


def _detect_gap_restored_ocr_entities(line: OcrLine) -> list[VisionEntity]:
    """OCR-only fallback that inserts spaces at unusually wide ``char_boxes`` gaps."""
    text = line.text
    cboxes = line.char_boxes
    if not text or not cboxes or len(cboxes) != len(text) or len(text) < 5:
        return []

    gaps: list[float] = []
    widths: list[float] = []
    for i, box in enumerate(cboxes):
        if not text[i].isspace() and box[2] > box[0]:
            widths.append(float(box[2] - box[0]))
        if i + 1 < len(cboxes) and not text[i].isspace() and not text[i + 1].isspace():
            gap = float(cboxes[i + 1][0] - box[2])
            if gap > 0:
                gaps.append(gap)
    if not gaps or not widths:
        return []

    sorted_gaps = sorted(gaps)
    sorted_widths = sorted(widths)
    med_gap = sorted_gaps[len(sorted_gaps) // 2]
    med_w = sorted_widths[len(sorted_widths) // 2]
    threshold = max(6.0, med_gap * 2.2, med_w * 0.30)

    shadow_chars: list[str] = []
    orig_idx_map: list[int | None] = []
    inserted_any = False
    for i, ch in enumerate(text):
        shadow_chars.append(ch)
        orig_idx_map.append(i)
        if (
            i + 1 < len(text)
            and not ch.isspace()
            and not text[i + 1].isspace()
            and float(cboxes[i + 1][0] - cboxes[i][2]) >= threshold
        ):
            shadow_chars.append(" ")
            orig_idx_map.append(None)
            inserted_any = True

    if not inserted_any:
        return []

    shadow_text = "".join(shadow_chars)
    entities: list[VisionEntity] = []
    for sp in merge_spans(run_rule_detectors(shadow_text)):
        mapped = [idx for idx in orig_idx_map[sp.start : sp.end] if idx is not None]
        if not mapped:
            continue
        orig_start = mapped[0]
        orig_end = mapped[-1] + 1
        val = text[orig_start:orig_end]
        orig_span = Span(
            start=orig_start,
            end=orig_end,
            type=sp.type,
            source="ocr_gap_split",
            score=sp.score,
        )
        bbox = _span_to_bbox(orig_span, text, line.bbox, line.char_boxes)
        entities.append(
            VisionEntity(
                text=val,
                entity_type=orig_span.type,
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
    """Run rule detectors (plus OCR-only label/gap split, label & SLM detectors) over OcrLine items."""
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
        entities.extend(_detect_glued_ocr_label_entities(line))
        entities.extend(_detect_gap_restored_ocr_entities(line))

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
