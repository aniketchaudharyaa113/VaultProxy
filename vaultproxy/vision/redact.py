"""Non-text visual redaction helpers: faces/ID photos, signatures, and QR codes.

Heavy ML dependencies are kept strictly optional:
- QR code boxes reuse ``pyzbar`` / OpenCV results from ``qr_scan.py``.
- Signature detection uses a NumPy/Pillow dark-ink stroke heuristic anchored on
  OCR signature labels (plus standalone bottom-zone ink clusters outside OCR boxes).
- Face / ID-photo detection uses OpenCV Haar cascade when the cascade XML file is
  available on disk (``cv2.data.haarcascades`` or ``VAULT_FACE_CASCADE_PATH`` env var).
  Minimal OpenCV wheels without bundled XML files report zero faces rather than
  faking detection.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

from vaultproxy.vision.detect import VisionEntity
from vaultproxy.vision.ocr import BoundingBox, OcrLine, decode_image_rgb
from vaultproxy.vision.qr_scan import QrScanFinding

logger = logging.getLogger("vaultproxy.vision.redact")

_SIGNATURE_LABEL_RE = re.compile(
    r"(?i)\b(?:signature|signed\s+by|authorized\s+signatory|authorised\s+signatory|"
    r"holder'?s?\s+sign(?:ature)?|specimen\s+sign(?:ature)?|sign\s*:)\b"
)


def _clamp_bbox(
    x1: int, y1: int, x2: int, y2: int, w: int, h: int
) -> BoundingBox:
    cx1 = max(0, min(w - 1 if w > 0 else 0, x1))
    cy1 = max(0, min(h - 1 if h > 0 else 0, y1))
    cx2 = max(cx1 + 1 if w > cx1 else cx1, min(w, x2))
    cy2 = max(cy1 + 1 if h > cy1 else cy1, min(h, y2))
    return (cx1, cy1, cx2, cy2)


def _boxes_overlap(a: BoundingBox, b: BoundingBox, pad: int = 2) -> bool:
    return (
        a[0] - pad < b[2]
        and a[2] + pad > b[0]
        and a[1] - pad < b[3]
        and a[3] + pad > b[1]
    )


def qr_findings_to_entities(
    qr_findings: list[QrScanFinding],
    img_w: int,
    img_h: int,
) -> list[VisionEntity]:
    """Convert QR code detections with bounding boxes into opaque redaction entities."""
    entities: list[VisionEntity] = []
    for idx, finding in enumerate(qr_findings, start=1):
        if finding.bbox is None:
            continue
        x1, y1, x2, y2 = finding.bbox
        pad = max(6, int(round(max(x2 - x1, y2 - y1) * 0.08)))
        box = _clamp_bbox(x1 - pad, y1 - pad, x2 + pad, y2 + pad, img_w, img_h)
        # Do not place raw QR contents into the entity text / vault.
        entities.append(
            VisionEntity(
                text=f"qr:{idx}:{finding.payload_type}:{box[0]},{box[1]},{box[2]},{box[3]}",
                entity_type="QR",
                bbox=box,
                confidence=1.0,
            )
        )
    return entities


def _find_haar_cascade_path() -> str | None:
    env_override = os.getenv("VAULT_FACE_CASCADE_PATH", "").strip()
    if env_override and Path(env_override).is_file():
        return env_override

    candidates: list[str] = []
    try:
        import cv2

        data_mod = getattr(cv2, "data", None)
        if data_mod is not None and hasattr(data_mod, "haarcascades"):
            candidates.append(
                os.path.join(data_mod.haarcascades, "haarcascade_frontalface_default.xml")
            )
    except ImportError:
        return None

    candidates.extend(
        [
            "/usr/share/opencv4/haarcascades/haarcascade_frontalface_default.xml",
            "/usr/share/opencv/haarcascades/haarcascade_frontalface_default.xml",
            "/usr/local/share/opencv4/haarcascades/haarcascade_frontalface_default.xml",
        ]
    )
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def detect_faces_with_status(image_bytes: bytes) -> tuple[list[VisionEntity], bool]:
    """Detect faces and expand bounding boxes to cover ID-card portrait photos.

    Returns ``(entities, detector_available)`` so callers never skip silently
    when OpenCV or its Haar cascade XML file is unavailable.
    """
    cascade_path = _find_haar_cascade_path()
    if cascade_path is None:
        logger.warning("Face redaction enabled but Haar cascade XML is unavailable.")
        return [], False

    try:
        import cv2
        import numpy as np
    except ImportError:
        logger.warning("Face redaction enabled but OpenCV/NumPy are unavailable.")
        return [], False

    cascade_cls = getattr(cv2, "CascadeClassifier", None)
    if cascade_cls is None:
        logger.warning("Face redaction enabled but cv2.CascadeClassifier is unavailable.")
        return [], False

    classifier = cascade_cls(cascade_path)
    if classifier.empty():
        logger.warning("Face redaction enabled but Haar cascade XML failed to load.")
        return [], False

    img = decode_image_rgb(image_bytes)
    img_w, img_h = img.size
    gray = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2GRAY)

    faces = classifier.detectMultiScale(
        gray,
        scaleFactor=1.1,
        minNeighbors=5,
        minSize=(32, 32),
    )
    entities: list[VisionEntity] = []
    for idx, (x, y, w, h) in enumerate(faces, start=1):
        # Expand around face box to cover hair/shoulders of an ID photo frame.
        px1 = int(x - w * 0.30)
        py1 = int(y - h * 0.40)
        px2 = int(x + w * 1.30)
        py2 = int(y + h * 1.65)
        box = _clamp_bbox(px1, py1, px2, py2, img_w, img_h)
        entities.append(
            VisionEntity(
                text=f"face:{idx}:{box[0]},{box[1]},{box[2]},{box[3]}",
                entity_type="FACE",
                bbox=box,
                confidence=0.9,
            )
        )
    return entities, True


def detect_faces(image_bytes: bytes) -> list[VisionEntity]:
    """Detect faces and expand bounding boxes to cover ID-card portrait photos."""
    entities, _ = detect_faces_with_status(image_bytes)
    return entities


def _ink_bbox_in_region(
    gray: Any,
    region: BoundingBox,
    ocr_boxes: list[BoundingBox],
    threshold: int = 175,
    min_ink_pixels: int = 80,
) -> BoundingBox | None:
    import numpy as np

    rx1, ry1, rx2, ry2 = region
    if rx2 - rx1 < 24 or ry2 - ry1 < 12:
        return None

    sub = gray[ry1:ry2, rx1:rx2].copy()
    # Zero out any OCR text boxes inside this candidate zone so printed words aren't masked.
    for ob in ocr_boxes:
        if not _boxes_overlap(ob, region, pad=2):
            continue
        ox1 = max(0, ob[0] - rx1 - 2)
        oy1 = max(0, ob[1] - ry1 - 2)
        ox2 = min(rx2 - rx1, ob[2] - rx1 + 2)
        oy2 = min(ry2 - ry1, ob[3] - ry1 + 2)
        if ox2 > ox1 and oy2 > oy1:
            sub[oy1:oy2, ox1:ox2] = 255

    ink_mask = sub < threshold
    ink_count = int(ink_mask.sum())
    area = max((rx2 - rx1) * (ry2 - ry1), 1)
    density = ink_count / float(area)
    # Signatures are sparse dark strokes (0.3% to 35% dark ink), not blank or solid fills.
    if ink_count < min_ink_pixels or density > 0.35:
        return None

    ys, xs = np.nonzero(ink_mask)
    if len(xs) == 0 or len(ys) == 0:
        return None
    bw = int(xs.max() - xs.min())
    bh = int(ys.max() - ys.min())
    if bw < 35 or bh < 8:
        return None
    pad = 4
    return _clamp_bbox(
        rx1 + int(xs.min()) - pad,
        ry1 + int(ys.min()) - pad,
        rx1 + int(xs.max()) + pad,
        ry1 + int(ys.max()) + pad,
        gray.shape[1],
        gray.shape[0],
    )


def detect_signatures(
    image_bytes: bytes,
    ocr_lines: list[OcrLine],
) -> list[VisionEntity]:
    """Detect handwritten signature stroke regions anchored near signature labels."""
    try:
        import numpy as np
    except ImportError:
        return []

    img = decode_image_rgb(image_bytes)
    img_w, img_h = img.size
    gray = np.array(img.convert("L"))
    ocr_boxes = [line.bbox for line in ocr_lines]

    entities: list[VisionEntity] = []
    seen_boxes: list[BoundingBox] = []
    for line in ocr_lines:
        if not line.text or not _SIGNATURE_LABEL_RE.search(line.text):
            continue
        lx1, ly1, lx2, ly2 = line.bbox
        lh = max(ly2 - ly1, 16)
        # Candidate zones: directly above the signature label, or to the right of it.
        above = _clamp_bbox(
            max(0, lx1 - 24),
            max(0, ly1 - int(lh * 4.5)),
            min(img_w, max(lx2 + 120, lx1 + 260)),
            max(0, ly1 - 2),
            img_w,
            img_h,
        )
        right = _clamp_bbox(
            min(img_w, lx2 + 4),
            max(0, ly1 - int(lh * 0.8)),
            min(img_w, lx2 + 280),
            min(img_h, ly2 + int(lh * 0.8)),
            img_w,
            img_h,
        )
        for region in (above, right):
            found = _ink_bbox_in_region(gray, region, ocr_boxes)
            if found is None:
                continue
            if any(_boxes_overlap(found, prev, pad=4) for prev in seen_boxes):
                continue
            seen_boxes.append(found)
            idx = len(entities) + 1
            entities.append(
                VisionEntity(
                    text=f"signature:{idx}:{found[0]},{found[1]},{found[2]},{found[3]}",
                    entity_type="SIGNATURE",
                    bbox=found,
                    confidence=0.75,
                )
            )
    return entities
