"""QR code decoding and heuristic suspicious-URL flagging."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlparse

from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.vision.constants import REDIRECT_PARAM_NAMES, SUSPICIOUS_URL_SCHEMES
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.ocr import BoundingBox, VisionError, decode_image_rgb

logger = logging.getLogger("vaultproxy.vision.qr_scan")

_SCHEME_RE = re.compile(r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*):")
_EMBEDDED_SCHEME_RE = re.compile(
    r"(?:https?|upi|ftp|file|intent|javascript|data|vbscript)://?",
    re.IGNORECASE,
)
_MALFORMED_SINGLE_SLASH_RE = re.compile(r"^https?:/[^/]", re.IGNORECASE)
_PCT_TRIPLETS_RE = re.compile(r"%[0-9a-fA-F]{2}")


@dataclass(frozen=True)
class QrScanFinding:
    """Decoded QR code classification and heuristic security flags."""

    payload_type: str
    suspicious: bool
    reasons: list[str] = field(default_factory=list)
    bbox: BoundingBox | None = None

    def to_report_dict(self) -> dict[str, object]:
        """Serialize without raw payload contents to avoid PII leakage in headers."""
        data: dict[str, object] = {
            "payload_type": self.payload_type,
            "suspicious": self.suspicious,
            "reasons": list(self.reasons),
        }
        if self.bbox is not None:
            data["bbox"] = list(self.bbox)
        return data


def classify_qr_payload(payload: str) -> str:
    """Classify a decoded QR string into a high-level payload type."""
    stripped = payload.strip()
    lower = stripped.lower()
    if lower.startswith("upi://"):
        return "upi"
    if lower.startswith(("http://", "https://")) or _MALFORMED_SINGLE_SLASH_RE.match(stripped):
        return "url"
    if lower.startswith("wifi:"):
        return "wifi"
    if lower.startswith("begin:vcard"):
        return "vcard"
    scheme_match = _SCHEME_RE.match(stripped)
    if scheme_match:
        scheme = scheme_match.group("scheme").lower()
        if scheme in SUSPICIOUS_URL_SCHEMES or "://" in stripped:
            return "uri"
    return "text"


def analyze_qr_payload(
    payload: str, bbox: BoundingBox | None = None
) -> QrScanFinding:
    """Analyze a decoded QR payload with basic v1 heuristics (not a threat-intel feed)."""
    stripped = payload.strip()
    payload_type = classify_qr_payload(stripped)
    reasons: list[str] = []

    scheme_match = _SCHEME_RE.match(stripped)
    scheme = scheme_match.group("scheme").lower() if scheme_match else ""

    if payload_type in ("url", "uri", "upi"):
        # 1. Non-http(s) scheme check (allow standard UPI payment scheme unless other anomalies exist)
        if scheme and scheme not in ("http", "https", "upi"):
            reasons.append("non_http_scheme")

        # 2. Malformed URL checks
        if any(ch.isspace() for ch in stripped) or _MALFORMED_SINGLE_SLASH_RE.match(stripped):
            reasons.append("malformed_url")

        parsed = urlparse(stripped)
        if scheme in ("http", "https"):
            if not parsed.netloc:
                reasons.append("malformed_url")
            elif "@" in parsed.netloc:
                reasons.append("suspicious_userinfo_at_sign")

        # 3. Excessive redirect / encoding check (e.g., redir===, %25 double encoding)
        pct_matches = _PCT_TRIPLETS_RE.findall(stripped)
        if "===" in stripped or stripped.count("=") >= 4 or "%25" in stripped or len(pct_matches) >= 5:
            reasons.append("excessive_encoding")

        query_params = parse_qs(parsed.query, keep_blank_values=True)
        lower_keys = {k.lower() for k in query_params}
        if lower_keys & REDIRECT_PARAM_NAMES:
            for k, vals in query_params.items():
                if k.lower() in REDIRECT_PARAM_NAMES:
                    joined = " ".join(vals)
                    if (
                        "http" in joined.lower()
                        or "%" in joined
                        or "===" in joined
                        or len(joined) >= 24
                    ):
                        reasons.append("redirect_parameter")
                        break

        # 4. Second nested payload check (both raw and URL-decoded)
        decoded_once = unquote(stripped)
        decoded_twice = unquote(decoded_once)
        for candidate in (stripped, decoded_once, decoded_twice):
            scheme_hits = _EMBEDDED_SCHEME_RE.findall(candidate)
            if len(scheme_hits) > 1:
                reasons.append("nested_payload")
                break
            if any(line.strip() for line in candidate.splitlines()[1:]):
                reasons.append("nested_payload")
                break

    # 5. Inspect decoded QR payload for prompt injection and sensitive PII/secrets
    # (never store raw payload text in findings or logs).
    if scan_prompt_injection(stripped):
        reasons.append("prompt_injection")

    detected_spans = merge_spans(run_rule_detectors(stripped))
    sensitive_spans = [
        sp
        for sp in detected_spans
        if not (payload_type == "upi" and sp.type == "UPI_ID")
    ]
    if sensitive_spans:
        reasons.append("sensitive_data")

    dedup_reasons = list(dict.fromkeys(reasons))
    return QrScanFinding(
        payload_type=payload_type,
        suspicious=bool(dedup_reasons),
        reasons=dedup_reasons,
        bbox=bbox,
    )


def _symbol_bbox(sym: object, scale: float) -> BoundingBox | None:
    rect = getattr(sym, "rect", None)
    if rect is not None and int(rect.width) >= 12 and int(rect.height) >= 10:
        return (
            int(round(int(rect.left) / scale)),
            int(round(int(rect.top) / scale)),
            int(round(int(rect.left + rect.width) / scale)),
            int(round(int(rect.top + rect.height) / scale)),
        )
    poly = getattr(sym, "polygon", None)
    if poly:
        xs = [float(p.x) / scale for p in poly]
        ys = [float(p.y) / scale for p in poly]
        x1, x2 = int(round(min(xs))), int(round(max(xs)))
        y1, y2 = int(round(min(ys))), int(round(max(ys)))
        if x2 - x1 >= 12 and y2 - y1 >= 10:
            return (x1, y1, x2, y2)
    return None


def _pyzbar_decode_one(
    img: object, scale: float = 1.0
) -> tuple[list[tuple[str, BoundingBox | None, str]], bool]:
    """Decode QR codes and 1D/PDF417 barcodes via pyzbar.

    Returns ``(decoded, had_degenerate_bbox)`` so callers retry at 2x when ZBar
    returns a zero-width/zero-height scanline rect for a thin 1D barcode.
    """
    from pyzbar.pyzbar import ZBarSymbol, decode  # type: ignore[import-untyped]

    symbol_names = (
        "QRCODE",
        "CODE128",
        "CODE39",
        "EAN13",
        "EAN8",
        "UPCA",
        "UPCE",
        "I25",
        "CODABAR",
        "PDF417",
    )
    symbols = [getattr(ZBarSymbol, n) for n in symbol_names if hasattr(ZBarSymbol, n)]
    results = decode(img, symbols=symbols)
    decoded: list[tuple[str, BoundingBox | None, str]] = []
    had_degenerate = False
    for sym in results:
        raw_bytes = getattr(sym, "data", b"")
        text = (
            raw_bytes.decode("utf-8", errors="replace")
            if isinstance(raw_bytes, bytes)
            else str(raw_bytes)
        )
        sym_type = str(getattr(sym, "type", "QRCODE")).upper()
        kind = "qr" if sym_type == "QRCODE" else "barcode"
        bbox = _symbol_bbox(sym, scale)
        if bbox is None:
            had_degenerate = True
        decoded.append((text, bbox, kind))
    return decoded, had_degenerate


def _build_enhanced_qr_variants(
    img: object, *, include_3x: bool = False
) -> list[tuple[object, float]]:
    """Build lightweight enhanced grayscale/binarized variants for faint or dense QR codes."""
    import cv2
    import numpy as np

    arr = np.asarray(img)
    gray = cv2.cvtColor(arr, cv2.COLOR_RGB2GRAY) if arr.ndim == 3 else arr
    max_side = max(int(gray.shape[0]), int(gray.shape[1]))
    clahe = cv2.createCLAHE(clipLimit=3.0, tileGridSize=(8, 8))

    variants: list[tuple[object, float]] = []
    scales: list[tuple[float, int]] = [(1.0, 21)]
    if max_side * 2 <= 4800:
        scales.append((2.0, 31))
    if include_3x and max_side * 3 <= 3600:
        scales.append((3.0, 31))

    for scale, block_size in scales:
        u = (
            gray
            if scale == 1.0
            else cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        )
        if scale > 1.0:
            variants.append((u, scale))
        _, otsu = cv2.threshold(u, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        variants.append((otsu, scale))
        variants.append((clahe.apply(u), scale))
        adapt = cv2.adaptiveThreshold(
            u,
            255,
            cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY,
            block_size,
            5,
        )
        variants.append((adapt, scale))
    return variants


def _decode_with_pyzbar(img: object) -> list[tuple[str, BoundingBox | None, str]]:
    found, degenerate = _pyzbar_decode_one(img, scale=1.0)
    if found and not degenerate:
        return found

    best = found
    try:
        variants = _build_enhanced_qr_variants(img, include_3x=False)
    except (ImportError, OSError):
        return best
    for var, scale in variants:
        cand, cand_deg = _pyzbar_decode_one(var, scale=scale)
        if cand and not cand_deg:
            return cand
        if cand and not best:
            best = cand
    return best


def _has_three_finder_patterns(gray_orig: object, orig_pts: object) -> bool:
    """Verify at least 3 corners of a perspective-warped quad contain QR finder squares.

    Every ISO/IEC 18004 QR code (V1–V40) has three concentric dark→light→dark square
    finder patterns of matching size in three corners of its bounding quad. This kills
    false positives from textured backgrounds, printed ID cards, and redaction boxes.
    """
    import cv2
    import numpy as np

    pts = np.asarray(orig_pts, dtype=np.float32)
    if pts.shape != (4, 2):
        return False

    sums = [float(p[0]) + float(p[1]) for p in pts]
    diffs = [float(p[1]) - float(p[0]) for p in pts]
    tl = pts[sums.index(min(sums))]
    br = pts[sums.index(max(sums))]
    tr = pts[diffs.index(min(diffs))]
    bl = pts[diffs.index(max(diffs))]
    ordered = np.asarray([tl, tr, br, bl], dtype=np.float32)

    size = 280
    dst = np.asarray(
        [[0.0, 0.0], [size - 1.0, 0.0], [size - 1.0, size - 1.0], [0.0, size - 1.0]],
        dtype=np.float32,
    )
    matrix = cv2.getPerspectiveTransform(ordered, dst)
    warped = cv2.warpPerspective(np.asarray(gray_orig), matrix, (size, size))

    _, otsu_inv = cv2.threshold(
        warped, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU
    )
    adapt_inv = cv2.adaptiveThreshold(
        warped,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY_INV,
        31,
        5,
    )
    pad = 8
    for bin_inv in (otsu_inv, adapt_inv):
        padded = cv2.copyMakeBorder(
            bin_inv, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=(0,)
        )
        contours, hierarchy = cv2.findContours(
            padded, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE
        )
        if hierarchy is None:
            continue
        hier = hierarchy[0]
        by_corner: dict[int, int] = {}
        for i, cnt in enumerate(contours):
            c1 = int(hier[i][2])
            if c1 < 0:
                continue
            c2 = int(hier[c1][2])
            if c2 < 0:
                continue
            a0 = float(cv2.contourArea(cnt))
            a1 = float(cv2.contourArea(contours[c1]))
            a2 = float(cv2.contourArea(contours[c2]))
            if a0 < 100.0 or a0 > size * size * 0.25 or a1 <= 0.0 or a2 <= 0.0:
                continue
            x, y, w, h = cv2.boundingRect(cnt)
            if h <= 0 or not (0.55 <= w / float(h) <= 1.80):
                continue
            if a0 / max(float(w * h), 1.0) < 0.55:
                continue
            if not (0.20 <= a1 / a0 <= 0.78 and 0.04 <= a2 / a0 <= 0.42):
                continue
            x1, y1, w1, h1 = cv2.boundingRect(contours[c1])
            cx0 = x + w / 2.0 - pad
            cy0 = y + h / 2.0 - pad
            cx1 = x1 + w1 / 2.0 - pad
            cy1 = y1 + h1 / 2.0 - pad
            if abs(cx0 - cx1) > w * 0.25 or abs(cy0 - cy1) > h * 0.25:
                continue
            qx = 0 if cx0 < size * 0.42 else (1 if cx0 > size * 0.58 else -1)
            qy = 0 if cy0 < size * 0.42 else (2 if cy0 > size * 0.58 else -1)
            if qx < 0 or qy < 0:
                continue
            corner_id = qx + qy
            sz = max(w, h)
            if corner_id not in by_corner or sz > by_corner[corner_id]:
                by_corner[corner_id] = sz
        if len(by_corner) >= 3:
            top3 = sorted(by_corner.values(), reverse=True)[:3]
            if top3[-1] > 0 and top3[0] / float(top3[-1]) <= 1.8:
                return True
    return False


def _is_dense_qr_quad(
    gray_orig: object,
    orig_pts: object,
    img_w: int,
    img_h: int,
) -> bool:
    """Detect ultra-dense Secure QR quads (~1 px/module) where finder rings blur out.

    Only called on quads already returned by OpenCV QR detectors. Requires near-square
    geometry, high bimodal contrast, and isotropic 2D binary transitions across every
    cell of a 3x3 grid (rejecting concrete textures, text blocks, and white noise).
    """
    import cv2
    import numpy as np

    pts = np.asarray(orig_pts, dtype=np.float32)
    if pts.shape != (4, 2):
        return False

    xs = [float(p[0]) for p in pts]
    ys = [float(p[1]) for p in pts]
    x1 = max(0, int(round(min(xs))))
    y1 = max(0, int(round(min(ys))))
    x2 = min(img_w, int(round(max(xs))))
    y2 = min(img_h, int(round(max(ys))))
    w = x2 - x1
    h = y2 - y1
    if w < 48 or h < 48:
        return False
    aspect = w / max(float(h), 1.0)
    if not (0.72 <= aspect <= 1.38):
        return False
    bbox_area = float(w * h)
    if bbox_area > img_w * img_h * 0.35:
        return False
    area = abs(float(cv2.contourArea(pts)))
    if area < bbox_area * 0.40:
        return False

    gray_arr = np.asarray(gray_orig)
    # OpenCV occasionally duplicates one corner (returning a 3-corner right triangle for
    # a real dense QR). Fall back to the axis-aligned ROI instead of a degenerate warp.
    unique_corners = {(int(round(float(p[0]))), int(round(float(p[1])))) for p in pts}
    if len(unique_corners) == 4 and area >= bbox_area * 0.65:
        sums = [float(p[0]) + float(p[1]) for p in pts]
        diffs = [float(p[1]) - float(p[0]) for p in pts]
        idx_tl = sums.index(min(sums))
        idx_br = sums.index(max(sums))
        idx_tr = diffs.index(min(diffs))
        idx_bl = diffs.index(max(diffs))
        if len({idx_tl, idx_tr, idx_br, idx_bl}) == 4:
            ordered = np.asarray(
                [pts[idx_tl], pts[idx_tr], pts[idx_br], pts[idx_bl]],
                dtype=np.float32,
            )
            size = min(160, max(w, h))
            dst = np.asarray(
                [
                    [0.0, 0.0],
                    [size - 1.0, 0.0],
                    [size - 1.0, size - 1.0],
                    [0.0, size - 1.0],
                ],
                dtype=np.float32,
            )
            matrix = cv2.getPerspectiveTransform(ordered, dst)
            patch = cv2.warpPerspective(gray_arr, matrix, (size, size))
        else:
            patch = gray_arr[y1:y2, x1:x2]
    else:
        patch = gray_arr[y1:y2, x1:x2]

    if patch.size == 0 or patch.shape[0] < 36 or patch.shape[1] < 36:
        return False
    std = float(patch.std())
    p10, p90 = np.percentile(np.asarray(patch, dtype=np.float64), [10, 90])
    if std < 30.0 or float(p90 - p10) < 90.0:
        return False

    _, bin_img = cv2.threshold(patch, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    bin01 = (bin_img == 0).astype(np.float32)
    dark_ratio = float(bin01.mean())
    if not (0.28 <= dark_ratio <= 0.72):
        return False

    ph, pw = bin01.shape
    ht = np.abs(np.diff(bin01, axis=1, prepend=bin01[:, :1]))
    vt = np.abs(np.diff(bin01, axis=0, prepend=bin01[:1, :]))
    hm = float(ht.mean())
    vm = float(vt.mean())
    if not (0.18 <= hm <= 0.44 and 0.18 <= vm <= 0.44):
        return False
    if min(hm, vm) / max(hm, vm, 1e-6) < 0.80:
        return False

    cell_mins: list[float] = []
    for cy in range(3):
        for cx in range(3):
            ys0, ye0 = cy * ph // 3, (cy + 1) * ph // 3
            xs0, xe0 = cx * pw // 3, (cx + 1) * pw // 3
            cell_mins.append(
                min(
                    float(ht[ys0:ye0, xs0:xe0].mean()),
                    float(vt[ys0:ye0, xs0:xe0].mean()),
                )
            )
    return min(cell_mins) >= 0.16


def _points_to_valid_bbox(
    pts: object,
    scale: float,
    img_w: int,
    img_h: int,
    gray_orig: object,
) -> BoundingBox | None:
    import cv2
    import numpy as np

    arr_pts = np.asarray(pts, dtype=np.float32)
    if arr_pts.shape != (4, 2):
        return None
    orig_pts = arr_pts / scale
    xs = [float(p[0]) for p in orig_pts]
    ys = [float(p[1]) for p in orig_pts]
    x1 = max(0, int(round(min(xs))))
    y1 = max(0, int(round(min(ys))))
    x2 = min(img_w, int(round(max(xs))))
    y2 = min(img_h, int(round(max(ys))))
    w = x2 - x1
    h = y2 - y1
    if w < 24 or h < 24:
        return None
    aspect = w / max(float(h), 1.0)
    if not (0.55 <= aspect <= 1.80):
        return None
    unique_corners = {(int(round(float(p[0]))), int(round(float(p[1])))) for p in orig_pts}
    if len(unique_corners) == 4 and not cv2.isContourConvex(orig_pts.astype(np.int32)):
        return None
    area = abs(float(cv2.contourArea(orig_pts)))
    if area < 24 * 24 or area > img_w * img_h * 0.90 or area < float(w * h) * 0.40:
        return None

    # Require bimodal high-contrast module texture inside ROI to reject plain borders.
    gray_arr = np.asarray(gray_orig)
    roi = gray_arr[y1:y2, x1:x2]
    if roi.size == 0 or float(roi.std()) < 18.0:
        return None
    _, roi_bin = cv2.threshold(roi, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    bin01 = (roi_bin == 0).astype(np.int8)
    dark_ratio = float(bin01.mean())
    if not (0.20 <= dark_ratio <= 0.80):
        return None
    # Require alternating module transitions on both axes to reject solid redaction boxes.
    h_trans = np.abs(np.diff(bin01, axis=1)).sum(axis=1)
    v_trans = np.abs(np.diff(bin01, axis=0)).sum(axis=0)
    if float(np.median(h_trans)) < 8.0 or float(np.median(v_trans)) < 8.0:
        return None
    # Accept either 3-corner QR finder squares or ultra-dense Secure QR texture (~1 px/module).
    if not _has_three_finder_patterns(gray_arr, orig_pts) and not _is_dense_qr_quad(
        gray_arr, orig_pts, img_w, img_h
    ):
        return None
    return (x1, y1, x2, y2)


def _dedupe_bboxes(boxes: list[BoundingBox]) -> list[BoundingBox]:
    kept: list[BoundingBox] = []
    for box in sorted(boxes, key=lambda b: (b[2] - b[0]) * (b[3] - b[1]), reverse=True):
        ax1, ay1, ax2, ay2 = box
        a_area = max((ax2 - ax1) * (ay2 - ay1), 1)
        duplicate = False
        for bx1, by1, bx2, by2 in kept:
            ix1, iy1 = max(ax1, bx1), max(ay1, by1)
            ix2, iy2 = min(ax2, bx2), min(ay2, by2)
            if ix2 <= ix1 or iy2 <= iy1:
                continue
            inter = (ix2 - ix1) * (iy2 - iy1)
            b_area = max((bx2 - bx1) * (by2 - by1), 1)
            union = max(a_area + b_area - inter, 1)
            if inter / union > 0.35 or inter / min(a_area, b_area) > 0.70:
                duplicate = True
                break
        if not duplicate:
            kept.append(box)
    return kept


def _locate_qr_boxes_cv2(
    detectors: list[object],
    arr: object,
    img_w: int,
    img_h: int,
    variants: list[tuple[object, float]],
) -> list[BoundingBox]:
    import cv2
    import numpy as np

    np_arr = np.asarray(arr)
    gray_orig = cv2.cvtColor(np_arr, cv2.COLOR_RGB2GRAY) if np_arr.ndim == 3 else np_arr
    candidates: list[tuple[object, float]] = [(gray_orig, 1.0), *variants]
    found_boxes: list[BoundingBox] = []

    for var, scale in candidates:
        for det in detectors:
            pts_list: list[object] = []
            try:
                ok_m, pts_m = det.detectMulti(var)  # type: ignore[attr-defined]
                if ok_m and pts_m is not None:
                    pts_list.extend(list(pts_m))
            except cv2.error:
                pass
            if not pts_list:
                try:
                    ok_s, pts_s = det.detect(var)  # type: ignore[attr-defined]
                    if ok_s and pts_s is not None and len(pts_s) > 0:
                        pts_list.extend(list(pts_s))
                except cv2.error:
                    pass
            for pts in pts_list:
                bbox = _points_to_valid_bbox(pts, scale, img_w, img_h, gray_orig)
                if bbox is not None:
                    found_boxes.append(bbox)
        if found_boxes:
            return _dedupe_bboxes(found_boxes)
    return []


def _decode_with_cv2_arr(
    detector: object, arr: object, scale: float = 1.0
) -> list[tuple[str, BoundingBox | None]]:
    decoded: list[tuple[str, BoundingBox | None]] = []
    ok, infos, points, _ = detector.detectAndDecodeMulti(arr)  # type: ignore[attr-defined]
    if ok and infos:
        for idx, info in enumerate(infos):
            if not info:
                continue
            bbox: BoundingBox | None = None
            if points is not None and idx < len(points):
                pts = points[idx]
                xs = [int(round(float(p[0]) / scale)) for p in pts]
                ys = [int(round(float(p[1]) / scale)) for p in pts]
                bbox = (min(xs), min(ys), max(xs), max(ys))
            decoded.append((str(info), bbox))
        return decoded

    val, pts, _ = detector.detectAndDecode(arr)  # type: ignore[attr-defined]
    if val:
        bbox_single: BoundingBox | None = None
        if pts is not None and len(pts) > 0:
            p_arr = pts[0]
            xs = [int(round(float(p[0]) / scale)) for p in p_arr]
            ys = [int(round(float(p[1]) / scale)) for p in p_arr]
            bbox_single = (min(xs), min(ys), max(xs), max(ys))
        decoded.append((str(val), bbox_single))
    return decoded


def _build_cv2_detectors() -> list[object]:
    import cv2

    detectors: list[object] = [cv2.QRCodeDetector()]
    aruco_cls = getattr(cv2, "QRCodeDetectorAruco", None)
    if aruco_cls is not None:
        try:
            detectors.append(aruco_cls())
        except cv2.error:
            pass
    return detectors


def _decode_with_cv2(img: object) -> tuple[list[tuple[str, BoundingBox | None]], list[BoundingBox]]:
    import numpy as np

    detectors = _build_cv2_detectors()
    arr = np.asarray(img)
    img_h, img_w = int(arr.shape[0]), int(arr.shape[1])

    for det in detectors:
        found = _decode_with_cv2_arr(det, arr, scale=1.0)
        if found:
            return found, []

    variants = _build_enhanced_qr_variants(img, include_3x=True)
    for var, scale in variants:
        if scale > 2.0:
            continue
        for det in detectors:
            found = _decode_with_cv2_arr(det, var, scale=scale)
            if found:
                return found, []

    # Payload could not be decoded; localize QR structures so callers can black out or block.
    located = _locate_qr_boxes_cv2(detectors, arr, img_w, img_h, variants)
    return [], located


def _analyze_decoded_code(
    text: str, bbox: BoundingBox | None, kind: str = "qr"
) -> QrScanFinding:
    if kind == "barcode":
        stripped = text.strip()
        reasons: list[str] = []
        if scan_prompt_injection(stripped):
            reasons.append("prompt_injection")
        if merge_spans(run_rule_detectors(stripped)):
            reasons.append("sensitive_data")
        return QrScanFinding(
            payload_type="barcode",
            suspicious=bool(reasons),
            reasons=reasons,
            bbox=bbox,
        )
    return analyze_qr_payload(text, bbox=bbox)


def scan_qr_codes(image_bytes: bytes) -> list[QrScanFinding]:
    """Decode QR codes & 1D barcodes (and locate undecodable QR regions) with heuristic flags."""
    img = decode_image_rgb(image_bytes)

    raw_decoded: list[tuple[str, BoundingBox | None, str]] = []
    located_boxes: list[BoundingBox] = []
    pyzbar_available = True
    try:
        raw_decoded = _decode_with_pyzbar(img)
    except (ImportError, OSError) as exc:
        pyzbar_available = False
        logger.debug("pyzbar unavailable (%s); falling back to OpenCV", type(exc).__name__)
    except Exception as exc:
        logger.warning("pyzbar QR scanner failed (%s)", type(exc).__name__)
        raise VisionError(f"QR scanner failed: {type(exc).__name__}") from exc

    if not raw_decoded:
        try:
            cv_decoded, located_boxes = _decode_with_cv2(img)
            raw_decoded = [(text, bbox, "qr") for text, bbox in cv_decoded]
        except (ImportError, OSError) as cv_exc:
            if not pyzbar_available:
                logger.warning("Neither pyzbar nor OpenCV QR scanner is available (%s)", type(cv_exc).__name__)
                raise VisionError(f"QR scanner failed: {type(cv_exc).__name__}") from cv_exc
            logger.debug("OpenCV unavailable for secondary QR pass (%s)", type(cv_exc).__name__)
        except Exception as cv_exc:
            if not pyzbar_available:
                logger.warning("OpenCV QR scanner failed (%s)", type(cv_exc).__name__)
                raise VisionError(f"QR scanner failed: {type(cv_exc).__name__}") from cv_exc
            logger.debug("Secondary OpenCV QR pass failed (%s)", type(cv_exc).__name__)

    findings = [
        _analyze_decoded_code(text, bbox=bbox, kind=kind)
        for text, bbox, kind in raw_decoded
    ]
    if not findings and located_boxes:
        findings.extend(
            QrScanFinding(
                payload_type="unknown",
                suspicious=True,
                reasons=["undecoded_qr"],
                bbox=bbox,
            )
            for bbox in located_boxes
        )
    return findings
