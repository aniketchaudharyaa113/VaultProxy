"""QR code decoding and heuristic suspicious-URL flagging."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlparse

from vaultproxy.vision.constants import REDIRECT_PARAM_NAMES, SUSPICIOUS_URL_SCHEMES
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

    dedup_reasons = list(dict.fromkeys(reasons))
    return QrScanFinding(
        payload_type=payload_type,
        suspicious=bool(dedup_reasons),
        reasons=dedup_reasons,
        bbox=bbox,
    )


def _decode_with_pyzbar(img: object) -> list[tuple[str, BoundingBox | None]]:
    from pyzbar.pyzbar import ZBarSymbol, decode  # type: ignore[import-untyped]

    results = decode(img, symbols=[ZBarSymbol.QRCODE])
    decoded: list[tuple[str, BoundingBox | None]] = []
    for sym in results:
        raw_bytes = getattr(sym, "data", b"")
        text = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, bytes) else str(raw_bytes)
        rect = getattr(sym, "rect", None)
        bbox: BoundingBox | None = None
        if rect is not None:
            bbox = (
                int(rect.left),
                int(rect.top),
                int(rect.left + rect.width),
                int(rect.top + rect.height),
            )
        decoded.append((text, bbox))
    return decoded


def _decode_with_cv2(img: object) -> list[tuple[str, BoundingBox | None]]:
    import cv2
    import numpy as np

    detector = cv2.QRCodeDetector()
    arr = np.array(img)
    decoded: list[tuple[str, BoundingBox | None]] = []
    ok, infos, points, _ = detector.detectAndDecodeMulti(arr)
    if ok and infos:
        for idx, info in enumerate(infos):
            if not info:
                continue
            bbox: BoundingBox | None = None
            if points is not None and idx < len(points):
                pts = points[idx]
                xs = [int(round(float(p[0]))) for p in pts]
                ys = [int(round(float(p[1]))) for p in pts]
                bbox = (min(xs), min(ys), max(xs), max(ys))
            decoded.append((str(info), bbox))
        return decoded

    val, pts, _ = detector.detectAndDecode(arr)
    if val:
        bbox_single: BoundingBox | None = None
        if pts is not None and len(pts) > 0:
            p_arr = pts[0]
            xs = [int(round(float(p[0]))) for p in p_arr]
            ys = [int(round(float(p[1]))) for p in p_arr]
            bbox_single = (min(xs), min(ys), max(xs), max(ys))
        decoded.append((str(val), bbox_single))
    return decoded


def scan_qr_codes(image_bytes: bytes) -> list[QrScanFinding]:
    """Decode QR codes and flag heuristically suspicious URL payloads."""
    img = decode_image_rgb(image_bytes)

    raw_decoded: list[tuple[str, BoundingBox | None]]
    try:
        raw_decoded = _decode_with_pyzbar(img)
    except (ImportError, OSError) as exc:
        logger.debug("pyzbar unavailable (%s); falling back to OpenCV", type(exc).__name__)
        try:
            raw_decoded = _decode_with_cv2(img)
        except Exception as cv_exc:
            logger.warning("OpenCV QR scanner failed (%s)", type(cv_exc).__name__)
            raise VisionError(f"QR scanner failed: {type(cv_exc).__name__}") from cv_exc
    except Exception as exc:
        logger.warning("pyzbar QR scanner failed (%s)", type(exc).__name__)
        raise VisionError(f"QR scanner failed: {type(exc).__name__}") from exc

    return [analyze_qr_payload(text, bbox=bbox) for text, bbox in raw_decoded]
