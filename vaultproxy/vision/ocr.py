"""Local OCR wrapper for Antardhan vision masking."""

from __future__ import annotations

import importlib.util
import io
import logging
import shutil
import threading
from dataclasses import dataclass
from typing import Any

from vaultproxy.config import settings

logger = logging.getLogger("vaultproxy.vision.ocr")

BoundingBox = tuple[int, int, int, int]
OcrSegment = tuple[str, BoundingBox, float]

_RAPIDOCR_LOCK = threading.Lock()
_RAPIDOCR_INSTANCE: Any = None
_EASYOCR_LOCK = threading.Lock()
_EASYOCR_READERS: dict[tuple[str, ...], Any] = {}

_LOCALE_TESSERACT_LANGS: dict[str, str] = {
    "in": "hin",
    "cn": "chi_sim",
    "es": "spa",
    "br": "por",
    "eu": "deu+fra",
}
_LOCALE_EASYOCR_LANGS: dict[str, list[str]] = {
    "in": ["hi"],
    "cn": ["ch_sim"],
    "es": ["es"],
    "br": ["pt"],
    "eu": ["de", "fr"],
}


def resolve_ocr_langs(
    langs: str | None = None,
    *,
    backend: str = "tesseract",
    locales: str | None = None,
) -> list[str]:
    """Resolve OCR language list from explicit ``VISION_OCR_LANGS`` or ``VAULT_LOCALES``."""
    raw = (settings.VISION_OCR_LANGS if langs is None else langs).strip()
    if raw:
        sep_normalized = raw.replace("+", ",")
        items = [tok.strip() for tok in sep_normalized.split(",") if tok.strip()]
        if items:
            return items

    from vaultproxy.detectors.base import parse_locales

    active_locales = parse_locales(
        settings.VAULT_LOCALES if locales is None else locales
    )
    if backend == "easyocr":
        out = ["en"]
        for loc in sorted(active_locales):
            for code in _LOCALE_EASYOCR_LANGS.get(loc, []):
                if code not in out:
                    out.append(code)
        return out

    # Default Tesseract naming.
    tess = ["eng"]
    for loc in sorted(active_locales):
        mapped = _LOCALE_TESSERACT_LANGS.get(loc)
        if mapped:
            for code in mapped.split("+"):
                if code not in tess:
                    tess.append(code)
    return tess

# Guard against decompression bombs on malformed image inputs.
MAX_IMAGE_PIXELS = 40_000_000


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


ALLOWED_IMAGE_FORMATS: tuple[str, ...] = ("PNG", "JPEG", "WEBP", "BMP")


def decode_image_rgb(image_bytes: bytes) -> Any:
    """Decode raw image bytes into an upright RGB PIL Image, compositing alpha on white."""
    if not image_bytes:
        raise VisionOcrError("Empty image payload.")
    try:
        from PIL import Image, ImageOps
    except ImportError as exc:
        raise VisionOcrError(
            "Pillow is required for vision masking. Install with 'pip install \"vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy\"'."
        ) from exc

    prev_max = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(image_bytes), formats=ALLOWED_IMAGE_FORMATS) as img:
            img.load()
            transposed = ImageOps.exif_transpose(img)
            if transposed.mode in ("RGBA", "LA") or (
                transposed.mode == "P" and "transparency" in transposed.info
            ):
                rgba = transposed.convert("RGBA")
                bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                bg.paste(rgba, mask=rgba.getchannel("A"))
                return bg.convert("RGB")
            return transposed.convert("RGB")
    except VisionOcrError:
        raise
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError) as exc:
        logger.warning("Failed decoding image bytes (%s)", type(exc).__name__)
        raise VisionOcrError(f"Failed to decode image bytes: {type(exc).__name__}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max


def _clamp_box(
    x1: float, y1: float, x2: float, y2: float, width: int, height: int
) -> BoundingBox:
    ix1 = max(0, min(width, int(round(min(x1, x2)))))
    iy1 = max(0, min(height, int(round(min(y1, y2)))))
    ix2 = max(ix1 + 1 if width > ix1 else ix1, min(width, int(round(max(x1, x2)))))
    iy2 = max(iy1 + 1 if height > iy1 else iy1, min(height, int(round(max(y1, y2)))))
    return (ix1, iy1, ix2, iy2)


def _poly_to_bbox(
    poly: list[list[float]], pad: int, scale: float, orig_w: int, orig_h: int
) -> BoundingBox:
    xs = [(float(p[0]) - pad) / scale for p in poly]
    ys = [(float(p[1]) - pad) / scale for p in poly]
    return _clamp_box(min(xs), min(ys), max(xs), max(ys), orig_w, orig_h)


def _get_rapidocr() -> Any:
    global _RAPIDOCR_INSTANCE
    with _RAPIDOCR_LOCK:
        if _RAPIDOCR_INSTANCE is None:
            try:
                from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-untyped]
            except ImportError as exc:
                raise VisionOcrError(
                    "rapidocr-onnxruntime is not installed. Install with 'pip install \"vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy\"'."
                ) from exc
            _RAPIDOCR_INSTANCE = RapidOCR()
        return _RAPIDOCR_INSTANCE


def _extract_rapidocr(img: Any) -> list[OcrLine]:
    try:
        import numpy as np
        from PIL import Image
    except ImportError as exc:
        raise VisionOcrError("NumPy and Pillow are required for RapidOCR.") from exc

    orig_w, orig_h = img.size
    max_dim = max(orig_w, orig_h)
    # Upscale small/medium images so PP-OCRv4 preserves spaces between adjacent words.
    scale = 1.0
    if max_dim < 1400 and max_dim > 0:
        scale = min(2.0, 2000.0 / float(max_dim))

    if scale > 1.05:
        work_img = img.resize(
            (max(1, int(round(orig_w * scale))), max(1, int(round(orig_h * scale)))),
            Image.Resampling.BICUBIC,
        )
    else:
        scale = 1.0
        work_img = img

    pad = 16
    padded = Image.new(
        "RGB",
        (work_img.width + 2 * pad, work_img.height + 2 * pad),
        (255, 255, 255),
    )
    padded.paste(work_img, (pad, pad))

    engine = _get_rapidocr()
    # Disable 180-degree line classifier (use_cls=False): EXIF orientation is already
    # normalized in decode_image_rgb, and PP-OCR's mobile cls model can falsely rotate
    # all-uppercase keys/secrets (e.g. AKIA...) upside down.
    raw_res, _ = engine(np.array(padded), use_cls=False, return_word_box=True)
    if not raw_res:
        return []

    lines: list[OcrLine] = []
    for item in raw_res:
        poly = item[0]
        text = str(item[1])
        conf = float(item[2])
        if not text:
            continue

        line_bbox = _poly_to_bbox(poly, pad, scale, orig_w, orig_h)
        char_boxes: tuple[BoundingBox, ...] = ()
        if len(item) >= 5 and isinstance(item[3], list) and isinstance(item[4], list):
            wboxes = item[3]
            words = item[4]
            if len(wboxes) == len(text) and len(words) == len(text):
                char_boxes = tuple(
                    _poly_to_bbox(wb, pad, scale, orig_w, orig_h) for wb in wboxes
                )

        lines.append(
            OcrLine(
                text=text,
                bbox=line_bbox,
                confidence=conf,
                char_boxes=char_boxes,
            )
        )
    return lines


def _extract_tesseract(img: Any, langs: str | None = None) -> list[OcrLine]:
    if shutil.which("tesseract") is None:
        raise VisionOcrError(
            "Tesseract binary not found on PATH. Install tesseract-ocr or set VISION_OCR_BACKEND=rapidocr."
        )
    try:
        import pytesseract  # type: ignore[import-untyped]
    except ImportError as exc:
        raise VisionOcrError("pytesseract is not installed.") from exc

    orig_w, orig_h = img.size
    lang_list = resolve_ocr_langs(langs, backend="tesseract")
    tess_kwargs: dict[str, Any] = {"output_type": pytesseract.Output.DICT}
    if lang_list:
        tess_kwargs["lang"] = "+".join(lang_list)
    data = pytesseract.image_to_data(img, **tess_kwargs)
    grouped: dict[tuple[int, int, int], list[tuple[str, BoundingBox, float]]] = {}
    n = len(data.get("text", []))
    for i in range(n):
        word = str(data["text"][i]).strip()
        if not word:
            continue
        conf_raw = float(data["conf"][i])
        conf = max(0.0, min(1.0, conf_raw / 100.0)) if conf_raw >= 0 else 0.0
        left = int(data["left"][i])
        top = int(data["top"][i])
        w = int(data["width"][i])
        h = int(data["height"][i])
        wbbox = _clamp_box(left, top, left + w, top + h, orig_w, orig_h)
        key = (
            int(data["block_num"][i]),
            int(data["par_num"][i]),
            int(data["line_num"][i]),
        )
        grouped.setdefault(key, []).append((word, wbbox, conf))

    lines: list[OcrLine] = []
    for key in sorted(grouped.keys()):
        words = grouped[key]
        if not words:
            continue
        text_parts: list[str] = []
        char_boxes_list: list[BoundingBox] = []
        for idx, (word, wbbox, _) in enumerate(words):
            if idx > 0:
                prev_box = words[idx - 1][1]
                space_box = _clamp_box(
                    prev_box[2],
                    min(prev_box[1], wbbox[1]),
                    max(prev_box[2] + 1, wbbox[0]),
                    max(prev_box[3], wbbox[3]),
                    orig_w,
                    orig_h,
                )
                text_parts.append(" ")
                char_boxes_list.append(space_box)
            text_parts.append(word)
            wx1, wy1, wx2, wy2 = wbbox
            wlen = max(len(word), 1)
            for c_idx in range(len(word)):
                cx1 = wx1 + (wx2 - wx1) * (c_idx / wlen)
                cx2 = wx1 + (wx2 - wx1) * ((c_idx + 1) / wlen)
                char_boxes_list.append(_clamp_box(cx1, wy1, cx2, wy2, orig_w, orig_h))

        line_text = "".join(text_parts)
        lx1 = min(w[1][0] for w in words)
        ly1 = min(w[1][1] for w in words)
        lx2 = max(w[1][2] for w in words)
        ly2 = max(w[1][3] for w in words)
        avg_conf = sum(w[2] for w in words) / len(words)
        lines.append(
            OcrLine(
                text=line_text,
                bbox=(lx1, ly1, lx2, ly2),
                confidence=avg_conf,
                char_boxes=tuple(char_boxes_list),
            )
        )
    return lines


def _extract_easyocr(img: Any, langs: str | None = None) -> list[OcrLine]:
    try:
        import easyocr  # type: ignore[import-not-found]
        import numpy as np
    except ImportError as exc:
        raise VisionOcrError("easyocr is not installed.") from exc

    lang_key = tuple(resolve_ocr_langs(langs, backend="easyocr"))
    with _EASYOCR_LOCK:
        reader = _EASYOCR_READERS.get(lang_key)
        if reader is None:
            reader = easyocr.Reader(list(lang_key), gpu=False, verbose=False)
            _EASYOCR_READERS[lang_key] = reader

    orig_w, orig_h = img.size
    raw_res = reader.readtext(np.array(img))
    lines: list[OcrLine] = []
    for poly, text, conf in raw_res:
        if not text:
            continue
        bbox = _poly_to_bbox(poly, 0, 1.0, orig_w, orig_h)
        lines.append(OcrLine(text=str(text), bbox=bbox, confidence=float(conf)))
    return lines


def _resolve_backend(backend: str | None) -> str:
    chosen = (backend or settings.VISION_OCR_BACKEND).strip().lower()
    if chosen == "auto":
        if (
            shutil.which("tesseract") is not None
            and importlib.util.find_spec("pytesseract") is not None
        ):
            return "tesseract"
        if importlib.util.find_spec("rapidocr_onnxruntime") is not None:
            return "rapidocr"
        if importlib.util.find_spec("easyocr") is not None:
            return "easyocr"
        raise VisionOcrError(
            "No OCR backend is available (checked tesseract, rapidocr, easyocr)."
        )
    return chosen


def _rotate_rgb_ccw(img: Any, degrees_ccw: int) -> Any:
    """Losslessly rotate a PIL Image by 0/90/180/270 degrees counter-clockwise."""
    from PIL import Image

    deg = degrees_ccw % 360
    if deg == 90:
        return img.transpose(Image.Transpose.ROTATE_90)
    if deg == 180:
        return img.transpose(Image.Transpose.ROTATE_180)
    if deg == 270:
        return img.transpose(Image.Transpose.ROTATE_270)
    return img


def rotate_image_bytes_ccw(image_bytes: bytes, degrees_ccw: int) -> bytes:
    """Losslessly rotate raw image bytes by 0/90/180/270 degrees CCW and encode PNG."""
    deg = degrees_ccw % 360
    if deg == 0:
        return image_bytes
    img = decode_image_rgb(image_bytes)
    rotated = _rotate_rgb_ccw(img, deg)
    buf = io.BytesIO()
    rotated.save(buf, format="PNG")
    return buf.getvalue()


def _orientation_metrics(lines: list[OcrLine]) -> tuple[float, bool, float, float]:
    """Return ``(score, is_upright_fast, mean_conf, horiz_fraction)`` for OCR lines."""
    if not lines:
        return 0.0, False, 0.0, 0.0
    score = 0.0
    confs: list[float] = []
    multi_count = 0
    horiz_count = 0
    for ln in lines:
        txt = ln.text.strip()
        if not txt:
            continue
        confs.append(ln.confidence)
        w = ln.bbox[2] - ln.bbox[0]
        h = ln.bbox[3] - ln.bbox[1]
        is_horiz = w >= h
        if len(txt) >= 2:
            multi_count += 1
            if is_horiz:
                horiz_count += 1
        weight = 1.0 if is_horiz else 0.05
        score += len(txt) * ln.confidence * weight
    mean_conf = (sum(confs) / len(confs)) if confs else 0.0
    horiz_frac = (horiz_count / multi_count) if multi_count else 0.0
    is_upright_fast = (
        multi_count >= 1 and horiz_frac >= 0.70 and mean_conf >= 0.80
    )
    return score, is_upright_fast, mean_conf, horiz_frac


def _image_is_blank(img: Any) -> bool:
    try:
        import numpy as np

        gray = np.array(img.convert("L"), dtype=np.float32)
        return float(gray.std()) < 4.0
    except Exception:
        return False


def _run_ocr_on_pil(img: Any, resolved: str, langs: str | None) -> list[OcrLine]:
    if resolved == "rapidocr":
        return _extract_rapidocr(img)
    if resolved == "tesseract":
        return _extract_tesseract(img, langs=langs)
    if resolved == "easyocr":
        return _extract_easyocr(img, langs=langs)
    raise VisionOcrError(f"Unsupported OCR backend: '{resolved}'.")


def extract_ocr_lines_with_orientation(
    image_bytes: bytes,
    backend: str | None = None,
    *,
    langs: str | None = None,
) -> tuple[list[OcrLine], int, bool]:
    """Extract OCR lines trying 90/180/270-degree CCW rotations when 0 deg is poor.

    Returns ``(lines_in_upright_space, rotation_ccw_applied, is_reliable)``.
    """
    img = decode_image_rgb(image_bytes)
    resolved = _resolve_backend(backend)
    try:
        lines_0 = _run_ocr_on_pil(img, resolved, langs)
        best_deg = 0
        best_lines = lines_0
        best_score, is_fast, best_conf, best_horiz = _orientation_metrics(lines_0)

        if not is_fast and not _image_is_blank(img):
            for deg in (90, 180, 270):
                rot_img = _rotate_rgb_ccw(img, deg)
                cand_lines = _run_ocr_on_pil(rot_img, resolved, langs)
                cand_score, _, cand_conf, cand_horiz = _orientation_metrics(cand_lines)
                if cand_score > best_score:
                    best_score = cand_score
                    best_deg = deg
                    best_lines = cand_lines
                    best_conf = cand_conf
                    best_horiz = cand_horiz

        if _image_is_blank(img) and not best_lines:
            return best_lines, best_deg, True
        is_reliable = bool(best_lines) and best_conf >= 0.55 and best_horiz >= 0.50
        return best_lines, best_deg, is_reliable
    except VisionOcrError:
        raise
    except Exception as exc:
        logger.warning("OCR backend '%s' raised %s", resolved, type(exc).__name__)
        raise VisionOcrError(
            f"OCR backend '{resolved}' failed: {type(exc).__name__}"
        ) from exc


def extract_ocr_lines(
    image_bytes: bytes,
    backend: str | None = None,
    *,
    langs: str | None = None,
) -> list[OcrLine]:
    """Extract OCR lines with optional character bounding boxes from image bytes."""
    lines, _, _ = extract_ocr_lines_with_orientation(
        image_bytes, backend=backend, langs=langs
    )
    return lines


def extract_text(image_bytes: bytes, backend: str | None = None) -> list[OcrSegment]:
    """Extract text segments as (text, (x1, y1, x2, y2), confidence) tuples."""
    return [
        (line.text, line.bbox, line.confidence)
        for line in extract_ocr_lines(image_bytes, backend=backend)
    ]
