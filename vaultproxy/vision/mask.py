"""Visual masking of detected sensitive entities using RequestVault tokens."""

from __future__ import annotations

import io
from typing import Any

from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import VisionEntity
from vaultproxy.vision.ocr import BoundingBox, VisionOcrError, decode_image_rgb


def _load_label_font(size: int) -> Any:
    from PIL import ImageFont

    for candidate in (
        "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        "DejaVuSans-Bold.ttf",
        "LiberationSans-Bold.ttf",
        "arialbd.ttf",
    ):
        try:
            return ImageFont.truetype(candidate, size=size)
        except OSError:
            continue

    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _fit_font_and_box(
    draw: Any,
    token: str,
    bbox: BoundingBox,
    img_w: int,
    img_h: int,
) -> tuple[BoundingBox, Any]:
    x1, y1, x2, y2 = bbox
    box_h = max(y2 - y1, 1)
    pad_x = max(4, int(round(box_h * 0.25)))
    pad_y = max(3, int(round(box_h * 0.18)))

    rx1 = max(0, x1 - pad_x)
    ry1 = max(0, y1 - pad_y)
    rx2 = min(img_w, x2 + pad_x)
    ry2 = min(img_h, y2 + pad_y)

    avail_w = max(rx2 - rx1 - 4, 8)
    avail_h = max(ry2 - ry1 - 2, 8)

    chosen_font = _load_label_font(max(10, min(32, int(round(avail_h * 0.78)))))
    for candidate_size in range(max(10, min(36, int(round(avail_h * 0.85)))), 7, -1):
        font = _load_label_font(candidate_size)
        tb = draw.textbbox((0, 0), token, font=font)
        tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        if tw <= avail_w and th <= avail_h:
            chosen_font = font
            break
    else:
        chosen_font = _load_label_font(8)

    return (rx1, ry1, rx2, ry2), chosen_font


def mask_image(
    image_bytes: bytes,
    entities: list[VisionEntity],
    vault: RequestVault,
) -> tuple[bytes, dict[str, int], list[str]]:
    """Draw opaque redaction boxes with RequestVault token labels over detected entities.

    Returns:
        (masked_png_bytes, per_image_type_counts, raw_masked_values)
    """
    img = decode_image_rgb(image_bytes)
    try:
        from PIL import ImageDraw
    except ImportError as exc:
        raise VisionOcrError("Pillow is required for image masking.") from exc

    draw = ImageDraw.Draw(img)
    img_w, img_h = img.size

    ordered_entities = sorted(entities, key=lambda e: (e.bbox[1], e.bbox[0]))
    per_image_counts: dict[str, int] = {}
    masked_values: list[str] = []
    draw_items: list[tuple[BoundingBox, str, Any]] = []

    for ent in ordered_entities:
        token = vault.get_or_create_token(ent.text, ent.entity_type)
        per_image_counts[ent.entity_type] = per_image_counts.get(ent.entity_type, 0) + 1
        masked_values.append(ent.text)
        padded_box, font = _fit_font_and_box(draw, token, ent.bbox, img_w, img_h)
        draw_items.append((padded_box, token, font))

    # Pass 1: Draw all opaque filled rectangles so underlying pixels are completely overwritten.
    for padded_box, _token, _font in draw_items:
        draw.rectangle(padded_box, fill=(18, 18, 22))

    # Pass 2: Draw token labels centered inside each opaque box.
    for padded_box, token, font in draw_items:
        rx1, ry1, rx2, ry2 = padded_box
        cx = (rx1 + rx2) / 2.0
        cy = (ry1 + ry2) / 2.0
        try:
            draw.text((cx, cy), token, fill=(255, 255, 255), font=font, anchor="mm")
        except (TypeError, ValueError, KeyError):
            tb = draw.textbbox((0, 0), token, font=font)
            tw = tb[2] - tb[0]
            th = tb[3] - tb[1]
            draw.text(
                (rx1 + max(0, (rx2 - rx1 - tw) // 2), ry1 + max(0, (ry2 - ry1 - th) // 2)),
                token,
                fill=(255, 255, 255),
                font=font,
            )

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue(), per_image_counts, masked_values
