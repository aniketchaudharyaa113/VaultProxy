"""Synthetic image generators for vision unit/integration tests.

All generated images are explicitly labeled SAMPLE / TEST and never use real documents.
"""

from __future__ import annotations

from io import BytesIO

from PIL import Image, ImageDraw, ImageFont


def load_test_font(size: int = 28) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Load a crisp cross-platform font available in Pillow >=10.1 or fallback."""
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        for candidate in (
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        ):
            try:
                return ImageFont.truetype(candidate, size=size)
            except OSError:
                continue
        return ImageFont.load_default()


def make_synthetic_doc_image(
    lines: list[str],
    *,
    width: int = 960,
    line_height: int = 56,
    font_size: int = 28,
    bg_color: tuple[int, int, int] = (255, 255, 255),
    text_color: tuple[int, int, int] = (0, 0, 0),
    header: str = "SAMPLE TEST DOCUMENT - NOT A REAL ID",
    image_format: str = "PNG",
) -> bytes:
    """Render synthetic text lines onto a clearly labeled SAMPLE image."""
    all_lines = [header, *lines] if header else list(lines)
    height = max(140, 40 + len(all_lines) * line_height)
    img = Image.new("RGB", (width, height), bg_color)
    draw = ImageDraw.Draw(img)
    font = load_test_font(size=font_size)
    for idx, line in enumerate(all_lines):
        draw.text((32, 24 + idx * line_height), line, fill=text_color, font=font)

    buf = BytesIO()
    img.save(buf, format=image_format)
    return buf.getvalue()
