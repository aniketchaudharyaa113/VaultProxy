"""Offset-preserving Unicode normalization for rule-based detection only.

Defends against common Unicode evasion techniques while keeping original text
untouched for masking and restoration:
1. Invisible / zero-width format characters (category ``Cf`` plus select fillers)
   are stripped for detection only.
2. Per-character NFKC maps full-width ASCII, ideographic/non-breaking spaces,
   mathematical alphanumerics, and compatibility punctuation to standard forms.
3. All Unicode decimal digits (category ``Nd``: all Indic scripts, Arabic-Indic,
   Extended Arabic-Indic, full-width, etc.) map 1-to-1 to ASCII ``0``-``9``.
4. Explicit 1-to-1 Cyrillic/Greek visual homoglyphs map to ASCII Latin inside
   tokens that contain no non-confusable Cyrillic/Greek letters, avoiding false
   matches inside ordinary Cyrillic or Greek words.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from vaultproxy.detectors import Span

_EXTRA_INVISIBLE_CODEPOINTS = frozenset(
    {
        "\u034f",  # Combining Grapheme Joiner
        "\u115f",  # Hangul Choseong Filler
        "\u1160",  # Hangul Jungseong Filler
        "\u180e",  # Mongolian Vowel Separator
        "\u3164",  # Hangul Filler
        "\uffa0",  # Halfwidth Hangul Filler
    }
)

# Standard 1-to-1 Cyrillic & Greek visual lookalikes for ASCII Latin letters.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic uppercase
    "\u0405": "S",
    "\u0406": "I",
    "\u0408": "J",
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u04ae": "Y",
    # Cyrillic lowercase
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    # Greek uppercase
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    # Greek lowercase (strictly near-identical shapes)
    "\u03b9": "i",
    "\u03bf": "o",
    "\u03c1": "p",
}


def _is_invisible(ch: str) -> bool:
    return ch in _EXTRA_INVISIBLE_CODEPOINTS or unicodedata.category(ch) == "Cf"


def _is_non_confusable_cyrillic_or_greek(ch: str) -> bool:
    cp = ord(ch)
    is_cyr_or_gr = (0x0370 <= cp <= 0x03FF) or (0x0400 <= cp <= 0x052F)
    return is_cyr_or_gr and ch.isalpha() and ch not in _CONFUSABLE_MAP


@dataclass(frozen=True)
class NormalizedText:
    """Detection-only normalized text paired with offsets into the original text."""

    text: str
    orig_starts: tuple[int, ...] = ()
    orig_ends: tuple[int, ...] = ()
    is_identity: bool = False

    def map_span(self, span: Span) -> Span | None:
        """Map a span in ``self.text`` back to exact offsets in the original text."""
        if span.end <= span.start:
            return None
        if self.is_identity:
            return span
        n = len(self.text)
        if span.start < 0 or span.end > n:
            return None
        return Span(
            start=self.orig_starts[span.start],
            end=self.orig_ends[span.end - 1],
            type=span.type,
            source=span.source,
            score=span.score,
        )


def normalize_for_detection(text: str) -> NormalizedText:
    """Normalize ``text`` for detection only while preserving exact original offsets."""
    if not text or text.isascii():
        return NormalizedText(text=text, is_identity=True)

    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    has_confusable = False

    for orig_idx, ch in enumerate(text):
        if ord(ch) < 128:
            chars.append(ch)
            starts.append(orig_idx)
            ends.append(orig_idx + 1)
            continue

        if _is_invisible(ch):
            continue

        nfkc = unicodedata.normalize("NFKC", ch)
        for nc in nfkc:
            if ord(nc) < 128:
                chars.append(nc)
            elif unicodedata.category(nc) == "Nd":
                chars.append(str(unicodedata.decimal(nc)))
            else:
                if nc in _CONFUSABLE_MAP:
                    has_confusable = True
                chars.append(nc)
            starts.append(orig_idx)
            ends.append(orig_idx + 1)

    if has_confusable:
        # Map Cyrillic/Greek lookalikes only within alphanumeric runs that do
        # not contain non-confusable Cyrillic/Greek letters (preserves normal prose).
        total = len(chars)
        i = 0
        while i < total:
            if not chars[i].isalnum():
                i += 1
                continue
            j = i
            has_real_non_latin = False
            while j < total and chars[j].isalnum():
                if _is_non_confusable_cyrillic_or_greek(chars[j]):
                    has_real_non_latin = True
                j += 1
            if not has_real_non_latin:
                for k in range(i, j):
                    mapped = _CONFUSABLE_MAP.get(chars[k])
                    if mapped is not None:
                        chars[k] = mapped
            i = j

    norm_str = "".join(chars)
    return NormalizedText(
        text=norm_str,
        orig_starts=tuple(starts),
        orig_ends=tuple(ends),
        is_identity=False,
    )
