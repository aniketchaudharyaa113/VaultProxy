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
    # Greek lowercase (strictly near-identical shapes; real Greek words contain
    # non-confusable letters so they are left untouched by the run check below)
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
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
        if (
            span.start < 0
            or span.end > n
            or span.start >= len(self.orig_starts)
            or span.end - 1 >= len(self.orig_ends)
        ):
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


def collapse_spaced_chars(text: str, *, min_run: int = 6) -> NormalizedText | None:
    """Collapse runs of single non-whitespace chars separated by single space/tab.

    Example: ``s k _ l i v e _ 1 2 3`` -> ``sk_live_123``.
    Returns ``None`` if no qualifying run exists so callers skip extra scans.
    """
    if not text or (" " not in text and "\t" not in text):
        return None
    n = len(text)
    out_chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    found_run = False
    i = 0
    while i < n:
        ch = text[i]
        # Start of a potential spaced single-char run: non-ws char followed by
        # single space/tab and another non-ws single char.
        if (
            not ch.isspace()
            and (i == 0 or text[i - 1].isspace())
            and i + 2 < n
            and text[i + 1] in (" ", "\t")
            and not text[i + 2].isspace()
            and (i + 3 >= n or text[i + 3].isspace())
        ):
            run_indices: list[int] = [i]
            j = i + 2
            while j < n and not text[j].isspace() and (j + 1 >= n or text[j + 1].isspace()):
                run_indices.append(j)
                if j + 2 < n and text[j + 1] in (" ", "\t") and not text[j + 2].isspace():
                    j += 2
                else:
                    break
            if len(run_indices) >= min_run:
                found_run = True
                for idx in run_indices:
                    out_chars.append(text[idx])
                    starts.append(idx)
                    ends.append(idx + 1)
                i = run_indices[-1] + 1
                continue
        out_chars.append(ch)
        starts.append(i)
        ends.append(i + 1)
        i += 1
    if not found_run:
        return None
    return NormalizedText(
        text="".join(out_chars),
        orig_starts=tuple(starts),
        orig_ends=tuple(ends),
        is_identity=False,
    )


_BROKEN_TOKEN_PREFIXES: tuple[str, ...] = (
    "github_pat_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sb_secret_",
    "lin_api_",
    "GOCSPX-",
    "glpat-",
    "whsec_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "sk-ant-",
    "sk-",
    "AKIA",
    "ASIA",
    "AIza",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "sbp_",
    "ntn_",
    "npm_",
    "hf_",
    "r8_",
    "ya29.",
    "eyJ",
    "dapi",
    "shpat_",
)


def extract_broken_token_candidates(
    text: str,
    *,
    max_breaks: int = 12,
    max_window: int = 256,
) -> list[tuple[NormalizedText, int]]:
    """Return offset-mapped compact views around secret prefixes broken by whitespace/dots.

    Linear guard: only inspects positions where a high-confidence prefix appears,
    within a bounded window of ``max_window`` characters and at most ``max_breaks``
    injected ``\\t``, ``\\n``, ``\\r``, ``.``, or single-space separators.
    """
    if not text or not any(sep in text for sep in ("\t", "\n", "\r", ".")):
        return []
    out: list[tuple[NormalizedText, int]] = []
    n = len(text)
    seen_starts: set[int] = set()
    for prefix in _BROKEN_TOKEN_PREFIXES:
        pos = 0
        while True:
            idx = text.find(prefix, pos)
            if idx < 0:
                break
            pos = idx + 1
            if idx in seen_starts:
                continue
            if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
                continue
            # Scan forward collapsing injected \t, \n, \r, or '.' (and spaces only
            # when adjacent to another break or continuation fragment) inside window.
            limit = min(n, idx + max_window)
            chars: list[str] = []
            starts: list[int] = []
            ends: list[int] = []
            breaks = 0
            saw_break = False
            j = idx
            while j < limit:
                c = text[j]
                if c.isalnum() or c in "_-":
                    chars.append(c)
                    starts.append(j)
                    ends.append(j + 1)
                    j += 1
                elif c in ("\t", "\n", "\r", "."):
                    if breaks >= max_breaks:
                        break
                    # Stop if newline ends with blank line or next char starts prose
                    if j + 1 < limit and (text[j + 1].isalnum() or text[j + 1] in "_-"):
                        breaks += 1
                        saw_break = True
                        j += 1
                    elif c in ("\t", "\n", "\r") and j + 1 < limit and text[j + 1] in (" ", "\t"):
                        # Skip indentation after newline
                        k = j + 1
                        while k < limit and text[k] in (" ", "\t"):
                            k += 1
                        if k < limit and (text[k].isalnum() or text[k] in "_-"):
                            breaks += 1
                            saw_break = True
                            j = k
                        else:
                            break
                    else:
                        break
                else:
                    break
            if saw_break and len(chars) >= len(prefix) + 8:
                seen_starts.add(idx)
                out.append(
                    (
                        NormalizedText(
                            text="".join(chars),
                            orig_starts=tuple(starts),
                            orig_ends=tuple(ends),
                            is_identity=False,
                        ),
                        idx,
                    )
                )
    return out
