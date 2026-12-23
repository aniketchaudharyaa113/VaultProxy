"""Indian Passport number detector prioritizing precision over recall."""

from __future__ import annotations

import re

from vaultproxy.detectors import Span

# Standard MEA Indian passport format:
# 1 uppercase letter (excluding I, O, Q, X, Z), non-zero digit [1-9], 5 digits, non-zero check digit [1-9].
PASSPORT_REGEX = re.compile(
    r"(?<![A-Za-z0-9_/-])[A-PR-WY][1-9]\d{5}[1-9](?![A-Za-z0-9_/-])"
)

# Letters frequently starting software version strings/product codes require a nearby passport cue.
_AMBIGUOUS_PREFIXES = {"V", "R", "S", "T"}
_PASSPORT_CUE_REGEX = re.compile(
    r"(?i)\b(?:passport|pp\s*(?:no|number|#)?|ppt\s*no)\b|पासपोर्ट"
)


def _has_passport_cue(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - 32) : min(len(text), end + 16)]
    return bool(_PASSPORT_CUE_REGEX.search(window))


def detect_passport(text: str) -> list[Span]:
    """Detect Indian passport numbers with high-precision checks for ambiguous prefixes."""
    spans: list[Span] = []
    for match in PASSPORT_REGEX.finditer(text):
        raw = match.group(0)
        digits = raw[1:]
        if len(set(digits)) == 1:
            continue
        if raw[0] in _AMBIGUOUS_PREFIXES and not _has_passport_cue(
            text, match.start(), match.end()
        ):
            continue
        spans.append(
            Span(
                start=match.start(),
                end=match.end(),
                type="PASSPORT",
                source="rule",
                score=1.0,
            )
        )
    return spans
