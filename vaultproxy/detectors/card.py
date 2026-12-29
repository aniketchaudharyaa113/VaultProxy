"""Luhn-validated payment card number detector (format check only, not PCI tokenization)."""

from __future__ import annotations

import re

from vaultproxy.detectors import Span

# Candidate 12-19 digit sequences with optional space, hyphen, or single newline grouping.
CARD_CANDIDATE_REGEX = re.compile(
    r"(?<![A-Za-z0-9])\d(?:(?:[ -]|\r?\n)?\d){11,18}(?![A-Za-z0-9])"
)


def validate_luhn(digits: str) -> bool:
    """Validate a numeric string with the Luhn mod-10 checksum."""
    if not digits.isdigit() or not (12 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _matches_known_network(digits: str) -> bool:
    """Require major payment card IIN/BIN prefix and length to avoid serial/order ID FPs."""
    n = len(digits)
    # Visa: 4..., lengths 13, 16, 19
    if digits.startswith("4") and n in (13, 16, 19):
        return True
    # Mastercard: 51-55 or 2221-2720, length 16
    if n == 16 and (
        digits[:2] in ("51", "52", "53", "54", "55")
        or (2221 <= int(digits[:4]) <= 2720)
    ):
        return True
    # American Express: 34 or 37, length 15
    if n == 15 and digits[:2] in ("34", "37"):
        return True
    # RuPay / Discover: 60, 65, 81, 82, 508, 6011, 644-649 (lengths 16 or 19)
    if n in (16, 19) and (
        digits[:2] in ("60", "65", "81", "82")
        or digits.startswith(("508", "6011"))
        or (644 <= int(digits[:3]) <= 649)
    ):
        return True
    # Diners Club: 36, 38, 300-305 (length 14)
    if n == 14 and (
        digits[:2] in ("36", "38") or (300 <= int(digits[:3]) <= 305)
    ):
        return True
    # JCB: 3528-3589 (length 16)
    if n == 16 and 3528 <= int(digits[:4]) <= 3589:
        return True
    # UnionPay: 62... (lengths 16-19)
    if 16 <= n <= 19 and digits.startswith("62"):
        return True
    # Maestro (Mastercard Debit): 5018, 5020, 5038, 5893, 6304, 6759, 6761-6763 (lengths 12-19)
    if 12 <= n <= 19 and digits[:4] in (
        "5018",
        "5020",
        "5038",
        "5893",
        "6304",
        "6759",
        "6761",
        "6762",
        "6763",
    ):
        return True
    return False


def _is_inside_alpha_serial(text: str, start: int, end: int) -> bool:
    left_alpha_hyphen = (
        start >= 2 and text[start - 1] == "-" and text[start - 2].isalpha()
    )
    right_hyphen_alnum = (
        end + 1 < len(text) and text[end] == "-" and text[end + 1].isalnum()
    )
    return left_alpha_hyphen and right_hyphen_alnum


def detect_card(text: str) -> list[Span]:
    """Detect Luhn-validated payment card numbers (format detection only)."""
    spans: list[Span] = []
    for match in CARD_CANDIDATE_REGEX.finditer(text):
        start, end = match.start(), match.end()
        if _is_inside_alpha_serial(text, start, end):
            continue
        raw = match.group(0)
        # Reject mixed space+hyphen separators inside a single candidate.
        if " " in raw and "-" in raw:
            continue
        digits = raw.replace(" ", "").replace("-", "").replace("\r", "").replace("\n", "")
        if _matches_known_network(digits) and validate_luhn(digits):
            spans.append(
                Span(
                    start=start,
                    end=end,
                    type="CARD",
                    source="rule",
                    score=1.0,
                )
            )
    return spans
