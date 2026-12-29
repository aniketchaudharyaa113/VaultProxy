import re

from vaultproxy.detectors import Span

# Indian mobile: optional +91, 91, or 0 prefix; 10 digits starting with [6-9];
# optional consistent/single space, hyphen, dot, or single newline separator.
# Uses (?<![A-Za-z0-9]) so trailing digits inside hex/session tokens never match.
MOBILE_REGEX = re.compile(
    r"(?<![A-Za-z0-9])(?<!\.)(?:\+?91(?:[ .-]|\r?\n)?|0)?[6-9]\d{3,5}(?:[ .-]|\r?\n)?\d{4,6}(?![A-Za-z0-9])(?!\.\d)"
)
_CURRENCY_BEFORE_RE = re.compile(r"(?i)(?:\b(?:rs\.?|inr|usd|eur|gbp)|[$€£₹])\s*$")
_ORDER_REF_BEFORE_RE = re.compile(
    r"(?i)\b(?:order|invoice|inv|ref|reference|ticket|tracking|shipment|sku|po|txn|transaction|receipt|case|account)\s*(?:no\.?|number|id|#|:)?\s*$"
)


def _is_hyphenated_serial_segment(text: str, start: int, end: int) -> bool:
    """Reject digits embedded inside alphanumeric serials like PROD-9988776655-REV2."""
    prev_is_alpha_hyphen = (
        start >= 2 and text[start - 1] == "-" and text[start - 2].isalpha()
    )
    next_is_hyphen_alnum = (
        end + 1 < len(text) and text[end] == "-" and text[end + 1].isalnum()
    )
    return prev_is_alpha_hyphen and next_is_hyphen_alnum


def detect_mobile(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in MOBILE_REGEX.finditer(text):
        start, end = match.start(), match.end()
        if _is_hyphenated_serial_segment(text, start, end):
            continue
        raw = match.group(0)
        # Reject dotted decimal amounts preceded by currency markers (e.g. Rs.98300.12345).
        if "." in raw and _CURRENCY_BEFORE_RE.search(text[max(0, start - 10) : start]):
            continue
        # Reject dot-separated numbers that are part of a longer dotted chain (e.g. 9.8300.12345).
        if "." in raw and (
            (start >= 2 and text[start - 1] == "." and text[start - 2].isdigit())
            or (end + 1 < len(text) and text[end] == "." and text[end + 1].isdigit())
        ):
            continue

        # Reject bare unformatted 10-digit order/invoice/reference numbers.
        is_unformatted_bare = (
            raw.isdigit()
            and len(raw) == 10
            and _ORDER_REF_BEFORE_RE.search(text[max(0, start - 28) : start]) is not None
        )
        if is_unformatted_bare:
            continue

        digits_only = re.sub(r"\D", "", raw)
        bare_91_prefix = False
        if raw.startswith("+91") and len(digits_only) == 12:
            digits_only = digits_only[2:]
        elif raw.startswith("91") and len(digits_only) == 12:
            digits_only = digits_only[2:]
            bare_91_prefix = True
        elif raw.startswith("0") and len(digits_only) == 11:
            digits_only = digits_only[1:]

        if len(digits_only) == 10 and digits_only[0] in "6789":
            # Bare 12-digit 91... gets 0.95 so Verhoeff-valid 12-digit Aadhaar (1.0) wins.
            spans.append(
                Span(
                    start=start,
                    end=end,
                    type="MOBILE",
                    source="rule",
                    score=0.95 if bare_91_prefix else 1.0,
                )
            )
    return spans
