import re

from vaultproxy.detectors import Span

# Standard PAN: 5 letters (4th in taxpayer entity codes), 4 digits, 1 letter.
# Supports compact (ABCPB1234F), spaced (ABC PB 1234 F / ABCPB 1234 F),
# and hyphenated (ABC-PB-1234-F / ABCPB-1234-F) formats with consistent separators.
PAN_COMPACT_REGEX = re.compile(r"\b[A-Z]{3}[PCHFABLJGT][A-Z]\d{4}[A-Z]\b", re.IGNORECASE)
PAN_FORMATTED_REGEX = re.compile(
    r"\b[A-Z]{3}([ -])[PCHFABLJGT][A-Z]\1\d{4}\1[A-Z]\b"
    r"|\b[A-Z]{3}[PCHFABLJGT][A-Z]([ -])\d{4}\2[A-Z]\b",
    re.IGNORECASE,
)


def detect_pan(text: str) -> list[Span]:
    spans: list[Span] = []
    for regex in (PAN_COMPACT_REGEX, PAN_FORMATTED_REGEX):
        for match in regex.finditer(text):
            spans.append(
                Span(
                    start=match.start(),
                    end=match.end(),
                    type="PAN",
                    source="rule",
                    score=1.0,
                )
            )
    return spans
