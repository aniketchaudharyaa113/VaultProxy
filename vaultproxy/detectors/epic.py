"""Indian Voter ID (EPIC) detector prioritizing precision over recall."""

from __future__ import annotations

import re

from vaultproxy.detectors import Span

# Modern ECI EPIC numbers: 3 uppercase ASCII letters followed by 7 digits.
EPIC_REGEX = re.compile(r"(?<![A-Za-z0-9_/-])[A-Z]{3}\d{7}(?![A-Za-z0-9_/-])")

# Common 3-letter operational/product prefixes that collide with EPIC layout.
_NON_EPIC_PREFIXES = {
    "ACC",
    "API",
    "APP",
    "AWB",
    "BIN",
    "BKG",
    "CST",
    "DEV",
    "DOC",
    "EMP",
    "ERR",
    "EXT",
    "HEX",
    "HUB",
    "IDN",
    "INV",
    "JOB",
    "KEY",
    "LOG",
    "MSG",
    "ORD",
    "PID",
    "PKG",
    "POB",
    "PRD",
    "REF",
    "REQ",
    "RES",
    "REV",
    "RUN",
    "SEC",
    "SKU",
    "SRV",
    "STG",
    "TID",
    "TKT",
    "TMP",
    "TXN",
    "UID",
    "USR",
    "VER",
}


def detect_epic(text: str) -> list[Span]:
    """Detect Indian Voter ID (EPIC) numbers with high-precision prefix filtering."""
    spans: list[Span] = []
    for match in EPIC_REGEX.finditer(text):
        raw = match.group(0)
        prefix = raw[:3]
        digits = raw[3:]
        if prefix in _NON_EPIC_PREFIXES:
            continue
        if len(set(digits)) == 1:
            continue
        spans.append(
            Span(
                start=match.start(),
                end=match.end(),
                type="EPIC",
                source="rule",
                score=1.0,
            )
        )
    return spans
