"""Canada (``ca``) locale detector pack.

Official references:
- SIN (Social Insurance Number): Employment and Social Development Canada (ESDC)
  https://www.canada.ca/en/employment-social-development/services/sin.html
  9 digits validated with the Luhn mod-10 algorithm. First digit cannot be 0 or 8
  for issued individual SINs (8 is reserved for business/BN use).
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

_CA_SIN_SEP_RE = re.compile(r"(?<!\d)(\d{3}([ -])\d{3}\2\d{3})(?!\d)")
_CA_SIN_COMPACT_RE = re.compile(r"(?<!\d)(\d{9})(?!\d)")
_CA_SIN_CTX = ("sin", "social insurance", "nas", "numero d'assurance sociale")


def validate_ca_sin(raw: str) -> bool:
    """Validate Canadian SIN using Luhn mod-10 checksum."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 9 or digits[0] in ("0", "8") or len(set(digits)) == 1:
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


CA_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="CA_SIN",
        locale="ca",
        regex=_CA_SIN_SEP_RE,
        validator=validate_ca_sin,
        confidence=0.95,
    ),
    DetectorSpec(
        name="CA_SIN_COMPACT",
        entity_type="CA_SIN",
        locale="ca",
        regex=_CA_SIN_COMPACT_RE,
        validator=validate_ca_sin,
        context_words=_CA_SIN_CTX,
        confidence=0.92,
    ),
)
