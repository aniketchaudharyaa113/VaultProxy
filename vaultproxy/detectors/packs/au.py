"""Australia (``au``) locale detector pack.

Official references:
- TFN (Tax File Number): Australian Taxation Office (ATO) 9-digit format
  https://www.ato.gov.au/individuals-and-families/tax-file-number
  Weighted modulus-11 checksum with weights [1, 4, 3, 7, 5, 8, 6, 9, 10] (sum % 11 == 0).
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

_TFN_WEIGHTS = (1, 4, 3, 7, 5, 8, 6, 9, 10)
_AU_TFN_SEP_RE = re.compile(r"(?<!\d)(\d{3}([ -])\d{3}\2\d{3})(?!\d)")
_AU_TFN_COMPACT_RE = re.compile(r"(?<!\d)(\d{9})(?!\d)")
_AU_TFN_CTX = ("tfn", "tax file number", "tax file")


def validate_au_tfn(raw: str) -> bool:
    """Validate 9-digit Australian TFN using ATO weighted modulus-11 check."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    total = sum((ord(d) - 48) * w for d, w in zip(digits, _TFN_WEIGHTS, strict=True))
    return total % 11 == 0


AU_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="AU_TFN",
        locale="au",
        regex=_AU_TFN_SEP_RE,
        validator=validate_au_tfn,
        context_words=_AU_TFN_CTX,
        confidence=0.96,
    ),
    DetectorSpec(
        name="AU_TFN_COMPACT",
        entity_type="AU_TFN",
        locale="au",
        regex=_AU_TFN_COMPACT_RE,
        validator=validate_au_tfn,
        context_words=_AU_TFN_CTX,
        confidence=0.94,
    ),
)
