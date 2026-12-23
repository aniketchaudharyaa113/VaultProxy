"""Singapore (``sg``) locale detector pack.

Official references:
- NRIC / FIN: Immigration & Checkpoints Authority (ICA) Singapore
  https://www.ica.gov.sg/
  Format: [STFGM] + 7 digits + mod-11 check letter.
  Weights: [2, 7, 6, 5, 4, 3, 2]. Offset: +4 for T/G, +3 for M, +0 for S/F.
  Check letter tables: S/T -> JZIHGFEDCBA, F/G -> XWUTRQPNMLK, M -> XWUTRQPNJLK.
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

_SG_NRIC_RE = re.compile(r"(?<![A-Za-z0-9])([STFGM]\d{7}[A-Z])(?![A-Za-z0-9])", re.IGNORECASE)
_NRIC_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
_ST_TABLE = "JZIHGFEDCBA"
_FG_TABLE = "XWUTRQPNMLK"
_M_TABLE = "XWUTRQPNJLK"


def validate_sg_nric(raw: str) -> bool:
    """Validate Singapore NRIC/FIN check letter using modulus-11 algorithm."""
    upper = raw.upper()
    if len(upper) != 9:
        return False
    prefix, digits, check = upper[0], upper[1:8], upper[8]
    if prefix not in "STFGM" or not digits.isdigit():
        return False
    total = sum((ord(d) - 48) * w for d, w in zip(digits, _NRIC_WEIGHTS, strict=True))
    if prefix in ("T", "G"):
        total += 4
    elif prefix == "M":
        total += 3
    rem = total % 11
    if prefix in ("S", "T"):
        expected = _ST_TABLE[rem]
    elif prefix in ("F", "G"):
        expected = _FG_TABLE[rem]
    else:
        expected = _M_TABLE[rem]
    return check == expected


SG_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="SG_NRIC",
        locale="sg",
        regex=_SG_NRIC_RE,
        validator=validate_sg_nric,
        confidence=0.99,
    ),
)
