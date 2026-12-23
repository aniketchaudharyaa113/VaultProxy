"""China (``cn``) locale detector pack.

Official references:
- Resident Identity Card Number: National Standard GB 11643-1999 (18 characters:
  6-digit GB/T 2260 administrative code + YYYYMMDD birth date + 3-digit sequence
  + ISO 7064:1983 MOD 11-2 check character).
"""

from __future__ import annotations

import datetime
import re

from vaultproxy.detectors.base import DetectorSpec

_CN_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_CHECK_TABLE = "10X98765432"
_CN_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![A-Za-z0-9])"
)


def validate_cn_resident_id(raw: str) -> bool:
    """Validate 18-character Chinese Resident ID per GB 11643-1999."""
    upper = raw.upper()
    if len(upper) != 18 or not upper[:17].isdigit():
        return False
    # Verify real calendar birth date.
    try:
        year = int(upper[6:10])
        month = int(upper[10:12])
        day = int(upper[12:14])
        datetime.date(year, month, day)
    except ValueError:
        return False
    total = sum((ord(d) - 48) * w for d, w in zip(upper[:17], _CN_WEIGHTS, strict=True))
    expected = _CN_CHECK_TABLE[total % 11]
    return upper[17] == expected


CN_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="CN_RESIDENT_ID",
        locale="cn",
        regex=_CN_ID_RE,
        validator=validate_cn_resident_id,
        confidence=0.99,
    ),
)
