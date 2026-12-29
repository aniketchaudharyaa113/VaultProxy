"""United States (``us``) locale detector pack.

Official references:
- SSN: Social Security Administration (SSA) Area-Group-Serial rules (post-2011 randomization)
  https://www.ssa.gov/employer/randomization.html
  Invalid: area 000, 666, 900-999; group 00; serial 0000; repeated/dummy test values.
- ITIN: Internal Revenue Service (IRS) 9XX-GG-SSSS format
  https://www.irs.gov/tin/itin/individual-taxpayer-identification-number-itin
  Valid middle groups (GG): 50-65, 70-88, 90-92, 94-99 (93 is reserved for ATIN).
- EIN: Internal Revenue Service (IRS) XX-XXXXXXX campus prefix list
  https://www.irs.gov/businesses/small-businesses-self-employed/how-eins-are-assigned-and-valid-ein-prefixes
- US phone (NANP): North American Numbering Plan (NPA-NXX-XXXX, N = 2-9)
  https://www.nanpa.com/about/numbering-plan
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

# Hyphenated or spaced SSN/ITIN require no context; compact 9 digits require context words.
_US_SSN_SEP_RE = re.compile(r"(?<!\d)(\d{3})([ -])(\d{2})\2(\d{4})(?!\d)")
_US_SSN_COMPACT_RE = re.compile(r"(?<!\d)(\d{9})(?!\d)")
_US_SSN_CTX = ("ssn", "social security", "ss#", "tin")

_SSN_DUMMY_VALUES = frozenset({"123456789", "987654321"})


def validate_us_ssn(raw: str) -> bool:
    """Validate SSA SSN structural rules (no checksum exists for SSN)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    area_int = int(area)
    if area_int == 0 or area_int == 666 or area_int >= 900:
        return False
    if group == "00" or serial == "0000":
        return False
    if len(set(digits)) == 1 or digits in _SSN_DUMMY_VALUES:
        return False
    return True


_US_ITIN_SEP_RE = re.compile(r"(?<!\d)(9\d{2})([ -])(\d{2})\2(\d{4})(?!\d)")
_US_ITIN_COMPACT_RE = re.compile(r"(?<!\d)(9\d{8})(?!\d)")
_US_ITIN_CTX = ("itin", "taxpayer id", "tax id", "tin")


def validate_us_itin(raw: str) -> bool:
    """Validate IRS ITIN structure (9XX-GG-SSSS with approved GG ranges)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 9 or digits[0] != "9":
        return False
    middle = int(digits[3:5])
    serial = digits[5:]
    if serial == "0000":
        return False
    return (
        50 <= middle <= 65
        or 70 <= middle <= 88
        or 90 <= middle <= 92
        or 94 <= middle <= 99
    )


# Official IRS valid EIN 2-digit prefixes.
_VALID_EIN_PREFIXES = frozenset(
    {
        *(f"{i:02d}" for i in range(1, 7)),
        *(f"{i:02d}" for i in range(10, 17)),
        *(f"{i:02d}" for i in range(20, 28)),
        *(f"{i:02d}" for i in range(30, 44)),
        *(f"{i:02d}" for i in range(45, 49)),
        *(f"{i:02d}" for i in range(50, 69)),
        *(f"{i:02d}" for i in range(71, 89)),
        *(f"{i:02d}" for i in range(90, 96)),
        "98",
        "99",
    }
)
_US_EIN_RE = re.compile(r"(?<!\d)(\d{2}-\d{7})(?!\d)")
_US_EIN_CTX = ("ein", "fein", "employer id", "employer identification", "federal tax id", "tax id")


def validate_us_ein(raw: str) -> bool:
    """Validate IRS EIN prefix and reject dummy repeated patterns."""
    digits = raw.replace("-", "")
    if len(digits) != 9:
        return False
    if digits[:2] not in _VALID_EIN_PREFIXES:
        return False
    if len(set(digits)) == 1 or digits[2:] == "0000000":
        return False
    return True


# Separator-required US NANP phone numbers (supports optional +1, parentheses,
# fictional 555-01xx exchanges, and optional ext/extension/x suffixes while
# avoiding compact 10-digit IDs, INV-... codes, and 000-000-0000 placeholders).
_US_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?1[ .-])?(?:\([2-9]\d{2}\)[ .-]?|[2-9]\d{2}[ .-])(?:[2-9]\d{2}|01\d)[ .-]\d{4}(?:[ \t]*(?:ext\.?|extension|x)[ \t]*\d{1,6})?(?![\w-])",
    re.IGNORECASE,
)


US_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="US_SSN",
        locale="us",
        regex=_US_SSN_SEP_RE,
        validator=validate_us_ssn,
        confidence=0.98,
    ),
    DetectorSpec(
        name="US_SSN_COMPACT",
        entity_type="US_SSN",
        locale="us",
        regex=_US_SSN_COMPACT_RE,
        validator=validate_us_ssn,
        context_words=_US_SSN_CTX,
        confidence=0.92,
    ),
    DetectorSpec(
        name="US_ITIN",
        locale="us",
        regex=_US_ITIN_SEP_RE,
        validator=validate_us_itin,
        confidence=0.98,
    ),
    DetectorSpec(
        name="US_ITIN_COMPACT",
        entity_type="US_ITIN",
        locale="us",
        regex=_US_ITIN_COMPACT_RE,
        validator=validate_us_itin,
        context_words=_US_ITIN_CTX,
        confidence=0.92,
    ),
    DetectorSpec(
        name="US_EIN",
        locale="us",
        regex=_US_EIN_RE,
        validator=validate_us_ein,
        context_words=_US_EIN_CTX,
        confidence=0.95,
    ),
    DetectorSpec(
        name="US_PHONE",
        locale="us",
        regex=_US_PHONE_RE,
        confidence=0.90,
    ),
)
