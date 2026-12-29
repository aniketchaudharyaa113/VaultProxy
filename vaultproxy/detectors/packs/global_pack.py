"""Global (``global``) locale detector pack.

Official references:
- Email: RFC 5322 simplified addr-spec pattern
- Payment cards: ISO/IEC 7812 Luhn mod-10 + IIN/BIN prefix check
- IBAN: ISO 13616 / SWIFT IBAN Registry (mod-97 == 1)
  https://www.swift.com/standards/data-standards/iban-international-bank-account-number
- E.164 phones: ITU-T E.164 international numbering plan (+[1-9], max 15 digits)
  https://www.itu.int/rec/T-REC-E.164
- IPv4: RFC 791 dotted-quad (0-255 octets)
- IPv6: RFC 4291 / RFC 5952 validated with stdlib ``ipaddress.IPv6Address``
- MAC: IEEE 802 48-bit MAC address formats
- Passport MRZ: ICAO Doc 9303 Part 3 (TD1/TD2/TD3 7-3-1 mod-10 check digits)
  https://www.icao.int/publications/pages/publication.aspx?docnum=9303
- Secrets: cloud/SaaS/AI provider prefix specifications (see secrets.py)
"""

from __future__ import annotations

import ipaddress
import re

from vaultproxy.detectors import Span
from vaultproxy.detectors.base import DetectorSpec
from vaultproxy.detectors.card import CARD_CANDIDATE_REGEX, detect_card, validate_luhn
from vaultproxy.detectors.crypto import (
    detect_crypto_private_keys,
    detect_crypto_wallets,
)
from vaultproxy.detectors.dob import detect_dob
from vaultproxy.detectors.email import EMAIL_REGEX, detect_email
from vaultproxy.detectors.secrets import detect_secrets

# ISO 13616 national IBAN lengths (SWIFT IBAN Registry).
_IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
    "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22,
    "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

IBAN_REGEX = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?(?![A-Za-z0-9])"
)


def validate_iban(raw: str) -> bool:
    """Validate IBAN country length (ISO 13616) and mod-97 checksum == 1."""
    compact = raw.replace(" ", "").upper()
    if len(compact) < 15 or len(compact) > 34:
        return False
    expected_len = _IBAN_LENGTHS.get(compact[:2])
    if expected_len is not None and len(compact) != expected_len:
        return False
    if expected_len is None:
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + (ord(ch) - 48)) % 97
        elif "A" <= ch <= "Z":
            val = ord(ch) - 55  # A=10 .. Z=35
            remainder = (remainder * 100 + val) % 97
        else:
            return False
    return remainder == 1


# ITU-T E.164: leading '+', country code [1-9], 7..15 total digits (with optional
# common spacing, hyphen, dot, or single newline grouping).
E164_REGEX = re.compile(
    r"(?<![A-Za-z0-9+])(\+[1-9](?:(?:[ .-]|\r?\n)?\d){6,14})(?![A-Za-z0-9])"
)


def validate_e164(raw: str) -> bool:
    """Validate ITU-T E.164 length (8..15 digits with country code, not all-zero subscriber)."""
    digits = re.sub(r"\D", "", raw)
    if not (8 <= len(digits) <= 15):
        return False
    if digits[0] == "0":
        return False
    if len(set(digits[2:])) == 1 and digits[-1] == "0":
        return False
    return True


# IPv4 (RFC 791): avoids matching software versions like v6.12.3.4 or 1.2.3.4.5.
IPV4_REGEX = re.compile(
    r"(?<![A-Za-z0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9]|\.\d)"
)
_VERSION_CUE_BEFORE_RE = re.compile(
    r"(?i)\b(?:v|ver|version|semver|release|tag|pkg|app|chart|kernel|build|sdk|api|fw|firmware|rev)\s*$"
)


_RFC5737_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_RFC3849_NET = ipaddress.IPv6Network("2001:db8::/32")


def is_doc_ipv4(raw: str) -> bool:
    """Return True iff ``raw`` falls inside RFC 5737 documentation IPv4 ranges."""
    try:
        addr = ipaddress.IPv4Address(raw)
        return any(addr in net for net in _RFC5737_NETS)
    except ValueError:
        return False


def is_doc_ipv6(raw: str) -> bool:
    """Return True iff ``raw`` falls inside the RFC 3849 documentation IPv6 range."""
    addr_part = raw.split("%", 1)[0]
    try:
        return ipaddress.IPv6Address(addr_part) in _RFC3849_NET
    except ValueError:
        return False


def detect_ipv4(text: str) -> list[Span]:
    """Detect RFC 791 IPv4 addresses while skipping version strings and loopback."""
    spans: list[Span] = []
    for match in IPV4_REGEX.finditer(text):
        start, end = match.start(), match.end()
        raw = match.group(0)
        if raw in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
            continue
        # Reject leading zeros in octets are already excluded by regex; reject version cues.
        prefix = text[max(0, start - 16) : start]
        if _VERSION_CUE_BEFORE_RE.search(prefix):
            continue
        spans.append(Span(start=start, end=end, type="IPV4", source="rule", score=0.9))
    return spans


# IPv6 (RFC 4291): candidate strings with colons validated by stdlib ipaddress.
IPV6_CANDIDATE_REGEX = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9:])"
)


def validate_ipv6(raw: str) -> bool:
    """Validate RFC 4291 IPv6 address (excluding trivial loopback ``::1`` / ``::``)."""
    addr_part = raw.split("%", 1)[0]
    if addr_part in ("::", "::1"):
        return False
    if addr_part.count(":") < 2:
        return False
    # Reject clock-like strings such as 12:34:56 (no hex letters and only 2 colons).
    if addr_part.count(":") == 2 and "::" not in addr_part:
        return False
    try:
        ipaddress.IPv6Address(addr_part)
        return True
    except ValueError:
        return False


# IEEE 802 MAC address: colon-separated, hyphen-separated, or Cisco dotted quads.
MAC_REGEX = re.compile(
    r"(?<![A-Za-z0-9:])(?:"
    r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r")(?![A-Za-z0-9:])"
)


def _mrz_char_value(ch: str) -> int:
    if "0" <= ch <= "9":
        return ord(ch) - 48
    if "A" <= ch <= "Z":
        return ord(ch) - 55
    if ch == "<":
        return 0
    return -1


def compute_mrz_check_digit(field: str) -> str:
    """Compute ICAO Doc 9303 mod-10 weighted (7, 3, 1) check digit."""
    weights = (7, 3, 1)
    total = 0
    for idx, ch in enumerate(field):
        val = _mrz_char_value(ch)
        if val < 0:
            raise ValueError(f"Invalid MRZ character: {ch!r}")
        total += val * weights[idx % 3]
    return str(total % 10)


def _verify_mrz_check(field: str, check: str) -> bool:
    if check == "<" and all(c == "<" for c in field):
        return True
    if not check.isdigit():
        return False
    try:
        return compute_mrz_check_digit(field) == check
    except ValueError:
        return False


# ICAO Doc 9303 TD3 (passport) line 2: 44 chars
_MRZ_TD3_LINE2_RE = re.compile(r"(?<![A-Z0-9<])[A-Z0-9<]{9}\d[A-Z<]{3}\d{6}\d[MF<X]\d{6}\d[A-Z0-9<]{14}[0-9<]\d(?![A-Z0-9<])")
_MRZ_TD3_LINE1_RE = re.compile(r"(?<![A-Z0-9<])P[A-Z<][A-Z<]{3}[A-Z<]{39}(?![A-Z0-9<])")
# ICAO Doc 9303 TD2 line 2: 36 chars
_MRZ_TD2_LINE2_RE = re.compile(r"(?<![A-Z0-9<])[A-Z0-9<]{9}\d[A-Z<]{3}\d{6}\d[MF<X]\d{6}\d[A-Z0-9<]{7}\d(?![A-Z0-9<])")
# ICAO Doc 9303 TD1 lines 1 & 2: 30 chars each
_MRZ_TD1_LINE1_RE = re.compile(r"(?<![A-Z0-9<])[IAC][A-Z<][A-Z<]{3}[A-Z0-9<]{9}\d[A-Z0-9<]{15}(?![A-Z0-9<])")
_MRZ_TD1_LINE2_RE = re.compile(r"(?<![A-Z0-9<])\d{6}\d[MF<X]\d{6}\d[A-Z<]{3}[A-Z0-9<]{11}\d(?![A-Z0-9<])")


def _validate_td3_line2(line: str) -> bool:
    if len(line) != 44:
        return False
    doc_ok = _verify_mrz_check(line[0:9], line[9])
    dob_ok = _verify_mrz_check(line[13:19], line[19])
    exp_ok = _verify_mrz_check(line[21:27], line[27])
    opt_ok = _verify_mrz_check(line[28:42], line[42])
    composite = line[0:10] + line[13:20] + line[21:43]
    comp_ok = _verify_mrz_check(composite, line[43])
    return doc_ok and dob_ok and exp_ok and opt_ok and comp_ok


def _validate_td2_line2(line: str) -> bool:
    if len(line) != 36:
        return False
    doc_ok = _verify_mrz_check(line[0:9], line[9])
    dob_ok = _verify_mrz_check(line[13:19], line[19])
    exp_ok = _verify_mrz_check(line[21:27], line[27])
    composite = line[0:10] + line[13:20] + line[21:35]
    comp_ok = _verify_mrz_check(composite, line[35])
    return doc_ok and dob_ok and exp_ok and comp_ok


def _validate_td1_pair(line1: str, line2: str) -> bool:
    if len(line1) != 30 or len(line2) != 30:
        return False
    if not _verify_mrz_check(line1[5:14], line1[14]):
        return False
    if not _verify_mrz_check(line2[0:6], line2[6]):
        return False
    if not _verify_mrz_check(line2[8:14], line2[14]):
        return False
    composite = line1[5:30] + line2[0:7] + line2[8:15] + line2[18:29]
    return _verify_mrz_check(composite, line2[29])


def detect_mrz(text: str) -> list[Span]:
    """Detect ICAO Doc 9303 MRZ lines (TD3, TD2, TD1) with mod-10 check-digit checks."""
    spans: list[Span] = []
    for match in _MRZ_TD3_LINE1_RE.finditer(text):
        spans.append(Span(match.start(), match.end(), "PASSPORT_MRZ", "rule", 1.0))
    for match in _MRZ_TD3_LINE2_RE.finditer(text):
        if _validate_td3_line2(match.group(0)):
            spans.append(Span(match.start(), match.end(), "PASSPORT_MRZ", "rule", 1.0))
    for match in _MRZ_TD2_LINE2_RE.finditer(text):
        if _validate_td2_line2(match.group(0)):
            spans.append(Span(match.start(), match.end(), "PASSPORT_MRZ", "rule", 1.0))

    td1_l1 = list(_MRZ_TD1_LINE1_RE.finditer(text))
    td1_l2 = list(_MRZ_TD1_LINE2_RE.finditer(text))
    for m1 in td1_l1:
        for m2 in td1_l2:
            gap = m2.start() - m1.end()
            if 0 <= gap <= 4 and _validate_td1_pair(m1.group(0), m2.group(0)):
                spans.append(Span(m1.start(), m1.end(), "PASSPORT_MRZ", "rule", 1.0))
                spans.append(Span(m2.start(), m2.end(), "PASSPORT_MRZ", "rule", 1.0))
    return spans


# Generic passport number (context-word gated because no global checksum exists).
PASSPORT_GENERIC_REGEX = re.compile(
    r"(?<![A-Za-z0-9_/-])[A-Z0-9]{6,9}(?![A-Za-z0-9_/-])"
)
_PASSPORT_CONTEXT_WORDS = (
    "passport",
    "passport no",
    "passport number",
    "passport #",
    "pp no",
    "travel document",
)


def _validate_generic_passport(raw: str) -> bool:
    digit_count = sum(1 for c in raw if c.isdigit())
    if digit_count < 5:
        return False
    # Exclude pure repeating characters and obvious words.
    if len(set(raw)) <= 2:
        return False
    return True


GLOBAL_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="CARD",
        locale="global",
        regex=CARD_CANDIDATE_REGEX,
        validator=validate_luhn,
        detect_fn=detect_card,
        confidence=1.0,
    ),
    DetectorSpec(
        name="EMAIL",
        locale="global",
        regex=EMAIL_REGEX,
        detect_fn=detect_email,
        confidence=1.0,
    ),
    DetectorSpec(
        name="SECRET",
        locale="global",
        detect_fn=detect_secrets,
        confidence=1.0,
    ),
    DetectorSpec(
        name="IBAN",
        locale="global",
        regex=IBAN_REGEX,
        validator=validate_iban,
        confidence=1.0,
    ),
    DetectorSpec(
        name="PHONE_E164",
        locale="global",
        regex=E164_REGEX,
        validator=validate_e164,
        confidence=0.9,
    ),
    DetectorSpec(
        name="IPV4",
        locale="global",
        regex=IPV4_REGEX,
        detect_fn=detect_ipv4,
        confidence=0.9,
    ),
    DetectorSpec(
        name="IPV6",
        locale="global",
        regex=IPV6_CANDIDATE_REGEX,
        validator=validate_ipv6,
        confidence=0.95,
    ),
    DetectorSpec(
        name="MAC",
        locale="global",
        regex=MAC_REGEX,
        confidence=0.95,
    ),
    DetectorSpec(
        name="PASSPORT_MRZ",
        locale="global",
        detect_fn=detect_mrz,
        confidence=1.0,
    ),
    DetectorSpec(
        name="CRYPTO_WALLET",
        locale="global",
        detect_fn=detect_crypto_wallets,
        confidence=1.0,
    ),
    DetectorSpec(
        name="CRYPTO_PRIVATE_KEY",
        entity_type="SECRET",
        locale="global",
        detect_fn=detect_crypto_private_keys,
        confidence=1.0,
    ),
    DetectorSpec(
        name="DOB",
        locale="global",
        detect_fn=detect_dob,
        confidence=0.95,
    ),
    DetectorSpec(
        name="PASSPORT",
        locale="global",
        regex=PASSPORT_GENERIC_REGEX,
        validator=_validate_generic_passport,
        context_words=_PASSPORT_CONTEXT_WORDS,
        context_window=(28, 8),
        confidence=0.85,
    ),
)
