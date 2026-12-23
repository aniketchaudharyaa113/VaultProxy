"""European Union (``eu``) VAT number detector pack.

Official references:
- European Commission VIES VAT number format table (all 27 member states plus
  ``EL`` for Greece and ``XI`` for Northern Ireland under the Windsor Framework):
  https://ec.europa.eu/taxation_customs/vies/#/faq
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

# Exact EC VIES format regexes for each member state prefix.
_EU_VAT_FORMATS: dict[str, re.Pattern[str]] = {
    "AT": re.compile(r"^ATU\d{8}$"),
    "BE": re.compile(r"^BE[01]\d{9}$"),
    "BG": re.compile(r"^BG\d{9,10}$"),
    "CY": re.compile(r"^CY\d{8}[A-Z]$"),
    "CZ": re.compile(r"^CZ\d{8,10}$"),
    "DE": re.compile(r"^DE\d{9}$"),
    "DK": re.compile(r"^DK\d{8}$"),
    "EE": re.compile(r"^EE\d{9}$"),
    "EL": re.compile(r"^EL\d{9}$"),
    "ES": re.compile(r"^ES[A-Z0-9]\d{7}[A-Z0-9]$"),
    "FI": re.compile(r"^FI\d{8}$"),
    "FR": re.compile(r"^FR[A-HJ-NP-Z0-9]{2}\d{9}$"),
    "HR": re.compile(r"^HR\d{11}$"),
    "HU": re.compile(r"^HU\d{8}$"),
    "IE": re.compile(r"^IE(?:\d{7}[A-W][AH]?|\d[A-Z+*]\d{5}[A-W])$"),
    "IT": re.compile(r"^IT\d{11}$"),
    "LT": re.compile(r"^LT(?:\d{9}|\d{12})$"),
    "LU": re.compile(r"^LU\d{8}$"),
    "LV": re.compile(r"^LV\d{11}$"),
    "MT": re.compile(r"^MT\d{8}$"),
    "NL": re.compile(r"^NL\d{9}B\d{2}$"),
    "PL": re.compile(r"^PL\d{10}$"),
    "PT": re.compile(r"^PT\d{9}$"),
    "RO": re.compile(r"^RO\d{2,10}$"),
    "SE": re.compile(r"^SE\d{10}01$"),
    "SI": re.compile(r"^SI\d{8}$"),
    "SK": re.compile(r"^SK\d{10}$"),
    "XI": re.compile(r"^XI(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})$"),
}

EU_VAT_REGEX = re.compile(
    r"(?<![A-Za-z0-9])("
    r"(?:ATU\d{8}|BE[01]\d{9}|BG\d{9,10}|CY\d{8}[A-Z]|CZ\d{8,10}|DE\d{9}|DK\d{8}"
    r"|EE\d{9}|EL\d{9}|ES[A-Z0-9]\d{7}[A-Z0-9]|FI\d{8}|FR[A-HJ-NP-Z0-9]{2}\d{9}"
    r"|HR\d{11}|HU\d{8}|IE(?:\d{7}[A-W][AH]?|\d[A-Z+*]\d{5}[A-W])|IT\d{11}"
    r"|LT(?:\d{9}|\d{12})|LU\d{8}|LV\d{11}|MT\d{8}|NL\d{9}B\d{2}|PL\d{10}"
    r"|PT\d{9}|RO\d{2,10}|SE\d{10}01|SI\d{8}|SK\d{10}"
    r"|XI(?:\d{9}|\d{12}|GD\d{3}|HA\d{3}))"
    r")(?![A-Za-z0-9])"
)


def _check_be(digits: str) -> bool:
    return (97 - (int(digits[:8]) % 97)) == int(digits[8:10])


def _check_de(digits: str) -> bool:
    # ISO 7064 mod 11,10 used for German USt-IdNr.
    product = 10
    for ch in digits[:8]:
        s = (int(ch) + product) % 10
        if s == 0:
            s = 10
        product = (2 * s) % 11
    check = (11 - product) % 10
    return check == int(digits[8])


def _check_pt(digits: str) -> bool:
    total = sum(int(digits[i]) * (9 - i) for i in range(8))
    rem = total % 11
    check = 0 if rem < 2 else 11 - rem
    return check == int(digits[8])


def _check_pl(digits: str) -> bool:
    weights = (6, 5, 7, 2, 3, 4, 5, 6, 7)
    rem = sum(int(digits[i]) * weights[i] for i in range(9)) % 11
    return rem != 10 and rem == int(digits[9])


def _check_it(digits: str) -> bool:
    total = 0
    for i in range(10):
        d = int(digits[i])
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return check == int(digits[10])


def _check_nl(body: str) -> bool:
    # Dutch btw-id uses IBAN-style mod-97 == 1 over "NL" + 9 digits + "B" + 2 digits.
    converted = "".join(str(ord(c) - 55) if c.isalpha() else c for c in body)
    return int(converted) % 97 == 1


def _check_fr(rest: str) -> bool:
    if not rest[:2].isdigit():
        return True
    siren = int(rest[2:])
    expected = (12 + 3 * (siren % 97)) % 97
    return expected == int(rest[:2])


def validate_eu_vat(raw: str) -> bool:
    """Validate EU VAT format against EC VIES table and country checksums where defined."""
    upper = raw.upper()
    prefix = upper[:2]
    pattern = _EU_VAT_FORMATS.get(prefix)
    if pattern is None or not pattern.match(upper):
        return False
    body = upper[2:]
    if prefix == "BE":
        return _check_be(body)
    if prefix == "DE":
        return _check_de(body)
    if prefix == "PT":
        return _check_pt(body)
    if prefix == "PL":
        return _check_pl(body)
    if prefix == "IT":
        return _check_it(body)
    if prefix == "NL":
        return _check_nl(upper)
    if prefix == "FR":
        return _check_fr(body)
    return True


_EU_VAT_CTX = ("vat", "ust-idnr", "ust-id", "tva", "btw", "iva", "nif", "vies", "tax id")

EU_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="EU_VAT",
        locale="eu",
        regex=EU_VAT_REGEX,
        validator=validate_eu_vat,
        context_words=_EU_VAT_CTX,
        context_window=(32, 12),
        confidence=0.95,
    ),
)
