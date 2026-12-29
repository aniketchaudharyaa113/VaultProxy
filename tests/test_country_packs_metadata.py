"""Metadata, official-source, and checksum tests for all country detector packs."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

from vaultproxy.detectors.packs import (
    au,
    br,
    ca,
    cn,
    es,
    eu,
    global_pack,
    sg,
    uk,
    us,
)
from vaultproxy.detectors.verhoeff import validate_verhoeff

PACKS_DIR = Path(__file__).resolve().parent.parent / "vaultproxy" / "detectors" / "packs"
AUTHORITY_HINTS = ("https://", "http://", "RFC", "ISO", "GB ", "ITU-T", "ICAO", "HMRC", "ATO", "UIDAI", "NPCI", "RBI")


def test_every_country_pack_cites_official_references() -> None:
    pack_files = [
        p for p in sorted(PACKS_DIR.glob("*.py")) if p.name != "__init__.py"
    ]
    assert len(pack_files) >= 10
    for path in pack_files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        doc = ast.get_docstring(tree) or ""
        assert "Official references:" in doc, f"{path.name} missing 'Official references:' docstring section"
        assert any(hint in doc for hint in AUTHORITY_HINTS), (
            f"{path.name} missing URL or official standard reference in docstring"
        )
        mod = importlib.import_module(f"vaultproxy.detectors.packs.{path.stem}")
        assert mod is not None


def _build_valid_au_tfn(prefix8: str = "12345678") -> str:
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    base = [int(c) for c in prefix8]
    for d in range(10):
        total = sum(x * w for x, w in zip([*base, d], weights, strict=True))
        if total % 11 == 0:
            return f"{prefix8}{d}"
    raise AssertionError("No valid check digit found")


def _build_valid_ca_sin(prefix8: str = "13069254") -> str:
    digits = [int(c) for c in prefix8]
    for d in range(10):
        cand = [*digits, d]
        s = 0
        for i, val in enumerate(cand):
            x = val * 2 if i % 2 == 1 else val
            s += x - 9 if x > 9 else x
        if s % 10 == 0:
            return f"{prefix8}{d}"
    raise AssertionError("No valid check digit found")


def _build_valid_cn_id(prefix17: str = "11010519900307123") -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    table = "10X98765432"
    total = sum(int(c) * w for c, w in zip(prefix17, weights, strict=True))
    return prefix17 + table[total % 11]


def _build_valid_es_dni(num8: str = "12345678") -> str:
    table = "TRWAGMYFPDXBNJZSQVHLCKE"
    return num8 + table[int(num8) % 23]


def _build_valid_sg_nric(prefix: str = "S", digits7: str = "1234567") -> str:
    weights = (2, 7, 6, 5, 4, 3, 2)
    total = sum(int(c) * w for c, w in zip(digits7, weights, strict=True))
    if prefix in ("T", "G"):
        total += 4
    elif prefix == "M":
        total += 3
    table = "JZIHGFEDCBA" if prefix in ("S", "T") else "XWUTRQPNMLK"
    return f"{prefix}{digits7}{table[total % 11]}"


def _build_valid_uk_nhs(digits9: str = "943476591") -> str:
    total = sum(int(c) * w for c, w in zip(digits9, range(10, 1, -1), strict=True))
    rem = 11 - (total % 11)
    if rem == 11:
        rem = 0
    assert rem != 10
    return f"{digits9}{rem}"


def _build_valid_br_cpf(digits9: str = "529982247") -> str:
    vals = [int(c) for c in digits9]
    s1 = sum(v * w for v, w in zip(vals, range(10, 1, -1), strict=True))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    vals.append(d1)
    s2 = sum(v * w for v, w in zip(vals, range(11, 1, -1), strict=True))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return f"{digits9}{d1}{d2}"


def test_country_pack_checksums_accept_valid_and_reject_corrupted() -> None:
    tfn = _build_valid_au_tfn()
    assert au.validate_au_tfn(tfn)
    assert not au.validate_au_tfn(tfn[:-1] + str((int(tfn[-1]) + 1) % 10))

    sin = _build_valid_ca_sin()
    assert ca.validate_ca_sin(sin)
    assert not ca.validate_ca_sin(sin[:-1] + str((int(sin[-1]) + 1) % 10))

    cn_id = _build_valid_cn_id()
    assert cn.validate_cn_resident_id(cn_id)
    bad_cn_chk = "0" if cn_id[-1] != "0" else "1"
    assert not cn.validate_cn_resident_id(cn_id[:-1] + bad_cn_chk)

    dni = _build_valid_es_dni()
    assert es.validate_es_dni(dni)
    bad_dni_chk = "A" if dni[-1] != "A" else "B"
    assert not es.validate_es_dni(dni[:-1] + bad_dni_chk)

    nric = _build_valid_sg_nric()
    assert sg.validate_sg_nric(nric)
    bad_nric_chk = "A" if nric[-1] != "A" else "B"
    assert not sg.validate_sg_nric(nric[:-1] + bad_nric_chk)

    nhs = _build_valid_uk_nhs()
    assert uk.validate_uk_nhs(nhs)
    assert not uk.validate_uk_nhs(nhs[:-1] + str((int(nhs[-1]) + 1) % 10))

    cpf = _build_valid_br_cpf()
    assert br.validate_br_cpf(cpf)
    assert not br.validate_br_cpf(cpf[:-1] + str((int(cpf[-1]) + 1) % 10))

    assert eu.validate_eu_vat("ATU12345678")
    assert not eu.validate_eu_vat("ATU1234567")

    assert global_pack.validate_iban("DE89370400440532013000")
    assert not global_pack.validate_iban("DE89370400440532013001")

    assert us.validate_us_ssn("234-56-7891")
    assert not us.validate_us_ssn("666-45-6789")

    assert validate_verhoeff("367598341203")
    assert not validate_verhoeff("367598341209")
