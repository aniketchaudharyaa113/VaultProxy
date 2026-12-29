"""Tests for detector plugin interface, locale selection, and worldwide packs.

All values are synthetic / fake data only.
"""

from __future__ import annotations

from unittest.mock import patch

from vaultproxy.config import Settings, settings
from vaultproxy.detectors.base import DetectorSpec, parse_locales
from vaultproxy.detectors.packs.global_pack import compute_mrz_check_digit
from vaultproxy.detectors.registry import (
    BUILTIN_LOCALE_PACKS,
    get_detectors_for_locales,
    run_rule_detectors,
)
from vaultproxy.merge import merge_spans


def _types(text: str, locales: str) -> list[str]:
    spans = merge_spans(run_rule_detectors(text, locales=locales))
    return sorted({s.type for s in spans})


def _make_td3_mrz() -> tuple[str, str]:
    line1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
    doc = "L898902C3"
    doc_cd = compute_mrz_check_digit(doc)
    dob = "740812"
    dob_cd = compute_mrz_check_digit(dob)
    exp = "120415"
    exp_cd = compute_mrz_check_digit(exp)
    opt = "ZE184226B<<<<<"
    opt_cd = compute_mrz_check_digit(opt)
    composite = doc + doc_cd + dob + dob_cd + exp + exp_cd + opt + opt_cd
    comp_cd = compute_mrz_check_digit(composite)
    line2 = f"{doc}{doc_cd}UTO{dob}{dob_cd}F{exp}{exp_cd}{opt}{opt_cd}{comp_cd}"
    assert len(line1) == 44 and len(line2) == 44
    return line1, line2


def test_default_locales_setting() -> None:
    fresh = Settings(_env_file=None)
    assert fresh.VAULT_LOCALES == "in,us,global"
    assert parse_locales("") == frozenset({"in", "us", "global"})
    assert parse_locales(" US , eu ") == frozenset({"us", "eu"})
    assert "us" in {s.locale for s in get_detectors_for_locales(fresh.VAULT_LOCALES)}
    assert "us" not in {s.locale for s in get_detectors_for_locales("in,global")}
    all_locales = {s.locale for s in get_detectors_for_locales("all")}
    assert set(BUILTIN_LOCALE_PACKS.keys()).issubset(all_locales)


def test_locale_pack_isolation() -> None:
    us_ssn = "SSN: 123-45-6789"  # dummy rejected by SSN validator
    valid_ssn = "SSN: 123-45-6780"
    assert "US_SSN" not in _types(us_ssn, "us")
    assert "US_SSN" not in _types(valid_ssn, "in,global")
    assert "US_SSN" in _types(valid_ssn, "us")
    assert "US_SSN" in _types(valid_ssn, "all")

    with patch.object(settings, "VAULT_LOCALES", "uk"):
        assert "UK_NINO" in {s.type for s in run_rule_detectors("NI AB123456C")}
        assert run_rule_detectors("PAN ABCPB1234F") == []


def test_global_pack_detectors() -> None:
    # IBAN (ISO 13616 official specimen DE89 3704 0044 0532 0130 00)
    assert "IBAN" in _types("Wire to DE89 3704 0044 0532 0130 00 please", "global")
    assert "IBAN" in _types("GB29 NWBK 6016 1331 9268 19", "global")
    assert "IBAN" not in _types("DE89 3704 0044 0532 0130 01", "global")  # bad mod-97
    assert "IBAN" not in _types("XX89 3704 0044 0532 0130 00", "global")  # unknown country

    # E.164 international phone vs Indian mobile priority
    assert "PHONE_E164" in _types("Call +1-415-555-0199 or +44 20 7946 0958", "global")
    assert "MOBILE" in _types("Call +91 98765 43210", "in,global")
    assert "PHONE_E164" not in _types("Ref +0123456789", "global")

    # IPv4 / IPv6 / MAC (non-doc IPs; RFC 5737/3849 doc ranges kept when VAULT_KEEP_DOC_EXAMPLES=True)
    assert "IPV4" in _types("Client IP 198.18.42.19 connected", "global")
    assert "IPV4" not in _types("Docs IP 203.0.113.42 example", "global")
    assert "IPV4" not in _types("Released kernel v6.12.3.4 on prod", "global")
    assert "IPV4" not in _types("Version 1.2.3.4 released", "global")
    assert "IPV4" not in _types("Loopback 127.0.0.1 ignored", "global")
    assert "IPV4" not in _types("Invalid 999.999.1.1 ignored", "global")

    assert "IPV6" in _types("Host 2606:4700:4700::1111 connected", "global")
    assert "IPV6" not in _types("Host 2001:0db8:85a3:0000:0000:8a2e:0370:7334", "global")
    assert "IPV6" in _types("Addr fe80::1ff:fe23:4567:890a", "global")
    assert "IPV6" not in _types("Time 12:34:56 and loopback ::1", "global")

    assert "MAC" in _types("NIC 00:1A:2B:3C:4D:5E and aa-bb-cc-dd-ee-ff", "global")
    assert "MAC" in _types("Cisco 001a.2b3c.4d5e", "global")
    assert "MAC" not in _types("Bad 00:1A:2B:3C:4D:ZZ", "global")

    # MRZ (ICAO Doc 9303 TD3 specimen)
    l1, l2 = _make_td3_mrz()
    mrz_spans = [s for s in run_rule_detectors(f"{l1}\n{l2}", locales="global") if s.type == "PASSPORT_MRZ"]
    assert len(mrz_spans) == 2
    # Corrupt check digit -> line 2 rejected
    bad_l2 = l2[:-1] + ("0" if l2[-1] != "0" else "1")
    assert not [s for s in run_rule_detectors(bad_l2, locales="global") if s.type == "PASSPORT_MRZ"]

    # Generic passport requires context cue
    assert "PASSPORT" in _types("Passport number AB123456 issued", "global")
    assert "PASSPORT" not in _types("Part code AB123456 in warehouse", "global")

    # Expanded cloud/AI keys (built from pieces)
    cf = "cf" + "ut_" + ("a" * 34)
    vercel = "vc" + "p_" + ("b" * 28)
    groq = "gs" + "k_" + ("c" * 32)
    xai = "xa" + "i-" + ("d" * 32)
    az = "DefaultEndpointsProtocol=https;AccountName=fakestorage;AccountKey=" + ("A" * 44) + ";EndpointSuffix=core.windows.net"
    for sample in (cf, vercel, groq, xai, az):
        assert "SECRET" in _types(f"env {sample} ok", "global"), f"Missed secret {sample[:8]}"


def test_us_pack() -> None:
    assert "US_SSN" in _types("Employee 123-45-6780 filed", "us")
    assert "US_SSN" in _types("SSN 123456780 on file", "us")
    assert "US_SSN" not in _types("Order 123456780 shipped", "us")  # compact needs ctx
    assert "US_SSN" not in _types("000-45-6789 666-45-6789 900-45-6789 123-00-6789 123-45-0000", "us")

    assert "US_ITIN" in _types("912-75-1234", "us")
    assert "US_ITIN" not in _types("912-93-1234", "us")  # 93 is reserved for ATIN
    assert "US_ITIN" not in _types("912-66-1234", "us")

    assert "US_EIN" in _types("Employer EIN 12-3456789 registered", "us")
    assert "US_EIN" not in _types("Tracking 12-3456789 sent", "us")  # requires ctx
    assert "US_EIN" not in _types("EIN 00-1234567 invalid", "us")

    # US phone numbers (separator-required, us locale pack only)
    assert "US_PHONE" in _types("Call 929-555-1234 today", "in,global,us")
    assert "US_PHONE" in _types("Call (929) 555-1234 today", "us")
    assert "US_PHONE" in _types("Call 1-929-555-1234 today", "us")
    assert "US_PHONE" in _types("Call 929.555.1234 today", "us")
    assert "US_PHONE" in _types("Call 929 555 1234 today", "us")
    assert "US_PHONE" not in _types("Invoice INV-929-555-1234 paid", "in,global,us")
    assert "US_PHONE" not in _types("Call 929-555-1234 today", "in,global")
    assert "US_PHONE" not in _types("Order 9295551234 shipped", "us")


def test_uk_pack() -> None:
    assert "UK_NINO" not in _types("NINO QQ123456C", "uk")  # Q forbidden
    assert "UK_NINO" not in _types("NINO GB123456C", "uk")  # GB forbidden
    assert "UK_NINO" not in _types("NINO AB123456E", "uk")  # suffix must be A-D
    assert "UK_NINO" in _types("NINO AB 12 34 56 C", "uk")
    assert "UK_NINO" in _types("NINO JH123456A", "uk")

    # Valid NHS number: 943 476 5919 (official NHS test number)
    assert "UK_NHS" in _types("NHS 943 476 5919", "uk")
    assert "UK_NHS" not in _types("NHS 943 476 5918", "uk")


def test_ca_au_sg_br_es_cn_eu_packs() -> None:
    # CA SIN (Luhn valid fake 046->invalid start 0; 130 692 544 Luhn valid)
    assert "CA_SIN" in _types("130 692 544", "ca")
    assert "CA_SIN" in _types("SIN 130692544", "ca")
    assert "CA_SIN" not in _types("130692544", "ca")  # compact needs context
    assert "CA_SIN" not in _types("046 454 286", "ca")  # starts with 0

    # AU TFN (official ATO test TFN: 123 456 782 -> 1*1+2*4+3*3+4*7+5*5+6*8+7*6+8*9+2*10 = 1+8+9+28+25+48+42+72+20=253, 253%11==0)
    assert "AU_TFN" in _types("TFN 123 456 782", "au")
    assert "AU_TFN" in _types("tax file number 123456782", "au")
    assert "AU_TFN" not in _types("123 456 782", "au")  # requires context
    assert "AU_TFN" not in _types("TFN 123 456 783", "au")

    # SG NRIC/FIN (S1234567D is valid; M-series verified against XWUTRQPNJLK)
    assert "SG_NRIC" in _types("NRIC S1234567D", "sg")
    assert "SG_NRIC" not in _types("NRIC S1234567A", "sg")
    # M1234567: sum=2*1+7*2+6*3+5*4+4*5+3*6+2*7=106, +3=109, 109%11=10 -> K
    assert "SG_NRIC" in _types("FIN M1234567K", "sg")
    assert "SG_NRIC" not in _types("FIN M1234567M", "sg")

    # BR CPF (52998224725 is valid checksum) & CNPJ (numeric + 2026 alphanumeric)
    assert "BR_CPF" in _types("CPF 529.982.247-25", "br")
    assert "BR_CPF" not in _types("CPF 529.982.247-26", "br")
    assert "BR_CPF" not in _types("CPF 111.111.111-11", "br")
    assert "BR_CNPJ" in _types("CNPJ 11.222.333/0001-81", "br")
    assert "BR_CNPJ" in _types("CNPJ 12.ABC.345/01DE-35", "br")
    assert "BR_CNPJ" not in _types("CNPJ 11.222.333/0001-82", "br")

    # ES DNI / NIE
    assert "ES_DNI" in _types("DNI 12345678Z", "es")
    assert "ES_DNI" not in _types("DNI 12345678A", "es")
    assert "ES_NIE" in _types("NIE X1234567L", "es")
    assert "ES_NIE" not in _types("NIE X1234567Z", "es")

    # CN Resident ID (GB 11643-1999: 11010519491231002X)
    assert "CN_RESIDENT_ID" in _types("ID 11010519491231002X", "cn")
    assert "CN_RESIDENT_ID" not in _types("ID 110105194912310020", "cn")
    assert "CN_RESIDENT_ID" not in _types("ID 11010519490230002X", "cn")  # Feb 30 invalid

    # EU VAT (context-word gated)
    assert "EU_VAT" in _types("VAT BE0123456749", "eu")
    assert "EU_VAT" in _types("VAT DE123456788", "eu")
    assert "EU_VAT" in _types("VAT EL123456789", "eu")
    assert "EU_VAT" in _types("VAT XI123456789", "eu")
    assert "EU_VAT" not in _types("Reference BE0123456749", "eu")  # missing context
    assert "EU_VAT" not in _types("VAT BE0123456748", "eu")  # bad BE mod-97


def test_detector_spec_declarative_contract() -> None:
    import re

    custom = DetectorSpec(
        name="CUSTOM_EMP",
        locale="acme",
        regex=re.compile(r"\bEMP-\d{5}\b"),
        context_words=("employee",),
        confidence=0.9,
    )
    assert custom.output_type == "CUSTOM_EMP"
    assert custom.locale == "acme"
