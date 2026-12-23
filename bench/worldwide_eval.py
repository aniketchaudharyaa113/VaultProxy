"""Independent positive & hard-negative evaluation for worldwide detectors.

Fixture values are built from published official algorithms and realistic
lookalike distractors (UUIDs, version strings, commit hashes, invalid checksums,
reserved/forbidden prefixes, and uncontextualized numbers).

Run:
    PYTHONPATH=. python bench/worldwide_eval.py --write bench/WORLDWIDE_RESULTS.md
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

from vaultproxy.detectors.packs.global_pack import compute_mrz_check_digit
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans


@dataclass(frozen=True)
class EvalSample:
    entity: str
    locale: str
    text: str
    expect_match: bool
    note: str = ""


def _de_vat(prefix8: str) -> str:
    product = 10
    for ch in prefix8:
        s = (int(ch) + product) % 10
        if s == 0:
            s = 10
        product = (2 * s) % 11
    return f"DE{prefix8}{(11 - product) % 10}"


def _cn_id(prefix17: str) -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    table = "10X98765432"
    total = sum(int(d) * w for d, w in zip(prefix17, weights, strict=True))
    return prefix17 + table[total % 11]


def _cpf(digits9: str) -> str:
    nums = [int(c) for c in digits9]
    d1 = (sum(nums[i] * (10 - i) for i in range(9)) * 10) % 11
    d1 = 0 if d1 == 10 else d1
    nums.append(d1)
    d2 = (sum(nums[i] * (11 - i) for i in range(10)) * 10) % 11
    d2 = 0 if d2 == 10 else d2
    nums.append(d2)
    s = "".join(str(x) for x in nums)
    return f"{s[:3]}.{s[3:6]}.{s[6:9]}-{s[9:]}"


def _nhs(digits9: str) -> str:
    total = sum(int(digits9[i]) * (10 - i) for i in range(9))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    assert check != 10
    s = digits9 + str(check)
    return f"{s[:3]} {s[3:6]} {s[6:]}"


def _sg_nric(prefix: str, digits7: str) -> str:
    weights = (2, 7, 6, 5, 4, 3, 2)
    total = sum(int(d) * w for d, w in zip(digits7, weights, strict=True))
    if prefix in ("T", "G"):
        total += 4
    elif prefix == "M":
        total += 3
    table = (
        "JZIHGFEDCBA"
        if prefix in ("S", "T")
        else ("XWUTRQPNMLK" if prefix in ("F", "G") else "XWUTRQPNJLK")
    )
    return f"{prefix}{digits7}{table[total % 11]}"


def _sin(digits8: str) -> str:
    for d in "0123456789":
        cand = digits8 + d
        total = 0
        for i, ch in enumerate(reversed(cand)):
            v = int(ch)
            if i % 2 == 1:
                v *= 2
                if v > 9:
                    v -= 9
            total += v
        if total % 10 == 0:
            return f"{cand[:3]}-{cand[3:6]}-{cand[6:]}"
    raise AssertionError("No Luhn digit")


def _tfn(digits8: str) -> str:
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    for d in "0123456789":
        cand = digits8 + d
        if sum(int(x) * w for x, w in zip(cand, weights, strict=True)) % 11 == 0:
            return f"{cand[:3]} {cand[3:6]} {cand[6:]}"
    raise AssertionError("No valid TFN check digit")


def _mrz_td3(doc: str, dob: str, exp: str, opt: str) -> str:
    dc = compute_mrz_check_digit(doc)
    bc = compute_mrz_check_digit(dob)
    ec = compute_mrz_check_digit(exp)
    oc = compute_mrz_check_digit(opt)
    comp = compute_mrz_check_digit(doc + dc + dob + bc + exp + ec + opt + oc)
    return f"{doc}{dc}UTO{dob}{bc}F{exp}{ec}{opt}{oc}{comp}"


def build_samples() -> list[EvalSample]:
    mrz_ok = _mrz_td3("L898902C3", "740812", "120415", "ZE184226B<<<<<")
    mrz_bad = mrz_ok[:-1] + ("0" if mrz_ok[-1] != "0" else "1")
    cf_tok = "cf" + "at_" + ("x" * 34)
    vc_tok = "vc" + "p_" + ("y" * 28)
    gq_tok = "gs" + "k_" + ("z" * 32)
    xa_tok = "xa" + "i-" + ("w" * 32)

    return [
        # global: IBAN
        EvalSample("IBAN", "global", "IBAN: DE89 3704 0044 0532 0130 00", True),
        EvalSample("IBAN", "global", "Pay GB29NWBK60161331926819", True),
        EvalSample("IBAN", "global", "FR1420041010050500013M02606", True),
        EvalSample("IBAN", "global", "DE89 3704 0044 0532 0130 01", False, "bad mod-97"),
        EvalSample("IBAN", "global", "ZZ12 3456 7890 1234 5678", False, "invalid country"),
        EvalSample("IBAN", "global", "DE89 3704 0044 0532", False, "wrong length"),
        # global: PHONE_E164
        EvalSample("PHONE_E164", "global", "Call +1-415-555-0199 today", True),
        EvalSample("PHONE_E164", "global", "London +44 20 7946 0958", True),
        EvalSample("PHONE_E164", "global", "Berlin +4930901820", True),
        EvalSample("PHONE_E164", "global", "Math +12345 short", False, "too short"),
        EvalSample("PHONE_E164", "global", "Code +01234567890", False, "starts with 0"),
        EvalSample("PHONE_E164", "global", "Range +1 000 000 0000", False, "all-zero subscriber"),
        # global: IPV4
        EvalSample("IPV4", "global", "Remote client 203.0.113.42", True),
        EvalSample("IPV4", "global", "DB host 10.24.0.8:5432", True),
        EvalSample("IPV4", "global", "Subnet 198.51.100.7/24", True),
        EvalSample("IPV4", "global", "Kernel v6.12.3.4 deployed", False, "version string"),
        EvalSample("IPV4", "global", "Release version 1.2.3.4", False, "version string"),
        EvalSample("IPV4", "global", "Bad addr 256.10.1.1", False, "octet > 255"),
        EvalSample("IPV4", "global", "Loopback 127.0.0.1 local", False, "loopback"),
        # global: IPV6
        EvalSample("IPV6", "global", "IPv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334", True),
        EvalSample("IPV6", "global", "Link fe80::1ff:fe23:4567:890a", True),
        EvalSample("IPV6", "global", "Clock 12:34:56 UTC", False, "timestamp"),
        EvalSample("IPV6", "global", "Loopback ::1", False, "loopback"),
        # global: MAC
        EvalSample("MAC", "global", "MAC 00:1A:2B:3C:4D:5E", True),
        EvalSample("MAC", "global", "eth0 aa-bb-cc-dd-ee-ff", True),
        EvalSample("MAC", "global", "switch 001a.2b3c.4d5e", True),
        EvalSample("MAC", "global", "bad 00:1A:2B:3C:4D:GG", False, "non-hex"),
        EvalSample("MAC", "global", "short 00:1A:2B:3C:4D", False, "too short"),
        # global: PASSPORT_MRZ
        EvalSample("PASSPORT_MRZ", "global", mrz_ok, True),
        EvalSample("PASSPORT_MRZ", "global", "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", True),
        EvalSample("PASSPORT_MRZ", "global", mrz_bad, False, "bad composite check digit"),
        # global: SECRET (new providers)
        EvalSample("SECRET", "global", f"CF={cf_tok}", True),
        EvalSample("SECRET", "global", f"VC={vc_tok}", True),
        EvalSample("SECRET", "global", f"GQ={gq_tok}", True),
        EvalSample("SECRET", "global", f"XA={xa_tok}", True),
        EvalSample("SECRET", "global", "ordinary word cfat_short vcp_tiny", False, "too short"),
        # us: SSN, ITIN, EIN
        EvalSample("US_SSN", "us", "123-45-6780", True),
        EvalSample("US_SSN", "us", "SSN: 456 78 9012", True),
        EvalSample("US_SSN", "us", "Social Security 456789012", True),
        EvalSample("US_SSN", "us", "666-45-6789", False, "area 666"),
        EvalSample("US_SSN", "us", "912-45-6789", False, "area 900+"),
        EvalSample("US_SSN", "us", "123-00-6789", False, "group 00"),
        EvalSample("US_SSN", "us", "Order 456789012", False, "compact without context"),
        EvalSample("US_ITIN", "us", "912-75-1234", True),
        EvalSample("US_ITIN", "us", "ITIN 945881234", True),
        EvalSample("US_ITIN", "us", "912-93-1234", False, "ATIN reserved 93"),
        EvalSample("US_ITIN", "us", "912-66-1234", False, "invalid group 66"),
        EvalSample("US_EIN", "us", "EIN 12-3456789", True),
        EvalSample("US_EIN", "us", "Federal Tax ID 45-7654321", True),
        EvalSample("US_EIN", "us", "Invoice 12-3456789", False, "no EIN context"),
        EvalSample("US_EIN", "us", "EIN 00-1234567", False, "invalid prefix 00"),
        # uk: NINO, NHS
        EvalSample("UK_NINO", "uk", "NINO AB123456C", True),
        EvalSample("UK_NINO", "uk", "JH 45 67 89 B", True),
        EvalSample("UK_NINO", "uk", "GB123456C", False, "forbidden prefix GB"),
        EvalSample("UK_NINO", "uk", "QQ123456C", False, "forbidden letter Q"),
        EvalSample("UK_NINO", "uk", "AB123456Z", False, "invalid suffix Z"),
        EvalSample("UK_NHS", "uk", f"NHS {_nhs('943476591')}", True),
        EvalSample("UK_NHS", "uk", f"NHS {_nhs('485777345')}", True),
        EvalSample("UK_NHS", "uk", "NHS 943 476 5918", False, "bad mod-11"),
        EvalSample("UK_NHS", "uk", "NHS 111 111 1111", False, "repeated digits"),
        # ca: SIN
        EvalSample("CA_SIN", "ca", _sin("13069254"), True),
        EvalSample("CA_SIN", "ca", f"SIN {_sin('71234567').replace('-', '')}", True),
        EvalSample("CA_SIN", "ca", "130-692-545", False, "bad Luhn"),
        EvalSample("CA_SIN", "ca", "046-454-286", False, "starts with 0"),
        # au: TFN
        EvalSample("AU_TFN", "au", f"TFN {_tfn('12345678')}", True),
        EvalSample("AU_TFN", "au", f"tax file number {_tfn('87654321').replace(' ', '')}", True),
        EvalSample("AU_TFN", "au", _tfn("12345678"), False, "no context"),
        EvalSample("AU_TFN", "au", "TFN 123 456 783", False, "bad mod-11"),
        # sg: NRIC/FIN
        EvalSample("SG_NRIC", "sg", _sg_nric("S", "1234567"), True),
        EvalSample("SG_NRIC", "sg", _sg_nric("T", "0123456"), True),
        EvalSample("SG_NRIC", "sg", _sg_nric("M", "1234567"), True),
        EvalSample("SG_NRIC", "sg", "S1234567A", False, "bad check letter"),
        EvalSample("SG_NRIC", "sg", "M1234567M", False, "wrong M check table"),
        # br: CPF, CNPJ
        EvalSample("BR_CPF", "br", f"CPF {_cpf('529982247')}", True),
        EvalSample("BR_CPF", "br", _cpf("123456789").replace(".", "").replace("-", ""), True),
        EvalSample("BR_CPF", "br", "529.982.247-26", False, "bad check digits"),
        EvalSample("BR_CPF", "br", "111.111.111-11", False, "repeated digits"),
        EvalSample("BR_CNPJ", "br", "11.222.333/0001-81", True),
        EvalSample("BR_CNPJ", "br", "12.ABC.345/01DE-35", True, "2026 alphanumeric"),
        EvalSample("BR_CNPJ", "br", "11.222.333/0001-82", False, "bad check digits"),
        # es: DNI, NIE
        EvalSample("ES_DNI", "es", "DNI 12345678Z", True),
        EvalSample("ES_DNI", "es", "12345678-Z", True),
        EvalSample("ES_DNI", "es", "12345678A", False, "bad mod-23"),
        EvalSample("ES_NIE", "es", "NIE X1234567L", True),
        EvalSample("ES_NIE", "es", "Y1234567X", True),
        EvalSample("ES_NIE", "es", "X1234567Z", False, "bad mod-23"),
        # cn: Resident ID
        EvalSample("CN_RESIDENT_ID", "cn", _cn_id("11010519491231002"), True),
        EvalSample("CN_RESIDENT_ID", "cn", _cn_id("44030119900515234"), True),
        EvalSample("CN_RESIDENT_ID", "cn", "110105194912310020", False, "bad mod 11-2"),
        EvalSample("CN_RESIDENT_ID", "cn", "11010519900230002X", False, "impossible date"),
        # eu: VAT
        EvalSample("EU_VAT", "eu", f"VAT {_de_vat('12345678')}", True),
        EvalSample("EU_VAT", "eu", "BTW BE0123456749", True),
        EvalSample("EU_VAT", "eu", "VAT EL123456789", True),
        EvalSample("EU_VAT", "eu", "VAT XI123456789", True),
        EvalSample("EU_VAT", "eu", "Order DE123456789", False, "no VAT context"),
        EvalSample("EU_VAT", "eu", "VAT BE0123456748", False, "bad BE mod-97"),
    ]


def evaluate(samples: list[EvalSample]) -> tuple[dict[str, dict[str, int]], list[str]]:
    counts: dict[str, dict[str, int]] = {}
    errors: list[str] = []
    for s in samples:
        bucket = counts.setdefault(s.entity, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        spans = merge_spans(run_rule_detectors(s.text, locales=s.locale))
        hit = any(sp.type == s.entity for sp in spans)
        if s.expect_match and hit:
            bucket["tp"] += 1
        elif s.expect_match and not hit:
            bucket["fn"] += 1
            errors.append(f"FN {s.entity} ({s.locale}): {s.text!r} {s.note}")
        elif not s.expect_match and hit:
            bucket["fp"] += 1
            errors.append(f"FP {s.entity} ({s.locale}): {s.text!r} {s.note}")
        else:
            bucket["tn"] += 1
    return counts, errors


def render_markdown(counts: dict[str, dict[str, int]], errors: list[str]) -> str:
    lines = [
        "# Worldwide Detector Evaluation (Synthetic Positive + Hard-Negative Sets)",
        "",
        "Generated by `PYTHONPATH=. python bench/worldwide_eval.py --write bench/WORLDWIDE_RESULTS.md`. Fixtures use synthetic values built from official check-digit specs and hard-negative distractors (separate from regex implementations).",
        "",
        "| Entity | TP | FP | FN | TN | Precision | Recall |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    total_tp = total_fp = total_fn = total_tn = 0
    for entity in sorted(counts.keys()):
        c = counts[entity]
        tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_tn += tn
        prec = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
        rec = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
        lines.append(f"| `{entity}` | {tp} | {fp} | {fn} | {tn} | {prec:.1f}% | {rec:.1f}% |")

    o_prec = (total_tp / (total_tp + total_fp) * 100.0) if (total_tp + total_fp) else 100.0
    o_rec = (total_tp / (total_tp + total_fn) * 100.0) if (total_tp + total_fn) else 100.0
    lines.append(f"| **OVERALL** | **{total_tp}** | **{total_fp}** | **{total_fn}** | **{total_tn}** | **{o_prec:.1f}%** | **{o_rec:.1f}%** |")
    lines.extend(["", "## Notes", "", "- Small synthetic sets measure structural/checksum accuracy and specific hard negatives, not real-world traffic distributions."])
    if errors:
        lines.extend(["", "## Errors Observed", ""])
        for err in errors:
            lines.append(f"- {err}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", help="Write Markdown report to path.")
    args = parser.parse_args()

    counts, errors = evaluate(build_samples())
    md = render_markdown(counts, errors)
    if args.write:
        Path(args.write).write_text(md, encoding="utf-8")
    else:
        print(md)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
