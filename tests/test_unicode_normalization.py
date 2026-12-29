"""Tests for offset-mapped Unicode normalization against bypass attacks.

All values are synthetic / fake data only.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from vaultproxy.config import settings
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.merge import merge_spans
from vaultproxy.restore import restore_text
from vaultproxy.vault import RequestVault

VALID_AADHAAR = "36759834120" + str(generate_verhoeff("36759834120"))  # 367598341203
FULLWIDTH_MAP = str.maketrans(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz@.- _",
    "０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ＠．－\u3000＿",
)


def _assert_masked_and_restored(text: str, target: str, expected_type: str) -> None:
    spans = merge_spans(run_rule_detectors(text))
    matching = [s for s in spans if s.type == expected_type]
    assert matching, f"Expected {expected_type} in {text!r}, got {spans!r}"

    matched_slices = [text[s.start : s.end] for s in matching]
    assert target in matched_slices, (
        f"Expected original slice {target!r} among {matched_slices!r} for {text!r}"
    )

    vault = RequestVault()
    masked = vault.mask_text(text, spans)
    assert target not in masked, f"Target {target!r} leaked in {masked!r}"
    assert f"[{expected_type}_1]" in masked
    assert restore_text(masked, vault) == text


@pytest.mark.parametrize(
    "variant",
    [
        "ABC\u200bPB1234F",  # ZWSP
        "ABCPB\u200c1234\u200dF",  # ZWNJ + ZWJ
        "A\u2060BCPB1234F",  # Word Joiner
        "ABC\ufeffPB1234F",  # BOM / ZWNBSP
        "ABC\u00adPB1234F",  # Soft hyphen
        "ABC\u200ePB\u200f1234F",  # LRM / RLM bidi marks
        "ABC\u034fPB1234F",  # Combining Grapheme Joiner
        "ABC\u180ePB1234F",  # Mongolian Vowel Separator
    ],
)
def test_zero_width_and_invisible_inside_pan(variant: str) -> None:
    text = f"Prefix {variant} suffix"
    _assert_masked_and_restored(text, variant, "PAN")


def test_zero_width_inside_aadhaar_email_and_secret() -> None:
    zw_aadhaar = "3675\u200b9834\u200b1203"
    _assert_masked_and_restored(f"ID: {zw_aadhaar}.", zw_aadhaar, "AADHAAR")

    zw_email = "alice\u200b@example.com"
    _assert_masked_and_restored(f"Email: {zw_email}!", zw_email, "EMAIL")

    zw_key = "AK" + "\u200b" + "IAIOSFODNN7EXAMPLE"
    _assert_masked_and_restored(f"Access {zw_key} done", zw_key, "SECRET")

    zw_openai = "sk-\u200bproj-abcdefghijklmnopqrstuvwxyz012345"
    _assert_masked_and_restored(f"Token {zw_openai} end", zw_openai, "SECRET")


def test_zero_width_offset_accuracy_with_multiple_entities() -> None:
    zw_pan = "ABC\u200bP\u200cB1234F"
    zw_aadhaar = "3675\u200d9834\ufeff1203"
    text = f"A={zw_pan}; B={zw_aadhaar}; tail=keepme"
    spans = merge_spans(run_rule_detectors(text))
    assert len(spans) == 2

    vault = RequestVault()
    masked = vault.mask_text(text, spans)
    assert masked == "A=[PAN_1]; B=[AADHAAR_1]; tail=keepme"
    assert restore_text(masked, vault) == text


def test_full_width_entities() -> None:
    fw_aadhaar = VALID_AADHAAR.translate(FULLWIDTH_MAP)
    _assert_masked_and_restored(f"Aadhaar: {fw_aadhaar}.", fw_aadhaar, "AADHAAR")

    fw_aadhaar_spaced = f"{VALID_AADHAAR[:4]} {VALID_AADHAAR[4:8]} {VALID_AADHAAR[8:]}".translate(
        FULLWIDTH_MAP
    )
    _assert_masked_and_restored(f"UID {fw_aadhaar_spaced} ok", fw_aadhaar_spaced, "AADHAAR")

    fw_pan = "ABCPB1234F".translate(FULLWIDTH_MAP)
    _assert_masked_and_restored(f"PAN {fw_pan} ok", fw_pan, "PAN")

    fw_mobile = "9876543210".translate(FULLWIDTH_MAP)
    _assert_masked_and_restored(f"Call {fw_mobile} now", fw_mobile, "MOBILE")

    # Real-looking local part stays masked (generic user@example.com is kept when VAULT_KEEP_DOC_EXAMPLES=True).
    fw_email = "alice@example.com".translate(FULLWIDTH_MAP)
    _assert_masked_and_restored(f"Mail {fw_email} now", fw_email, "EMAIL")

    fw_card = "4111-1111-1111-1111".translate(FULLWIDTH_MAP)
    _assert_masked_and_restored(f"Card {fw_card} now", fw_card, "CARD")


@pytest.mark.parametrize(
    "space_char",
    [
        "\u00a0",  # NBSP
        "\u202f",  # Narrow NBSP
        "\u2009",  # Thin space
        "\u2007",  # Figure space
        "\u3000",  # Ideographic space
    ],
)
def test_non_breaking_and_unicode_spaces(space_char: str) -> None:
    aadhaar = f"{VALID_AADHAAR[:4]}{space_char}{VALID_AADHAAR[4:8]}{space_char}{VALID_AADHAAR[8:]}"
    _assert_masked_and_restored(f"ID {aadhaar} ok", aadhaar, "AADHAAR")

    pan = f"ABC{space_char}PB{space_char}1234{space_char}F"
    _assert_masked_and_restored(f"PAN {pan} ok", pan, "PAN")

    card = f"4111{space_char}1111{space_char}1111{space_char}1111"
    _assert_masked_and_restored(f"Card {card} ok", card, "CARD")


def test_mixed_space_types_aadhaar() -> None:
    aadhaar = f"{VALID_AADHAAR[:4]}\u00a0{VALID_AADHAAR[4:8]} {VALID_AADHAAR[8:]}"
    _assert_masked_and_restored(f"Aadhaar {aadhaar} ok", aadhaar, "AADHAAR")


def test_mixed_numeral_scripts_and_arabic_indic() -> None:
    # Arabic-Indic Aadhaar
    ar_aadhaar = VALID_AADHAAR.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))
    _assert_masked_and_restored(f"ID {ar_aadhaar} ok", ar_aadhaar, "AADHAAR")

    # Extended Arabic-Indic (Persian) Aadhaar
    fa_aadhaar = VALID_AADHAAR.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))
    _assert_masked_and_restored(f"ID {fa_aadhaar} ok", fa_aadhaar, "AADHAAR")

    # Mixed Devanagari + full-width + Bengali + ASCII Aadhaar
    mixed_aadhaar = "३६75 ９8३৪ 1203"
    _assert_masked_and_restored(f"UID {mixed_aadhaar} end", mixed_aadhaar, "AADHAAR")

    # Mixed scripts mobile
    mixed_mobile = "९८765 ৪৩210"
    _assert_masked_and_restored(f"Tel {mixed_mobile} end", mixed_mobile, "MOBILE")


def test_mixed_script_homoglyphs() -> None:
    # Cyrillic А (\u0410), С (\u0421), Р (\u0420) mixed with Latin B, F
    cyr_pan = "\u0410B\u0421\u0420B1234F"
    _assert_masked_and_restored(f"PAN {cyr_pan} verified", cyr_pan, "PAN")

    # Greek Α (\u0391), Β (\u0392) mixed with Latin CPB
    gr_pan = "\u0391\u0392CPB1234F"
    _assert_masked_and_restored(f"PAN {gr_pan} verified", gr_pan, "PAN")

    # All-Cyrillic lookalike letters + full-width digits
    combo_pan = "\u0410\u0412\u0421\u0420\u0412\uff11\uff12\uff13\uff14F"
    _assert_masked_and_restored(f"PAN {combo_pan} ok", combo_pan, "PAN")

    # Cyrillic lowercase е (\u0435) in email domain
    homoglyph_email = "user@\u0435xample.com"
    _assert_masked_and_restored(f"Mail {homoglyph_email}!", homoglyph_email, "EMAIL")

    # Cyrillic lookalike in IFSC
    homoglyph_ifsc = "S\u0412IN0001234"
    _assert_masked_and_restored(f"IFSC {homoglyph_ifsc} ok", homoglyph_ifsc, "IFSC")

    # Cyrillic lookalike in AWS key prefix
    homoglyph_key = "\u0410K" + "IAIOSFODNN7EXAMPLE"
    _assert_masked_and_restored(f"Key {homoglyph_key} ok", homoglyph_key, "SECRET")


def test_denylist_and_allowlist_offsets_with_zero_width_chars() -> None:
    # Zero-width char BEFORE a denylist term must still map denylist span back accurately.
    zw_before = "Hello \u200b\u200cPROJECT-TITAN\u200b world"
    with patch.object(settings, "VAULT_DENYLIST_EXACT", "PROJECT-TITAN"):
        spans = merge_spans(run_rule_detectors(zw_before))
        assert len(spans) == 1
        assert spans[0].type == "DENYLIST"
        assert zw_before[spans[0].start : spans[0].end] == "PROJECT-TITAN"

    # Zero-width char INSIDE a denylist term must also match and mask the full original span.
    zw_inside = "Secret PROJ\u200bECT-TITAN leaked"
    with patch.object(settings, "VAULT_DENYLIST_EXACT", "PROJECT-TITAN"):
        spans = merge_spans(run_rule_detectors(zw_inside))
        assert len(spans) == 1
        assert zw_inside[spans[0].start : spans[0].end] == "PROJ\u200bECT-TITAN"

    # Allowlist continues to suppress normalized match cleanly even with leading ZWSP.
    text = "Lead \u200bABCPB1234F vs XYZPH9876K"
    with patch.object(settings, "VAULT_ALLOWLIST_EXACT", "ABCPB1234F"):
        spans = merge_spans(run_rule_detectors(text))
        assert len(spans) == 1
        assert text[spans[0].start : spans[0].end] == "XYZPH9876K"


def test_env_file_with_utf8_bom_prefix() -> None:
    env_text = "\ufeffAPP_SECRET=fake_super_secret_value_99\nPORT=8080\n"
    spans = merge_spans(run_rule_detectors(env_text))
    assert len(spans) == 1
    assert env_text[spans[0].start : spans[0].end] == "fake_super_secret_value_99"


def test_harmless_unicode_prose_passes_unchanged() -> None:
    samples = [
        "Привет мир, как дела сегодня? 2026 год.",
        "Γειά σου κόσμε! Αυτό είναι ένα δοκιμαστικό μήνυμα.",
        "नमस्ते दुनिया, आज का मौसम बहुत अच्छा है।",
        "こんにちは世界！テストメッセージです。",
        "Résumé naïve café — 日本語テスト\u00a0ok.",
        "Invalid full-width Aadhaar: １２３４５６７８９０１２",
        "Cyrillic word with digits: ПРИВЕТ1234567",
    ]
    for s in samples:
        assert run_rule_detectors(s) == [], f"Unexpected span in harmless text {s!r}"


def test_tool_result_json_escaped_unicode_is_masked() -> None:
    import asyncio
    import json

    from vaultproxy.masking import MaskingEngine

    fw_aadhaar = VALID_AADHAAR.translate(FULLWIDTH_MAP)
    zw_pan = "ABC\u200bPB1234F"
    raw_tool_json = json.dumps({"aadhaar": fw_aadhaar, "pan": zw_pan})
    # Ensure json.dumps actually produced \uXXXX ASCII escapes.
    assert "\\u200b" in raw_tool_json
    assert "\\uff1" in raw_tool_json

    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": raw_tool_json,
            }
        ],
    }
    vault = RequestVault()
    engine = MaskingEngine(vault)
    masked_payload, _, _, _ = asyncio.run(engine.mask_payload(payload))
    tool_content = masked_payload["messages"][-1]["content"]
    assert "[AADHAAR_1]" in tool_content
    assert "[PAN_1]" in tool_content
    assert "\\u200b" not in tool_content
    assert "\\uff1" not in tool_content

    # Harmless compact tool JSON remains byte-for-byte unchanged.
    harmless_raw = '{"city":"Bengaluru","limit":10}'
    harmless_payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "tool", "tool_call_id": "call_2", "content": harmless_raw}
        ],
    }
    harmless_vault = RequestVault()
    harmless_masked, _, _, _ = asyncio.run(
        MaskingEngine(harmless_vault).mask_payload(harmless_payload)
    )
    assert harmless_masked["messages"][-1]["content"] == harmless_raw

