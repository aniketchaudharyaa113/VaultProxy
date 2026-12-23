"""Focused unit tests for 0.3.4 detectors: spaced PAN, GSTIN, CARD, EPIC, Passport, secrets, allow/deny."""

from __future__ import annotations

from unittest.mock import patch

from vaultproxy.config import settings
from vaultproxy.detectors.card import detect_card, validate_luhn
from vaultproxy.detectors.epic import detect_epic
from vaultproxy.detectors.gstin import (
    compute_gstin_checksum,
    detect_gstin,
    validate_gstin,
)
from vaultproxy.detectors.pan import detect_pan
from vaultproxy.detectors.passport import detect_passport
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.secrets import detect_secrets
from vaultproxy.merge import merge_spans


def _make_luhn(prefix: str) -> str:
    for d in "0123456789":
        if validate_luhn(prefix + d):
            return prefix + d
    raise AssertionError("Unable to compute Luhn check digit")


def test_spaced_and_hyphenated_pan():
    assert len(detect_pan("PAN: ABC PB 1234 F")) == 1
    assert len(detect_pan("PAN: ABC-PB-1234-F")) == 1
    assert len(detect_pan("PAN: ABCPB 1234 F")) == 1
    assert len(detect_pan("PAN: abcpb-1234-f")) == 1

    # Hard negatives: invalid 4th entity letter, mixed separators, wrong digit count
    assert detect_pan("Invalid ABC XX 1234 F") == []
    assert detect_pan("Mixed ABC-PB 1234-F") == []
    assert detect_pan("Wrong ABC-PB-12345-F") == []
    assert detect_pan("Short ABC-PB-123-F") == []


def test_gstin_layout_and_checksum():
    valid_1 = "27AAPFU0939F1ZV"
    valid_2 = "29ABCPB1234F1Z" + compute_gstin_checksum("29ABCPB1234F1Z")
    assert validate_gstin(valid_1)
    assert validate_gstin(valid_2)

    spans = merge_spans(run_rule_detectors(f"Invoice GSTIN {valid_1} and {valid_2.lower()}"))
    assert len(spans) == 2
    assert all(s.type == "GSTIN" for s in spans)

    # Hard negatives: bad checksum, invalid state code, missing 'Z', invalid PAN 4th char
    assert detect_gstin("27AAPFU0939F1Z0") == []
    bad_state_prefix = "98AAPFU0939F1Z"
    assert detect_gstin(bad_state_prefix + compute_gstin_checksum(bad_state_prefix)) == []
    assert detect_gstin("27AAPFU0939F1A0") == []
    assert detect_gstin("27ABCXU0939F1Z0") == []


def test_payment_card_luhn_and_negatives():
    rupay = _make_luhn("607094000000000")
    visa = "4111 1111 1111 1111"
    visa_dash = "4111-1111-1111-1111"
    mc = "5500000000000004"
    amex = "378282246310005"

    for sample in (visa, visa_dash, mc, amex, rupay):
        spans = detect_card(f"Card used: {sample}")
        assert len(spans) == 1
        assert spans[0].type == "CARD"

    # Hard negatives: bad Luhn, identical digits, mixed separators, serials, order IDs, barcodes
    assert detect_card("4111111111111112") == []
    assert detect_card("4444444444444444") == []
    assert detect_card("4111-1111 1111-1111") == []
    assert detect_card("ORD-4111-1111-1111-1111-X") == []
    assert detect_card("Order 123456789012") == []
    assert detect_card("Barcode 98765432109876") == []


def test_epic_voter_id_high_precision():
    assert len(detect_epic("Voter ID DLH0123456 verified")) == 1
    assert len(detect_epic("EPIC: WBN1234567")) == 1

    # Hard negatives: operational prefixes, repeated digits, wrong lengths, attached tokens
    assert detect_epic("ORD1234567") == []
    assert detect_epic("INV9876543") == []
    assert detect_epic("TXN5551234") == []
    assert detect_epic("DLH1111111") == []
    assert detect_epic("TICKET12345") == []
    assert detect_epic("X-DLH0123456-Y") == []


def test_indian_passport_high_precision():
    assert len(detect_passport("Passport number J8369854")) == 1
    assert len(detect_passport("Passport: V1234567")) == 1
    assert len(detect_passport("PP No R2345678 issued")) == 1

    # Hard negatives: ambiguous prefix without cue, invalid letters, zero first/last digit, repeats
    assert detect_passport("Release V1234567 deployed") == []
    assert detect_passport("SKU R2345678 in stock") == []
    assert detect_passport("Q1234567") == []
    assert detect_passport("A0123456") == []
    assert detect_passport("A1234560") == []
    assert detect_passport("A1111111") == []


def test_secret_pattern_gaps_closed():
    oa_svc = "sk-" + "svcacct-" + "aB12cD34eF56gH78iJ90kL12"
    stripe_wh = "wh" + "sec_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
    slack_app = "xa" + "pp-1-A0123456789-1234567890123-" + ("a" * 32)
    do_tok = "dop_" + "v1_" + ("0" * 64)

    spans = detect_secrets(f"svc={oa_svc} wh={stripe_wh} slack={slack_app} do={do_tok}")
    assert len(spans) >= 4
    assert detect_secrets("ordinary prose sk-short whsec_tiny xapp-1-bad dop_v1_short") == []


def test_allowlist_and_denylist_exact_matching():
    with patch.object(settings, "VAULT_DENYLIST_EXACT", "PROJECT-TITAN, ACME_INTERNAL"):
        spans = run_rule_detectors("Do not share PROJECT-TITAN or ACME_INTERNAL")
        assert [s.type for s in spans] == ["DENYLIST", "DENYLIST"]

    with patch.object(settings, "VAULT_ALLOWLIST_EXACT", "ABCPB1234F"):
        assert run_rule_detectors("Public sample PAN ABCPB1234F") == []
        assert len(run_rule_detectors("Private PAN XYZPH9876K")) == 1
