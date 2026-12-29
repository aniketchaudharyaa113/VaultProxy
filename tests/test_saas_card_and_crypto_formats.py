"""Tests for Task 2.1: SaaS tokens, UnionPay/Maestro cards, and crypto addresses/keys."""

from __future__ import annotations

import hashlib

from vaultproxy.detectors.card import detect_card
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.secrets import detect_secrets

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * pad) + out


def _b58check(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + chk)


def _luhn(prefix: str) -> str:
    for d in "0123456789":
        cand = prefix + d
        total = 0
        for i, ch in enumerate(reversed(cand)):
            v = ord(ch) - 48
            if i % 2 == 1:
                v *= 2
                if v > 9:
                    v -= 9
            total += v
        if total % 10 == 0:
            return cand
    raise AssertionError("No Luhn digit")


def test_new_saas_and_oauth_tokens_detected_and_negatives_skipped() -> None:
    positives = [
        ("google_oauth_secret", "GOC" + "SPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"),
        ("google_oauth_token", "ya" + "29." + "a0AfH6SMC_fakeTokenValue1234567890abcd"),
        ("discord", "M" + "TIzNDU2Nzg5MDEyMzQ1Njc4OQ" + ".AbCdEf." + "0123456789abcdef_XYZ-1234567"),
        ("telegram", "123456789" + ":" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1"),
        ("telegram_url", "https://api.telegram.org/bot" + "123456789" + ":" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1" + "/getMe"),
        ("shopify_pat", "shp" + "at_" + ("a1b2c3d4" * 4)),
        ("shopify_ss", "shp" + "ss_" + ("0f1e2d3c" * 4)),
        ("databricks", "da" + "pi" + ("abcdef01" * 4)),
        ("supabase_pat", "sb" + "p_" + ("1a2b3c4d" * 5)),
        ("supabase_secret", "sb_" + "secret_" + ("AbCdEfGh" * 4)),
        ("notion_ntn", "nt" + "n_" + ("A1b2C3d4E5" * 4) + "abcdef"),
        ("notion_legacy", "sec" + "ret_" + ("Z9y8X7w6V5" * 4) + "123"),
        ("replicate", "r" + "8_" + ("AbCdEf0123" * 3) + "AbCdEf0"),
        ("linear", "lin_" + "api_" + ("aB1cD2eF3g" * 4)),
    ]
    for label, val in positives:
        spans = detect_secrets(f"item {val} end")
        assert spans, f"Failed to detect {label}"

    negatives = [
        "GOCSPX-short",
        "ya29.tiny",
        "12345:short",
        "shpat_1234",
        "dapic_word",
        "sbp_1234",
        "ntn_short",
        "r8_short",
        "lin_api_short",
    ]
    for neg in negatives:
        assert detect_secrets(neg) == [], f"False positive on {neg!r}"


def test_unionpay_and_maestro_cards() -> None:
    up16 = _luhn("621234567890123")
    up19 = _luhn("622126000000000000")
    m12 = _luhn("50180000000")
    m16 = _luhn("676100000000000")
    m19 = _luhn("630400000000000000")
    for card in (up16, up19, m12, m16, m19):
        spans = detect_card(f"Card {card}")
        assert len(spans) == 1 and spans[0].type == "CARD", f"Missed {card}"

    bad_up = up16[:-1] + ("0" if up16[-1] != "0" else "1")
    assert detect_card(f"Card {bad_up}") == []


def test_crypto_wallet_addresses_and_private_keys() -> None:
    btc_p2pkh = _b58check(b"\x00" + bytes(range(1, 21)))
    btc_wif = _b58check(b"\x80" + bytes(range(1, 33)))
    eth_addr = "0x" + "abCdEf0123456789" * 2 + "12345678"
    eth_priv = "0x" + "1f2e3d4c" * 8
    sol_addr = _b58encode(bytes(range(1, 33)))
    sol_priv = _b58encode(bytes(range(1, 65)))

    assert any(s.type == "CRYPTO_WALLET" for s in run_rule_detectors(f"Send to {btc_p2pkh}"))
    assert any(s.type == "CRYPTO_WALLET" for s in run_rule_detectors(f"ETH {eth_addr}"))
    assert any(s.type == "CRYPTO_WALLET" for s in run_rule_detectors(f"Solana wallet {sol_addr}"))
    assert any(s.type == "SECRET" for s in run_rule_detectors(f"WIF {btc_wif}"))
    assert any(s.type == "SECRET" for s in run_rule_detectors(f"ETH private key {eth_priv}"))
    assert any(s.type == "SECRET" for s in run_rule_detectors(f"Solana private key {sol_priv}"))

    # Hard negatives: git commit SHA, bare SHA-256 checksum, uncontextualized base58
    assert not any(
        s.type == "CRYPTO_WALLET"
        for s in run_rule_detectors("commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904")
    )
    assert not any(
        s.type == "SECRET"
        for s in run_rule_detectors("sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    )
    assert not any(
        s.type == "CRYPTO_WALLET"
        for s in run_rule_detectors("1BadBase58AddressWithBadCheckSum123")
    )
    assert not any(
        s.type == "CRYPTO_WALLET"
        for s in run_rule_detectors(f"random token {sol_addr}")
    )
