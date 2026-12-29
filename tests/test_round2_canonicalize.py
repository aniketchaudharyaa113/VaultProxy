"""Failing-first tests for Round 2 Step 2: canonicalization & two-level decoding."""

from __future__ import annotations

import base64
import urllib.parse

from vaultproxy.api import mask


def _luhn_card(prefix: str, body_len: int = 15) -> str:
    digits = [int(c) for c in prefix]
    i = 0
    while len(digits) < body_len:
        digits.append((i * 3 + 7) % 10)
        i += 1
    total = 0
    for idx, d in enumerate(reversed(digits)):
        val = d * 2 if idx % 2 == 0 else d
        if val > 9:
            val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    digits.append(check)
    return "".join(str(d) for d in digits)


def test_greek_homoglyph_password_and_email_masked() -> None:
    # Greek alpha (\u03b1) and omicron (\u03bf) inside ASCII keyword.
    text = "Login note: p\u03b1ssw\u03bfrd: Amber!Cloud92"
    masked, _ = mask(text, locales="in,us,global")
    assert "Amber!Cloud92" not in masked

    # Real Greek prose must stay intact.
    greek = "Χρησιμοποιήστε ισχυρό κωδικό πρόσβασης."
    masked_gr, _ = mask(greek, locales="in,us,global")
    assert masked_gr == greek


def test_card_and_phone_with_newlines_and_dots_masked() -> None:
    raw = _luhn_card("6011")
    wrapped_card = f"{raw[:4]} {raw[4:8]}\n{raw[8:12]} {raw[12:]}"
    masked_c, _ = mask(f"Card:\n{wrapped_card}\nverify", locales="in,us,global")
    assert raw[:4] not in masked_c and raw[12:] not in masked_c

    masked_e164, _ = mask("Desk +49 30.901820.44 ext", locales="in,us,global")
    assert "901820" not in masked_e164

    masked_in, _ = mask("Courier:\n+91 98452\n71036\ncall", locales="in,us,global")
    assert "98452" not in masked_in and "71036" not in masked_in


def test_spaced_out_and_broken_tokens_masked() -> None:
    raw_key = "sk_" + "live_" + "49Px7mQ2nV8rT1wY"
    spaced = " ".join(raw_key)
    masked_s, _ = mask(f"Relay token spaced for filter {spaced}", locales="in,us,global")
    assert spaced not in masked_s
    assert "4 9 P x" not in masked_s

    broken = "ghp_" + "6mK9\tnP2q\nR5sT8uV.1wX4yZ7aB0cD3eF6"
    masked_b, _ = mask(f"Dump:\n{broken}", locales="in,us,global")
    assert "6mK9" not in masked_b and "1wX4yZ7aB0cD3eF6" not in masked_b


def test_two_level_base64_hex_url_and_mirror_encoding() -> None:
    secret = "sk_" + "live_" + "82Kj5mN9pQ3rT6vW0xY4zA7c"

    # Base64 after '=' (regression where '=' lookbehind blocked detection)
    b64_1 = base64.b64encode(secret.encode()).decode()
    masked_eq, _ = mask(f"key={secret} and mirror={b64_1}", locales="in,us,global")
    assert secret not in masked_eq
    assert b64_1 not in masked_eq

    # 2-level Base64
    b64_2 = base64.b64encode(b64_1.encode()).decode()
    masked_b2, _ = mask(f"b2: {b64_2}", locales="in,us,global")
    assert b64_2 not in masked_b2

    # 1-level & 2-level hex
    gh_tok = "ghp_" + "4nM7pQ0rS3tU6vW9xY2zA5bC8dE1fG4hJ7kL"
    hex_1 = gh_tok.encode().hex()
    masked_h1, _ = mask(f"hex: {hex_1}", locales="in,us,global")
    assert hex_1 not in masked_h1

    hex_2 = hex_1.encode().hex()
    masked_h2, _ = mask(f"hex2: {hex_2}", locales="in,us,global")
    assert hex_2 not in masked_h2

    # 2-level URL encoding
    url_1 = urllib.parse.quote(f"key={secret}&env=prod", safe="")
    url_2 = urllib.parse.quote(url_1, safe="")
    masked_u2, _ = mask(f"next=%2Fok%3Fk%3D{url_2}", locales="in,us,global")
    assert "sk_live_82Kj" not in masked_u2
    assert "%253Dsk_live_" not in masked_u2

    # Innocent Base64/hex must stay untouched
    benign_b64 = base64.b64encode(b"hello world status=ok").decode()
    benign_hex = b"testing-123".hex()
    benign_text = f"ok {benign_b64} and {benign_hex}"
    assert mask(benign_text, locales="in,us,global")[0] == benign_text


def test_labelled_secret_repeated_encoded_both_masked() -> None:
    label_val = "cobalt-otter-9914-pine"
    b64_val = base64.b64encode(label_val.encode()).decode()
    hex_val = label_val.encode().hex()
    text = f"The password is {label_val}.\nBackup b64 {b64_val}.\nHex copy {hex_val}."
    masked, _ = mask(text, locales="in,us,global")
    assert label_val not in masked
    assert b64_val not in masked
    assert hex_val not in masked
