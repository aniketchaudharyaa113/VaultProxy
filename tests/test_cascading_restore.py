"""Regression tests for Issue 5: restore_text / restore_json_text must be single-pass."""

from __future__ import annotations

import json

from vaultproxy.restore import restore_json_text, restore_text
from vaultproxy.vault import RequestVault


def test_restore_text_no_cascading_substitution_case_insensitive() -> None:
    vault = RequestVault()
    # Suppose first masked value itself contains the literal text "[secret_2]"
    t1 = vault.get_or_create_token("prefix-[secret_2]-suffix", "SECRET")
    t2 = vault.get_or_create_token("REAL_SECOND_VALUE", "SECRET")
    assert t1 == "[SECRET_1]"
    assert t2 == "[SECRET_2]"

    restored = restore_text(f"A={t1.lower()} B={t2}", vault)
    assert restored == "A=prefix-[secret_2]-suffix B=REAL_SECOND_VALUE"
    assert restored.count("REAL_SECOND_VALUE") == 1


def test_restore_json_text_single_pass_and_json_escaped() -> None:
    vault = RequestVault()
    t1 = vault.get_or_create_token('line1\n"[PAN_2]"\\end', "SECRET")
    t2 = vault.get_or_create_token("ABCPB1234F", "PAN")

    payload = f'{{"a":"{t1}","b":"{t2.lower()}"}}'
    restored = restore_json_text(payload, vault)
    parsed = json.loads(restored)
    assert parsed["a"] == 'line1\n"[PAN_2]"\\end'
    assert parsed["b"] == "ABCPB1234F"
