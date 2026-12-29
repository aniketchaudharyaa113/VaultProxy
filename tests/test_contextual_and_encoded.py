"""Tests for Task 2.2: sentence passwords, contextual DOB, URL logins, and single-level encoded secrets."""

from __future__ import annotations

import base64
import urllib.parse

from vaultproxy.api import mask
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.restore import restore_text


def test_passwords_in_sentences_masked_and_prose_skipped() -> None:
    positives = [
        ("My password is winterstorm99!", "winterstorm99!"),
        ("Please note the login password for staging is coral-reef-42.", "coral-reef-42"),
        ("The passphrase is correct-horse-battery.", "correct-horse-battery"),
        ("You can sign in with passcode 884210.", "884210"),
        ("pwd is my_temp_pw_77", "my_temp_pw_77"),
    ]
    for text, secret in positives:
        masked, vault = mask(text)
        assert secret not in masked, f"Missed sentence password in {text!r} -> {masked!r}"
        assert "[SECRET_" in masked
        assert restore_text(masked, vault) == text

    negatives = [
        "The password is required for all new users.",
        "Your password has expired and must be reset.",
        "Password is too weak to accept.",
        "The password was changed yesterday.",
        "Password is missing or invalid.",
        "My password is not set yet.",
    ]
    for text in negatives:
        masked, vault = mask(text)
        assert masked == text, f"False positive on {text!r} -> {masked!r}"
        assert not vault.has_tokens


def test_dob_with_context_and_invalid_dates_skipped() -> None:
    positives = [
        ("DOB: 1990-05-14", "1990-05-14"),
        ("date of birth is 14/05/1990", "14/05/1990"),
        ("She was born on May 14, 1990 in Delhi.", "May 14, 1990"),
        ("birthdate 03 Nov 1987", "03 Nov 1987"),
    ]
    for text, dob in positives:
        masked, vault = mask(text)
        assert dob not in masked, f"Missed DOB in {text!r} -> {masked!r}"
        assert "[DOB_" in masked
        assert restore_text(masked, vault) == text

    negatives = [
        "Release date: 2026-05-14",
        "DOB: 1990-02-30",
        "Updated on May 14, 2026.",
    ]
    for text in negatives:
        assert not any(s.type == "DOB" for s in run_rule_detectors(text)), f"FP on {text!r}"


def test_logins_inside_urls_masked() -> None:
    positives = [
        ("Staging: https://ci_bot:fakepass42@staging.example.com/v1", "ci_bot:fakepass42"),
        ("Fetch http://admin:s3cr3tPass@10.0.0.5:8080/api", "admin:s3cr3tPass"),
        ("Upload ftp://uploader:pw9988@files.example.org/pub", "uploader:pw9988"),
        ("Git ssh://git:token123@git.example.com/repo.git", "git:token123"),
    ]
    for text, creds in positives:
        masked, vault = mask(text)
        assert creds not in masked, f"Leaked URL creds in {text!r} -> {masked!r}"
        assert "[SECRET_" in masked
        assert restore_text(masked, vault) == text

    for benign in (
        "Docs at https://example.com/docs?ref=home",
        "Contact mailto:alice@example.com for help",
    ):
        assert not any(s.type == "SECRET" for s in run_rule_detectors(benign))


def test_base64_and_url_encoded_secrets_single_level_and_size_limited() -> None:
    inner_oa = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3"
    inner_gh = "gh" + "p_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    b64_oa = base64.b64encode(inner_oa.encode()).decode()
    double_b64_oa = base64.b64encode(b64_oa.encode()).decode()
    url_enc_db = urllib.parse.quote("postgres://app:myPass99@db.example.com:5432/prod", safe="")
    url_enc_gh = urllib.parse.quote(inner_gh, safe="")
    b64_benign = base64.b64encode(b"Hello world this is ordinary base64 text!").decode()

    # Single-level Base64 and URL-encoded secrets must be masked
    for text, encoded in (
        (f"Encoded key: {b64_oa}", b64_oa),
        (f"redirect={url_enc_db}", url_enc_db),
        (f"next=%2Fhome%3Ftok%3D{url_enc_gh}", url_enc_gh),
    ):
        masked, vault = mask(text)
        assert encoded not in masked, f"Leaked encoded secret in {text!r} -> {masked!r}"
        assert "[SECRET_" in masked
        assert restore_text(masked, vault) == text

    # Round 2 Step 2 expanded decoding from 1 level to 2 levels with strict budgets:
    # double-encoded secret IS detected, while triple-encoded secret MUST NOT be decoded.
    triple_b64_oa = base64.b64encode(double_b64_oa.encode()).decode()
    assert any(s.type == "SECRET" for s in run_rule_detectors(f"double: {double_b64_oa}"))
    assert not any(s.type == "SECRET" for s in run_rule_detectors(f"triple: {triple_b64_oa}"))

    # Benign base64 and benign URL encoding MUST NOT be masked
    assert not any(s.type == "SECRET" for s in run_rule_detectors(f"Note {b64_benign}"))
    assert not any(s.type == "SECRET" for s in run_rule_detectors("query=hello%20world%21"))
