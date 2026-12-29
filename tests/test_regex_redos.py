"""Tests for Task 1.5: linear-time regex detection under 256 KB adversarial inputs."""

from __future__ import annotations

import time

import pytest

from vaultproxy.detectors.email import detect_email
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.upi import detect_upi

ADV_SIZE = 256 * 1024  # 256 KB


ADVERSARIAL_INPUTS = [
    ("a_dot_repeat", ("a." * (ADV_SIZE // 2))),
    ("a_underscore_dash", ("a_b-" * (ADV_SIZE // 4))),
    ("a_at_dot_repeat", ("@a.a." * (ADV_SIZE // 5))),
    ("begin_private_key_no_end", ("-----BEGIN RSA PRIVATE KEY-----\n" * 8000)),
    ("begin_openssh_no_end", ("-----BEGIN OPENSSH PRIVATE KEY-----\n" * 7500)),
    ("begin_pgp_no_end", ("-----BEGIN PGP PRIVATE KEY BLOCK-----\n" * 7000)),
    ("digits_spaced", ("0000 " * (ADV_SIZE // 5))),
    ("ipv6_colons", ("0:" * (ADV_SIZE // 2))),
    ("ipv4_dots", ("1." * (ADV_SIZE // 2))),
    ("unclosed_quoted_kv", ('"password": "' + "a\\" * 100000)),
    ("unclosed_js_assign", ('const apiKey = "' + "a\\" * 100000)),
    ("long_bearer", ("Bearer " + "a" * (ADV_SIZE - 10))),
    ("long_call_expr", ("key = " + "a(" * (ADV_SIZE // 2 - 10))),
    ("azure_repeat", ("DefaultEndpointsProtocol=https;AccountName=a;" * 5500)),
    ("mrz_prefix_repeat", ("P<" * (ADV_SIZE // 2))),
    ("env_key_repeat", ("API_KEY=" + "a" * (ADV_SIZE - 16))),
]


@pytest.mark.parametrize("name,payload", ADVERSARIAL_INPUTS)
def test_adversarial_256kb_under_1s(name: str, payload: str) -> None:
    # Warm up plugin/locale cache once before timing
    run_rule_detectors("warmup", locales="all")
    t0 = time.perf_counter()
    run_rule_detectors(payload, locales="all")
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0, f"Adversarial input {name!r} ({len(payload)} chars) took {elapsed:.3f}s (>= 1.0s)"


def test_email_and_upi_real_matches_not_truncated() -> None:
    emails = [
        "alice@example.com",
        "first.last+tag@sub.example.co.uk",
        "user_123-abc@my-domain.org",
    ]
    for e in emails:
        text = f"Contact <{e}> or {e}."
        spans = detect_email(text)
        assert [text[s.start : s.end] for s in spans] == [e, e]

    upis = [
        "alice@okaxis",
        "first.last_99@ybl",
        "shop-pay@paytm",
    ]
    for u in upis:
        text = f"Pay {u} now ({u})."
        spans = detect_upi(text)
        assert [text[s.start : s.end] for s in spans] == [u, u]
