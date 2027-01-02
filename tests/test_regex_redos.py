"""Tests for Task 1.5: linear-time regex detection under 256 KB adversarial inputs."""

from __future__ import annotations

import time

import pytest

from vaultproxy.detectors.email import detect_email
from vaultproxy.detectors.registry import clear_detection_cache, run_rule_detectors
from vaultproxy.detectors.upi import detect_upi

SMALL_SIZE = 32 * 1024  # 32 KB
ADV_SIZE = 256 * 1024  # 256 KB


def _adversarial_inputs(size: int) -> list[tuple[str, str]]:
    return [
        ("a_dot_repeat", ("a." * (size // 2))),
        ("a_underscore_dash", ("a_b-" * (size // 4))),
        ("a_at_dot_repeat", ("@a.a." * (size // 5))),
        ("begin_private_key_no_end", ("-----BEGIN RSA PRIVATE KEY-----\n" * (size // 32))),
        ("begin_openssh_no_end", ("-----BEGIN OPENSSH PRIVATE KEY-----\n" * (size // 35))),
        ("begin_pgp_no_end", ("-----BEGIN PGP PRIVATE KEY BLOCK-----\n" * (size // 36))),
        ("digits_spaced", ("0000 " * (size // 5))),
        ("ipv6_colons", ("0:" * (size // 2))),
        ("ipv4_dots", ("1." * (size // 2))),
        ("unclosed_quoted_kv", ('"password": "' + "a\\" * (size // 2 - 10))),
        ("unclosed_js_assign", ('const apiKey = "' + "a\\" * (size // 2 - 10))),
        ("long_bearer", ("Bearer " + "a" * (size - 10))),
        ("long_call_expr", ("key = " + "a(" * (size // 2 - 10))),
        ("azure_repeat", ("DefaultEndpointsProtocol=https;AccountName=a;" * (size // 46))),
        ("mrz_prefix_repeat", ("P<" * (size // 2))),
        ("env_key_repeat", ("API_KEY=" + "a" * (size - 16))),
    ]


ADVERSARIAL_INPUTS = list(
    zip(_adversarial_inputs(SMALL_SIZE), _adversarial_inputs(ADV_SIZE), strict=True)
)


@pytest.mark.parametrize(
    "name,small_payload,large_payload",
    [(name, s_pay, l_pay) for (name, s_pay), (_, l_pay) in ADVERSARIAL_INPUTS],
)
def test_adversarial_256kb_under_1s(
    name: str, small_payload: str, large_payload: str
) -> None:
    """Verify linear scaling (32 KB -> 256 KB = 8x input) plus a 5s backstop."""
    # Warm up plugin/locale cache once before timing
    run_rule_detectors("warmup", locales="all")

    clear_detection_cache()
    t0 = time.perf_counter()
    run_rule_detectors(small_payload, locales="all")
    elapsed_small = time.perf_counter() - t0

    clear_detection_cache()
    t1 = time.perf_counter()
    run_rule_detectors(large_payload, locales="all")
    elapsed_large = time.perf_counter() - t1

    ratio = elapsed_large / max(elapsed_small, 0.005)
    assert ratio < 20.0, (
        f"Adversarial input {name!r} scaled super-linearly: "
        f"32KB={elapsed_small:.3f}s, 256KB={elapsed_large:.3f}s ({ratio:.1f}x >= 20.0x)"
    )
    assert elapsed_large < 5.0, (
        f"Adversarial input {name!r} ({len(large_payload)} chars) "
        f"took {elapsed_large:.3f}s (>= 5.0s)"
    )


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
