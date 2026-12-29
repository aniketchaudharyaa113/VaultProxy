"""Failing-first tests for Round 2 Step 5: doc examples and order/reference number FPs."""

from __future__ import annotations

from unittest.mock import patch

from vaultproxy.api import mask
from vaultproxy.config import settings
from vaultproxy.detectors.registry import clear_detection_cache


def test_doc_emails_and_rfc_doc_ips_kept_by_default_and_masked_when_disabled() -> None:
    clear_detection_cache()
    with patch.object(settings, "VAULT_KEEP_DOC_EXAMPLES", True):
        for safe in (
            "Quickstart uses user@example.com for login.",
            "Bootstrap admin placeholder is admin@example.org.",
            "Footer contact defaults to info@example.net.",
            "Allow 192.0.2.14/32 in sample firewall config.",
            "Mock server lives at 198.51.100.42.",
            "Webhook docs list 203.0.113.7.",
            "IPv6 example permits 2001:db8::42.",
        ):
            out, _ = mask(safe, locales="in,us,global")
            assert out == safe, f"Expected doc example preserved: {safe!r} -> {out!r}"

        # Real-looking local parts on example.com and non-doc IPs MUST stay masked.
        for sensitive, needle in (
            ("Contact alice@example.com about billing", "alice@example.com"),
            ("Email jane.doe@example.com please", "jane.doe@example.com"),
            ("Remote host 198.18.42.19 responded", "198.18.42.19"),
            ("IPv6 peer 2606:4700:4700::1111 connected", "2606:4700:4700::1111"),
        ):
            out, _ = mask(sensitive, locales="in,us,global")
            assert needle not in out, f"Expected sensitive value masked: {needle!r} -> {out!r}"

    clear_detection_cache()
    with patch.object(settings, "VAULT_KEEP_DOC_EXAMPLES", False):
        assert "user@example.com" not in mask("Email user@example.com", locales="in,us,global")[0]
        assert "203.0.113.7" not in mask("IP 203.0.113.7", locales="in,us,global")[0]
        assert "2001:db8::42" not in mask("IPv6 2001:db8::42", locales="in,us,global")[0]
    clear_detection_cache()


def test_order_and_reference_numbers_not_masked_as_nhs_or_phone() -> None:
    clear_detection_cache()
    # 4182736451 passes UK NHS mod-11 check; bare order number must NOT be masked.
    for safe in (
        "Warehouse confirmed order 4182736451 shipped via freight.",
        "Invoice 9876543210 was paid on Tuesday.",
        "Tracking reference 8765432109 updated.",
    ):
        assert mask(safe, locales="in,us,uk,global")[0] == safe

    # Formatted NHS, NHS with context, formatted phone, and phone with context stay masked.
    for sensitive, needle in (
        ("NHS number 4182736451 verified", "4182736451"),
        ("Patient record 943 476 5919 updated", "943 476 5919"),
        ("Call +91 98765 43210 now", "98765"),
        ("Phone: 9876543210", "9876543210"),
    ):
        out, _ = mask(sensitive, locales="in,us,uk,global")
        assert needle not in out, f"Expected masked: {sensitive!r} -> {out!r}"
