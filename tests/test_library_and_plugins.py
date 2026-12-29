"""Tests for the Phase 4 Python library API and entry-point plugin discovery."""

from __future__ import annotations

import importlib.util
import re
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import vaultproxy
from vaultproxy import DetectorSpec, RequestVault, mask, mask_image, restore
from vaultproxy.detectors.registry import run_rule_detectors


def test_top_level_exports_and_mask_restore_roundtrip() -> None:
    assert vaultproxy.mask is mask
    assert vaultproxy.restore is restore
    assert vaultproxy.mask_image is mask_image

    # Non-doc IP (203.0.113.42 is RFC 5737 doc range kept when VAULT_KEEP_DOC_EXAMPLES=True).
    text = "PAN ABCPB1234F, email alice.tester@example.com, IP 198.18.42.19"
    masked, vault = mask(text)
    assert isinstance(vault, RequestVault)
    assert "ABCPB1234F" not in masked
    assert "alice.tester@example.com" not in masked
    assert "198.18.42.19" not in masked
    assert "[PAN_1]" in masked
    assert "[EMAIL_1]" in masked
    assert "[IPV4_1]" in masked
    assert restore(masked, vault) == text


def test_mask_respects_locale_argument() -> None:
    masked_default, _ = mask("SSN 123-45-6780", locales="in,global")
    assert "123-45-6780" in masked_default

    masked_us, vault_us = mask("SSN 123-45-6780", locales="us")
    assert masked_us == "SSN [US_SSN_1]"
    assert restore(masked_us, vault_us) == "SSN 123-45-6780"


def test_mask_avoids_literal_placeholder_collisions_case_insensitively() -> None:
    text = "Keep literal [email_1] and [EMAIL_2], mask alice.tester@example.com"
    masked, vault = mask(text)
    assert "[email_1]" in masked
    assert "[EMAIL_2]" in masked
    assert "[EMAIL_3]" in masked
    assert "alice.tester@example.com" not in masked
    assert restore(masked, vault) == text


def test_entry_point_plugin_discovery_and_example_plugin() -> None:
    custom = DetectorSpec(
        name="ACME_EMP_ID",
        locale="acme",
        regex=re.compile(r"\bACME-\d{6}\b"),
        context_words=("employee", "badge"),
        confidence=0.95,
    )
    fake_ep = SimpleNamespace(name="acme_employee_id", load=lambda: (custom,))

    from vaultproxy.detectors.registry import clear_plugin_cache

    clear_plugin_cache()
    try:
        with patch("vaultproxy.detectors.registry.entry_points", return_value=[fake_ep]):
            # Hidden when locale not enabled
            assert run_rule_detectors("Employee ACME-123456", locales="in,global") == []
            # Active when locale enabled
            spans = run_rule_detectors("Employee ACME-123456", locales="in,global,acme")
            assert len(spans) == 1
            assert spans[0].type == "ACME_EMP_ID"
            # Context-word gated
            assert run_rule_detectors("Order ACME-123456", locales="acme") == []
    finally:
        clear_plugin_cache()


@pytest.mark.skipif(
    importlib.util.find_spec("PIL") is None
    or importlib.util.find_spec("rapidocr_onnxruntime") is None,
    reason="optional vision extras not installed",
)
def test_mask_image_library_api() -> None:
    from tests.vision.helpers import make_synthetic_doc_image
    from vaultproxy.vision.ocr import extract_text

    raw = make_synthetic_doc_image(["PAN: ABCPB1234F"])
    masked_png, vault, result = mask_image(raw, label_redaction=True)
    assert isinstance(masked_png, bytes)
    assert masked_png.startswith(b"\x89PNG")
    assert vault.has_tokens
    assert result.masked_entities.get("PAN", 0) == 1
    ocr_after = " ".join(seg[0] for seg in extract_text(masked_png))
    assert "ABCPB1234F" not in ocr_after
