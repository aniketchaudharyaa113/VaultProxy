"""Unit tests for vaultproxy.vision.mask."""

from __future__ import annotations

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import detect_entities
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import extract_text


def test_mask_image_redacts_entities_and_writes_vault_tokens():
    raw = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
            "Repeat PAN: ABCPB1234F",
        ]
    )
    entities = detect_entities(raw)
    assert len(entities) >= 3

    vault = RequestVault()
    masked_bytes, counts, masked_values = mask_image(raw, entities, vault)

    assert masked_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert counts["PAN"] == 2
    assert counts["AADHAAR"] == 1
    assert len(masked_values) == 3

    # Same PAN reuses [PAN_1] in RequestVault
    assert vault.value_to_token["ABCPB1234F"] == "[PAN_1]"
    assert vault.value_to_token["3675 9834 1203"] == "[AADHAAR_1]"

    # Re-OCR of masked image must NOT recover original values, and should show tokens
    re_ocr = " ".join(text for text, _bbox, _conf in extract_text(masked_bytes))
    assert "ABCPB1234F" not in re_ocr
    assert "3675 9834 1203" not in re_ocr
    assert "367598341203" not in re_ocr.replace(" ", "")
    assert "[PAN_1]" in re_ocr
    assert "[AADHAAR_1]" in re_ocr
