"""Unit tests for vaultproxy.vision.detect."""

from __future__ import annotations

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.vision.detect import detect_entities, detect_entities_in_segments


def test_detect_entities_in_segments_reuses_rule_detectors():
    segments = [
        ("SAMPLE PAN ABCPB1234F and Aadhaar 3675 9834 1203", (10, 20, 510, 60), 0.98),
        ("Invalid Aadhaar 123456789012 ignored", (10, 80, 410, 120), 0.99),
        ("Pay user@oksbi via SBIN0001234", (10, 140, 410, 180), 0.95),
    ]
    entities = detect_entities_in_segments(segments)
    found = {(e.entity_type, e.text) for e in entities}
    assert ("PAN", "ABCPB1234F") in found
    assert ("AADHAAR", "3675 9834 1203") in found
    assert ("UPI_ID", "user@oksbi") in found
    assert ("IFSC", "SBIN0001234") in found
    # Invalid Verhoeff checksum must still be rejected
    assert not any(e.text == "123456789012" for e in entities)
    # Entity boxes must lie strictly within their parent line box
    assert all(10 <= e.bbox[0] < e.bbox[2] <= 510 for e in entities)


def test_detect_entities_from_synthetic_image():
    raw = make_synthetic_doc_image(
        [
            "PAN: ABCPB1234F",
            "Aadhaar: 3675 9834 1203",
            "Mobile: +91 98765 43210",
            "Email: alice@example.com",
            "UPI: alice@oksbi",
            "IFSC: SBIN0001234",
            "AWS_ACCESS_KEY_ID=" + "AK" + "IAIOSFODNN7EXAMPLE",
        ]
    )
    entities = detect_entities(raw)
    types_found = {e.entity_type for e in entities}
    assert {"PAN", "AADHAAR", "MOBILE", "EMAIL", "UPI_ID", "IFSC", "SECRET"} <= types_found
