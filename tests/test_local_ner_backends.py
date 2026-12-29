"""Tests for Task 2.3: optional local GLiNER and Presidio backends + strict-mode fail-closed."""

from __future__ import annotations

import logging
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from vaultproxy.config import Settings, settings
from vaultproxy.detectors.gliner_backend import GlinerBackendError, run_gliner_detectors
from vaultproxy.detectors.presidio_backend import PresidioBackendError
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.server import app


def test_gliner_disabled_by_default_and_validates_threshold() -> None:
    s = Settings(_env_file=None)
    assert s.GLINER_ENABLED is False
    assert s.PRESIDIO_ENABLED is False
    with pytest.raises(ValidationError):
        Settings(_env_file=None, GLINER_THRESHOLD=0.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, GLINER_THRESHOLD=1.5)


def test_gliner_maps_person_and_address_spans_and_does_not_log_raw_text(caplog) -> None:
    fake_model = MagicMock()
    sample = "Deliver to Aarav Mehta at 42 MG Road, Bengaluru."
    fake_model.predict_entities.return_value = [
        {"start": 11, "end": 22, "label": "person", "score": 0.91},
        {"start": 26, "end": 47, "label": "address", "score": 0.88},
    ]
    with (
        patch.object(settings, "GLINER_ENABLED", True),
        patch("vaultproxy.detectors.gliner_backend._get_model", return_value=fake_model),
        caplog.at_level(logging.DEBUG),
    ):
        spans = run_gliner_detectors(sample)

    assert [(s.type, sample[s.start : s.end]) for s in spans] == [
        ("NAME", "Aarav Mehta"),
        ("ADDRESS", "42 MG Road, Bengaluru"),
    ]
    assert "Aarav Mehta" not in caplog.text
    assert "42 MG Road" not in caplog.text


def test_gliner_failure_strict_mode_blocks_with_503() -> None:
    client = TestClient(app)
    with (
        patch.object(settings, "GLINER_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.dict(sys.modules, {"gliner": None}),
        patch("httpx.AsyncClient.send") as mock_send,
    ):
        with pytest.raises(GlinerBackendError):
            run_rule_detectors("Hello Aarav Mehta")
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello Aarav Mehta"}]},
        )
        assert resp.status_code == 503
        assert mock_send.call_count == 0


def test_presidio_failure_strict_mode_blocks_with_503() -> None:
    client = TestClient(app)
    with (
        patch.object(settings, "PRESIDIO_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.dict(sys.modules, {"presidio_analyzer": None}),
        patch("httpx.AsyncClient.send") as mock_send,
    ):
        with pytest.raises(PresidioBackendError):
            run_rule_detectors("Hello Aarav Mehta")
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello Aarav Mehta"}]},
        )
        assert resp.status_code == 503
        assert mock_send.call_count == 0
