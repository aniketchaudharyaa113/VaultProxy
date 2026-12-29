"""Tests for Task 4.1: load_settings() returns errors instead of calling sys.exit()."""

from __future__ import annotations

from vaultproxy.config import load_settings


def test_load_settings_returns_error_string_without_exiting(monkeypatch) -> None:
    monkeypatch.setenv("GEMMA_BACKEND", "gemini")
    s, err = load_settings(_env_file=None)
    assert s is None
    assert err is not None
    assert "ollama" in err.lower()
    assert "Traceback" not in err


def test_load_settings_production_missing_token_returns_error(monkeypatch) -> None:
    monkeypatch.setenv("VAULT_PROFILE", "production")
    monkeypatch.delenv("VAULT_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("GEMMA_BACKEND", "off")
    s, err = load_settings(_env_file=None)
    assert s is None
    assert err is not None
    assert "VAULT_AUTH_TOKEN" in err


def test_load_settings_valid_returns_settings_and_none_error(monkeypatch) -> None:
    monkeypatch.setenv("VAULT_PROFILE", "development")
    monkeypatch.setenv("GEMMA_BACKEND", "off")
    s, err = load_settings(_env_file=None)
    assert err is None
    assert s is not None
    assert s.GEMMA_BACKEND == "off"
