"""Shared pytest fixtures for test isolation."""

from __future__ import annotations

import sys
from collections.abc import Generator

import pytest


@pytest.fixture(autouse=True)
def _allow_starlette_testserver_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow Starlette TestClient's default Host ('testserver') without adding it to production code.

    Security tests that verify default Host rejection patch VAULT_ALLOWED_HOSTS=""
    and use base_url="http://127.0.0.1:8000".
    """
    from vaultproxy.config import settings

    if not settings.VAULT_ALLOWED_HOSTS:
        monkeypatch.setattr(settings, "VAULT_ALLOWED_HOSTS", "testserver")


@pytest.fixture(autouse=True)
def _reset_ollama_tags_cache_between_tests() -> Generator[None, None, None]:
    """Prevent Task 4.3's 60s /api/tags TTL cache from leaking across tests."""
    mod = sys.modules.get("vaultproxy.gemma_layer")
    if mod is not None and hasattr(mod, "reset_ollama_model_cache"):
        mod.reset_ollama_model_cache()
    yield
    mod = sys.modules.get("vaultproxy.gemma_layer")
    if mod is not None and hasattr(mod, "reset_ollama_model_cache"):
        mod.reset_ollama_model_cache()
