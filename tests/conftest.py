"""Shared pytest fixtures for test isolation."""

from __future__ import annotations

import sys
from collections.abc import Generator

import pytest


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
