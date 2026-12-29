"""Tests for Task 4.3: Ollama client reuse, /api/tags caching, bounded SHA-256 history cache."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import httpx

from vaultproxy.config import settings
from vaultproxy.detectors.registry import (
    clear_detection_cache,
    run_rule_detectors,
)
from vaultproxy.gemma_layer import (
    circuit_breaker,
    close_ollama_client,
    reset_ollama_model_cache,
    run_gemma_detection,
)


def test_ollama_reuses_client_and_caches_model_tags() -> None:
    async def _run() -> None:
        reset_ollama_model_cache()
        circuit_breaker.record_success()
        get_calls = 0
        post_calls = 0

        async def _mock_get(self, url, *args, **kwargs):
            nonlocal get_calls
            get_calls += 1
            return httpx.Response(200, json={"models": [{"name": "gemma4:e2b"}]})

        async def _mock_post(self, url, *args, **kwargs):
            nonlocal post_calls
            post_calls += 1
            return httpx.Response(
                200,
                json={"message": {"content": json.dumps([{"text": "Aarav", "type": "PERSON"}])}},
            )

        with (
            patch.object(settings, "GEMMA_BACKEND", "ollama"),
            patch.object(settings, "GEMMA_MODEL", "gemma4:e2b"),
            patch.object(httpx.AsyncClient, "get", new=_mock_get),
            patch.object(httpx.AsyncClient, "post", new=_mock_post),
        ):
            spans1, deg1, used1 = await run_gemma_detection("Aarav is here.")
            spans2, deg2, used2 = await run_gemma_detection("Aarav is still here.")
            spans3, deg3, used3 = await run_gemma_detection("Aarav left.")
            await close_ollama_client()

        assert used1 and used2 and used3
        assert not deg1 and not deg2 and not deg3
        assert len(spans1) == len(spans2) == len(spans3) == 1
        assert post_calls == 3
        # /api/tags must be fetched once and cached for subsequent calls
        assert get_calls == 1

    asyncio.run(_run())


def test_bounded_history_cache_stores_no_raw_values_and_evicts() -> None:
    from vaultproxy.detectors import registry

    clear_detection_cache()
    fake_pan = "ABCPB1234F"
    sample = f"Repeated turn with PAN {fake_pan}"
    s1 = run_rule_detectors(sample)
    s2 = run_rule_detectors(sample)
    assert s1 == s2 and len(s1) == 1

    # Cache keys are SHA-256 hex digests, never raw text
    assert len(registry._DETECTION_CACHE) == 1
    for key, val in registry._DETECTION_CACHE.items():
        assert fake_pan not in key
        assert len(key) == 64
        assert fake_pan not in repr(val)

    # Bounded size limit respected
    for i in range(registry._DETECTION_CACHE_MAX + 50):
        run_rule_detectors(f"unique message number {i} without pii")
    assert len(registry._DETECTION_CACHE) <= registry._DETECTION_CACHE_MAX
    clear_detection_cache()
