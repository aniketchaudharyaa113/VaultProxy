"""Round 2 Step 7: normalizer/decoder fuzz, 256 KB adversarial latency, and mock-upstream proxy checks."""

from __future__ import annotations

import base64
import random
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.api import mask
from vaultproxy.config import settings
from vaultproxy.detectors.encoded import detect_encoded_secrets
from vaultproxy.detectors.normalize import (
    collapse_spaced_chars,
    extract_broken_token_candidates,
    normalize_for_detection,
)
from vaultproxy.detectors.registry import clear_detection_cache, run_rule_detectors
from vaultproxy.restore import restore_text
from vaultproxy.server import app


def test_normalizer_and_decoder_fuzz_offsets_and_roundtrip() -> None:
    rng = random.Random(20261230)
    alphabet = (
        list("abcABC0123456789 _-.\t\n:=%+/;'\"`|>")
        + ["\u200b", "\u200d", "\ufeff", "\u00ad", "\u0430", "\u043e", "\u0440", "\u03b1", "\u03bf", "\uff21", "\uff11", "प", "ा", "ñ", "é", "ü"]
    )
    for _ in range(150):
        length = rng.randint(0, 140)
        sample = "".join(rng.choice(alphabet) for _ in range(length))
        norm = normalize_for_detection(sample)
        assert len(norm.text) >= 0
        if not norm.is_identity:
            assert len(norm.orig_starts) == len(norm.text)
            assert len(norm.orig_ends) == len(norm.text)
            for s, e in zip(norm.orig_starts, norm.orig_ends, strict=True):
                assert 0 <= s < e <= len(sample)
        spaced = collapse_spaced_chars(norm.text)
        if spaced is not None:
            assert len(spaced.orig_starts) == len(spaced.text)
            for s, e in zip(spaced.orig_starts, spaced.orig_ends, strict=True):
                assert 0 <= s < e <= len(norm.text)
        for bv, _idx in extract_broken_token_candidates(norm.text):
            assert len(bv.orig_starts) == len(bv.text)
        # Encoded decoder and full mask/restore roundtrip must never raise
        _ = detect_encoded_secrets(norm.text, lambda s: run_rule_detectors(s, locales="in,us,global"))
        masked, vault = mask(sample, locales="in,us,global")
        assert restore_text(masked, vault) == sample


def test_256kb_adversarial_inputs_under_one_second() -> None:
    target = 262_144
    cases = {
        "a_dot_repeat": ("a." * (target // 2))[:target],
        "ghp_broken_repeat": ("ghp_" + "a." * (target // 2))[:target],
        "pct25_repeat": ("%25" * (target // 3))[:target],
        "spaced_secret_noise": ("s k " * (target // 4))[:target],
        "hex_noise": ("ab" * (target // 2))[:target],
        "b64_noise": ("Ab1+" * (target // 4))[:target],
        "cookie_noise": ("Cookie: a=123456; " * (target // 18))[:target],
        "secret_word_repeat": ("secret is ok; " * (target // 14))[:target],
        "concat_noise": ('"a" + ' * (target // 6))[:target],
    }
    for name, payload in cases.items():
        clear_detection_cache()
        t0 = time.perf_counter()
        _ = run_rule_detectors(payload, locales="in,us,uk,global")
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0, f"Adversarial case {name} took {elapsed:.3f}s (>= 1.0s)"


def test_real_proxy_round2_protections_and_doc_examples(tmp_path: Path) -> None:
    known = "amber-harbor-5520-spruce"
    env_file = tmp_path / "known.env"
    env_file.write_text(f"MY_APP_KEY={known}\n", encoding="utf-8")

    gh = "ghp_" + "5mN8pQ1rS4tU7vW0xY3zA6bC9dE2fG5hJ8kL"
    b64_2 = base64.b64encode(base64.b64encode(gh.encode())).decode()
    prompt = (
        f"Docs email user@example.com and mock IP 203.0.113.7.\n"
        f"Note: p\u03b1ssw\u03bfrd: Pine!8842\n"
        f"Double: {b64_2}\n"
        f"Cookie: sessionid=sess_99887766aabbccdd\n"
        f"Rev: {known[::-1]}\n"
    )
    seen_upstream: list[str] = []

    async def _mock_send(self: Any, req: httpx.Request, **kwargs: Any) -> httpx.Response:
        seen_upstream.append(req.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "id": "c1",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            },
        )

    clear_detection_cache()
    client = TestClient(app)
    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_KEEP_DOC_EXAMPLES", True),
        patch.object(settings, "VAULT_KNOWN_SECRETS_FILE", str(env_file)),
        patch("httpx.AsyncClient.send", _mock_send),
    ):
        res = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": prompt}]},
        )
    assert res.status_code == 200
    assert seen_upstream
    sent = seen_upstream[0]
    assert "user@example.com" in sent
    assert "203.0.113.7" in sent
    assert "Pine!8842" not in sent
    assert b64_2 not in sent
    assert "sess_99887766aabbccdd" not in sent
    assert known[::-1] not in sent
    clear_detection_cache()
