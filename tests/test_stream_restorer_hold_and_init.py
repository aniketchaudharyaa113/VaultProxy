"""Tests for Task 1.11: dynamic StreamRestorer hold size and init GEMMA_MODEL default."""

from __future__ import annotations

from vaultproxy.cli import main
from vaultproxy.config import Settings
from vaultproxy.restore import StreamRestorer
from vaultproxy.vault import RequestVault


def test_stream_restorer_handles_tokens_longer_than_24_chars() -> None:
    vault = RequestVault()
    secret = "fake_secret_value_for_long_token"
    tok = vault.get_or_create_token(secret, "VERY_LONG_CUSTOM_ENTITY_NAME_FOR_TEST")
    assert len(tok) > 24

    # Split at every single character boundary including >24 chars before ']'
    for split in (1, 10, 24, 25, len(tok) - 2, len(tok) - 1):
        sr = StreamRestorer(vault)
        out = sr.feed("prefix " + tok[:split]) + sr.feed(tok[split:] + " suffix") + sr.flush()
        assert out == f"prefix {secret} suffix", f"Failed at split={split}: {out!r}"

    # Single-character streaming
    sr_char = StreamRestorer(vault)
    streamed = "".join(sr_char.feed(ch) for ch in f"A {tok} B") + sr_char.flush()
    assert streamed == f"A {secret} B"


def test_cli_init_gemma_model_matches_code_default(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    expected = Settings(_env_file=None).GEMMA_MODEL
    rc = main(["init"])
    assert rc == 0
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert f"GEMMA_MODEL={expected}" in env_text
