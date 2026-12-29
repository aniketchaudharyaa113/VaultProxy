"""Tests for Task 3.2: guided `vaultproxy init` with presets, providers, and compliance disclaimer."""

from __future__ import annotations

import pytest

from vaultproxy.cli import main


@pytest.mark.parametrize(
    "preset,expected_locales,expected_profile",
    [
        ("developer", "in,us,global", "development"),
        ("india", "in,global", "production"),
        ("us", "us,global", "production"),
        ("gdpr", "eu,uk,es,global", "production"),
    ],
)
def test_init_presets_and_disclaimer(tmp_path, monkeypatch, capsys, preset: str, expected_locales: str, expected_profile: str) -> None:
    monkeypatch.chdir(tmp_path)
    rc = main(["init", "--preset", preset, "--provider", "anthropic"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "does not make" in out.lower() and "compliant" in out.lower()

    content = (tmp_path / ".env").read_text(encoding="utf-8")
    assert f"VAULT_PROFILE={expected_profile}" in content
    assert f"VAULT_LOCALES={expected_locales}" in content
    assert "UPSTREAM_BASE_URL=https://api.anthropic.com/v1" in content
    assert "does NOT make anyone compliant" in content


def test_init_interactive_prompts_for_preset_provider_region(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    answers = iter(["gdpr", "gemini", "eu,uk,global"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    rc = main(["init", "--interactive"])
    assert rc == 0
    content = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "VAULT_PROFILE=production" in content
    assert "VAULT_LOCALES=eu,uk,global" in content
    assert "UPSTREAM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai" in content
    assert "STRICT_MODE=true" in content
    assert "VAULT_TOOL_POLICY=allowlist" in content
