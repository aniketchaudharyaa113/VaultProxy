"""Tests for VAULT_TOOL_POLICY, VAULT_TOOL_ALLOWLIST, and shared policy helper."""

from __future__ import annotations

import os
import subprocess
import sys
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from vaultproxy.config import Settings, settings
from vaultproxy.restore import is_tool_restore_allowed, parse_tool_allowlist


def test_tool_policy_defaults_and_validation() -> None:
    # Development default resolves to 'all'; production default resolves to 'allowlist'.
    fresh_dev = Settings(_env_file=None, VAULT_PROFILE="development")
    assert fresh_dev.VAULT_TOOL_POLICY == ""
    assert fresh_dev.effective_tool_policy == "all"
    assert fresh_dev.VAULT_TOOL_ALLOWLIST == ""

    fresh_prod = Settings(
        _env_file=None,
        VAULT_PROFILE="production",
        VAULT_AUTH_TOKEN="a" * 32,
    )
    assert fresh_prod.VAULT_TOOL_POLICY == ""
    assert fresh_prod.effective_tool_policy == "allowlist"

    allow = Settings(_env_file=None, VAULT_TOOL_POLICY=" ALLOWLIST ")
    assert allow.VAULT_TOOL_POLICY == "allowlist"
    assert allow.effective_tool_policy == "allowlist"

    explicit_all_prod = Settings(
        _env_file=None,
        VAULT_PROFILE="production",
        VAULT_AUTH_TOKEN="a" * 32,
        VAULT_TOOL_POLICY="all",
    )
    assert explicit_all_prod.effective_tool_policy == "all"

    with pytest.raises(ValidationError, match="VAULT_TOOL_POLICY"):
        Settings(_env_file=None, VAULT_TOOL_POLICY="deny")

    with pytest.raises(ValidationError, match="VAULT_TOOL_POLICY"):
        Settings(_env_file=None, VAULT_TOOL_POLICY="strict")


def test_startup_warns_when_tool_policy_is_all(caplog) -> None:
    import asyncio

    from vaultproxy.server import startup_event

    with (
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_TOOL_POLICY", ""),
        caplog.at_level("WARNING"),
    ):
        asyncio.run(startup_event())
    assert "VAULT_TOOL_POLICY=all" in caplog.text
    assert "allowlist" in caplog.text


def test_startup_rejects_invalid_tool_policy_cleanly() -> None:
    env = os.environ.copy()
    env["VAULT_TOOL_POLICY"] = "bogus"
    proc = subprocess.run(
        [sys.executable, "-c", "import vaultproxy.config"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "VAULT_TOOL_POLICY" in proc.stderr
    assert "all" in proc.stderr and "allowlist" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_parse_tool_allowlist_is_exact_and_case_sensitive() -> None:
    assert parse_tool_allowlist("") == frozenset()
    assert parse_tool_allowlist(" , , ") == frozenset()
    assert parse_tool_allowlist(" lookup_record , sendMail , lookup_record ") == frozenset(
        {"lookup_record", "sendMail"}
    )


def test_is_tool_restore_allowed_policy_rules() -> None:
    # Default 'all' mode allows every tool name (including None/empty, matching prior behavior).
    with (
        patch.object(settings, "VAULT_TOOL_POLICY", "all"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", ""),
    ):
        assert is_tool_restore_allowed("lookup_record") is True
        assert is_tool_restore_allowed("send_external") is True
        assert is_tool_restore_allowed(None) is True
        assert is_tool_restore_allowed("") is True

    # 'allowlist' mode with empty list denies every tool.
    with (
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", ""),
    ):
        assert is_tool_restore_allowed("lookup_record") is False
        assert is_tool_restore_allowed(None) is False

    # 'allowlist' mode enforces exact, case-sensitive matching.
    with (
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record, safe_calc"),
    ):
        assert is_tool_restore_allowed("lookup_record") is True
        assert is_tool_restore_allowed("safe_calc") is True
        # Denied: wrong case, look-alike, prefix/suffix, whitespace, missing, empty
        assert is_tool_restore_allowed("Lookup_Record") is False
        assert is_tool_restore_allowed("LOOKUP_RECORD") is False
        assert is_tool_restore_allowed("lookup_record_v2") is False
        assert is_tool_restore_allowed("lookup_record ") is False
        assert is_tool_restore_allowed("my_lookup_record") is False
        assert is_tool_restore_allowed("lookup_rec0rd") is False
        assert is_tool_restore_allowed("send_external") is False
        assert is_tool_restore_allowed(None) is False
        assert is_tool_restore_allowed("") is False

    # Unexpected runtime value fails closed.
    with patch.object(settings, "VAULT_TOOL_POLICY", "invalid"):
        assert is_tool_restore_allowed("lookup_record") is False
