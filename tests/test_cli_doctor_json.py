"""Tests for Task 3.3: `vaultproxy doctor --json` with cause and fix on every failure/warning."""

from __future__ import annotations

import json
from unittest.mock import patch

from vaultproxy.cli import main
from vaultproxy.config import settings


def test_doctor_json_pass_structure_and_no_secret_leak(capsys) -> None:
    fake_api_key = "sk-" + "super_secret_doctor_" + "9876543210"
    fake_auth = "vault_tok_" + "1234567890123456789012345"
    with (
        patch.object(settings, "UPSTREAM_API_KEY", fake_api_key),
        patch.object(settings, "VAULT_AUTH_TOKEN", fake_auth),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        rc = main(["doctor", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert fake_api_key not in out
    assert fake_auth not in out

    data = json.loads(out)
    assert data["ok"] is True
    assert isinstance(data["checks"], list) and len(data["checks"]) >= 6
    assert all("name" in c and "status" in c and "message" in c for c in data["checks"])


def test_doctor_json_failures_include_cause_and_fix(capsys) -> None:
    with (
        patch.object(settings, "UPSTREAM_BASE_URL", "ftp://bad-scheme.example"),
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "VAULT_AUTH_TOKEN", "short"),
        patch.object(settings, "GEMMA_BACKEND", "gemini"),
    ):
        rc = main(["doctor", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["ok"] is False
    fails = [c for c in data["checks"] if c["status"] == "FAIL"]
    assert len(fails) >= 3
    for f in fails:
        assert f.get("cause"), f"Missing cause in {f}"
        assert f.get("fix"), f"Missing fix in {f}"
