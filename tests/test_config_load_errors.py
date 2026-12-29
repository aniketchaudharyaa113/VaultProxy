"""Tests for Task 4.1: load_settings() returns errors instead of calling sys.exit()."""

from __future__ import annotations

import os
import subprocess
import sys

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


def test_library_invalid_config_warns_and_raises_without_exiting() -> None:
    env = {
        **os.environ,
        "VAULT_PROFILE": "production",
        "VAULT_AUTH_TOKEN": "",
        "GEMMA_BACKEND": "off",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "always",
            "-c",
            (
                "import vaultproxy.config as cfg\n"
                "assert cfg.config_error and 'VAULT_AUTH_TOKEN' in cfg.config_error\n"
                "try:\n"
                "    _ = cfg.settings.VAULT_PROFILE\n"
                "except RuntimeError as exc:\n"
                "    assert 'VAULT_AUTH_TOKEN' in str(exc)\n"
                "    print('RAISED_OK')\n"
                "else:\n"
                "    raise AssertionError('Expected RuntimeError on invalid settings access')\n"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "RuntimeWarning" in proc.stderr
    assert "VAULT_AUTH_TOKEN" in proc.stderr
    assert "RAISED_OK" in proc.stdout


def test_server_refuses_invalid_config_with_exit_1() -> None:
    env = {
        **os.environ,
        "VAULT_PROFILE": "production",
        "VAULT_AUTH_TOKEN": "",
        "GEMMA_BACKEND": "off",
    }
    proc = subprocess.run(
        [sys.executable, "-c", "import vaultproxy.server"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "VAULT_AUTH_TOKEN" in proc.stderr


def test_cli_refuses_invalid_config_but_version_still_works() -> None:
    env = {
        **os.environ,
        "VAULT_PROFILE": "production",
        "VAULT_AUTH_TOKEN": "",
        "GEMMA_BACKEND": "off",
    }
    doctor_proc = subprocess.run(
        [sys.executable, "-m", "vaultproxy", "doctor"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert doctor_proc.returncode == 1
    assert "VAULT_AUTH_TOKEN" in doctor_proc.stderr

    version_proc = subprocess.run(
        [sys.executable, "-m", "vaultproxy", "version"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert version_proc.returncode == 0
    assert "vaultproxy " in version_proc.stdout
