"""Failing-first tests for strict validation of VAULT_BLOCK_TYPES and VAULT_LOCALES.

Ensures typos or unknown entries fail loudly with valid names and a closest-match
suggestion instead of silently failing open across start, run, wrap, scan, hook,
init, and env-var config loading.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vaultproxy.cli import main
from vaultproxy.config import Settings, normalize_block_types
from vaultproxy.detectors.base import DetectorSpec
from vaultproxy.detectors.registry import (
    BUILTIN_LOCALE_PACKS,
    clear_plugin_cache,
)


def test_normalize_block_types_rejects_unknown_with_suggestion_and_valid_names() -> None:
    with pytest.raises(ValueError) as exc_secrets:
        normalize_block_types("SECRETS")
    msg = str(exc_secrets.value)
    assert "SECRETS" in msg
    assert "SECRET" in msg
    assert "Did you mean" in msg
    for expected in ("all", "high-risk", "CARD", "EMAIL", "PAN", "US_SSN"):
        assert expected in msg

    with pytest.raises(ValueError) as exc_nope:
        normalize_block_types("NOPE")
    msg_nope = str(exc_nope.value)
    assert "NOPE" in msg_nope
    for expected in ("all", "high-risk", "SECRET", "CARD", "EMAIL"):
        assert expected in msg_nope

    # Mixed valid + invalid must still fail loudly
    with pytest.raises(ValueError) as exc_mixed:
        normalize_block_types("EMAIL,CARDS")
    assert "CARDS" in str(exc_mixed.value)
    assert "CARD" in str(exc_mixed.value)


def test_normalize_block_types_accepts_known_builtins_and_aliases() -> None:
    assert normalize_block_types("") == ""
    assert normalize_block_types("all") == "all"
    assert normalize_block_types("high-risk") == "high-risk"
    assert normalize_block_types("high_risk") == "high-risk"
    assert normalize_block_types("secrets-and-ids") == "high-risk"
    assert normalize_block_types("card, secret, email") == "CARD,EMAIL,SECRET"
    assert normalize_block_types("NAME,ADDRESS,DENYLIST,PERSON") == "ADDRESS,DENYLIST,NAME,PERSON"


def test_plugin_entity_types_and_locales_are_accepted() -> None:
    from vaultproxy.config import normalize_locales
    from vaultproxy.detectors.registry import available_entity_types

    plugin_spec = DetectorSpec(
        name="CORP_BADGE",
        locale="xcorp",
        regex=re.compile(r"\bCORP-[0-9]{6}\b"),
    )
    fake_ep = MagicMock()
    fake_ep.name = "xcorp_badge"
    fake_ep.load.return_value = plugin_spec

    clear_plugin_cache()
    try:
        with patch("vaultproxy.detectors.registry.entry_points", return_value=[fake_ep]):
            assert "CORP_BADGE" in available_entity_types()
            assert normalize_block_types("CORP_BADGE,SECRET") == "CORP_BADGE,SECRET"
            assert normalize_locales("xcorp,global") == "xcorp,global"
    finally:
        clear_plugin_cache()


def test_available_entity_types_covers_all_builtin_detectors_and_backends() -> None:
    from vaultproxy.detectors.gliner_backend import _LABEL_MAP
    from vaultproxy.detectors.presidio_backend import _ENTITY_MAP
    from vaultproxy.detectors.registry import available_entity_types

    known = set(available_entity_types())
    for specs in BUILTIN_LOCALE_PACKS.values():
        for spec in specs:
            assert spec.output_type.upper() in known, spec.output_type
    for val in _ENTITY_MAP.values():
        assert val.upper() in known, val
    for val in _LABEL_MAP.values():
        assert val.upper() in known, val
    assert {"DENYLIST", "PERSON"}.issubset(known)


def test_start_rejects_unknown_block_types(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("uvicorn.run") as mock_uvicorn:
        rc = main(["start", "--provider", "openai", "--block-types", "SECRETS"])
    assert rc != 0
    assert not mock_uvicorn.called
    err = capsys.readouterr().err
    assert "SECRETS" in err
    assert "Did you mean 'SECRET'" in err
    assert "EMAIL" in err


def test_run_rejects_unknown_block_types(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("uvicorn.run") as mock_uvicorn:
        rc = main(
            ["run", "--upstream", "https://api.openai.com/v1", "--block-types", "NOPE"]
        )
    assert rc != 0
    assert not mock_uvicorn.called
    err = capsys.readouterr().err
    assert "NOPE" in err
    assert "SECRET" in err


@pytest.mark.parametrize("position", ["before", "after"])
def test_wrap_rejects_unknown_block_types_both_positions(
    position: str, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = (
        ["wrap", "--block-types", "SECRETS", "claude"]
        if position == "before"
        else ["wrap", "claude", "--block-types", "SECRETS"]
    )
    with patch("vaultproxy.wrap.run_wrapped_agent") as mock_wrap:
        rc = main(argv)
    assert rc == 2
    assert not mock_wrap.called
    err = capsys.readouterr().err
    assert "SECRETS" in err
    assert "Did you mean 'SECRET'" in err
    assert "EMAIL" in err


def test_run_wrapped_agent_rejects_unknown_block_types_directly(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vaultproxy.wrap import run_wrapped_agent

    rc = run_wrapped_agent("claude", [], block_types="SECRETS", command_override="python3")
    assert rc == 2
    err = capsys.readouterr().err
    assert "SECRETS" in err
    assert "SECRET" in err


def test_env_vault_block_types_fails_with_suggestion_and_valid_names(
    tmp_path: Path,
) -> None:
    env = os.environ.copy()
    env["VAULT_IGNORE_DOTENV"] = "1"
    env["VAULT_BLOCK_TYPES"] = "SECRETS"
    env["UPSTREAM_BASE_URL"] = "https://api.openai.com/v1"

    # Library import must set detailed config_error (no generic swallowed message, no sys.exit)
    imp = subprocess.run(
        [
            sys.executable,
            "-c",
            "import vaultproxy.config as c; print(c.config_error)",
        ],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert imp.returncode == 0
    assert "SECRETS" in imp.stdout
    assert "Did you mean 'SECRET'" in imp.stdout
    assert "EMAIL" in imp.stdout

    # CLI `run` must refuse to start with the same detailed message
    cli_proc = subprocess.run(
        [sys.executable, "-m", "vaultproxy", "run", "--upstream", "https://api.openai.com/v1"],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode != 0
    assert "SECRETS" in cli_proc.stderr
    assert "Did you mean 'SECRET'" in cli_proc.stderr
    assert "EMAIL" in cli_proc.stderr


def test_scan_and_hook_reject_unknown_block_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.py"
    target.write_text("x = 1\n", encoding="utf-8")

    rc_flag = main(["scan", str(target), "--fail-on-secrets", "--block-types", "SECRETS"])
    assert rc_flag != 0
    err_flag = capsys.readouterr().err
    assert "SECRETS" in err_flag
    assert "Did you mean 'SECRET'" in err_flag

    monkeypatch.setenv("VAULT_SCAN_BLOCK_TYPES", "NOPE")
    rc_env = main(["scan", str(target), "--fail-on-secrets"])
    assert rc_env != 0
    err_env = capsys.readouterr().err
    assert "NOPE" in err_env
    assert "SECRET" in err_env
    monkeypatch.delenv("VAULT_SCAN_BLOCK_TYPES", raising=False)

    # hook install must reject invalid --block-types before writing the hook file
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    monkeypatch.chdir(repo)
    rc_hook = main(["hook", "install", "--block-types", "SECRETS"])
    assert rc_hook != 0
    err_hook = capsys.readouterr().err
    assert "SECRETS" in err_hook
    assert "SECRET" in err_hook
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_vault_locales_and_init_region_reject_unknown_locales(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(Exception) as exc_info:
        Settings(_env_file=None, VAULT_LOCALES="usa")  # type: ignore[call-arg]
    msg = str(exc_info.value)
    assert "usa" in msg
    assert "us" in msg

    env = os.environ.copy()
    env["VAULT_IGNORE_DOTENV"] = "1"
    env["VAULT_LOCALES"] = "usa"
    proc = subprocess.run(
        [sys.executable, "-c", "import vaultproxy.config as c; print(c.config_error)"],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "usa" in proc.stdout
    assert "Did you mean 'us'" in proc.stdout
    assert "global" in proc.stdout

    monkeypatch.chdir(tmp_path)
    rc_init = main(["init", "--preset", "developer", "--provider", "openai", "--region", "usa"])
    assert rc_init != 0
    assert not (tmp_path / ".env").exists()
    err_init = capsys.readouterr().err
    assert "usa" in err_init
    assert "us" in err_init
