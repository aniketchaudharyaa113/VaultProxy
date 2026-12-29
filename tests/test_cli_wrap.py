"""Tests for Task 3.1: `vaultproxy wrap <agent>` process-scoped proxy lifecycle."""

from __future__ import annotations

import json
import os
import sys

import httpx

from vaultproxy.wrap import run_wrapped_agent


def test_wrap_claude_sets_origin_base_url_and_cleans_up(tmp_path) -> None:
    report_file = tmp_path / "env_claude.json"
    fake_agent = tmp_path / "fake_claude.py"
    fake_agent.write_text(
        "import json, os, sys, urllib.request\n"
        "base = os.environ.get('ANTHROPIC_BASE_URL', '')\n"
        "health = urllib.request.urlopen(base + '/healthz', timeout=2).read().decode()\n"
        f"open({str(report_file)!r}, 'w').write(json.dumps({{'base': base, 'args': sys.argv[1:], 'health': health}}))\n"
        "sys.exit(7)\n",
        encoding="utf-8",
    )

    before_env = os.environ.get("ANTHROPIC_BASE_URL")
    rc = run_wrapped_agent(
        "claude",
        [str(fake_agent), "--flag", "val"],
        upstream="https://api.anthropic.com/v1",
        command_override=sys.executable,
    )
    assert rc == 7
    assert os.environ.get("ANTHROPIC_BASE_URL") == before_env

    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["base"].startswith("http://127.0.0.1:")
    assert not data["base"].endswith("/v1")
    assert data["args"] == ["--flag", "val"]
    assert '"ok"' in data["health"]

    # Proxy must be stopped after exit
    try:
        httpx.get(data["base"] + "/healthz", timeout=0.5)
        raise AssertionError("Proxy remained running after wrap exited")
    except httpx.HTTPError:
        pass


def test_wrap_codex_sets_v1_base_url_and_cleans_up(tmp_path) -> None:
    report_file = tmp_path / "env_codex.json"
    fake_agent = tmp_path / "fake_codex.py"
    fake_agent.write_text(
        "import json, os, sys\n"
        "base = os.environ.get('OPENAI_BASE_URL', '')\n"
        f"open({str(report_file)!r}, 'w').write(json.dumps({{'base': base}}))\n",
        encoding="utf-8",
    )

    before_env = os.environ.get("OPENAI_BASE_URL")
    rc = run_wrapped_agent(
        "codex",
        [str(fake_agent)],
        upstream="https://api.openai.com/v1",
        command_override=sys.executable,
    )
    assert rc == 0
    assert os.environ.get("OPENAI_BASE_URL") == before_env

    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["base"].startswith("http://127.0.0.1:")
    assert data["base"].endswith("/v1")


def test_wrap_missing_binary_and_unknown_agent_return_actionable_errors(capsys) -> None:
    rc_bad = run_wrapped_agent("unknown_agent", [])
    assert rc_bad == 2
    assert "Fix:" in capsys.readouterr().err

    rc_missing = run_wrapped_agent("claude", [], command_override="nonexistent_binary_xyz_999")
    assert rc_missing == 127 or rc_missing != 0
    assert "Fix:" in capsys.readouterr().err
