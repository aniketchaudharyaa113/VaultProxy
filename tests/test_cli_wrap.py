"""Tests for `vaultproxy wrap <agent>` process-scoped proxy lifecycle and Codex routing."""

from __future__ import annotations

import base64
import http.server
import json
import os
import shutil
import stat
import sys
import threading

import httpx
import pytest

from vaultproxy.wrap import (
    AGENT_SPECS,
    _validate_codex_wrap,
    build_agent_command,
    run_wrapped_agent,
)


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


def test_build_codex_command_passes_config_override_and_disables_compression() -> None:
    spec = AGENT_SPECS["codex"]
    cmd = build_agent_command(spec, "/usr/bin/codex", "http://127.0.0.1:9999/v1", ["exec", "hello"])
    assert cmd == [
        "/usr/bin/codex",
        "-c",
        'openai_base_url="http://127.0.0.1:9999/v1"',
        "--disable",
        "enable_request_compression",
        "exec",
        "hello",
    ]


def test_validate_codex_wrap_refuses_bypass_configs_and_flags(tmp_path) -> None:
    # Missing config.toml is allowed (built-in openai provider is the default).
    missing = tmp_path / "missing.toml"
    assert _validate_codex_wrap(["exec", "hi"], config_path=missing) is None

    # Explicit openai provider is allowed.
    ok_cfg = tmp_path / "ok.toml"
    ok_cfg.write_text('model_provider = "openai"\n', encoding="utf-8")
    assert _validate_codex_wrap(["exec", "hi"], config_path=ok_cfg) is None

    # Non-openai provider must be rejected.
    bad_cfg = tmp_path / "custom.toml"
    bad_cfg.write_text('model_provider = "custom"\n', encoding="utf-8")
    err = _validate_codex_wrap(["exec", "hi"], config_path=bad_cfg)
    assert err is not None and "model_provider" in err

    # Unreadable/invalid TOML must fail closed.
    broken_cfg = tmp_path / "broken.toml"
    broken_cfg.write_text("model_provider = [not valid\n", encoding="utf-8")
    assert _validate_codex_wrap(["exec", "hi"], config_path=broken_cfg) is not None

    # Overriding flags must fail closed.
    for bad_args in (
        ["--oss"],
        ["--local-provider", "ollama"],
        ["--remote", "ws://127.0.0.1:1234"],
        ["--profile", "alt"],
        ["-p", "alt"],
        ["-c", 'openai_base_url="https://api.openai.com/v1"'],
        ["--config=model_provider=azure"],
        ["-c", 'model_providers.openai.base_url="https://evil.invalid/v1"'],
    ):
        assert _validate_codex_wrap(bad_args, config_path=missing) is not None, f"Should reject {bad_args}"

    # Arguments after `--` are positional prompt text and allowed.
    assert _validate_codex_wrap(["exec", "--", "--profile"], config_path=missing) is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX shebang shim used to capture argv passed to codex")
def test_wrap_codex_passes_config_override_env_and_cleans_up(tmp_path, monkeypatch) -> None:
    codex_home = tmp_path / "codex_home"
    codex_home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    report_file = tmp_path / "env_codex.json"
    fake_codex = tmp_path / "fake_codex"
    fake_codex.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"open({str(report_file)!r}, 'w').write(json.dumps({{'base': os.environ.get('OPENAI_BASE_URL', ''), 'argv': sys.argv[1:]}}))\n",
        encoding="utf-8",
    )
    fake_codex.chmod(fake_codex.stat().st_mode | stat.S_IEXEC)

    before_env = os.environ.get("OPENAI_BASE_URL")
    rc = run_wrapped_agent(
        "codex",
        ["exec", "hi"],
        upstream="https://api.openai.com/v1",
        command_override=str(fake_codex),
    )
    assert rc == 0
    assert os.environ.get("OPENAI_BASE_URL") == before_env

    data = json.loads(report_file.read_text(encoding="utf-8"))
    base = data["base"]
    assert base.startswith("http://127.0.0.1:") and base.endswith("/v1")
    assert data["argv"] == [
        "-c",
        f'openai_base_url="{base}"',
        "--disable",
        "enable_request_compression",
        "exec",
        "hi",
    ]


def test_wrap_codex_refuses_custom_provider_without_spawning(tmp_path, monkeypatch, capsys) -> None:
    codex_home = tmp_path / "codex_home"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text('model_provider = "corp"\n', encoding="utf-8")
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    marker = tmp_path / "should_not_exist"
    rc = run_wrapped_agent(
        "codex",
        ["exec", "hi"],
        command_override=sys.executable,
    )
    assert rc == 2
    assert not marker.exists()
    assert "model_provider" in capsys.readouterr().err


def test_wrap_missing_binary_and_unknown_agent_return_actionable_errors(capsys) -> None:
    rc_bad = run_wrapped_agent("unknown_agent", [])
    assert rc_bad == 2
    assert "Fix:" in capsys.readouterr().err

    rc_missing = run_wrapped_agent("claude", [], command_override="nonexistent_binary_xyz_999")
    assert rc_missing == 127 or rc_missing != 0
    assert "Fix:" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("codex") is None, reason="Real codex CLI not installed in this environment")
@pytest.mark.parametrize("auth_mode", ["api_key", "chatgpt_simulated"])
def test_real_codex_cli_routes_through_vaultproxy_with_fake_data(tmp_path, monkeypatch, auth_mode: str) -> None:
    """Verify real codex CLI routes /v1/responses through VaultProxy and masks fake PAN."""
    captured: list[tuple[str, str, bytes]] = []

    class _MockUpstream(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _respond(self, body: bytes = b"") -> None:
            captured.append((self.command, self.path, body))
            if self.path.startswith("/v1/models"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"models":[]}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for ev, payload in (
                ("response.created", {"type": "response.created", "response": {"id": "r1", "status": "in_progress", "output": []}}),
                ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": {"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}}),
                ("response.completed", {"type": "response.completed", "response": {"id": "r1", "status": "completed", "output": [{"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}]}}),
            ):
                self.wfile.write(f"event: {ev}\ndata: {json.dumps(payload)}\n\n".encode())

        def do_GET(self) -> None:
            self._respond()

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            self._respond(self.rfile.read(n))

    srv = http.server.HTTPServer(("127.0.0.1", 0), _MockUpstream)
    up_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        codex_home = tmp_path / "codex_home"
        codex_home.mkdir()
        monkeypatch.setenv("HOME", str(codex_home))
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
        monkeypatch.delenv("UPSTREAM_API_KEY", raising=False)
        if auth_mode == "api_key":
            monkeypatch.setenv("CODEX_API_KEY", "sk-" + "fake0000" + "1111222233334444")
        else:
            monkeypatch.delenv("CODEX_API_KEY", raising=False)
            # Simulated local mock test explicitly opts in to loopback forwarding for ChatGPT mode.
            monkeypatch.setenv("VAULT_ALLOW_LOOPBACK_UPSTREAM", "1")
            hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
            pld = base64.urlsafe_b64encode(
                json.dumps({"exp": 4102444800, "https://api.openai.com/auth": {"chatgpt_account_id": "acct-fake-0001"}}).encode()
            ).rstrip(b"=").decode()
            tok = f"{hdr}.{pld}.fake"
            (codex_home / "auth.json").write_text(
                json.dumps(
                    {
                        "auth_mode": "chatgpt",
                        "OPENAI_API_KEY": None,
                        "tokens": {"id_token": tok, "access_token": tok, "refresh_token": "rt_fake", "account_id": "acct-fake-0001"},
                        "last_refresh": "2027-01-01T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )

        rc = run_wrapped_agent(
            "codex",
            ["exec", "--skip-git-repo-check", "--ephemeral", "Say hi fake PAN ABCPB1234F"],
            upstream=f"http://127.0.0.1:{up_port}/v1",
        )
        assert rc == 0
        posts = [b.decode("utf-8", "replace") for m, p, b in captured if m == "POST" and "/responses" in p]
        assert posts, f"No POST /responses reached mock upstream; got {[(m, p) for m, p, _ in captured]}"
        assert all("ABCPB1234F" not in body for body in posts)
        assert any("[PAN_1]" in body for body in posts)
    finally:
        srv.shutdown()
        t.join(timeout=5)
