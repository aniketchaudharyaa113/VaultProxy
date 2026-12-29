"""Process-scoped coding-agent wrapper (`vaultproxy wrap <agent>`)."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class AgentWrapSpec:
    name: str
    binary: str
    base_url_env: str
    include_v1_suffix: bool
    default_upstream: str
    note: str = ""


AGENT_SPECS: dict[str, AgentWrapSpec] = {
    "claude": AgentWrapSpec(
        name="claude",
        binary="claude",
        base_url_env="ANTHROPIC_BASE_URL",
        include_v1_suffix=False,
        default_upstream="https://api.anthropic.com/v1",
        note="Claude Code appends /v1/messages to ANTHROPIC_BASE_URL (origin only, no /v1).",
    ),
    "claude-code": AgentWrapSpec(
        name="claude-code",
        binary="claude",
        base_url_env="ANTHROPIC_BASE_URL",
        include_v1_suffix=False,
        default_upstream="https://api.anthropic.com/v1",
        note="Claude Code appends /v1/messages to ANTHROPIC_BASE_URL (origin only, no /v1).",
    ),
    "codex": AgentWrapSpec(
        name="codex",
        binary="codex",
        base_url_env="OPENAI_BASE_URL",
        include_v1_suffix=True,
        default_upstream="https://api.openai.com/v1",
        note="Custom providers in ~/.codex/config.toml can override OPENAI_BASE_URL.",
    ),
}


def find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _wait_for_health(host: str, port: int, proc: subprocess.Popen[bytes], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://{host}:{port}/healthz"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            resp = httpx.get(url, timeout=0.5)
            if resp.status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    return False


def _stop_proxy(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def run_wrapped_agent(
    agent: str,
    agent_args: list[str],
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    upstream: str | None = None,
    strict: bool = False,
    command_override: str | None = None,
) -> int:
    """Start a local VaultProxy, run ``agent`` with process-scoped base URL, and clean up."""
    spec = AGENT_SPECS.get(agent.lower())
    if spec is None:
        allowed = ", ".join(sorted({"claude", "claude-code", "codex"}))
        print(
            f"[FAIL] Unsupported agent '{agent}'. (Fix: choose one of: {allowed}.)",
            file=sys.stderr,
        )
        return 2

    executable = command_override or spec.binary
    resolved = shutil.which(executable)
    if not resolved and os.path.isfile(executable) and os.access(executable, os.X_OK):
        resolved = executable
    if not resolved:
        print(
            f"[FAIL] Agent executable '{executable}' was not found on PATH. "
            f"(Fix: install {spec.name} or pass it via PATH before running `vaultproxy wrap {spec.name}`.)",
            file=sys.stderr,
        )
        return 127

    chosen_port = find_free_port(host) if port == 0 else port
    target_upstream = upstream or os.getenv("UPSTREAM_BASE_URL") or spec.default_upstream
    proxy_base = f"http://{host}:{chosen_port}" + ("/v1" if spec.include_v1_suffix else "")

    proxy_env = os.environ.copy()
    proxy_env["UPSTREAM_BASE_URL"] = target_upstream
    if not proxy_env.get("UPSTREAM_API_KEY"):
        proxy_env["PASS_THROUGH_CLIENT_AUTH"] = "true"
    if strict:
        proxy_env["STRICT_MODE"] = "true"

    proxy_cmd = [
        sys.executable,
        "-m",
        "vaultproxy",
        "run",
        "--host",
        host,
        "--port",
        str(chosen_port),
        "--upstream",
        target_upstream,
    ]
    if strict:
        proxy_cmd.append("--strict")

    proxy_proc = subprocess.Popen(
        proxy_cmd,
        env=proxy_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        if not _wait_for_health(host, chosen_port, proxy_proc):
            err_tail = ""
            if proxy_proc.stderr is not None:
                try:
                    err_tail = proxy_proc.stderr.read().decode("utf-8", errors="replace").strip()[-400:]
                except OSError:
                    pass
            print(
                f"[FAIL] VaultProxy failed to start on {host}:{chosen_port}. "
                f"(Fix: run `vaultproxy doctor --port {chosen_port}` to diagnose. {err_tail})",
                file=sys.stderr,
            )
            return 1

        if spec.note:
            print(f"[INFO] {spec.note}", file=sys.stderr)
        print(
            f"[INFO] Wrapping {spec.name} with {spec.base_url_env}={proxy_base} -> {target_upstream}",
            file=sys.stderr,
        )

        child_env = os.environ.copy()
        child_env[spec.base_url_env] = proxy_base

        cmd = [resolved, *agent_args]
        try:
            completed = subprocess.run(cmd, env=child_env, check=False)
            return int(completed.returncode)
        except KeyboardInterrupt:
            return 130
        except OSError as exc:
            print(
                f"[FAIL] Could not execute '{resolved}' ({type(exc).__name__}). "
                "(Fix: verify the command exists and is executable.)",
                file=sys.stderr,
            )
            return 127
    finally:
        _stop_proxy(proxy_proc)
