"""Process-scoped coding-agent wrapper (`vaultproxy wrap <agent>`)."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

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
        note=(
            "Passes -c openai_base_url and --disable enable_request_compression so Codex "
            "routes plaintext /v1/responses through VaultProxy (refuses non-openai providers)."
        ),
    ),
}


CHATGPT_CODEX_UPSTREAM = "https://chatgpt.com/backend-api/codex"


def _codex_auth_path() -> Path:
    codex_home = os.getenv("CODEX_HOME")
    base = Path(codex_home) if codex_home else Path.home() / ".codex"
    return base / "auth.json"


def _is_loopback_upstream(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_allowed_chatgpt_upstream(url: str, *, allow_loopback: bool = False) -> bool:
    """Allow ChatGPT OAuth tokens strictly to ``https://chatgpt.com/backend-api/codex``."""
    parsed = urlparse(url.strip())
    if not parsed.hostname:
        return False
    host = parsed.hostname.strip().strip("[]").lower()
    path = parsed.path or ""
    if parsed.scheme == "https" and host == "chatgpt.com":
        return path == "/backend-api/codex" or path.startswith("/backend-api/codex/")
    if allow_loopback and _is_loopback_upstream(url):
        return True
    return False


def _detect_codex_login_mode(*, auth_path: Path | None = None) -> str:
    """Classify Codex login mode without reading, storing, or printing any token value."""
    if os.getenv("CODEX_API_KEY", "").strip():
        return "apikey"
    path = auth_path if auth_path is not None else _codex_auth_path()
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return "unknown"
        if not isinstance(raw, dict):
            return "unknown"
        mode = raw.get("auth_mode")
        del raw
        if isinstance(mode, str):
            norm = mode.strip().lower()
            if norm in ("chatgpt", "chatgpt_auth_tokens"):
                return "chatgpt"
            if norm in ("apikey", "api_key"):
                return "apikey"
        return "unknown"
    if os.getenv("OPENAI_API_KEY", "").strip():
        return "apikey"
    return "none"


def _codex_config_path() -> Path:
    codex_home = os.getenv("CODEX_HOME")
    base = Path(codex_home) if codex_home else Path.home() / ".codex"
    return base / "config.toml"


def _validate_codex_wrap(
    agent_args: list[str],
    *,
    config_path: Path | None = None,
) -> str | None:
    """Return an error message if Codex config/flags could bypass VaultProxy."""
    cfg_path = config_path if config_path is not None else _codex_config_path()
    if cfg_path.exists():
        try:
            data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            return (
                f"Cannot read Codex config at {cfg_path} ({type(exc).__name__}); "
                "refusing to launch Codex unprotected. "
                "(Fix: repair or move config.toml, or point CODEX_HOME at a clean directory.)"
            )
        if data.get("openai_base_url") is not None:
            return (
                "Codex config sets openai_base_url explicitly; refusing to launch Codex with conflicting routing. "
                "(Fix: remove openai_base_url from config.toml so VaultProxy controls it.)"
            )
        model_providers = data.get("model_providers")
        if isinstance(model_providers, dict):
            openai_cfg = model_providers.get("openai")
            if isinstance(openai_cfg, dict) and openai_cfg.get("base_url") is not None:
                return (
                    "Codex config sets model_providers.openai.base_url; refusing to launch Codex unprotected. "
                    "(Fix: remove the base_url override from config.toml.)"
                )
        provider = data.get("model_provider")
        if provider is not None and provider != "openai":
            return (
                f"Codex config sets model_provider={provider!r}; -c openai_base_url only "
                "overrides the built-in 'openai' provider, so traffic would bypass VaultProxy. "
                "(Fix: set model_provider='openai' or configure your custom provider's base_url to VaultProxy.)"
            )
        profile_name = data.get("profile")
        if isinstance(profile_name, str) and profile_name:
            profiles = data.get("profiles")
            if isinstance(profiles, dict):
                active_profile = profiles.get(profile_name)
                if isinstance(active_profile, dict):
                    prof_provider = active_profile.get("model_provider")
                    if prof_provider is not None and prof_provider != "openai":
                        return (
                            f"Codex active profile {profile_name!r} sets model_provider={prof_provider!r}; "
                            "refusing to launch Codex unprotected. "
                            "(Fix: set model_provider='openai' or remove the profile override.)"
                        )

    blocked_flags = {"--oss", "--local-provider", "--remote", "--profile", "-p", "--config-file"}
    i = 0
    while i < len(agent_args):
        arg = agent_args[i]
        if arg == "--":
            break
        flag_name = arg.split("=", 1)[0]
        if flag_name in blocked_flags or (arg.startswith("-p") and len(arg) > 2 and not arg.startswith("--")):
            return (
                f"Refusing to wrap Codex with '{flag_name}': it can bypass -c openai_base_url "
                "and send traffic outside VaultProxy. "
                "(Fix: remove that flag or configure the target provider explicitly to use VaultProxy.)"
            )
        if arg in ("-c", "--config") and i + 1 < len(agent_args):
            override = agent_args[i + 1]
            i += 1
        elif arg.startswith("--config="):
            override = arg.split("=", 1)[1]
        elif arg.startswith("-c") and len(arg) > 2:
            override = arg[2:].lstrip("=")
        else:
            override = ""
        if override and "=" in override:
            raw_key = override.split("=", 1)[0].strip()
            try:
                parsed_override = tomllib.loads(f"{raw_key} = true\n")
                flat_keys: list[str] = []

                def _collect_keys(d: dict[str, object], target: list[str], prefix: str = "") -> None:
                    for k, v in d.items():
                        full = f"{prefix}.{k.lower()}" if prefix else k.lower()
                        target.append(full)
                        if isinstance(v, dict):
                            _collect_keys(v, target, full)

                _collect_keys(parsed_override, flat_keys)
            except tomllib.TOMLDecodeError:
                return (
                    f"Refusing to wrap Codex with unparseable override '{raw_key}'. "
                    "(Fix: remove that -c/--config override so VaultProxy controls routing.)"
                )
            for norm_key in flat_keys:
                if (
                    norm_key in ("openai_base_url", "model_provider", "model_providers", "profile")
                    or norm_key.startswith("model_providers.")
                    or norm_key.startswith("profiles.")
                ):
                    return (
                        f"Refusing to wrap Codex with override '{raw_key}': it conflicts with VaultProxy routing. "
                        "(Fix: remove that -c/--config override so VaultProxy controls routing.)"
                    )
        i += 1
    return None


def build_agent_command(
    spec: AgentWrapSpec,
    resolved: str,
    proxy_base: str,
    agent_args: list[str],
) -> list[str]:
    """Build the subprocess command line for the wrapped agent."""
    if spec.name == "codex":
        return [
            resolved,
            "-c",
            f'openai_base_url="{proxy_base}"',
            "--disable",
            "enable_request_compression",
            *agent_args,
        ]
    return [resolved, *agent_args]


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
    protect_env: str | None = None,
    dry_run: bool = False,
    allowlist_exact: str = "",
    block_types: str = "",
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

    if block_types:
        from vaultproxy.config import normalize_block_types

        try:
            block_types = normalize_block_types(block_types)
        except ValueError as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 2

    resolved_protect_env: str | None = None
    if protect_env is not None:
        from vaultproxy.config import settings
        from vaultproxy.known_secrets import validate_protect_env_file

        resolved_env, env_count, env_err = validate_protect_env_file(protect_env)
        if env_err is not None or resolved_env is None:
            print(f"[FAIL] {env_err}", file=sys.stderr)
            return 1
        resolved_protect_env = resolved_env
        if env_count == 0:
            print(
                f"[WARN] --protect-env loaded 0 eligible secret(s) from {protect_env} "
                f"(check VAULT_KNOWN_SECRETS_MIN_LEN={settings.VAULT_KNOWN_SECRETS_MIN_LEN}).",
                file=sys.stderr,
            )
        else:
            print(
                f"[INFO] Protecting {env_count} value(s) in memory from {protect_env} "
                "(never logged or persisted).",
                file=sys.stderr,
            )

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

    chatgpt_mode = False
    allow_loopback_upstream = os.getenv("VAULT_ALLOW_LOOPBACK_UPSTREAM") == "1"
    if spec.name == "codex":
        validation_err = _validate_codex_wrap(agent_args)
        if validation_err is not None:
            print(f"[FAIL] {validation_err}", file=sys.stderr)
            return 2
        login_mode = _detect_codex_login_mode()
        if login_mode == "unknown":
            print(
                "[FAIL] Could not reliably determine Codex login mode from auth.json. "
                "Refusing to risk forwarding an unknown token to the wrong host. "
                "(Fix: use an OpenAI API key via OPENAI_API_KEY or CODEX_API_KEY instead of ChatGPT login.)",
                file=sys.stderr,
            )
            return 2
        if login_mode == "chatgpt":
            chatgpt_mode = True
            candidate_upstream = upstream or os.getenv("UPSTREAM_BASE_URL") or CHATGPT_CODEX_UPSTREAM
            if not _is_allowed_chatgpt_upstream(
                candidate_upstream, allow_loopback=allow_loopback_upstream
            ):
                print(
                    f"[FAIL] Codex is using ChatGPT login; ChatGPT tokens may only be forwarded to "
                    f"{CHATGPT_CODEX_UPSTREAM} (refusing '{candidate_upstream}'). "
                    "(Fix: omit --upstream to use chatgpt.com, or switch to an API key via OPENAI_API_KEY / CODEX_API_KEY.)",
                    file=sys.stderr,
                )
                return 2
            if allow_loopback_upstream and _is_loopback_upstream(candidate_upstream):
                print(
                    "[WARN] VAULT_ALLOW_LOOPBACK_UPSTREAM=1 is active: forwarding ChatGPT-mode Codex traffic to loopback only.",
                    file=sys.stderr,
                )

    chosen_port = find_free_port(host) if port == 0 else port
    default_up = CHATGPT_CODEX_UPSTREAM if chatgpt_mode else spec.default_upstream
    target_upstream = upstream or os.getenv("UPSTREAM_BASE_URL") or default_up
    proxy_base = f"http://{host}:{chosen_port}" + ("/v1" if spec.include_v1_suffix else "")

    proxy_env = os.environ.copy()
    proxy_env["UPSTREAM_BASE_URL"] = target_upstream
    proxy_env["VAULT_SERVER_BIND_HOST"] = host
    if not proxy_env.get("UPSTREAM_API_KEY"):
        proxy_env["PASS_THROUGH_CLIENT_AUTH"] = "true"
    if strict:
        proxy_env["STRICT_MODE"] = "true"
    proxy_env["VAULT_DRY_RUN"] = "true" if dry_run else "false"
    proxy_env["VAULT_ALLOWLIST_EXACT"] = allowlist_exact
    proxy_env["VAULT_BLOCK_TYPES"] = block_types
    if chatgpt_mode:
        proxy_env["VAULT_CHATGPT_HOST_ONLY"] = "1"
        if allow_loopback_upstream:
            proxy_env["VAULT_ALLOW_LOOPBACK_UPSTREAM"] = "1"
    else:
        proxy_env.pop("VAULT_CHATGPT_HOST_ONLY", None)
    if resolved_protect_env is not None:
        proxy_env["VAULT_KNOWN_SECRETS_FILE"] = resolved_protect_env

    if dry_run:
        print(
            "[WARN] DRY-RUN MODE ACTIVE — NOTHING IS PROTECTED. Outbound requests are sent unmasked.",
            file=sys.stderr,
        )
    if allowlist_exact:
        al_count = len([x for x in allowlist_exact.split(",") if x.strip()])
        print(
            f"[WARN] Allowlist active: {al_count} exact value(s) will NOT be masked (weakens protection).",
            file=sys.stderr,
        )
    if block_types:
        print(
            f"[INFO] Block mode active: requests containing {block_types} return HTTP 400.",
            file=sys.stderr,
        )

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
    stderr_tail: deque[str] = deque(maxlen=64)

    def _drain_stderr() -> None:
        if proxy_proc.stderr is None:
            return
        try:
            for raw_line in proxy_proc.stderr:
                stderr_tail.append(raw_line.decode("utf-8", errors="replace"))
        except OSError:
            pass

    drain_thread = threading.Thread(target=_drain_stderr, daemon=True)
    drain_thread.start()
    try:
        if not _wait_for_health(host, chosen_port, proxy_proc):
            drain_thread.join(timeout=1.0)
            err_tail = "".join(stderr_tail).strip()[-400:]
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
        for internal_key in (
            "VAULT_KNOWN_SECRETS_FILE",
            "VAULT_DRY_RUN",
            "VAULT_ALLOWLIST_EXACT",
            "VAULT_BLOCK_TYPES",
            "VAULT_CHATGPT_HOST_ONLY",
            "VAULT_ALLOW_LOOPBACK_UPSTREAM",
        ):
            child_env.pop(internal_key, None)
        child_env[spec.base_url_env] = proxy_base

        cmd = build_agent_command(spec, resolved, proxy_base, agent_args)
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
