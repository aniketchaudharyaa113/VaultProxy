"""VaultProxy CLI parser and subcommand dispatcher."""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from vaultproxy import __version__
from vaultproxy.cli_doctor import _check_port_free, cmd_doctor, run_doctor
from vaultproxy.cli_init import _INIT_PRESETS, _INIT_PROVIDERS, cmd_init
from vaultproxy.cli_output import _tag, _use_color
from vaultproxy.cli_scan import (
    _cmd_check_image,
    _is_binary_bytes,
    _is_ignored_path,
    _load_ignore_patterns,
    _match_ignore_pattern,
    cmd_check,
    cmd_scan,
)
from vaultproxy.cli_stats import cmd_stats

__all__ = [
    "_INIT_PRESETS",
    "_INIT_PROVIDERS",
    "_check_port_free",
    "_cmd_check_image",
    "_is_binary_bytes",
    "_is_ignored_path",
    "_load_ignore_patterns",
    "_match_ignore_pattern",
    "_tag",
    "_use_color",
    "build_parser",
    "cmd_check",
    "cmd_doctor",
    "cmd_init",
    "cmd_run",
    "cmd_scan",
    "cmd_start",
    "cmd_stats",
    "cmd_version",
    "main",
    "run_doctor",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultproxy",
        description="Local-first, OpenAI-compatible privacy proxy for LLM apps",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. start (zero-.env loopback quick start)
    start_parser = subparsers.add_parser(
        "start",
        help="Start VaultProxy on loopback with no .env; your app keeps its own API key",
    )
    start_parser.add_argument(
        "--provider",
        required=True,
        choices=("openai", "anthropic", "gemini", "openrouter", "ollama"),
        help="Target LLM provider (openai, anthropic, gemini, openrouter, or ollama)",
    )
    start_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback host to bind (default: 127.0.0.1; non-loopback is refused)",
    )
    start_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Local port to bind (default: 8000)",
    )
    start_parser.add_argument(
        "--strict", action="store_true", help="Enable STRICT_MODE"
    )
    start_parser.add_argument(
        "--protect-env",
        metavar="FILE",
        default=None,
        help="Load secret values from FILE into the in-memory known-secrets guard (never logged or persisted)",
    )
    start_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be masked without changing outbound requests (NOTHING IS PROTECTED)",
    )
    start_parser.add_argument(
        "--allowlist",
        action="append",
        default=None,
        metavar="VALUE",
        help="Exact literal value never to mask (repeatable; weakens protection; count only shown)",
    )
    start_parser.add_argument(
        "--allowlist-file",
        default=None,
        metavar="FILE",
        help="File containing exact literal values never to mask (one per line; # comments ignored)",
    )
    start_parser.add_argument(
        "--block-types",
        default=None,
        metavar="TYPES",
        help="Refuse requests containing these types (HTTP 400): 'high-risk', 'all', or comma-separated (e.g. SECRET,CARD,PAN)",
    )

    # 1b. run
    run_parser = subparsers.add_parser("run", help="Start the VaultProxy server")
    run_parser.add_argument(
        "--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)"
    )
    run_parser.add_argument(
        "--port", type=int, default=8000, help="Port to bind (default: 8000)"
    )
    run_parser.add_argument(
        "--upstream", default=None, help="Override UPSTREAM_BASE_URL"
    )
    run_parser.add_argument(
        "--strict", action="store_true", help="Enable STRICT_MODE"
    )
    run_parser.add_argument(
        "--workers", type=int, default=1, help="Number of worker processes (default: 1)"
    )
    run_parser.add_argument(
        "--print-sdk-snippet",
        choices=("python", "node", "curl"),
        default=None,
        help="Print a minimal client snippet for python, node, or curl and exit",
    )
    run_parser.add_argument(
        "--allow-unauthenticated-bind",
        action="store_true",
        help="Allow binding to a non-loopback host without VAULT_AUTH_TOKEN even when UPSTREAM_API_KEY is set",
    )
    run_parser.add_argument(
        "--protect-env",
        metavar="FILE",
        default=None,
        help="Load secret values from FILE into the in-memory known-secrets guard (never logged or persisted)",
    )
    run_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be masked without changing outbound requests (NOTHING IS PROTECTED)",
    )
    run_parser.add_argument(
        "--allowlist",
        action="append",
        default=None,
        metavar="VALUE",
        help="Exact literal value never to mask (repeatable; weakens protection; count only shown)",
    )
    run_parser.add_argument(
        "--allowlist-file",
        default=None,
        metavar="FILE",
        help="File containing exact literal values never to mask (one per line; # comments ignored)",
    )
    run_parser.add_argument(
        "--block-types",
        default=None,
        metavar="TYPES",
        help="Refuse requests containing these types (HTTP 400): 'high-risk', 'all', or comma-separated (e.g. SECRET,CARD,PAN)",
    )

    # 2. init
    init_parser = subparsers.add_parser(
        "init", help="Initialize a new .env file with a secure random token"
    )
    init_parser.add_argument(
        "--preset",
        choices=("developer", "india", "us", "gdpr", "agent-safe"),
        default=None,
        help="Configuration preset (developer, india, us, gdpr, agent-safe). Note: presets do not make anyone compliant.",
    )
    init_parser.add_argument(
        "--provider",
        choices=("openai", "anthropic", "gemini", "ollama", "custom"),
        default=None,
        help="Upstream LLM provider preset",
    )
    init_parser.add_argument(
        "--region",
        default=None,
        help="Override VAULT_LOCALES (comma-separated, e.g. in,us,global or all)",
    )
    init_parser.add_argument(
        "--interactive",
        action="store_true",
        help="Interactively choose preset, provider, and regions",
    )

    # 3. doctor
    doctor_parser = subparsers.add_parser(
        "doctor", help="Run system diagnostics and check configuration health"
    )
    doctor_parser.add_argument(
        "--port", type=int, default=8000, help="Port to verify (default: 8000)"
    )
    doctor_parser.add_argument(
        "--json", action="store_true", help="Output diagnostics in JSON format"
    )

    # 4. check
    check_parser = subparsers.add_parser(
        "check",
        help="Dry-run sensitive data detection on text, a file, or an image without an upstream call",
    )
    check_parser.add_argument("text", nargs="?", default=None, help="Text to scan and mask")
    check_parser.add_argument(
        "--file",
        "-f",
        nargs="+",
        action="extend",
        default=None,
        help="One or more file paths containing text to scan and mask",
    )
    check_parser.add_argument(
        "--image",
        "-i",
        default=None,
        help="Image path to inspect with Antardhan vision masking",
    )
    check_parser.add_argument(
        "--fail-on-secrets",
        "--strict",
        action="store_true",
        help="Exit with code 1 if sensitive entities are detected",
    )
    check_parser.add_argument(
        "--json", action="store_true", help="Output results in JSON format"
    )

    # 5. scan
    scan_parser = subparsers.add_parser(
        "scan", help="Scan files or directories for secrets, PII, and credentials"
    )
    scan_parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Paths to files or directories to scan (default: current directory)",
    )
    scan_parser.add_argument(
        "--fail-on-secrets",
        "--strict",
        action="store_true",
        help="Exit with code 1 if sensitive entities are detected",
    )
    scan_parser.add_argument(
        "--json", action="store_true", help="Output results in JSON format"
    )
    scan_parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only staged git index blobs (never prints secret values)",
    )
    scan_parser.add_argument(
        "--allow-unscanned",
        action="store_true",
        help="Allow exit 0 even when staged binary, unreadable, or oversized (>20 MB) files could not be scanned",
    )
    scan_parser.add_argument(
        "--block-types",
        default=None,
        help="Comma-separated entity types to block on --fail-on-secrets, or 'high-risk' (default for --staged: blocks secrets & IDs, warns on contact/network) or 'all' (overrides VAULT_SCAN_BLOCK_TYPES)",
    )

    # 5b. hook
    hook_parser = subparsers.add_parser(
        "hook", help="Install or remove the VaultProxy staged git pre-commit hook"
    )
    hook_sub = hook_parser.add_subparsers(dest="hook_action", required=True)
    hook_install = hook_sub.add_parser(
        "install", help="Install a pre-commit hook that scans only staged git content"
    )
    hook_install.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing non-VaultProxy pre-commit hook",
    )
    hook_install.add_argument(
        "--block-types",
        default=None,
        help="Blocking policy embedded in hook ('high-risk', 'all', or comma-separated entity types)",
    )
    hook_sub.add_parser(
        "uninstall", help="Remove a VaultProxy-managed pre-commit hook"
    )

    # 6. wrap
    wrap_parser = subparsers.add_parser(
        "wrap",
        help="Start VaultProxy locally, run a coding agent pointed at it, and clean up on exit",
    )
    wrap_parser.add_argument(
        "agent",
        choices=("claude", "claude-code", "codex"),
        help="Agent CLI to wrap (claude, claude-code, or codex)",
    )
    wrap_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Local proxy port (default: 0 for an ephemeral free port)",
    )
    wrap_parser.add_argument(
        "--upstream",
        default=None,
        help="Override UPSTREAM_BASE_URL for the wrapped session",
    )
    wrap_parser.add_argument(
        "--strict",
        action="store_true",
        help="Enable STRICT_MODE for the wrapped session",
    )
    wrap_parser.add_argument(
        "--protect-env",
        metavar="FILE",
        default=None,
        help="Load secret values from FILE into the proxy's in-memory known-secrets guard",
    )
    wrap_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be masked without changing outbound requests (NOTHING IS PROTECTED)",
    )
    wrap_parser.add_argument(
        "--allowlist",
        action="append",
        default=None,
        metavar="VALUE",
        help="Exact literal value never to mask (repeatable; weakens protection; count only shown)",
    )
    wrap_parser.add_argument(
        "--allowlist-file",
        default=None,
        metavar="FILE",
        help="File containing exact literal values never to mask (one per line; # comments ignored)",
    )
    wrap_parser.add_argument(
        "--block-types",
        default=None,
        metavar="TYPES",
        help="Refuse requests containing these types (HTTP 400): 'high-risk', 'all', or comma-separated (e.g. SECRET,CARD,PAN)",
    )
    wrap_parser.add_argument(
        "agent_args",
        nargs=argparse.REMAINDER,
        help="Arguments passed through to the agent CLI (use -- before flags)",
    )

    # 7. stats
    stats_parser = subparsers.add_parser(
        "stats",
        help="Display or export counts-only masked entity statistics (no raw values)",
    )
    stats_parser.add_argument(
        "--file",
        "-f",
        nargs="+",
        action="extend",
        default=None,
        help="Optional local files to analyze for counts-only summary",
    )
    stats_parser.add_argument(
        "--url",
        default=None,
        help="Optional local VaultProxy /stats URL to fetch counts from",
    )
    stats_parser.add_argument(
        "--export",
        default=None,
        help="Write the counts-only JSON summary to this file path",
    )
    stats_parser.add_argument(
        "--json",
        action="store_true",
        help="Output counts-only summary in JSON format",
    )

    # 8. version
    subparsers.add_parser("version", help="Print VaultProxy version")

    return parser


def cmd_version() -> int:
    print(f"vaultproxy {__version__}")
    return 0


_SDK_SNIPPETS: dict[str, str] = {
    "python": """from openai import OpenAI

client = OpenAI(base_url="http://{host}:{port}/v1", api_key="local-dev-token")
raw = client.chat.completions.with_raw_response.create(
    model="gpt-4o",
    messages=[{{"role": "user", "content": "Sample PAN ABCPB1234F"}}],
)
print("X-Vault-Report:", raw.headers.get("x-vault-report"))
print(raw.parse().choices[0].message.content)
""",
    "node": """const res = await fetch("http://{host}:{port}/v1/chat/completions", {{
  method: "POST",
  headers: {{ "Content-Type": "application/json" }},
  body: JSON.stringify({{
    model: "gpt-4o",
    messages: [{{ role: "user", content: "Sample PAN ABCPB1234F" }}],
  }}),
}});
console.log("X-Vault-Report:", res.headers.get("x-vault-report"));
console.log(await res.json());
""",
    "curl": """curl -i -X POST http://{host}:{port}/v1/chat/completions \\
  -H "Content-Type: application/json" \\
  -d '{{"model":"gpt-4o","messages":[{{"role":"user","content":"Sample PAN ABCPB1234F"}}]}}'
""",
}


def _is_loopback_host(host: str) -> bool:
    clean = host.strip().strip("[]").lower()
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


_START_PROVIDERS: dict[str, tuple[str, str, bool, bool, str]] = {
    # provider -> (upstream_base_url, client_env_var, include_v1_suffix, passthrough_auth, key_note)
    "openai": (
        "https://api.openai.com/v1",
        "OPENAI_BASE_URL",
        True,
        True,
        "Keep your OPENAI_API_KEY in your app.",
    ),
    "anthropic": (
        "https://api.anthropic.com/v1",
        "ANTHROPIC_BASE_URL",
        False,
        True,
        "Keep your ANTHROPIC_API_KEY in your app (no /v1 suffix — SDKs append /v1/messages).",
    ),
    "gemini": (
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "OPENAI_BASE_URL",
        True,
        True,
        "Keep your GEMINI_API_KEY in your OpenAI-compatible client.",
    ),
    "openrouter": (
        "https://openrouter.ai/api/v1",
        "OPENAI_BASE_URL",
        True,
        True,
        "Keep your OPENROUTER_API_KEY in your app.",
    ),
    "ollama": (
        "http://127.0.0.1:11434/v1",
        "OPENAI_BASE_URL",
        True,
        False,
        "Ollama needs no API key (OpenAI SDKs accept api_key='ollama').",
    ),
}


def _dotenv_has_upstream(env_path: Path) -> bool:
    if os.getenv("VAULT_IGNORE_DOTENV") == "1" or not env_path.is_file():
        return False
    try:
        raw = env_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if stripped.startswith("UPSTREAM_BASE_URL") and "=" in stripped:
            key, val = stripped.split("=", 1)
            if key.strip() == "UPSTREAM_BASE_URL" and val.strip().strip("\"'"):
                return True
    return False


def _is_upstream_configured(args_upstream: str | None) -> bool:
    if args_upstream and args_upstream.strip():
        return True
    if os.getenv("UPSTREAM_BASE_URL", "").strip():
        return True
    return _dotenv_has_upstream(Path(".env"))


def _format_host_for_url(host: str) -> str:
    clean = host.strip().strip("[]")
    return f"[{clean}]" if ":" in clean else clean


def _apply_protect_env(protect_env: str, min_len: int) -> str | None:
    from vaultproxy.known_secrets import (
        clear_known_secrets_cache,
        validate_protect_env_file,
    )

    resolved_env, env_count, env_err = validate_protect_env_file(protect_env)
    if env_err is not None or resolved_env is None:
        return env_err or "Invalid --protect-env file."
    os.environ["VAULT_KNOWN_SECRETS_FILE"] = resolved_env
    clear_known_secrets_cache()
    if env_count == 0:
        print(
            f"{_tag('WARN', use_stderr=True)} --protect-env loaded 0 eligible secret(s) "
            f"from {protect_env} (check VAULT_KNOWN_SECRETS_MIN_LEN={min_len}).",
            file=sys.stderr,
        )
    else:
        print(
            f"{_tag('INFO', use_stderr=True)} Protecting {env_count} value(s) in memory "
            f"from {protect_env} (never logged or persisted).",
            file=sys.stderr,
        )
    return None


def _resolve_allowlist_args(
    args: argparse.Namespace,
) -> tuple[str | None, int, str | None]:
    """Return ``(csv_or_none, count, error_or_none)`` without echoing raw values."""
    cli_vals = getattr(args, "allowlist", None) or []
    allow_file = getattr(args, "allowlist_file", None)
    if not cli_vals and allow_file is None:
        return None, 0, None

    entries: list[str] = []
    for raw_item in cli_vals:
        for piece in raw_item.split(","):
            clean = piece.strip()
            if clean:
                entries.append(clean)

    if allow_file is not None:
        path = Path(allow_file)
        if not path.exists():
            return None, 0, f"Allowlist file not found: {allow_file} (Fix: verify the path exists.)"
        if not path.is_file():
            return None, 0, f"Allowlist path is not a regular file: {allow_file}"
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return None, 0, f"Could not read allowlist file {allow_file} ({type(exc).__name__})."
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(stripped)

    unique = list(dict.fromkeys(entries))
    return ",".join(unique), len(unique), None


def _print_policy_banner(
    *,
    dry_run: bool,
    allowlist_count: int,
    block_types: str,
) -> None:
    if dry_run:
        print(
            f"{_tag('WARN')} DRY-RUN MODE ACTIVE — NOTHING IS PROTECTED. "
            "Outbound requests are sent unmasked.",
            flush=True,
        )
    if allowlist_count > 0:
        print(
            f"{_tag('WARN')} Allowlist active: {allowlist_count} exact value(s) "
            "will NOT be masked (weakens protection).",
            flush=True,
        )
    if block_types:
        print(
            f"{_tag('INFO')} Block mode active: requests containing {block_types} return HTTP 400.",
            flush=True,
        )


def cmd_start(args: argparse.Namespace) -> int:
    if not _is_loopback_host(args.host):
        print(
            f"{_tag('FAIL', use_stderr=True)} Refusing to bind 'vaultproxy start' to non-loopback host '{args.host}'. "
            "VaultProxy never forwards client API keys unless bound to loopback (127.0.0.1, ::1, or localhost). "
            "(Fix: omit --host or pass --host 127.0.0.1.)",
            file=sys.stderr,
        )
        return 1

    import uvicorn

    from vaultproxy.config import (
        normalize_block_types,
        reload_settings,
        settings,
    )

    allow_csv, allow_count, allow_err = _resolve_allowlist_args(args)
    if allow_err is not None:
        print(f"{_tag('FAIL', use_stderr=True)} {allow_err}", file=sys.stderr)
        return 1

    raw_block = getattr(args, "block_types", None) or ""
    try:
        norm_block = normalize_block_types(raw_block)
    except ValueError as exc:
        print(f"{_tag('FAIL', use_stderr=True)} {exc}", file=sys.stderr)
        return 1

    dry_run_flag = bool(getattr(args, "dry_run", False))
    upstream_url, env_var, include_v1, passthrough, key_note = _START_PROVIDERS[args.provider]
    os.environ["VAULT_IGNORE_DOTENV"] = "1"
    os.environ["UPSTREAM_BASE_URL"] = upstream_url
    os.environ["UPSTREAM_API_KEY"] = ""
    os.environ["VAULT_AUTH_TOKEN"] = ""
    os.environ["VAULT_PROFILE"] = "development"
    os.environ["VAULT_ALLOWED_HOSTS"] = ""
    os.environ["PASS_THROUGH_CLIENT_AUTH"] = "true" if passthrough else "false"
    os.environ["STRICT_MODE"] = "true" if args.strict else "false"
    os.environ["VAULT_DRY_RUN"] = "true" if dry_run_flag else "false"
    os.environ["VAULT_ALLOWLIST_EXACT"] = allow_csv or ""
    os.environ["VAULT_BLOCK_TYPES"] = norm_block

    protect_env = getattr(args, "protect_env", None)
    if protect_env is not None:
        env_err = _apply_protect_env(protect_env, settings.VAULT_KNOWN_SECRETS_MIN_LEN)
        if env_err is not None:
            print(f"{_tag('FAIL', use_stderr=True)} {env_err}", file=sys.stderr)
            return 1

    try:
        reload_settings()
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    url_host = _format_host_for_url(args.host)
    client_base = f"http://{url_host}:{args.port}" + ("/v1" if include_v1 else "")
    print(f"{_tag('PASS')} VaultProxy started locally (no .env required)", flush=True)
    print(f"  Provider:  {args.provider} -> {upstream_url} (live session untested unless verified)", flush=True)
    print(f"  Listening: http://{url_host}:{args.port} (loopback only)", flush=True)
    print(f"  Copy this line (POSIX):      export {env_var}={client_base}", flush=True)
    print(f"  Copy this line (PowerShell): $env:{env_var}=\"{client_base}\"", flush=True)
    print(f"  Note: {key_note}", flush=True)
    _print_policy_banner(
        dry_run=dry_run_flag,
        allowlist_count=allow_count,
        block_types=norm_block,
    )
    print(
        f"{_tag('INFO')} Loopback blocks remote callers and cross-site browser requests, "
        "not other local OS users on a shared host (see docs/LOCAL_AUTH_DESIGN.md).",
        flush=True,
    )

    prev_bind_host = os.environ.get("VAULT_SERVER_BIND_HOST")
    os.environ["VAULT_SERVER_BIND_HOST"] = args.host
    try:
        uvicorn.run("vaultproxy.server:app", host=args.host, port=args.port, workers=1)
    except OSError as exc:
        print(
            f"{_tag('FAIL', use_stderr=True)} Failed to bind {args.host}:{args.port} ({type(exc).__name__}). "
            "(Fix: pick another --port or stop the process already using it.)",
            file=sys.stderr,
        )
        return 1
    finally:
        if prev_bind_host is None:
            os.environ.pop("VAULT_SERVER_BIND_HOST", None)
        else:
            os.environ["VAULT_SERVER_BIND_HOST"] = prev_bind_host
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    snippet_lang = getattr(args, "print_sdk_snippet", None)
    if snippet_lang:
        template = _SDK_SNIPPETS[snippet_lang]
        print(template.format(host=args.host, port=args.port), end="")
        return 0

    import uvicorn

    from vaultproxy.config import reload_settings, settings

    if args.workers < 1:
        print(
            f"{_tag('FAIL', use_stderr=True)} --workers must be >= 1 (got {args.workers}).",
            file=sys.stderr,
        )
        return 1

    if not _is_upstream_configured(args.upstream):
        print(
            f"{_tag('FAIL', use_stderr=True)} UPSTREAM_BASE_URL is not configured "
            "(no --upstream flag, environment variable, or .env entry found).\n"
            "  Quick start (no .env, keep your own key): vaultproxy start --provider openai\n"
            "    (also supports: anthropic, gemini, openrouter, ollama)\n"
            "  Config file setup:                        vaultproxy init\n"
            "  Explicit upstream URL:                    vaultproxy run --upstream https://api.openai.com/v1",
            file=sys.stderr,
        )
        return 1

    if args.upstream:
        parsed = urlparse(args.upstream)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            print(
                f"{_tag('FAIL', use_stderr=True)} Invalid --upstream URL '{args.upstream}'. "
                "(Fix: pass an http:// or https:// base URL such as https://api.openai.com/v1.)",
                file=sys.stderr,
            )
            return 1
        os.environ["UPSTREAM_BASE_URL"] = args.upstream
    if args.strict:
        os.environ["STRICT_MODE"] = "true"
    dry_run_arg = bool(getattr(args, "dry_run", False))
    if dry_run_arg:
        os.environ["VAULT_DRY_RUN"] = "true"
    allow_csv, _allow_count, allow_err = _resolve_allowlist_args(args)
    if allow_err is not None:
        print(f"{_tag('FAIL', use_stderr=True)} {allow_err}", file=sys.stderr)
        return 1
    if allow_csv is not None:
        os.environ["VAULT_ALLOWLIST_EXACT"] = allow_csv
    block_arg = getattr(args, "block_types", None)
    if block_arg is not None:
        from vaultproxy.config import normalize_block_types

        try:
            os.environ["VAULT_BLOCK_TYPES"] = normalize_block_types(block_arg)
        except ValueError as exc:
            print(f"{_tag('FAIL', use_stderr=True)} {exc}", file=sys.stderr)
            return 1
    protect_env = getattr(args, "protect_env", None)
    if protect_env is not None:
        env_err = _apply_protect_env(protect_env, settings.VAULT_KNOWN_SECRETS_MIN_LEN)
        if env_err is not None:
            print(f"{_tag('FAIL', use_stderr=True)} {env_err}", file=sys.stderr)
            return 1

    if (
        args.upstream
        or args.strict
        or dry_run_arg
        or allow_csv is not None
        or block_arg is not None
        or protect_env is not None
    ):
        try:
            reload_settings()
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    from vaultproxy.config import parse_exact_allowlist

    _print_policy_banner(
        dry_run=bool(settings.VAULT_DRY_RUN),
        allowlist_count=len(parse_exact_allowlist(settings.VAULT_ALLOWLIST_EXACT)),
        block_types=settings.VAULT_BLOCK_TYPES,
    )

    if not _is_loopback_host(args.host) and settings.PASS_THROUGH_CLIENT_AUTH:
        print(
            f"{_tag('FAIL', use_stderr=True)} Refusing to bind {args.host} with PASS_THROUGH_CLIENT_AUTH=true. "
            "VaultProxy never forwards client API keys unless bound to loopback (127.0.0.1, ::1, or localhost). "
            "(Fix: bind 127.0.0.1, or disable PASS_THROUGH_CLIENT_AUTH and set UPSTREAM_API_KEY + VAULT_AUTH_TOKEN.)",
            file=sys.stderr,
        )
        return 1

    if not _is_loopback_host(args.host) and not settings.VAULT_AUTH_TOKEN:
        override = bool(
            getattr(args, "allow_unauthenticated_bind", False)
            or settings.VAULT_ALLOW_UNAUTH_BIND
        )
        if settings.UPSTREAM_API_KEY and not override:
            print(
                f"{_tag('FAIL', use_stderr=True)} Refusing to bind {args.host} without VAULT_AUTH_TOKEN "
                "while UPSTREAM_API_KEY is configured (any network client could use your provider key). "
                "(Fix: bind 127.0.0.1, set VAULT_AUTH_TOKEN, or pass --allow-unauthenticated-bind / "
                "set VAULT_ALLOW_UNAUTH_BIND=true to override.)",
                file=sys.stderr,
            )
            return 1
        print(
            f"{_tag('WARN', use_stderr=True)} Binding {args.host} without VAULT_AUTH_TOKEN; "
            "clients on reachable networks can access VaultProxy without authentication.",
            file=sys.stderr,
        )

    prev_bind_host = os.environ.get("VAULT_SERVER_BIND_HOST")
    os.environ["VAULT_SERVER_BIND_HOST"] = args.host

    try:
        uvicorn.run(
            "vaultproxy.server:app",
            host=args.host,
            port=args.port,
            workers=args.workers,
        )
    except OSError as exc:
        print(
            f"{_tag('FAIL', use_stderr=True)} Failed to bind {args.host}:{args.port} ({type(exc).__name__}). "
            "(Fix: pick another --port or stop the process already using it.)",
            file=sys.stderr,
        )
        return 1
    finally:
        if prev_bind_host is None:
            os.environ.pop("VAULT_SERVER_BIND_HOST", None)
        else:
            os.environ["VAULT_SERVER_BIND_HOST"] = prev_bind_host
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wrap_after_double_dash: list[str] = []
    if raw_argv and raw_argv[0] == "wrap" and "--" in raw_argv:
        # Split before argparse.REMAINDER can swallow a leading '--' token.
        dd_idx = raw_argv.index("--")
        wrap_after_double_dash = raw_argv[dd_idx + 1 :]
        raw_argv = raw_argv[:dd_idx]
    args = parser.parse_args(raw_argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "scan" and getattr(args, "staged", False):
        os.environ["VAULT_IGNORE_DOTENV"] = "1"
        from vaultproxy.config import reload_settings

        try:
            reload_settings()
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    import vaultproxy.config as _cfg

    if _cfg.config_error is not None and args.command not in ("version", "init", "hook", "start") and not (
        args.command == "scan" and getattr(args, "staged", False)
    ):
        print(_cfg.config_error, file=sys.stderr)
        return 1

    if args.command == "version":
        return cmd_version()
    elif args.command == "init":
        return cmd_init(args)
    elif args.command == "check":
        return cmd_check(args)
    elif args.command == "scan":
        return cmd_scan(args)
    elif args.command == "hook":
        from vaultproxy.cli_scan import cmd_hook

        return cmd_hook(args)
    elif args.command == "doctor":
        return cmd_doctor(args)
    elif args.command == "wrap":
        from vaultproxy.config import normalize_block_types
        from vaultproxy.wrap import run_wrapped_agent

        raw_passthrough = list(args.agent_args or [])
        port_val = int(args.port)
        seen_port = port_val != 0
        upstream_val: str | None = args.upstream
        seen_upstream = upstream_val is not None
        strict_val = bool(args.strict)
        dry_run_val = bool(args.dry_run)
        protect_env: str | None = args.protect_env
        seen_protect_env = protect_env is not None
        block_types_raw: str | None = args.block_types
        seen_block_types = block_types_raw is not None
        allowlist_vals: list[str] = list(args.allowlist or [])
        allowlist_file: str | None = args.allowlist_file
        seen_allowlist_file = allowlist_file is not None

        def _take_val(flag: str, inline: str | None, idx: int) -> tuple[str | None, int]:
            if inline is not None:
                return inline, 1
            if idx + 1 >= len(raw_passthrough):
                print(
                    f"{_tag('FAIL', use_stderr=True)} {flag} requires a value.",
                    file=sys.stderr,
                )
                return None, 0
            return raw_passthrough[idx + 1], 2

        passthrough: list[str] = []
        i = 0
        while i < len(raw_passthrough):
            tok = raw_passthrough[i]
            if tok == "--":
                passthrough.extend(raw_passthrough[i + 1 :])
                break

            matched = False
            for flag in (
                "--protect-env",
                "--upstream",
                "--block-types",
                "--allowlist",
                "--allowlist-file",
                "--port",
            ):
                if tok == flag or tok.startswith(flag + "="):
                    matched = True
                    inline_v = tok.split("=", 1)[1] if "=" in tok else None
                    val, step = _take_val(flag, inline_v, i)
                    if val is None:
                        return 2
                    if flag == "--protect-env":
                        if seen_protect_env:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Duplicate --protect-env flag; specify one secrets file.",
                                file=sys.stderr,
                            )
                            return 2
                        protect_env = val
                        seen_protect_env = True
                    elif flag == "--upstream":
                        if seen_upstream:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Duplicate --upstream flag; specify one URL.",
                                file=sys.stderr,
                            )
                            return 2
                        upstream_val = val
                        seen_upstream = True
                    elif flag == "--block-types":
                        if seen_block_types:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Duplicate --block-types flag; specify one policy.",
                                file=sys.stderr,
                            )
                            return 2
                        block_types_raw = val
                        seen_block_types = True
                    elif flag == "--allowlist":
                        allowlist_vals.append(val)
                    elif flag == "--allowlist-file":
                        if seen_allowlist_file:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Duplicate --allowlist-file flag; specify one file.",
                                file=sys.stderr,
                            )
                            return 2
                        allowlist_file = val
                        seen_allowlist_file = True
                    elif flag == "--port":
                        if seen_port:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Duplicate --port flag.",
                                file=sys.stderr,
                            )
                            return 2
                        try:
                            port_val = int(val)
                        except ValueError:
                            print(
                                f"{_tag('FAIL', use_stderr=True)} Invalid --port value '{val}'.",
                                file=sys.stderr,
                            )
                            return 2
                        if not (0 <= port_val <= 65535):
                            print(
                                f"{_tag('FAIL', use_stderr=True)} --port must be between 0 and 65535.",
                                file=sys.stderr,
                            )
                            return 2
                        seen_port = True
                    i += step
                    break
            if matched:
                continue
            if tok == "--strict":
                strict_val = True
                i += 1
                continue
            if tok == "--dry-run":
                dry_run_val = True
                i += 1
                continue
            passthrough.append(tok)
            i += 1
        if wrap_after_double_dash:
            passthrough.extend(wrap_after_double_dash)

        allow_ns = argparse.Namespace(
            allowlist=allowlist_vals or None,
            allowlist_file=allowlist_file,
        )
        allow_csv, _allow_count, allow_err = _resolve_allowlist_args(allow_ns)
        if allow_err is not None:
            print(f"{_tag('FAIL', use_stderr=True)} {allow_err}", file=sys.stderr)
            return 2

        try:
            norm_block = normalize_block_types(block_types_raw or "")
        except ValueError as exc:
            print(f"{_tag('FAIL', use_stderr=True)} {exc}", file=sys.stderr)
            return 2

        return run_wrapped_agent(
            args.agent,
            passthrough,
            port=port_val,
            upstream=upstream_val,
            strict=strict_val,
            protect_env=protect_env,
            dry_run=dry_run_val,
            allowlist_exact=allow_csv or "",
            block_types=norm_block,
        )
    elif args.command == "stats":
        return cmd_stats(args)
    elif args.command == "start":
        return cmd_start(args)
    elif args.command == "run":
        return cmd_run(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
