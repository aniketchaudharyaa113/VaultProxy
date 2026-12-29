import argparse
import asyncio
import fnmatch
import os
import secrets
import socket
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vaultproxy import __version__


def _use_color(stream: object | None = None) -> bool:
    target = sys.stdout if stream is None else stream
    return (
        bool(getattr(target, "isatty", lambda: False)())
        and os.getenv("NO_COLOR") is None
        and os.getenv("TERM") != "dumb"
    )


def _tag(level: str, *, use_stderr: bool = False) -> str:
    stream = sys.stderr if use_stderr else sys.stdout
    label = f"[{level}]"
    if not _use_color(stream):
        return label
    colors = {"PASS": "32", "WARN": "33", "FAIL": "31", "INFO": "36"}
    code = colors.get(level)
    return f"\033[{code}m{label}\033[0m" if code else label


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultproxy",
        description="Local-first, OpenAI-compatible privacy proxy for LLM apps focused on Indian data",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. run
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

    # 2. init
    init_parser = subparsers.add_parser(
        "init", help="Initialize a new .env file with a secure random token"
    )
    init_parser.add_argument(
        "--preset",
        choices=("developer", "india", "us", "gdpr"),
        default=None,
        help="Configuration preset (developer, india, us, gdpr). Note: presets do not make anyone compliant.",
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
    check_parser.add_argument("--image", "-i", default=None, help="Image path to inspect with Antardhan vision masking")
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


_INIT_PRESETS: dict[str, dict[str, str]] = {
    "developer": {
        "VAULT_PROFILE": "development",
        "VAULT_LOCALES": "in,us,global",
        "STRICT_MODE": "false",
        "VAULT_TOOL_POLICY": "",
        "NON_TEXT_POLICY": "",
    },
    "india": {
        "VAULT_PROFILE": "production",
        "VAULT_LOCALES": "in,global",
        "STRICT_MODE": "true",
        "VAULT_TOOL_POLICY": "allowlist",
        "NON_TEXT_POLICY": "block",
    },
    "us": {
        "VAULT_PROFILE": "production",
        "VAULT_LOCALES": "us,global",
        "STRICT_MODE": "true",
        "VAULT_TOOL_POLICY": "allowlist",
        "NON_TEXT_POLICY": "block",
    },
    "gdpr": {
        "VAULT_PROFILE": "production",
        "VAULT_LOCALES": "eu,uk,es,global",
        "STRICT_MODE": "true",
        "VAULT_TOOL_POLICY": "allowlist",
        "NON_TEXT_POLICY": "block",
    },
}

_INIT_PROVIDERS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://localhost:11434/v1",
    "custom": "https://api.openai.com/v1",
}


def cmd_init(args: argparse.Namespace | None = None) -> int:
    env_path = Path(".env")
    if env_path.exists():
        print("[WARN] .env already exists; will not overwrite.")
        return 0

    preset = getattr(args, "preset", None) if args is not None else None
    provider = getattr(args, "provider", None) if args is not None else None
    region = getattr(args, "region", None) if args is not None else None
    interactive = bool(getattr(args, "interactive", False)) if args is not None else False

    if interactive:
        preset_in = input("Choose preset [developer/india/us/gdpr] (default: developer): ").strip().lower()
        preset = preset_in or "developer"
        if preset not in _INIT_PRESETS:
            print(
                f"{_tag('FAIL', use_stderr=True)} Unknown preset '{preset}'. "
                "(Fix: choose developer, india, us, or gdpr.)",
                file=sys.stderr,
            )
            return 1
        provider_in = input("Choose provider [openai/anthropic/gemini/ollama/custom] (default: openai): ").strip().lower()
        provider = provider_in or "openai"
        if provider not in _INIT_PROVIDERS:
            print(
                f"{_tag('FAIL', use_stderr=True)} Unknown provider '{provider}'. "
                "(Fix: choose openai, anthropic, gemini, ollama, or custom.)",
                file=sys.stderr,
            )
            return 1
        default_reg = _INIT_PRESETS[preset]["VAULT_LOCALES"]
        region_in = input(f"Locales (default: {default_reg}): ").strip()
        region = region_in or default_reg

    chosen_preset = preset or "developer"
    chosen_provider = provider or "openai"
    cfg = _INIT_PRESETS[chosen_preset]
    locales = region.strip() if region and region.strip() else cfg["VAULT_LOCALES"]
    upstream_url = _INIT_PROVIDERS[chosen_provider]

    token = secrets.token_urlsafe(32)
    from vaultproxy.config import Settings

    default_gemma_model = str(Settings.model_fields["GEMMA_MODEL"].default)
    template = f"""# VaultProxy Configuration
# Generated by `vaultproxy init` (preset: {chosen_preset}, provider: {chosen_provider})
# NOTE: A preset configures locale and strict defaults only; it does NOT make anyone compliant with any law or standard.

# Profile: development (default, permissive local dev) or production (strict checks)
VAULT_PROFILE={cfg["VAULT_PROFILE"]}

# Authentication token (required in production; minimum 24 characters)
VAULT_AUTH_TOKEN={token}

# Upstream OpenAI-compatible API base URL
UPSTREAM_BASE_URL={upstream_url}

# Upstream API key (leave empty when using client pass-through via `vaultproxy wrap`)
UPSTREAM_API_KEY=

# Active detector locale packs (comma-separated, or 'all')
VAULT_LOCALES={locales}

# Tool-call restore gate (empty defaults to allowlist in production, all + warning in development)
VAULT_TOOL_POLICY={cfg["VAULT_TOOL_POLICY"]}
VAULT_TOOL_ALLOWLIST=

# Non-text policy (empty defaults to block in production, allow in development)
NON_TEXT_POLICY={cfg["NON_TEXT_POLICY"]}

# SLM (Small Language Model) backend for contextual NER: off (default), ollama (local only)
GEMMA_BACKEND=off
GEMMA_MODEL={default_gemma_model}

# Fail-closed strict mode: returns 503 if SLM fails or input exceeds capacity
STRICT_MODE={cfg["STRICT_MODE"]}
"""
    env_path.write_text(template, encoding="utf-8")
    print(f"{_tag('PASS')} Generated .env with a secure random token (path: {env_path.resolve()})")
    print(f"  Preset: {chosen_preset} | Provider: {chosen_provider} | Locales: {locales}")
    print(
        f"{_tag('INFO')} Note: choosing a preset sets defaults only and does not make anyone compliant with any regulation."
    )
    print("\nNext steps:")
    print("  1. Set UPSTREAM_BASE_URL (and UPSTREAM_API_KEY if needed) in .env")
    print("  2. Check setup:  vaultproxy doctor")
    print("  3. Start proxy:  vaultproxy run --port 8000")
    print("  4. SDK snippet:  vaultproxy run --print-sdk-snippet python")
    return 0


def _cmd_check_image(args: argparse.Namespace) -> int:
    from vaultproxy.config import settings
    from vaultproxy.masking import MaskingEngine
    from vaultproxy.vault import RequestVault
    from vaultproxy.vision.ocr import VisionError
    from vaultproxy.vision.pipeline import process_image_bytes

    image_path = Path(args.image)
    if not image_path.exists() or not image_path.is_file():
        print(
            f"{_tag('FAIL', use_stderr=True)} Image file not found: {args.image} "
            "(Fix: verify the path exists and points to a readable image file.)",
            file=sys.stderr,
        )
        return 1

    try:
        raw_bytes = image_path.read_bytes()
    except OSError as exc:
        print(
            f"{_tag('FAIL', use_stderr=True)} Could not read image {args.image} ({type(exc).__name__}). "
            "(Fix: check file permissions.)",
            file=sys.stderr,
        )
        return 1
    if len(raw_bytes) > settings.VISION_MAX_IMAGE_BYTES:
        print(
            f"{_tag('FAIL', use_stderr=True)} Image size ({len(raw_bytes)} bytes) exceeds "
            f"VISION_MAX_IMAGE_BYTES ({settings.VISION_MAX_IMAGE_BYTES}). "
            "(Fix: resize/compress the image or raise VISION_MAX_IMAGE_BYTES.)",
            file=sys.stderr,
        )
        return 1

    vault = RequestVault()
    try:
        res = process_image_bytes(
            raw_bytes,
            vault,
            ocr_backend=settings.VISION_OCR_BACKEND,
            qr_scan=settings.VISION_QR_SCAN,
            redact_qr=settings.VISION_REDACT_QR,
            qr_policy=settings.VISION_QR_POLICY,
            self_verify=settings.VISION_SELF_VERIFY,
            strict_mode=False,
        )
    except VisionError as exc:
        print(
            f"{_tag('FAIL', use_stderr=True)} Vision inspection error: {exc} "
            "(Fix: install extras via 'pip install \"vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy\"' or verify the image is valid.)",
            file=sys.stderr,
        )
        return 1

    suspicious_qr = any(bool(flag.get("suspicious")) for flag in res.qr_flags)
    has_findings = bool(res.masked_entities or suspicious_qr or res.injection_flags)

    if getattr(args, "json", False):
        import json as _json

        masked_preview = MaskingEngine(vault).mask_text(res.ocr_text)
        output_data = {
            "detected": bool(res.masked_entities),
            "counts": res.masked_entities,
            "total_entities": sum(res.masked_entities.values()),
            "residual_leak_rate": round(res.residual_leak_rate, 4),
            "total_masked": res.total_masked,
            "recovered": res.recovered,
            "qr_flags": res.qr_flags,
            "injection_flags": res.injection_flags,
            "masked_output": masked_preview,
        }
        print(_json.dumps(output_data, indent=2))
    else:
        print("=== VaultProxy Vision Check (Dry Run) ===")
        if res.masked_entities:
            entities_summary = ", ".join(
                f"{k}: {v}" for k, v in sorted(res.masked_entities.items())
            )
            print(
                f"Detected entities ({sum(res.masked_entities.values())} total): {entities_summary}"
            )
        else:
            print("No sensitive entities detected.")

        print(
            f"Residual leak rate: {res.residual_leak_rate:.4f} ({res.recovered}/{res.total_masked} recovered)"
        )
        if res.qr_flags:
            print(f"QR flags ({len(res.qr_flags)}):")
            for qf in res.qr_flags:
                print(
                    f"  - type={qf.get('payload_type')} suspicious={qf.get('suspicious')} reasons={qf.get('reasons')}"
                )
        else:
            print("QR flags: none")

        if res.injection_flags:
            rules = ", ".join(str(f.get("rule", "")) for f in res.injection_flags)
            print(f"Injection flags ({len(res.injection_flags)}): {rules}")
        else:
            print("Injection flags: none")

    if getattr(args, "fail_on_secrets", False) and has_findings:
        return 1
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    if getattr(args, "image", None):
        return _cmd_check_image(args)

    from vaultproxy.masking import MaskingEngine
    from vaultproxy.vault import RequestVault

    vault = RequestVault()
    engine = MaskingEngine(vault)
    file_results: list[dict[str, str]] = []
    masked_text = ""

    if args.file:
        for f_str in args.file:
            file_path = Path(f_str)
            if not file_path.exists() or not file_path.is_file():
                print(
                    f"{_tag('FAIL', use_stderr=True)} File not found: {f_str} "
                    "(Fix: verify the path exists and is a regular file.)",
                    file=sys.stderr,
                )
                return 1
            try:
                raw_content = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                print(
                    f"{_tag('FAIL', use_stderr=True)} Could not read {f_str} ({type(exc).__name__}). "
                    "(Fix: ensure the file is readable UTF-8 text.)",
                    file=sys.stderr,
                )
                return 1
            file_results.append({"file": f_str, "masked_output": engine.mask_text(raw_content)})
        masked_text = (
            file_results[0]["masked_output"]
            if len(file_results) == 1
            else "\n".join(
                f"--- {item['file']} ---\n{item['masked_output']}" for item in file_results
            )
        )
    elif args.text:
        masked_text = engine.mask_text(args.text)
    elif not sys.stdin.isatty():
        masked_text = engine.mask_text(sys.stdin.read())
    else:
        print(
            f"{_tag('FAIL', use_stderr=True)} No input provided. "
            "(Fix: pass text, --file <path>, --image <path>, or pipe via stdin.)",
            file=sys.stderr,
        )
        return 1

    counts = vault.type_counts

    if getattr(args, "json", False):
        import json as _json

        output_data = {
            "detected": bool(counts),
            "counts": counts,
            "total_entities": sum(counts.values()),
            "masked_output": masked_text,
        }
        print(_json.dumps(output_data, indent=2))
    else:
        print("=== VaultProxy Check (Dry Run) ===")
        if counts:
            entities_summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
            print(f"Detected entities ({sum(counts.values())} total): {entities_summary}")
        else:
            print("No sensitive entities detected.")

        print("\n--- Masked Output ---")
        print(masked_text)

    if getattr(args, "fail_on_secrets", False) and counts:
        return 1
    return 0


def _load_ignore_patterns(ignore_file: Path) -> list[str]:
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
    except OSError:
        return []
    return patterns


def _match_ignore_pattern(rel_posix: str, is_dir: bool, pattern: str) -> bool:
    dir_only = pattern.endswith("/")
    pat = pattern.rstrip("/")
    if not pat:
        return False
    if dir_only and not is_dir:
        # Also ignore files nested underneath an ignored directory pattern.
        parts = rel_posix.split("/")[:-1]
        return any(
            fnmatch.fnmatch(seg, pat) or fnmatch.fnmatch("/".join(parts[: i + 1]), pat)
            for i, seg in enumerate(parts)
        )
    rel_norm = rel_posix.lstrip("./")
    basename = rel_norm.rsplit("/", 1)[-1]
    pat_norm = pat.lstrip("/")
    if "/" in pat_norm:
        return fnmatch.fnmatch(rel_norm, pat_norm)
    return fnmatch.fnmatch(basename, pat_norm)


def _is_ignored_path(rel_posix: str, is_dir: bool, patterns: list[str]) -> bool:
    ignored = False
    for pat in patterns:
        negated = pat.startswith("!")
        body = pat[1:] if negated else pat
        if body and _match_ignore_pattern(rel_posix, is_dir, body):
            ignored = not negated
    return ignored


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def cmd_scan(args: argparse.Namespace) -> int:
    raw_paths = getattr(args, "paths", None)
    if not raw_paths:
        raw_paths = [getattr(args, "path", ".")]

    files_to_scan: list[Path] = []
    skipped_files: list[dict[str, str]] = []
    seen_files: set[Path] = set()
    max_scan_bytes = 1048576

    ignore_dirs = {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "__pycache__",
    }
    scan_extensions = (
        ".env",
        ".json",
        ".yaml",
        ".yml",
        ".conf",
        ".properties",
        ".toml",
        ".ini",
        ".txt",
        ".cfg",
        ".cnf",
        ".xml",
        ".sh",
        ".bash",
        ".zsh",
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".go",
        ".java",
        ".rb",
        ".php",
        ".rs",
        ".cs",
        ".md",
        ".csv",
        ".sql",
        ".log",
    )
    scan_filenames = {"Dockerfile", "docker-compose.yml", "Podfile"}

    cwd_patterns = _load_ignore_patterns(Path.cwd() / ".vaultproxyignore")

    for p_str in raw_paths:
        scan_target = Path(p_str)
        if not scan_target.exists():
            print(f"[FAIL] Target path not found: {p_str}", file=sys.stderr)
            return 1

        if scan_target.is_file():
            try:
                rel_posix = scan_target.resolve().relative_to(Path.cwd().resolve()).as_posix()
            except ValueError:
                rel_posix = scan_target.name
            if cwd_patterns and _is_ignored_path(rel_posix, False, cwd_patterns):
                skipped_files.append({"path": str(scan_target), "reason": "ignored"})
                continue
            try:
                if scan_target.stat().st_size > max_scan_bytes:
                    skipped_files.append({"path": str(scan_target), "reason": "too_large"})
                    continue
            except OSError:
                skipped_files.append({"path": str(scan_target), "reason": "unreadable"})
                continue
            resolved = scan_target.resolve()
            if resolved not in seen_files:
                seen_files.add(resolved)
                files_to_scan.append(scan_target)
        else:
            root_patterns = _load_ignore_patterns(scan_target / ".vaultproxyignore")
            active_patterns = root_patterns if root_patterns else cwd_patterns
            for root, dirs, files in os.walk(scan_target):
                root_path = Path(root)
                kept_dirs: list[str] = []
                for d in dirs:
                    if d in ignore_dirs:
                        continue
                    rel_dir = (root_path / d).relative_to(scan_target).as_posix()
                    if active_patterns and _is_ignored_path(rel_dir, True, active_patterns):
                        skipped_files.append({"path": str(root_path / d), "reason": "ignored"})
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for file in files:
                    p = root_path / file
                    if not (
                        file.startswith(".env")
                        or file.endswith(scan_extensions)
                        or file in scan_filenames
                    ):
                        continue
                    rel_file = p.relative_to(scan_target).as_posix()
                    if active_patterns and _is_ignored_path(rel_file, False, active_patterns):
                        skipped_files.append({"path": str(p), "reason": "ignored"})
                        continue
                    try:
                        if p.stat().st_size > max_scan_bytes:
                            skipped_files.append({"path": str(p), "reason": "too_large"})
                            continue
                        resolved = p.resolve()
                        if resolved not in seen_files:
                            seen_files.add(resolved)
                            files_to_scan.append(p)
                    except OSError:
                        skipped_files.append({"path": str(p), "reason": "unreadable"})

    scanned_count = 0
    total_findings: dict[str, dict[str, int]] = {}
    total_entities_count = 0

    for file_path in files_to_scan:
        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            print(
                f"{_tag('WARN', use_stderr=True)} Skipping unreadable file {file_path} ({type(exc).__name__}).",
                file=sys.stderr,
            )
            skipped_files.append({"path": str(file_path), "reason": "unreadable"})
            continue
        if _is_binary_bytes(raw_bytes[:8192]):
            skipped_files.append({"path": str(file_path), "reason": "binary"})
            continue
        try:
            content = raw_bytes.decode("utf-8", errors="ignore")
        except UnicodeError as exc:
            print(
                f"{_tag('WARN', use_stderr=True)} Skipping unreadable file {file_path} ({type(exc).__name__}).",
                file=sys.stderr,
            )
            skipped_files.append({"path": str(file_path), "reason": "unreadable"})
            continue
        scanned_count += 1
        if not content.strip():
            continue
        from vaultproxy.masking import MaskingEngine
        from vaultproxy.vault import RequestVault

        vault = RequestVault()
        engine = MaskingEngine(vault)
        engine.mask_text(content)
        if vault.type_counts:
            total_findings[str(file_path)] = dict(vault.type_counts)
            total_entities_count += sum(vault.type_counts.values())

    if getattr(args, "json", False):
        import json as _json

        output_data: dict[str, object] = {
            "files_scanned": scanned_count,
            "files_with_findings": len(total_findings),
            "total_entities": total_entities_count,
            "skipped_count": len(skipped_files),
            "skipped_files": skipped_files,
            "findings": total_findings,
        }
        if scanned_count == 0:
            output_data["warning"] = "no_files_scanned"
        print(_json.dumps(output_data, indent=2))
    else:
        print(f"=== VaultProxy Scan ({scanned_count} files scanned) ===")
        if skipped_files:
            reason_counts: dict[str, int] = {}
            for item in skipped_files:
                r = item["reason"]
                reason_counts[r] = reason_counts.get(r, 0) + 1
            reason_summary = ", ".join(f"{k}: {v}" for k, v in sorted(reason_counts.items()))
            print(f"[INFO] Skipped {len(skipped_files)} path(s) ({reason_summary}).")
        if scanned_count == 0:
            print(
                f"{_tag('WARN')} No files were scanned. "
                "(Check target path, supported extensions, or .vaultproxyignore.)"
            )
        elif total_findings:
            print(f"[WARN] Sensitive entities found in {len(total_findings)} file(s):")
            for fpath, counts in sorted(total_findings.items()):
                summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
                print(f"  - {fpath}: {summary}")
        else:
            print("[PASS] No sensitive entities or credentials detected.")

    if getattr(args, "fail_on_secrets", False) and total_findings:
        return 1
    return 0


def _check_port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


async def run_doctor(port: int = 8000, *, json_output: bool = False) -> int:
    import httpx

    from vaultproxy.config import build_upstream_url, settings

    checks: list[dict[str, str]] = []
    notes: list[str] = []
    all_ok = True

    def _record(
        name: str,
        status: str,
        message: str,
        *,
        cause: str = "",
        fix: str = "",
    ) -> None:
        nonlocal all_ok
        entry: dict[str, str] = {"name": name, "status": status, "message": message}
        if cause:
            entry["cause"] = cause
        if fix:
            entry["fix"] = fix
        checks.append(entry)
        if status == "FAIL":
            all_ok = False

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):  # noqa: UP036
        _record("python_version", "PASS", f"Python version: {py_ver}")
    else:
        _record(
            "python_version",
            "FAIL",
            f"Python version: {py_ver} (Python >= 3.11 required)",
            cause=f"Running unsupported Python {py_ver}.",
            fix="Install Python 3.11 or 3.12 and recreate the virtual environment.",
        )

    # 2. Port free
    if _check_port_free("127.0.0.1", port):
        _record("port", "PASS", f"Port {port}: Free")
    else:
        _record(
            "port",
            "WARN",
            f"Port {port}: In use",
            cause=f"Another process is already bound to 127.0.0.1:{port}.",
            fix="Stop the process using that port or run `vaultproxy run --port <other_port>`.",
        )

    # 3. UPSTREAM_BASE_URL form & reachability
    upstream_url = settings.UPSTREAM_BASE_URL
    if upstream_url:
        parsed = urlparse(upstream_url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            _record("upstream_url", "PASS", f"UPSTREAM_BASE_URL format: Valid ({upstream_url})")
            models_url = build_upstream_url(upstream_url, "models")
            try:
                headers = {}
                if settings.UPSTREAM_API_KEY:
                    headers["Authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"
                async with httpx.AsyncClient(timeout=2.0) as client:
                    resp = await client.get(models_url, headers=headers)
                    if resp.status_code in (200, 401, 403):
                        _record("upstream_reachability", "PASS", f"Upstream endpoint responds (status {resp.status_code})")
                    else:
                        _record(
                            "upstream_reachability",
                            "WARN",
                            f"Upstream endpoint returned status {resp.status_code} at {models_url}",
                            cause=f"HTTP {resp.status_code} from {models_url}.",
                            fix="Verify UPSTREAM_BASE_URL points to a compatible API base URL.",
                        )
            except httpx.HTTPError as e:
                _record(
                    "upstream_reachability",
                    "WARN",
                    f"Upstream reachability probe failed: {type(e).__name__}",
                    cause=f"{type(e).__name__} contacting {models_url}.",
                    fix=f"Verify upstream is running and reachable at {models_url}.",
                )
        else:
            _record(
                "upstream_url",
                "FAIL",
                f"UPSTREAM_BASE_URL format invalid: {upstream_url}",
                cause="URL must use http:// or https:// and include a host.",
                fix="Set UPSTREAM_BASE_URL to e.g. https://api.openai.com/v1 in .env.",
            )
    else:
        _record(
            "upstream_url",
            "WARN",
            "UPSTREAM_BASE_URL is not set",
            cause="Missing UPSTREAM_BASE_URL configuration.",
            fix="Set UPSTREAM_BASE_URL in .env or pass --upstream to `vaultproxy run`.",
        )

    # 4. Upstream key present (never printed)
    if settings.UPSTREAM_API_KEY:
        _record("upstream_api_key", "PASS", "UPSTREAM_API_KEY is configured (value withheld)")
    else:
        _record("upstream_api_key", "INFO", "UPSTREAM_API_KEY is not set (optional for local upstreams or pass-through mode)")

    # 5. Auth token
    token = settings.VAULT_AUTH_TOKEN
    is_prod = settings.VAULT_PROFILE.lower() == "production"
    if token:
        if len(token) >= 24:
            _record("vault_auth_token", "PASS", f"VAULT_AUTH_TOKEN configured ({len(token)} chars)")
        else:
            _record(
                "vault_auth_token",
                "FAIL",
                f"VAULT_AUTH_TOKEN too short ({len(token)} chars; min 24 required).",
                cause=f"Token length {len(token)} is below the 24-character minimum.",
                fix="Run `vaultproxy init` or set a random VAULT_AUTH_TOKEN (>= 24 chars).",
            )
    else:
        if is_prod:
            _record(
                "vault_auth_token",
                "FAIL",
                "VAULT_AUTH_TOKEN required in production profile",
                cause="VAULT_PROFILE=production requires client authentication.",
                fix="Set VAULT_AUTH_TOKEN (>= 24 chars) in .env or your environment.",
            )
        else:
            _record("vault_auth_token", "INFO", "VAULT_AUTH_TOKEN not set (development profile allows unauthenticated access)")

    # 6. SLM reachable & model check
    backend = settings.GEMMA_BACKEND.lower()
    if backend == "off":
        _record("slm_backend", "PASS", "GEMMA_BACKEND=off (rules-only mode, offline)")
    elif backend == "ollama":
        ollama_url = settings.OLLAMA_URL.rstrip("/")
        try:
            t_start = time.perf_counter()
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(f"{ollama_url}/api/tags")
                t_latency = (time.perf_counter() - t_start) * 1000.0
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                model_present = any(settings.GEMMA_MODEL in name for name in models)
                if model_present:
                    _record(
                        "slm_backend",
                        "PASS",
                        f"Ollama reachable at {ollama_url}, model '{settings.GEMMA_MODEL}' installed (latency: {t_latency:.1f}ms)",
                    )
                else:
                    _record(
                        "slm_backend",
                        "WARN",
                        f"Ollama reachable, but model '{settings.GEMMA_MODEL}' not found.",
                        cause=f"Model '{settings.GEMMA_MODEL}' is missing from Ollama /api/tags.",
                        fix=f"Run `ollama pull {settings.GEMMA_MODEL}` or change GEMMA_MODEL.",
                    )

                concurrency = getattr(settings, "GEMMA_CONCURRENCY_LIMIT", 4)
                latency_sec = max(t_latency / 1000.0, 0.05)
                est_throughput = concurrency / latency_sec
                notes.append(
                    f"SLM concurrency limit: {concurrency} slots, estimated max throughput: {est_throughput:.1f} req/s"
                )
                if settings.STRICT_MODE:
                    _record(
                        "slm_strict_capacity",
                        "WARN",
                        "STRICT_MODE is ON: requests exceeding SLM throughput will return 503.",
                        cause="Fail-closed strict mode rejects SLM queue timeouts.",
                        fix="Scale GEMMA_CONCURRENCY_LIMIT or disable STRICT_MODE if soft degradation is acceptable.",
                    )
            else:
                _record(
                    "slm_backend",
                    "WARN",
                    f"Ollama returned status {resp.status_code} at {ollama_url}",
                    cause=f"Unexpected HTTP {resp.status_code} from local Ollama.",
                    fix="Check Ollama logs or switch GEMMA_BACKEND=off.",
                )
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            _record(
                "slm_backend",
                "WARN",
                f"Ollama unreachable at {ollama_url}: {type(e).__name__}",
                cause=f"{type(e).__name__} contacting {ollama_url}.",
                fix="Start Ollama or set GEMMA_BACKEND=off.",
            )
    elif backend == "gemini":
        _record(
            "slm_backend",
            "FAIL",
            "GEMMA_BACKEND=gemini has been removed because it sent unmasked text to Google.",
            cause="Remote SLM backend leaked unmasked text before masking.",
            fix="Switch GEMMA_BACKEND=ollama (local) or GEMMA_BACKEND=off.",
        )
    else:
        _record(
            "slm_backend",
            "FAIL",
            f"Unknown GEMMA_BACKEND: {backend} (allowed: off, ollama)",
            cause=f"Unsupported GEMMA_BACKEND value '{backend}'.",
            fix="Set GEMMA_BACKEND to 'off' or 'ollama'.",
        )

    # 7. Vision subsystem status
    if settings.VISION_ENABLED:
        import importlib.util

        has_pil = importlib.util.find_spec("PIL") is not None
        has_rapid = importlib.util.find_spec("rapidocr_onnxruntime") is not None
        if has_pil and (settings.VISION_OCR_BACKEND != "rapidocr" or has_rapid):
            _record(
                "vision",
                "PASS",
                f"VISION_ENABLED=true (backend={settings.VISION_OCR_BACKEND}, self_verify={settings.VISION_SELF_VERIFY}, qr_scan={settings.VISION_QR_SCAN})",
            )
        else:
            _record(
                "vision",
                "WARN",
                "VISION_ENABLED=true but optional vision dependencies are missing",
                cause="Required OCR/image packages are not installed.",
                fix='Install extras with `pip install "vaultproxy[vision]"` or set VISION_ENABLED=false.',
            )
    else:
        _record(
            "vision",
            "INFO",
            f"VISION_ENABLED=false (images governed by NON_TEXT_POLICY={settings.effective_non_text_policy})",
        )

    # 8. Production profile checks
    if is_prod:
        prod_issues = []
        if settings.DEMO_MODE:
            prod_issues.append("DEMO_MODE=true is forbidden in production.")
        placeholder_substrings = ["your_", "changeme", "example", "token_here", "1234567890"]
        if token and any(s in token.lower() for s in placeholder_substrings):
            prod_issues.append(f"VAULT_AUTH_TOKEN contains placeholder text: '{token[:8]}...'")
        if prod_issues:
            _record(
                "production_profile",
                "FAIL",
                "; ".join(prod_issues),
                cause="One or more production safety constraints were violated.",
                fix="Set DEMO_MODE=false and generate a random VAULT_AUTH_TOKEN with `vaultproxy init`.",
            )
        else:
            _record("production_profile", "PASS", "Production profile validation checks passed")

    if json_output:
        import json as _json

        payload = {
            "ok": all_ok,
            "port": port,
            "profile": settings.VAULT_PROFILE,
            "locales": settings.VAULT_LOCALES,
            "tool_policy": settings.effective_tool_policy,
            "checks": checks,
            "notes": notes,
        }
        print(_json.dumps(payload, indent=2))
        return 0 if all_ok else 1

    print("=== VaultProxy Doctor Diagnostics ===")
    for c in checks:
        line = f"{_tag(c['status'])} {c['message']}"
        if "fix" in c:
            line += f" (Fix hint: {c['fix']})"
        print(line)
    for note in notes:
        print(f"{_tag('INFO')} {note}")

    print("--------------------------------------")
    if all_ok:
        print("Doctor Result: PASS (System ready for VaultProxy)")
        print(f"Next: vaultproxy run --port {port}  (or print a client snippet: vaultproxy run --print-sdk-snippet python)")
        if settings.DEMO_MODE:
            print(f"Demo Workbench: http://127.0.0.1:{port}/demo/console/")
        return 0
    print("Doctor Result: ISSUES FOUND (See fix hints above)")
    return 1


def cmd_doctor(args: argparse.Namespace) -> int:
    return asyncio.run(
        run_doctor(port=args.port, json_output=bool(getattr(args, "json", False)))
    )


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


def cmd_run(args: argparse.Namespace) -> int:
    snippet_lang = getattr(args, "print_sdk_snippet", None)
    if snippet_lang:
        template = _SDK_SNIPPETS[snippet_lang]
        print(template.format(host=args.host, port=args.port), end="")
        return 0

    import uvicorn

    from vaultproxy.config import reload_settings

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
    if args.workers < 1:
        print(
            f"{_tag('FAIL', use_stderr=True)} --workers must be >= 1 (got {args.workers}).",
            file=sys.stderr,
        )
        return 1

    if args.upstream or args.strict:
        try:
            reload_settings()
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1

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
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    import json as _json

    from vaultproxy.stats import export_summary, snapshot

    data: dict[str, object]
    if getattr(args, "url", None):
        import httpx

        from vaultproxy.config import settings

        try:
            headers = {}
            if settings.VAULT_AUTH_TOKEN:
                if settings.PASS_THROUGH_CLIENT_AUTH:
                    headers[settings.VAULT_AUTH_HEADER] = settings.VAULT_AUTH_TOKEN
                else:
                    headers["Authorization"] = f"Bearer {settings.VAULT_AUTH_TOKEN}"
            resp = httpx.get(args.url, headers=headers, timeout=5.0)
            resp.raise_for_status()
            fetched = resp.json()
            if not isinstance(fetched, dict):
                raise ValueError("Expected JSON object from /stats endpoint.")
            data = fetched
        except (httpx.HTTPError, ValueError) as exc:
            print(
                f"{_tag('FAIL', use_stderr=True)} Could not fetch stats from {args.url} ({type(exc).__name__}). "
                "(Fix: verify the proxy is running and VAULT_AUTH_TOKEN matches if enabled.)",
                file=sys.stderr,
            )
            return 1
    elif getattr(args, "file", None):
        counts_by_type: dict[str, int] = {}
        scanned = 0
        for f_str in args.file:
            p = Path(f_str)
            if not p.is_file():
                print(
                    f"{_tag('FAIL', use_stderr=True)} File not found: {f_str} "
                    "(Fix: verify the path exists and is readable.)",
                    file=sys.stderr,
                )
                return 1
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                print(
                    f"{_tag('FAIL', use_stderr=True)} Could not read {f_str} ({type(exc).__name__}). "
                    "(Fix: check file permissions.)",
                    file=sys.stderr,
                )
                return 1
            from vaultproxy.masking import MaskingEngine
            from vaultproxy.vault import RequestVault

            vault = RequestVault()
            MaskingEngine(vault).mask_text(text)
            for k, v in vault.type_counts.items():
                counts_by_type[k] = counts_by_type.get(k, 0) + v
            scanned += 1
        data = {
            "total_requests": scanned,
            "degraded_requests": 0,
            "tools_withheld": 0,
            "total_masked": sum(counts_by_type.values()),
            "counts_by_type": dict(sorted(counts_by_type.items())),
        }
    else:
        data = snapshot()

    # Enforce counts-only invariant even for remote/exported payloads.
    raw_counts = data.get("counts_by_type")
    safe_counts: dict[str, int] = {}
    if isinstance(raw_counts, dict):
        for k, v in sorted(raw_counts.items()):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                safe_counts[str(k)] = v

    def _safe_int(val: Any) -> int:
        return val if isinstance(val, int) and not isinstance(val, bool) else 0

    summary = {
        "total_requests": _safe_int(data.get("total_requests")),
        "degraded_requests": _safe_int(data.get("degraded_requests")),
        "tools_withheld": _safe_int(data.get("tools_withheld")),
        "total_masked": sum(safe_counts.values()),
        "counts_by_type": safe_counts,
    }

    if getattr(args, "export", None):
        export_summary(Path(args.export), summary)

    if getattr(args, "json", False):
        print(_json.dumps(summary, indent=2))
    else:
        print("=== VaultProxy Masked Counts (no raw values) ===")
        print(f"Requests/items: {summary['total_requests']} | Total masked: {summary['total_masked']} | Degraded: {summary['degraded_requests']} | Tools withheld: {summary['tools_withheld']}")
        if safe_counts:
            for ent_type, cnt in safe_counts.items():
                print(f"  - {ent_type}: {cnt}")
        else:
            print("  (no entities recorded)")
        if getattr(args, "export", None):
            print(f"{_tag('PASS')} Exported counts-only summary to {args.export}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    import vaultproxy.config as _cfg

    if _cfg.config_error is not None and args.command not in ("version", "init"):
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
    elif args.command == "doctor":
        return cmd_doctor(args)
    elif args.command == "wrap":
        from vaultproxy.wrap import run_wrapped_agent

        passthrough = list(args.agent_args or [])
        if passthrough and passthrough[0] == "--":
            passthrough = passthrough[1:]
        return run_wrapped_agent(
            args.agent,
            passthrough,
            port=args.port,
            upstream=args.upstream,
            strict=args.strict,
        )
    elif args.command == "stats":
        return cmd_stats(args)
    elif args.command == "run":
        return cmd_run(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
