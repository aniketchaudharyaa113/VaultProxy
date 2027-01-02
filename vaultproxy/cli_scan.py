"""`vaultproxy check` and `vaultproxy scan` CLI command implementations."""

from __future__ import annotations

import argparse
import fnmatch
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

from vaultproxy.cli_output import _tag

_HOOK_MARKER = "# vaultproxy-managed-hook"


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
            "(Fix: install extras via 'pip install \"vaultproxy[vision]\"' or verify the image is valid.)",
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


def _git_output(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        check=False,
    )


def _load_staged_ignore_patterns(repo_root: Path, rel_posix: str) -> list[str]:
    patterns = _load_ignore_patterns(repo_root / ".vaultproxyignore")
    parts = rel_posix.split("/")[:-1]
    cur = repo_root
    for seg in parts:
        cur = cur / seg
        local = cur / ".vaultproxyignore"
        if local.is_file():
            patterns = patterns + _load_ignore_patterns(local)
    return patterns


def _emit_scan_report(
    *,
    args: argparse.Namespace,
    scanned_count: int,
    skipped_files: list[dict[str, str]],
    total_findings: dict[str, dict[str, int]],
    total_entities_count: int,
    staged: bool = False,
) -> int:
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
        if staged:
            output_data["staged"] = True
        if scanned_count == 0:
            output_data["warning"] = "no_files_scanned"
        print(_json.dumps(output_data, indent=2))
    else:
        label = "VaultProxy Staged Scan" if staged else "VaultProxy Scan"
        print(f"=== {label} ({scanned_count} files scanned) ===")
        if skipped_files:
            reason_counts: dict[str, int] = {}
            for item in skipped_files:
                r = item["reason"]
                reason_counts[r] = reason_counts.get(r, 0) + 1
            reason_summary = ", ".join(f"{k}: {v}" for k, v in sorted(reason_counts.items()))
            print(f"[INFO] Skipped {len(skipped_files)} path(s) ({reason_summary}).")
        if scanned_count == 0:
            msg = (
                "No staged files were scanned."
                if staged
                else "No files were scanned. (Check target path, supported extensions, or .vaultproxyignore.)"
            )
            print(f"{_tag('WARN')} {msg}")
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


def _scan_staged(args: argparse.Namespace) -> int:
    """Scan only staged git index blobs; never reads worktree contents or prints secrets."""
    top = _git_output("rev-parse", "--show-toplevel")
    if top.returncode != 0:
        print(
            f"{_tag('FAIL', use_stderr=True)} Not inside a git repository. "
            "(Fix: run `vaultproxy scan --staged` from inside a git working tree.)",
            file=sys.stderr,
        )
        return 1
    repo_root = Path(top.stdout.decode("utf-8", errors="surrogateescape").strip())

    diff = _git_output(
        "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", cwd=repo_root
    )
    if diff.returncode != 0:
        print(
            f"{_tag('FAIL', use_stderr=True)} Failed listing staged files from git index. "
            "(Fix: verify git is installed and the repository index is readable.)",
            file=sys.stderr,
        )
        return 1

    raw_entries = [e for e in diff.stdout.split(b"\x00") if e]
    max_scan_bytes = 1048576
    scanned_count = 0
    skipped_files: list[dict[str, str]] = []
    total_findings: dict[str, dict[str, int]] = {}
    total_entities_count = 0

    for entry in raw_entries:
        rel_posix = entry.decode("utf-8", errors="surrogateescape").replace("\\", "/")
        patterns = _load_staged_ignore_patterns(repo_root, rel_posix)
        if patterns and _is_ignored_path(rel_posix, False, patterns):
            skipped_files.append({"path": rel_posix, "reason": "ignored"})
            continue

        blob = _git_output("show", f":0:{rel_posix}", cwd=repo_root)
        if blob.returncode != 0:
            skipped_files.append({"path": rel_posix, "reason": "unreadable"})
            continue
        raw_bytes = blob.stdout
        if len(raw_bytes) > max_scan_bytes:
            skipped_files.append({"path": rel_posix, "reason": "too_large"})
            continue
        if _is_binary_bytes(raw_bytes[:8192]):
            skipped_files.append({"path": rel_posix, "reason": "binary"})
            continue
        content = raw_bytes.decode("utf-8", errors="ignore")
        scanned_count += 1
        if not content.strip():
            continue

        from vaultproxy.masking import MaskingEngine
        from vaultproxy.vault import RequestVault

        vault = RequestVault()
        MaskingEngine(vault).mask_text(content)
        if vault.type_counts:
            total_findings[rel_posix] = dict(vault.type_counts)
            total_entities_count += sum(vault.type_counts.values())

    return _emit_scan_report(
        args=args,
        scanned_count=scanned_count,
        skipped_files=skipped_files,
        total_findings=total_findings,
        total_entities_count=total_entities_count,
        staged=True,
    )


def cmd_hook(args: argparse.Namespace) -> int:
    """Install or remove a VaultProxy-managed staged git pre-commit hook."""
    hooks_proc = _git_output("rev-parse", "--git-path", "hooks")
    if hooks_proc.returncode != 0:
        print(
            f"{_tag('FAIL', use_stderr=True)} Not inside a git repository. "
            "(Fix: run `vaultproxy hook install` from inside a git repository.)",
            file=sys.stderr,
        )
        return 1
    hooks_dir = Path(hooks_proc.stdout.decode("utf-8", errors="replace").strip())
    hook_path = hooks_dir / "pre-commit"
    action = getattr(args, "hook_action", "")

    if action == "install":
        if hook_path.exists():
            existing = hook_path.read_text(encoding="utf-8", errors="ignore")
            if _HOOK_MARKER not in existing and not getattr(args, "force", False):
                print(
                    f"{_tag('FAIL', use_stderr=True)} Refusing to overwrite existing pre-commit hook at {hook_path}. "
                    "(Fix: pass --force to replace it, or call `vaultproxy scan --staged --fail-on-secrets` from it.)",
                    file=sys.stderr,
                )
                return 1
        hooks_dir.mkdir(parents=True, exist_ok=True)
        py_exec = shlex.quote(sys.executable.replace("\\", "/"))
        script = (
            "#!/usr/bin/env sh\n"
            f"{_HOOK_MARKER}\n"
            "# Checks only staged git content and never prints secret values.\n"
            f"exec {py_exec} -m vaultproxy scan --staged --fail-on-secrets\n"
        )
        hook_path.write_text(script, encoding="utf-8", newline="\n")
        if os.name != "nt":
            mode = hook_path.stat().st_mode
            hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(
            f"{_tag('PASS')} Installed VaultProxy pre-commit hook at {hook_path} "
            "(checks staged content only; never prints secret values)."
        )
        return 0

    if action == "uninstall":
        if not hook_path.exists():
            print(f"[INFO] No pre-commit hook found at {hook_path}.")
            return 0
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if _HOOK_MARKER not in existing:
            print(
                f"{_tag('FAIL', use_stderr=True)} Refusing to remove non-VaultProxy pre-commit hook at {hook_path}.",
                file=sys.stderr,
            )
            return 1
        hook_path.unlink()
        print(f"{_tag('PASS')} Removed VaultProxy pre-commit hook at {hook_path}.")
        return 0

    print(f"{_tag('FAIL', use_stderr=True)} Unknown hook action: {action}", file=sys.stderr)
    return 2


def cmd_scan(args: argparse.Namespace) -> int:
    if getattr(args, "staged", False):
        return _scan_staged(args)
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
            root_ignore = scan_target / ".vaultproxyignore"
            active_patterns = _load_ignore_patterns(root_ignore) if root_ignore.is_file() else cwd_patterns
            dir_patterns_map: dict[Path, list[str]] = {scan_target: active_patterns}
            for root, dirs, files in os.walk(scan_target):
                root_path = Path(root)
                parent_patterns = dir_patterns_map.get(root_path.parent, active_patterns)
                local_ignore = root_path / ".vaultproxyignore"
                if root_path != scan_target and local_ignore.is_file():
                    current_patterns = parent_patterns + _load_ignore_patterns(local_ignore)
                else:
                    current_patterns = active_patterns if root_path == scan_target else parent_patterns
                dir_patterns_map[root_path] = current_patterns
                kept_dirs: list[str] = []
                for d in dirs:
                    if d in ignore_dirs:
                        continue
                    rel_dir = (root_path / d).relative_to(scan_target).as_posix()
                    if current_patterns and _is_ignored_path(rel_dir, True, current_patterns):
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
                    if current_patterns and _is_ignored_path(rel_file, False, current_patterns):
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

    return _emit_scan_report(
        args=args,
        scanned_count=scanned_count,
        skipped_files=skipped_files,
        total_findings=total_findings,
        total_entities_count=total_entities_count,
        staged=False,
    )
