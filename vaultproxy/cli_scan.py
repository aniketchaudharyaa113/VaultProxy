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
_CHUNK_CHARS = 262_144
_CHUNK_OVERLAP_CHARS = 4_096
_MAX_CHUNKED_SCAN_BYTES = 20 * 1024 * 1024  # 20 MB ceiling before reporting too_large
CONTACT_AND_NETWORK_TYPES = frozenset(
    {"EMAIL", "MOBILE", "PHONE_E164", "US_PHONE", "IPV4", "IPV6", "MAC"}
)
_UNSCANNED_FAIL_REASONS = frozenset({"binary", "unreadable", "too_large", "unmerged"})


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
            except UnicodeDecodeError:
                raw_content = file_path.read_text(encoding="latin-1", errors="replace")
            except OSError as exc:
                print(
                    f"{_tag('FAIL', use_stderr=True)} Could not read {f_str} ({type(exc).__name__}). "
                    "(Fix: ensure the file is readable text.)",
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
    elif args.text is not None:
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


def _safe_display_path(path: str) -> str:
    return path.encode("utf-8", errors="backslashreplace").decode("utf-8", errors="replace")


def _match_ignore_pattern(rel_posix: str, is_dir: bool, pattern: str) -> bool:
    dir_only = pattern.endswith("/")
    pat = pattern.rstrip("/")
    if not pat:
        return False
    anchored = pat.startswith("/")
    pat_clean = pat.lstrip("/")
    if not pat_clean:
        return False

    rel_norm = rel_posix
    while rel_norm.startswith("./"):
        rel_norm = rel_norm[2:]
    if not rel_norm:
        return False

    if dir_only and not is_dir:
        parts = rel_norm.split("/")[:-1]
        if anchored or "/" in pat_clean:
            return any(fnmatch.fnmatch("/".join(parts[: i + 1]), pat_clean) for i in range(len(parts)))
        return any(fnmatch.fnmatch(seg, pat_clean) for seg in parts)

    if pat_clean.startswith("**/"):
        tail = pat_clean[3:]
        if fnmatch.fnmatch(rel_norm, tail) or fnmatch.fnmatch(rel_norm, f"*/{tail}"):
            return True
        if "/" not in tail:
            return fnmatch.fnmatch(rel_norm.rsplit("/", 1)[-1], tail)

    if anchored or "/" in pat_clean:
        return fnmatch.fnmatch(rel_norm, pat_clean)
    return fnmatch.fnmatch(rel_norm.rsplit("/", 1)[-1], pat_clean)


def _is_ignored_path(rel_posix: str, is_dir: bool, patterns: list[str]) -> bool:
    ignored = False
    for pat in patterns:
        negated = pat.startswith("!")
        body = pat[1:] if negated else pat
        if body and _match_ignore_pattern(rel_posix, is_dir, body):
            ignored = not negated
    return ignored


def _is_ignored_scoped(
    rel_posix: str, is_dir: bool, scoped_patterns: list[tuple[str, list[str]]]
) -> bool:
    """Evaluate ignore patterns relative to each ignore file's owning directory."""
    ignored = False
    for base_dir, patterns in scoped_patterns:
        if base_dir:
            prefix = base_dir + "/"
            if not rel_posix.startswith(prefix):
                continue
            sub_rel = rel_posix[len(prefix) :]
        else:
            sub_rel = rel_posix
        for pat in patterns:
            negated = pat.startswith("!")
            body = pat[1:] if negated else pat
            if body and _match_ignore_pattern(sub_rel, is_dir, body):
                ignored = not negated
    return ignored


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _decode_scan_bytes(raw_bytes: bytes) -> str | None:
    """Decode text bytes (handling UTF-16 BOM); return ``None`` if binary."""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw_bytes.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if _is_binary_bytes(raw_bytes):
        return None
    return raw_bytes.decode("utf-8", errors="ignore")


def _scan_text_chunked(content: str) -> dict[str, int]:
    """Detect entity counts across arbitrarily large text using overlapping chunks."""
    if not content.strip():
        return {}
    from vaultproxy.detectors.registry import run_rule_detectors
    from vaultproxy.merge import merge_spans

    n = len(content)
    if n <= _CHUNK_CHARS:
        counts: dict[str, int] = {}
        for sp in merge_spans(run_rule_detectors(content)):
            counts[sp.type] = counts.get(sp.type, 0) + 1
        return counts

    step = _CHUNK_CHARS - _CHUNK_OVERLAP_CHARS
    seen_spans: set[tuple[int, int, str]] = set()
    counts = {}
    pos = 0
    while pos < n:
        end = min(n, pos + _CHUNK_CHARS)
        chunk = content[pos:end]
        for sp in merge_spans(run_rule_detectors(chunk)):
            key = (pos + sp.start, pos + sp.end, sp.type)
            if key in seen_spans:
                continue
            seen_spans.add(key)
            counts[sp.type] = counts.get(sp.type, 0) + 1
        if end >= n:
            break
        pos += step
    return counts


def _resolve_block_policy(args: argparse.Namespace, *, staged: bool) -> tuple[str, frozenset[str] | None]:
    """Return ``(policy_label, explicit_block_set_or_None_for_all)``.

    ``high-risk`` blocks everything NOT in ``CONTACT_AND_NETWORK_TYPES`` (fail-closed
    for unknown/plugin types). ``all`` blocks every entity type.
    """
    from vaultproxy.config import normalize_block_types

    raw = getattr(args, "block_types", None)
    if not raw:
        raw = os.getenv("VAULT_SCAN_BLOCK_TYPES", "").strip()
    if not raw:
        return ("high-risk", None) if staged else ("all", None)
    norm = normalize_block_types(raw)
    if not norm:
        return ("high-risk", None) if staged else ("all", None)
    if norm in ("all", "high-risk"):
        return (norm, None)
    return (norm, frozenset(norm.split(",")))


def _split_findings(
    total_findings: dict[str, dict[str, int]],
    policy_label: str,
    explicit_block: frozenset[str] | None,
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]]:
    blocking: dict[str, dict[str, int]] = {}
    warning: dict[str, dict[str, int]] = {}
    for fpath, counts in total_findings.items():
        b_counts: dict[str, int] = {}
        w_counts: dict[str, int] = {}
        for etype, cnt in counts.items():
            if policy_label == "all":
                is_block = True
            elif explicit_block is not None:
                is_block = etype.upper() in explicit_block
            else:
                is_block = etype.upper() not in CONTACT_AND_NETWORK_TYPES
            if is_block:
                b_counts[etype] = cnt
            else:
                w_counts[etype] = cnt
        if b_counts:
            blocking[fpath] = b_counts
        if w_counts:
            warning[fpath] = w_counts
    return blocking, warning


def _git_output(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            args=["git", *args],
            returncode=127,
            stdout=b"",
            stderr=str(type(exc).__name__).encode("ascii", errors="replace"),
        )


def _load_staged_ignore_patterns(
    repo_root: Path, rel_posix: str, cache: dict[str, list[str]]
) -> list[tuple[str, list[str]]]:
    """Load ``.vaultproxyignore`` strictly from stage-0 git index blobs (never worktree)."""
    dirs = [""]
    parts = rel_posix.split("/")[:-1]
    cur = ""
    for seg in parts:
        cur = f"{cur}/{seg}" if cur else seg
        dirs.append(cur)

    scoped: list[tuple[str, list[str]]] = []
    for d in dirs:
        if d not in cache:
            ignore_path = f"{d}/.vaultproxyignore" if d else ".vaultproxyignore"
            proc = _git_output("show", f":0:{ignore_path}", cwd=repo_root)
            if proc.returncode == 0 and not _is_binary_bytes(proc.stdout):
                pats: list[str] = []
                for raw_line in proc.stdout.decode("utf-8", errors="ignore").splitlines():
                    line = raw_line.strip()
                    if line and not line.startswith("#"):
                        pats.append(line)
                cache[d] = pats
            else:
                cache[d] = []
        if cache[d]:
            scoped.append((d, cache[d]))
    return scoped


def _emit_scan_report(
    *,
    args: argparse.Namespace,
    scanned_count: int,
    skipped_files: list[dict[str, str]],
    total_findings: dict[str, dict[str, int]],
    total_entities_count: int,
    staged: bool = False,
) -> int:
    policy_label, explicit_block = _resolve_block_policy(args, staged=staged)
    blocking_findings, warning_findings = _split_findings(
        total_findings, policy_label, explicit_block
    )
    unscanned_files = [
        item for item in skipped_files if item.get("reason") in _UNSCANNED_FAIL_REASONS
    ]
    allow_unscanned = bool(getattr(args, "allow_unscanned", False))
    fail_on_secrets = bool(getattr(args, "fail_on_secrets", False))
    block_on_unscanned = staged and fail_on_secrets and bool(unscanned_files) and not allow_unscanned

    if getattr(args, "json", False):
        import json as _json

        output_data: dict[str, object] = {
            "files_scanned": scanned_count,
            "files_with_findings": len(total_findings),
            "total_entities": total_entities_count,
            "skipped_count": len(skipped_files),
            "skipped_files": skipped_files,
            "unscanned_files": unscanned_files,
            "block_policy": policy_label,
            "findings": total_findings,
            "blocking_findings": blocking_findings,
            "warning_findings": warning_findings,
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
        if unscanned_files:
            tag = "FAIL" if block_on_unscanned else "WARN"
            print(
                f"{_tag(tag)} {len(unscanned_files)} staged file(s) could not be scanned "
                "(pass --allow-unscanned or add safe files to .vaultproxyignore to allow):"
            )
            for item in unscanned_files:
                print(f"  - {_safe_display_path(item['path'])}: {item['reason']}")
        if blocking_findings:
            print(
                f"{_tag('FAIL' if fail_on_secrets else 'WARN')} Blocking findings "
                f"(policy={policy_label}) in {len(blocking_findings)} file(s):"
            )
            for fpath, counts in sorted(blocking_findings.items()):
                summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
                print(f"  - {_safe_display_path(fpath)}: {summary}")
        if warning_findings:
            print(
                f"{_tag('WARN')} Non-blocking contact/network findings "
                f"(policy={policy_label}; commit allowed) in {len(warning_findings)} file(s):"
            )
            for fpath, counts in sorted(warning_findings.items()):
                summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
                print(f"  - {_safe_display_path(fpath)}: {summary}")
        if scanned_count == 0 and not unscanned_files:
            msg = (
                "No staged files were scanned."
                if staged
                else "No files were scanned. (Check target path, supported extensions, or .vaultproxyignore.)"
            )
            print(f"{_tag('WARN')} {msg}")
        elif not blocking_findings and not warning_findings and not unscanned_files:
            print("[PASS] No sensitive entities or credentials detected.")

    if fail_on_secrets and (blocking_findings or block_on_unscanned):
        return 1
    return 0


def _emit_staged_error(args: argparse.Namespace, message: str) -> int:
    if getattr(args, "json", False):
        import json as _json

        print(_json.dumps({"error": message, "staged": True}))
    else:
        print(f"{_tag('FAIL', use_stderr=True)} {message}", file=sys.stderr)
    return 1


def _scan_staged(args: argparse.Namespace) -> int:
    """Scan only staged git index blobs; never reads worktree contents or prints secrets."""
    try:
        _resolve_block_policy(args, staged=True)
    except ValueError as exc:
        return _emit_staged_error(args, str(exc))
    top = _git_output("rev-parse", "--show-toplevel")
    if top.returncode != 0:
        return _emit_staged_error(
            args,
            "Not inside a git repository. (Fix: run `vaultproxy scan --staged` from inside a git working tree.)",
        )
    repo_root = Path(top.stdout.decode("utf-8", errors="surrogateescape").rstrip("\r\n"))

    # Inspect git index directly for modes (submodules=160000) and unmerged stages.
    stage_proc = _git_output("ls-files", "--stage", "-z", "--unmerged", cwd=repo_root)
    unmerged_paths: set[str] = set()
    if stage_proc.returncode == 0 and stage_proc.stdout:
        for rec in stage_proc.stdout.split(b"\x00"):
            if not rec or b"\t" not in rec:
                continue
            _meta, raw_p = rec.split(b"\t", 1)
            unmerged_paths.add(raw_p.decode("utf-8", errors="surrogateescape"))

    diff_args = ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"]
    raw_paths = [p for p in (getattr(args, "paths", None) or []) if p and p != "."]
    if raw_paths:
        diff_args.append("--")
        diff_args.extend(raw_paths)

    diff = _git_output(*diff_args, cwd=repo_root)
    if diff.returncode != 0:
        return _emit_staged_error(
            args,
            "Failed listing staged files from git index. (Fix: verify git is installed and the repository index is readable.)",
        )

    raw_entries = [e for e in diff.stdout.split(b"\x00") if e]
    scanned_count = 0
    skipped_files: list[dict[str, str]] = []
    total_findings: dict[str, dict[str, int]] = {}
    total_entities_count = 0
    ignore_cache: dict[str, list[str]] = {}

    for u_path in sorted(unmerged_paths):
        skipped_files.append({"path": _safe_display_path(u_path), "reason": "unmerged"})

    for entry in raw_entries:
        rel_path = entry.decode("utf-8", errors="surrogateescape")
        if rel_path in unmerged_paths:
            continue
        disp_path = _safe_display_path(rel_path)
        scoped = _load_staged_ignore_patterns(repo_root, rel_path, ignore_cache)
        if scoped and _is_ignored_scoped(rel_path, False, scoped):
            skipped_files.append({"path": disp_path, "reason": "ignored"})
            continue

        # Check index entry mode/size BEFORE reading blob into memory.
        ls_proc = _git_output("ls-files", "--stage", "-z", "--", rel_path, cwd=repo_root)
        if ls_proc.returncode == 0 and ls_proc.stdout.startswith(b"160000 "):
            skipped_files.append({"path": disp_path, "reason": "submodule"})
            continue

        sz_proc = _git_output("cat-file", "-s", f":0:{rel_path}", cwd=repo_root)
        if sz_proc.returncode != 0:
            skipped_files.append({"path": disp_path, "reason": "unreadable"})
            continue
        try:
            blob_size = int(sz_proc.stdout.decode("ascii", errors="ignore").strip())
        except ValueError:
            skipped_files.append({"path": disp_path, "reason": "unreadable"})
            continue
        if blob_size > _MAX_CHUNKED_SCAN_BYTES:
            skipped_files.append({"path": disp_path, "reason": "too_large"})
            continue

        blob = _git_output("show", f":0:{rel_path}", cwd=repo_root)
        if blob.returncode != 0:
            skipped_files.append({"path": disp_path, "reason": "unreadable"})
            continue
        content = _decode_scan_bytes(blob.stdout)
        if content is None:
            skipped_files.append({"path": disp_path, "reason": "binary"})
            continue
        scanned_count += 1
        counts = _scan_text_chunked(content)
        if counts:
            total_findings[disp_path] = counts
            total_entities_count += sum(counts.values())

    return _emit_scan_report(
        args=args,
        scanned_count=scanned_count,
        skipped_files=skipped_files,
        total_findings=total_findings,
        total_entities_count=total_entities_count,
        staged=True,
    )


def _has_managed_hook_marker(text: str) -> bool:
    lines = text.splitlines()
    return len(lines) >= 2 and lines[1].strip() == _HOOK_MARKER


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
    hooks_dir = Path(hooks_proc.stdout.decode("utf-8", errors="replace").rstrip("\r\n"))
    hook_path = hooks_dir / "pre-commit"
    action = getattr(args, "hook_action", "")

    if action == "install":
        if hook_path.is_dir():
            print(
                f"{_tag('FAIL', use_stderr=True)} Cannot install hook: {hook_path} is a directory.",
                file=sys.stderr,
            )
            return 1
        if hook_path.exists() or hook_path.is_symlink():
            if hook_path.is_symlink() and not getattr(args, "force", False):
                print(
                    f"{_tag('FAIL', use_stderr=True)} Refusing to overwrite symlink pre-commit hook at {hook_path}. "
                    "(Fix: pass --force to replace the symlink.)",
                    file=sys.stderr,
                )
                return 1
            if not hook_path.is_symlink():
                existing = hook_path.read_text(encoding="utf-8", errors="ignore")
                if not _has_managed_hook_marker(existing) and not getattr(args, "force", False):
                    print(
                        f"{_tag('FAIL', use_stderr=True)} Refusing to overwrite existing pre-commit hook at {hook_path}. "
                        "(Fix: pass --force to replace it, or call `vaultproxy scan --staged --fail-on-secrets` from it.)",
                        file=sys.stderr,
                    )
                    return 1
            if hook_path.is_symlink():
                hook_path.unlink()
        hooks_dir.mkdir(parents=True, exist_ok=True)
        py_exec = shlex.quote(sys.executable.replace("\\", "/"))
        extra_args = ""
        block_types = getattr(args, "block_types", None)
        if block_types:
            from vaultproxy.config import normalize_block_types

            try:
                norm_bt = normalize_block_types(block_types)
            except ValueError as exc:
                print(f"{_tag('FAIL', use_stderr=True)} {exc}", file=sys.stderr)
                return 2
            if norm_bt:
                extra_args = f" --block-types {shlex.quote(norm_bt)}"
        script = (
            "#!/usr/bin/env sh\n"
            f"{_HOOK_MARKER}\n"
            "# Checks only staged git content and never prints secret values.\n"
            "VAULT_IGNORE_DOTENV=1 export VAULT_IGNORE_DOTENV\n"
            f"exec {py_exec} -P -m vaultproxy scan --staged --fail-on-secrets{extra_args}\n"
        )
        try:
            hook_path.write_text(script, encoding="utf-8", newline="\n")
            if os.name != "nt":
                mode = hook_path.stat().st_mode
                hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError as exc:
            print(
                f"{_tag('FAIL', use_stderr=True)} Could not write pre-commit hook at {hook_path} ({type(exc).__name__}).",
                file=sys.stderr,
            )
            return 1
        hp_cfg = _git_output("config", "--get", "core.hooksPath")
        if hp_cfg.returncode == 0 and hp_cfg.stdout.strip():
            print(
                f"{_tag('WARN', use_stderr=True)} core.hooksPath is configured; this hook applies to all repos sharing {hooks_dir}.",
                file=sys.stderr,
            )
        print(
            f"{_tag('PASS')} Installed VaultProxy pre-commit hook at {hook_path} "
            "(checks staged content only; blocks secrets/IDs, warns on contact details; never prints secret values)."
        )
        return 0

    if action == "uninstall":
        if hook_path.is_dir():
            print(
                f"{_tag('FAIL', use_stderr=True)} Cannot remove hook: {hook_path} is a directory.",
                file=sys.stderr,
            )
            return 1
        if not hook_path.exists() and not hook_path.is_symlink():
            print(f"[INFO] No pre-commit hook found at {hook_path}.")
            return 0
        if hook_path.is_symlink():
            print(
                f"{_tag('FAIL', use_stderr=True)} Refusing to remove symlink pre-commit hook at {hook_path}.",
                file=sys.stderr,
            )
            return 1
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if not _has_managed_hook_marker(existing):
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
    try:
        _resolve_block_policy(args, staged=False)
    except ValueError as exc:
        print(f"{_tag('FAIL', use_stderr=True)} {exc}", file=sys.stderr)
        return 2
    raw_paths = getattr(args, "paths", None)
    if not raw_paths:
        raw_paths = [getattr(args, "path", ".")]

    files_to_scan: list[Path] = []
    skipped_files: list[dict[str, str]] = []
    seen_files: set[Path] = set()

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
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".tfvars",
        ".tf",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".htpasswd",
    )
    scan_filenames = {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "podfile",
        "credentials",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".htpasswd",
        ".git-credentials",
    }

    for p_str in raw_paths:
        scan_target = Path(p_str)
        if not scan_target.exists():
            print(f"[FAIL] Target path not found: {p_str}", file=sys.stderr)
            return 1

        if scan_target.is_file():
            target_dir = scan_target.resolve().parent
            file_patterns = _load_ignore_patterns(target_dir / ".vaultproxyignore")
            if file_patterns and _is_ignored_path(scan_target.name, False, file_patterns):
                skipped_files.append({"path": str(scan_target), "reason": "ignored"})
                continue
            try:
                st = scan_target.stat()
                if not stat.S_ISREG(st.st_mode):
                    skipped_files.append({"path": str(scan_target), "reason": "special_file"})
                    continue
                if st.st_size > _MAX_CHUNKED_SCAN_BYTES:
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
            target_root_resolved = scan_target.resolve()
            root_ignore = scan_target / ".vaultproxyignore"
            root_scoped: list[tuple[str, list[str]]] = (
                [("", _load_ignore_patterns(root_ignore))] if root_ignore.is_file() else []
            )
            dir_patterns_map: dict[Path, list[tuple[str, list[str]]]] = {scan_target: root_scoped}
            for root, dirs, files in os.walk(scan_target):
                root_path = Path(root)
                parent_scoped = dir_patterns_map.get(root_path.parent, root_scoped)
                local_ignore = root_path / ".vaultproxyignore"
                if root_path != scan_target and local_ignore.is_file():
                    rel_d = root_path.relative_to(scan_target).as_posix()
                    current_scoped = parent_scoped + [(rel_d, _load_ignore_patterns(local_ignore))]
                else:
                    current_scoped = root_scoped if root_path == scan_target else parent_scoped
                dir_patterns_map[root_path] = current_scoped
                kept_dirs: list[str] = []
                has_negation = any(
                    pat.startswith("!") for _b, pats in current_scoped for pat in pats
                )
                for d in dirs:
                    if d in ignore_dirs:
                        continue
                    rel_dir = (root_path / d).relative_to(scan_target).as_posix()
                    if current_scoped and not has_negation and _is_ignored_scoped(rel_dir, True, current_scoped):
                        skipped_files.append({"path": str(root_path / d), "reason": "ignored"})
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for file in files:
                    p = root_path / file
                    f_low = file.lower()
                    if not (
                        f_low.startswith(".env")
                        or f_low.startswith("dockerfile.")
                        or f_low.endswith(".env")
                        or f_low.endswith(scan_extensions)
                        or f_low in scan_filenames
                    ):
                        continue
                    rel_file = p.relative_to(scan_target).as_posix()
                    if current_scoped and _is_ignored_scoped(rel_file, False, current_scoped):
                        skipped_files.append({"path": str(p), "reason": "ignored"})
                        continue
                    try:
                        if p.is_symlink():
                            resolved_link = p.resolve()
                            try:
                                resolved_link.relative_to(target_root_resolved)
                            except ValueError:
                                skipped_files.append({"path": str(p), "reason": "symlink_outside"})
                                continue
                        st = p.stat()
                        if not stat.S_ISREG(st.st_mode):
                            skipped_files.append({"path": str(p), "reason": "special_file"})
                            continue
                        if st.st_size > _MAX_CHUNKED_SCAN_BYTES:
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
        content = _decode_scan_bytes(raw_bytes)
        if content is None:
            skipped_files.append({"path": str(file_path), "reason": "binary"})
            continue
        scanned_count += 1
        counts = _scan_text_chunked(content)
        if counts:
            total_findings[str(file_path)] = counts
            total_entities_count += sum(counts.values())

    return _emit_scan_report(
        args=args,
        scanned_count=scanned_count,
        skipped_files=skipped_files,
        total_findings=total_findings,
        total_entities_count=total_entities_count,
        staged=False,
    )
