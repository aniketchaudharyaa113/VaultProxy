"""`vaultproxy stats` command implementation (counts-only, zero raw values)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from vaultproxy.cli_output import _tag


def cmd_stats(args: argparse.Namespace) -> int:
    import json as _json

    from vaultproxy.stats import export_summary, snapshot

    data: dict[str, object]
    if getattr(args, "url", None):
        import ipaddress
        from urllib.parse import urlparse

        import httpx

        from vaultproxy.config import settings

        parsed_url = urlparse(args.url)
        host = (parsed_url.hostname or "").lower()
        is_loopback = host == "localhost"
        if not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_loopback = False

        try:
            headers = {}
            if settings.VAULT_AUTH_TOKEN and is_loopback:
                if settings.PASS_THROUGH_CLIENT_AUTH:
                    headers[settings.VAULT_AUTH_HEADER] = settings.VAULT_AUTH_TOKEN
                else:
                    headers["Authorization"] = f"Bearer {settings.VAULT_AUTH_TOKEN}"
            elif settings.VAULT_AUTH_TOKEN and not is_loopback:
                print(
                    f"{_tag('WARN', use_stderr=True)} Refusing to send VAULT_AUTH_TOKEN to non-loopback host '{host}'.",
                    file=sys.stderr,
                )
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
        print(
            f"Requests/items: {summary['total_requests']} | Total masked: {summary['total_masked']} "
            f"| Degraded: {summary['degraded_requests']} | Tools withheld: {summary['tools_withheld']}"
        )
        if safe_counts:
            for ent_type, cnt in safe_counts.items():
                print(f"  - {ent_type}: {cnt}")
        else:
            print("  (no entities recorded)")
        if getattr(args, "export", None):
            print(f"{_tag('PASS')} Exported counts-only summary to {args.export}")
    return 0
