import json
from typing import Any


def _format_entity_counts(counts: dict[str, int]) -> str:
    items = [
        (etype.lower(), int(cnt))
        for etype, cnt in counts.items()
        if int(cnt) > 0
    ]
    items.sort(key=lambda pair: (-pair[1], pair[0]))
    return ", ".join(f"{cnt} {label}" for label, cnt in items)


def format_request_summary_line(
    counts: dict[str, int],
    *,
    dry_run: bool = False,
    blocked: dict[str, int] | None = None,
    http_status: int | None = None,
) -> str:
    """Format one plain terminal line showing entity counts only (never raw values)."""
    summary = _format_entity_counts(counts)
    blocked_summary = _format_entity_counts(blocked or {})
    if dry_run:
        if blocked_summary:
            extra = f" (would mask {summary})" if summary else ""
            return f"dry-run (NOTHING IS PROTECTED): would block {blocked_summary}{extra}"
        if summary:
            return f"dry-run (NOTHING IS PROTECTED): would mask {summary}"
        return "dry-run (NOTHING IS PROTECTED): nothing would be masked"
    if blocked_summary:
        status_txt = f"HTTP {http_status}" if http_status is not None else "HTTP 400"
        return f"blocked: {blocked_summary} ({status_txt})"
    if summary:
        return f"masked: {summary}"
    return "clean: nothing masked"


def create_vault_report_header(
    masked_counts: dict[str, int],
    degraded: bool,
    gemma_used: bool,
    slm_chunks: int = 0,
    vision: dict[str, Any] | None = None,
    tools_withheld: int | None = None,
    dry_run: bool = False,
    blocked_types: dict[str, int] | None = None,
) -> str:
    """Create JSON string for X-Vault-Report header containing counts and flags only."""
    report: dict[str, Any] = {
        "masked": masked_counts,
        "degraded": degraded,
        "gemma_used": gemma_used,
        "slm_chunks": slm_chunks,
    }
    if vision is not None:
        report["vision"] = vision
    if tools_withheld is not None:
        report["tools_withheld"] = tools_withheld
    if dry_run:
        report["dry_run"] = True
    if blocked_types:
        report["blocked_types"] = blocked_types
    return json.dumps(report)
