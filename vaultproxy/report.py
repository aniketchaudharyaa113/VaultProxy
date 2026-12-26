import json
from typing import Any


def create_vault_report_header(
    masked_counts: dict[str, int],
    degraded: bool,
    gemma_used: bool,
    slm_chunks: int = 0,
    vision: dict[str, Any] | None = None,
    tools_withheld: int | None = None,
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
    return json.dumps(report)
