"""In-memory, counts-only masked entity statistics (zero raw values retained)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

_LOCK = threading.Lock()
_TOTAL_REQUESTS = 0
_DEGRADED_REQUESTS = 0
_TOOLS_WITHHELD = 0
_COUNTS_BY_TYPE: dict[str, int] = {}


def record_masked_counts(
    counts: dict[str, int],
    *,
    degraded: bool = False,
    tools_withheld: int = 0,
) -> None:
    """Record integer entity counts only; never accepts or stores raw values."""
    global _TOTAL_REQUESTS, _DEGRADED_REQUESTS, _TOOLS_WITHHELD
    with _LOCK:
        _TOTAL_REQUESTS += 1
        if degraded:
            _DEGRADED_REQUESTS += 1
        if tools_withheld > 0:
            _TOOLS_WITHHELD += int(tools_withheld)
        for ent_type, count in counts.items():
            if not isinstance(ent_type, str) or not isinstance(count, int) or count <= 0:
                continue
            _COUNTS_BY_TYPE[ent_type] = _COUNTS_BY_TYPE.get(ent_type, 0) + count


def snapshot() -> dict[str, Any]:
    """Return a counts-only JSON-serializable summary."""
    with _LOCK:
        by_type = dict(sorted(_COUNTS_BY_TYPE.items()))
        return {
            "total_requests": _TOTAL_REQUESTS,
            "degraded_requests": _DEGRADED_REQUESTS,
            "tools_withheld": _TOOLS_WITHHELD,
            "total_masked": sum(by_type.values()),
            "counts_by_type": by_type,
        }


def reset() -> None:
    """Clear all in-memory counters (useful in tests)."""
    global _TOTAL_REQUESTS, _DEGRADED_REQUESTS, _TOOLS_WITHHELD
    with _LOCK:
        _TOTAL_REQUESTS = 0
        _DEGRADED_REQUESTS = 0
        _TOOLS_WITHHELD = 0
        _COUNTS_BY_TYPE.clear()


def export_summary(path: Path, data: dict[str, Any] | None = None) -> Path:
    """Write a counts-only summary JSON file containing no raw values."""
    summary = snapshot() if data is None else {
        "total_requests": int(data.get("total_requests", 0)),
        "degraded_requests": int(data.get("degraded_requests", 0)),
        "tools_withheld": int(data.get("tools_withheld", 0)),
        "total_masked": int(sum(int(v) for v in data.get("counts_by_type", {}).values())),
        "counts_by_type": {
            str(k): int(v) for k, v in sorted(data.get("counts_by_type", {}).items())
        },
    }
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return path
