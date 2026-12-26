"""In-process deny-and-notify structured security events for VaultProxy.

Emits structured JSON warnings to the ``vaultproxy.notify`` logger and invokes
an optional in-process Python callback. Makes no outbound network calls and
never logs raw sensitive values, tool arguments, prompts, or file names.
"""

from __future__ import annotations

import json
import logging
import threading
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.vault import RequestVault

logger = logging.getLogger("vaultproxy.notify")

NotifyCallback = Callable[[dict[str, Any]], Any]

MAX_TOOL_NAME_LENGTH = 64

_callback_lock = threading.Lock()
_global_callback: NotifyCallback | None = None


@dataclass(frozen=True)
class SecurityEvent:
    """Count-only structured deny/block notification."""

    time: str
    event: str
    reason_code: str
    tool_name: str | None
    counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "time": self.time,
            "event": self.event,
            "reason_code": self.reason_code,
            "tool_name": self.tool_name,
            "counts": dict(self.counts),
        }


def set_notify_callback(callback: NotifyCallback | None) -> None:
    """Register or clear the optional in-process deny-event callback."""
    global _global_callback
    with _callback_lock:
        _global_callback = callback


def get_notify_callback() -> NotifyCallback | None:
    """Return the currently registered in-process deny-event callback."""
    with _callback_lock:
        return _global_callback


def _strip_control_chars(text: str) -> str:
    return "".join(
        ch for ch in text if not unicodedata.category(ch).startswith("C")
    )


def sanitize_tool_name(
    raw_name: Any,
    *,
    max_length: int = MAX_TOOL_NAME_LENGTH,
) -> str | None:
    """Sanitize an untrusted model-supplied tool name for safe event logging.

    Strips control/format characters, masks any detected sensitive values, and
    caps length. Returns ``None`` when no usable name remains.
    """
    if not isinstance(raw_name, str) or not raw_name:
        return None
    cleaned = _strip_control_chars(raw_name)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return None
    try:
        orig_spans = run_rule_detectors(cleaned)
        shadow = cleaned.replace("_", " ")
        shadow_spans = run_rule_detectors(shadow) if shadow != cleaned else []
        spans = merge_spans([*orig_spans, *shadow_spans])
        if spans:
            cleaned = RequestVault().mask_text(cleaned, spans)
    except Exception:
        # Never expose an unmasked hostile name if detector execution fails.
        return "[REDACTED_TOOL_NAME]"
    if max_length > 0 and len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned or None


def emit_deny_event(
    event: str,
    reason_code: str,
    *,
    tool_name: Any = None,
    counts: dict[str, int] | None = None,
    callback: NotifyCallback | None = None,
) -> dict[str, Any]:
    """Emit one structured deny/block event to logs and optional callbacks.

    A failing logger or callback is swallowed so notification errors can never
    turn a denial into an approval or a block into a pass.
    """
    safe_counts: dict[str, int] = {}
    if counts:
        for k, v in counts.items():
            if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool):
                safe_counts[k] = v

    payload = SecurityEvent(
        time=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        event=str(event),
        reason_code=str(reason_code),
        tool_name=sanitize_tool_name(tool_name),
        counts=safe_counts,
    ).to_dict()

    try:
        logger.warning(json.dumps(payload))
    except Exception:
        pass

    global_cb = get_notify_callback()
    callbacks: list[NotifyCallback] = []
    if global_cb is not None:
        callbacks.append(global_cb)
    if callback is not None and callback is not global_cb:
        callbacks.append(callback)
    for cb in callbacks:
        try:
            cb(dict(payload))
        except Exception:
            pass

    return payload
