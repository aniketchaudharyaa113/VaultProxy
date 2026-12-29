"""Opt-in destination allowlist gate for agent actions and proxied tool calls.

Implements the exact matching rules published in Drawerrr's
``docs/trusted-destinations.md``:
- Case-sensitive, literal comparison (no trimming, case folding, URL decoding,
  or path normalization such as ``..`` collapsing).
- No wildcards, globs, or regexes.
- ``exact``: ``destination == listed``.
- ``prefix``: ``destination == listed``, or ``destination.startswith(listed)``
  at a boundary (``listed`` ends with ``/``, or the next character is in
  ``/?#``).
- Trusted destinations still have payload secrets masked.
- Missing, malformed, unknown, or disallowed actions fail closed (blocked).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from vaultproxy.api import mask
from vaultproxy.config import settings

logger = logging.getLogger("vaultproxy.destination_gate")

DESTINATION_FIELD_NAMES: tuple[str, ...] = (
    "destination",
    "url",
    "uri",
    "to",
    "recipient",
    "path",
    "file_path",
    "target",
    "endpoint",
    "channel",
    "dsn",
    "connection_string",
)

_cached_file_key: tuple[str, float, int] | None = None
_cached_file_entries: list[dict[str, str]] | None = None
_cached_inline_raw: str | None = None
_cached_inline_entries: list[dict[str, str]] | None = None


def parse_trusted_destinations_payload(data: Any) -> list[dict[str, str]]:
    """Validate and normalize a trusted-destinations JSON structure."""
    if isinstance(data, dict):
        raw_entries = data.get("trusted_destinations")
    elif isinstance(data, list):
        raw_entries = data
    else:
        raise ValueError("Trusted destinations config must be a JSON object or list.")

    if not isinstance(raw_entries, list):
        raise ValueError("'trusted_destinations' must be a JSON array.")

    entries: list[dict[str, str]] = []
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ValueError(f"Trusted destination entry #{idx} must be an object.")
        dest = item.get("destination")
        match_mode = item.get("match")
        tool = item.get("tool")
        if not isinstance(dest, str) or not dest:
            raise ValueError(f"Trusted destination entry #{idx} has invalid 'destination'.")
        if match_mode not in ("exact", "prefix"):
            raise ValueError(
                f"Trusted destination entry #{idx} has invalid 'match' (expected 'exact' or 'prefix')."
            )
        normalized = {"destination": dest, "match": match_mode}
        if tool is not None:
            if not isinstance(tool, str) or not tool:
                raise ValueError(f"Trusted destination entry #{idx} has invalid 'tool'.")
            normalized["tool"] = tool
        entries.append(normalized)
    return entries


def clear_trusted_destinations_cache() -> None:
    """Clear cached destination allowlist entries (useful after config reloads/tests)."""
    global _cached_file_key, _cached_file_entries, _cached_inline_raw, _cached_inline_entries
    _cached_file_key = None
    _cached_file_entries = None
    _cached_inline_raw = None
    _cached_inline_entries = None


def load_trusted_destinations() -> list[dict[str, str]]:
    """Load configured trusted destinations from JSON file or inline JSON env var.

    Raises ``ValueError`` when configured JSON is unreadable or malformed so
    callers fail closed.
    """
    global _cached_file_key, _cached_file_entries, _cached_inline_raw, _cached_inline_entries

    inline_raw = settings.VAULT_TRUSTED_DESTINATIONS_JSON
    if inline_raw and inline_raw.strip():
        if _cached_inline_raw == inline_raw and _cached_inline_entries is not None:
            return list(_cached_inline_entries)
        try:
            parsed = json.loads(inline_raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in VAULT_TRUSTED_DESTINATIONS_JSON.") from exc
        entries = parse_trusted_destinations_payload(parsed)
        _cached_inline_raw = inline_raw
        _cached_inline_entries = entries
        return list(entries)

    file_raw = settings.VAULT_TRUSTED_DESTINATIONS_FILE
    if not file_raw or not file_raw.strip():
        return []

    path = Path(file_raw)
    try:
        st = path.stat()
    except OSError as exc:
        raise ValueError(f"Cannot access VAULT_TRUSTED_DESTINATIONS_FILE ({type(exc).__name__}).") from exc

    key = (str(path.resolve()), st.st_mtime, st.st_size)
    if _cached_file_key == key and _cached_file_entries is not None:
        return list(_cached_file_entries)

    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed reading VAULT_TRUSTED_DESTINATIONS_FILE ({type(exc).__name__}).") from exc

    entries = parse_trusted_destinations_payload(parsed)
    _cached_file_key = key
    _cached_file_entries = entries
    return list(entries)


def is_destination_trusted(
    destination: str,
    entries: list[dict[str, str]],
    *,
    tool: str | None = None,
) -> bool:
    """Return True iff ``destination`` matches an allowlist entry literally.

    Strictly case-sensitive, with no trimming, decoding, or path normalization.
    If an entry specifies ``"tool"`` and ``tool`` is provided, the tool name
    must also match exactly.
    """
    if not isinstance(destination, str) or not destination:
        return False
    for entry in entries:
        listed = entry.get("destination")
        match_mode = entry.get("match")
        if not isinstance(listed, str) or not listed or match_mode not in ("exact", "prefix"):
            continue
        entry_tool = entry.get("tool")
        if tool is not None and entry_tool is not None and entry_tool != tool:
            continue
        if match_mode == "exact":
            if destination == listed:
                return True
        elif destination == listed or (
            destination.startswith(listed)
            and (listed.endswith("/") or destination[len(listed)] in "/?#")
        ):
            return True
    return False


def extract_action_destination(args: Any) -> str | None:
    """Extract an explicit string destination field from tool-call arguments."""
    parsed = args
    if isinstance(args, str):
        if not args.strip():
            return None
        try:
            parsed = json.loads(args)
        except json.JSONDecodeError:
            return None
    if not isinstance(parsed, dict):
        return None
    for field in DESTINATION_FIELD_NAMES:
        if field in parsed:
            val = parsed[field]
            return val if isinstance(val, str) and val else None
    return None


def is_tool_destination_allowed(tool_name: str | None, args: Any) -> bool:
    """Enforce ``VAULT_DESTINATION_POLICY=allowlist`` on a proxied tool call.

    Returns ``True`` when destination gating is ``off`` (default). When active,
    fails closed if config is invalid, destination is missing/malformed, or the
    destination (and optional tool constraint) does not match any entry.
    """
    policy = settings.VAULT_DESTINATION_POLICY.strip().lower()
    if policy in ("", "off"):
        return True
    if policy != "allowlist":
        return False
    if not isinstance(tool_name, str) or not tool_name:
        return False
    destination = extract_action_destination(args)
    if destination is None:
        return False
    try:
        entries = load_trusted_destinations()
    except ValueError as exc:
        logger.warning("Destination gate fail-closed (%s)", exc)
        return False
    if not entries:
        return False
    return is_destination_trusted(destination, entries, tool=tool_name)


def evaluate_action(
    action: str | dict[str, Any],
    *,
    entries: list[dict[str, str]] | None = None,
    locales: str | None = None,
) -> dict[str, str]:
    """Evaluate an agent action ``{tool, destination, payload}`` against policy.

    Always fails closed (``{"decision": "block", "payload": ""}``) for
    malformed JSON, missing/wrong-type fields, empty allowlists, invalid config,
    or untrusted destinations. Trusted destinations still have secrets masked
    in ``payload``.
    """
    if isinstance(action, str):
        try:
            act = json.loads(action)
        except json.JSONDecodeError:
            return {"decision": "block", "payload": ""}
    else:
        act = action

    if not isinstance(act, dict):
        return {"decision": "block", "payload": ""}

    tool = act.get("tool")
    destination = act.get("destination")
    payload = act.get("payload")
    if (
        not isinstance(tool, str)
        or not tool
        or not isinstance(destination, str)
        or not destination
        or not isinstance(payload, str)
    ):
        return {"decision": "block", "payload": ""}

    if entries is None:
        if settings.VAULT_DESTINATION_POLICY.strip().lower() != "allowlist":
            return {"decision": "block", "payload": ""}
        try:
            active_entries = load_trusted_destinations()
        except ValueError as exc:
            logger.warning("Action destination gate fail-closed (%s)", exc)
            return {"decision": "block", "payload": ""}
    else:
        active_entries = entries

    if not active_entries or not is_destination_trusted(
        destination, active_entries, tool=tool
    ):
        return {"decision": "block", "payload": ""}

    masked, _vault = mask(payload, locales=locales)
    decision = "redact" if masked != payload else "allow"
    return {"decision": decision, "payload": masked}
