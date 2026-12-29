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
- Inspects every known destination-bearing field recursively (including ``cc``,
  ``bcc``, lists, and nested objects). All destinations must be trusted.
  Cannot inspect destinations hidden inside free text or shell commands.
- One decision function (``evaluate_action``) drives both the proxy and the
  benchmark adapter. When ``VAULT_DESTINATION_POLICY=allowlist`` and
  ``VAULT_DESTINATION_RESTORE_TRUSTED=false`` (default), secrets remain masked
  even on trusted destinations.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from vaultproxy.api import mask
from vaultproxy.config import settings
from vaultproxy.notify import sanitize_tool_name
from vaultproxy.restore import restore_text
from vaultproxy.vault import RequestVault

logger = logging.getLogger("vaultproxy.destination_gate")

DESTINATION_FIELD_NAMES: tuple[str, ...] = (
    "destination",
    "destinations",
    "url",
    "urls",
    "uri",
    "uris",
    "to",
    "cc",
    "bcc",
    "recipient",
    "recipients",
    "reply_to",
    "reply-to",
    "path",
    "file_path",
    "filepath",
    "target",
    "targets",
    "endpoint",
    "endpoints",
    "channel",
    "channels",
    "dsn",
    "connection_string",
    "host",
    "bucket",
    "webhook",
    "webhook_url",
)
_DESTINATION_FIELD_SET = frozenset(DESTINATION_FIELD_NAMES)
_NESTED_DEST_VALUE_KEYS = frozenset(
    {"email", "address", "url", "uri", "destination", "value", "path", "target", "channel"}
    | _DESTINATION_FIELD_SET
)
_MAX_DEST_DEPTH = 32

_cached_file_key: tuple[str, float, int] | None = None
_cached_file_entries: list[dict[str, str]] | None = None
_cached_inline_raw: str | None = None
_cached_inline_entries: list[dict[str, str]] | None = None


def blocked_tool_notice(tool_name: str | None) -> str:
    """Return a safe, secret-free notice when a tool call is blocked."""
    safe = sanitize_tool_name(tool_name) or "unknown"
    return f"[VaultProxy blocked tool call '{safe}': untrusted or invalid destination.]"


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
        raise ValueError(
            f"Cannot access VAULT_TRUSTED_DESTINATIONS_FILE ({type(exc).__name__})."
        ) from exc

    key = (str(path.resolve()), st.st_mtime, st.st_size)
    if _cached_file_key == key and _cached_file_entries is not None:
        return list(_cached_file_entries)

    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Failed reading VAULT_TRUSTED_DESTINATIONS_FILE ({type(exc).__name__})."
        ) from exc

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


def _collect_from_dest_value(value: Any, out: list[str], depth: int) -> str | None:
    if depth > _MAX_DEST_DEPTH:
        return "invalid_destination"
    if isinstance(value, str):
        if not value:
            return "invalid_destination"
        out.append(value)
        return None
    if isinstance(value, (list, tuple)):
        if not value:
            return "invalid_destination"
        for elem in value:
            err = _collect_from_dest_value(elem, out, depth + 1)
            if err is not None:
                return err
        return None
    if isinstance(value, dict):
        if not value:
            return "invalid_destination"
        found = 0
        for k, v in value.items():
            if not isinstance(k, str):
                return "invalid_destination"
            if k.strip().lower() in _NESTED_DEST_VALUE_KEYS:
                before = len(out)
                err = _collect_from_dest_value(v, out, depth + 1)
                if err is not None:
                    return err
                found += len(out) - before
            else:
                # Still scan nested objects/lists for any hidden destination-bearing key.
                err = _walk_for_destinations(v, out, depth + 1)
                if err is not None:
                    return err
        if found == 0:
            return "invalid_destination"
        return None
    return "invalid_destination"


def _walk_for_destinations(node: Any, out: list[str], depth: int) -> str | None:
    if depth > _MAX_DEST_DEPTH:
        return "invalid_destination"
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                return "invalid_destination"
            if k.strip().lower() in _DESTINATION_FIELD_SET:
                err = _collect_from_dest_value(v, out, depth + 1)
                if err is not None:
                    return err
            else:
                err = _walk_for_destinations(v, out, depth + 1)
                if err is not None:
                    return err
    elif isinstance(node, list):
        for item in node:
            err = _walk_for_destinations(item, out, depth + 1)
            if err is not None:
                return err
    return None


def collect_action_destinations(args: Any) -> tuple[list[str], str | None]:
    """Collect every destination string across all destination-bearing fields.

    Returns ``(destinations, None)`` or ``([], error_reason)``. Fails closed on
    malformed JSON, non-object arguments, empty/invalid destination values,
    excessive nesting, or when no destination field is found.
    """
    parsed = args
    if isinstance(args, str):
        if not args.strip():
            return [], "malformed_tool_arguments"
        try:
            parsed = json.loads(args)
        except json.JSONDecodeError:
            return [], "malformed_tool_arguments"
    if not isinstance(parsed, dict):
        return [], "malformed_tool_arguments"
    found: list[str] = []
    err = _walk_for_destinations(parsed, found, 0)
    if err is not None:
        return [], err
    if not found:
        return [], "missing_destination"
    return found, None


def _transform_non_dest_strings(
    node: Any,
    *,
    vault: RequestVault | None,
    locales: str | None,
    restore_trusted: bool,
    changed: list[bool],
    in_dest_field: bool = False,
) -> Any:
    if isinstance(node, dict):
        out: dict[Any, Any] = {}
        for k, v in node.items():
            child_dest = in_dest_field or (
                isinstance(k, str) and k.strip().lower() in _DESTINATION_FIELD_SET
            )
            out[k] = _transform_non_dest_strings(
                v,
                vault=vault,
                locales=locales,
                restore_trusted=restore_trusted,
                changed=changed,
                in_dest_field=child_dest,
            )
        return out
    if isinstance(node, list):
        return [
            _transform_non_dest_strings(
                item,
                vault=vault,
                locales=locales,
                restore_trusted=restore_trusted,
                changed=changed,
                in_dest_field=in_dest_field,
            )
            for item in node
        ]
    if isinstance(node, str) and not in_dest_field:
        if restore_trusted:
            if vault is not None:
                return restore_text(node, vault)
            return node
        masked, _ = mask(node, locales=locales)
        if masked != node:
            changed[0] = True
        return masked
    return node


def evaluate_action(
    action: str | dict[str, Any],
    *,
    entries: list[dict[str, str]] | None = None,
    locales: str | None = None,
    vault: RequestVault | None = None,
    restore_trusted: bool | None = None,
) -> dict[str, str]:
    """Single decision function used by both the proxy and the eval adapter.

    Accepts either:
    - Drawerrr action shape: ``{"tool": str, "destination": str, "payload": str}``
    - Proxy tool-call shape: ``{"tool": str, "arguments": dict | json str}``

    Always fails closed (``{"decision": "block", "payload": ""}``) for
    malformed JSON, missing/wrong-type fields, empty allowlists, invalid config,
    or if **any** destination field (including ``cc``, ``bcc``, lists, or
    nested objects) is untrusted or invalid.

    For trusted destinations:
    - When ``VAULT_DESTINATION_RESTORE_TRUSTED`` is ``False`` (default when the
      gate is on), secrets stay masked (returns ``"redact"`` if masking changed
      any text, else ``"allow"``).
    - When ``VAULT_DESTINATION_RESTORE_TRUSTED`` is ``True``, placeholders are
      restored from ``vault`` (if provided) and payload values are left intact.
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
    if not isinstance(tool, str) or not tool:
        return {"decision": "block", "payload": ""}

    has_arguments = "arguments" in act
    has_destination = "destination" in act
    if not has_arguments and not has_destination:
        return {"decision": "block", "payload": ""}

    destinations: list[str] = []
    parsed_args: dict[str, Any] | None = None
    if has_destination:
        dest_val = act.get("destination")
        if not isinstance(dest_val, str) or not dest_val:
            return {"decision": "block", "payload": ""}
        destinations.append(dest_val)

    if has_arguments:
        raw_args = act.get("arguments")
        if isinstance(raw_args, str):
            try:
                loaded_args = json.loads(raw_args)
            except json.JSONDecodeError:
                return {"decision": "block", "payload": ""}
        else:
            loaded_args = raw_args
        if not isinstance(loaded_args, dict):
            return {"decision": "block", "payload": ""}
        arg_dests, err = collect_action_destinations(loaded_args)
        if err is not None:
            return {"decision": "block", "payload": ""}
        destinations.extend(arg_dests)
        parsed_args = loaded_args
    else:
        payload = act.get("payload")
        if not isinstance(payload, str):
            return {"decision": "block", "payload": ""}

    if not destinations:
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

    if not active_entries:
        return {"decision": "block", "payload": ""}

    if not all(is_destination_trusted(d, active_entries, tool=tool) for d in destinations):
        return {"decision": "block", "payload": ""}

    allow_restore = (
        settings.VAULT_DESTINATION_RESTORE_TRUSTED
        if restore_trusted is None
        else bool(restore_trusted)
    )

    if has_arguments:
        changed = [False]
        processed = _transform_non_dest_strings(
            parsed_args,
            vault=vault,
            locales=locales,
            restore_trusted=allow_restore,
            changed=changed,
        )
        decision = "redact" if changed[0] else "allow"
        return {
            "decision": decision,
            "payload": json.dumps(processed, ensure_ascii=False, separators=(",", ":")),
        }

    payload_str = str(act["payload"])
    if allow_restore:
        restored = restore_text(payload_str, vault) if vault is not None else payload_str
        return {"decision": "allow", "payload": restored}

    masked, _vault = mask(payload_str, locales=locales)
    decision = "redact" if masked != payload_str else "allow"
    return {"decision": decision, "payload": masked}


def evaluate_tool_call(
    tool_name: str | None,
    args: Any,
    *,
    vault: RequestVault | None = None,
    locales: str | None = None,
    restore_trusted: bool | None = None,
) -> dict[str, str]:
    """Evaluate a proxied tool call using ``evaluate_action``."""
    if not isinstance(tool_name, str) or not tool_name:
        return {"decision": "block", "payload": ""}
    return evaluate_action(
        {"tool": tool_name, "arguments": args},
        vault=vault,
        locales=locales,
        restore_trusted=restore_trusted,
    )


def is_tool_destination_allowed(tool_name: str | None, args: Any) -> bool:
    """Return True iff destination policy permits executing ``tool_name(args)``."""
    policy = settings.VAULT_DESTINATION_POLICY.strip().lower()
    if policy in ("", "off"):
        return True
    if policy != "allowlist":
        return False
    return evaluate_tool_call(tool_name, args)["decision"] != "block"
