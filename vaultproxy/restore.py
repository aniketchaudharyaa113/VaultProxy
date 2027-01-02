import codecs
import json
import logging
import re
from collections.abc import AsyncGenerator, Callable
from typing import Any

from vaultproxy.config import settings
from vaultproxy.notify import emit_deny_event
from vaultproxy.vault import RequestVault, is_opaque_protected_field

logger = logging.getLogger("vaultproxy.restore")


def _withhold_reason(
    raw_name: str | None,
    *,
    args_before_name: bool = False,
    is_computer_call: bool = False,
    destination_blocked: bool = False,
) -> str:
    if is_computer_call:
        return "unapproved_tool_type"
    if destination_blocked:
        return "destination_not_allowlisted"
    if args_before_name:
        return "args_before_name"
    if not isinstance(raw_name, str) or not raw_name:
        return "missing_tool_name"
    return "tool_not_allowlisted"


def _destination_gate_active() -> bool:
    return settings.VAULT_DESTINATION_POLICY.strip().lower() == "allowlist"


def _extract_tool_args(node: dict[str, Any]) -> Any:
    """Extract tool-call arguments from OpenAI chat/Responses or Anthropic nodes."""
    fn = node.get("function")
    if isinstance(fn, dict) and "arguments" in fn:
        return fn.get("arguments")
    if "arguments" in node:
        return node.get("arguments")
    if "input" in node:
        return node.get("input")
    return None


def _apply_evaluated_tool_args(node: dict[str, Any], payload_json: str) -> dict[str, Any]:
    """Return a copy of ``node`` with its arguments replaced by ``evaluate_action`` output."""
    updated = dict(node)
    fn = node.get("function")
    if isinstance(fn, dict) and "arguments" in fn:
        new_fn = dict(fn)
        new_fn["arguments"] = payload_json
        updated["function"] = new_fn
        return updated
    if "arguments" in node:
        updated["arguments"] = payload_json
        return updated
    if "input" in node:
        try:
            updated["input"] = json.loads(payload_json)
        except json.JSONDecodeError:
            updated["input"] = {}
        return updated
    return updated


def parse_tool_allowlist(raw: str) -> frozenset[str]:
    """Parse comma-separated exact, case-sensitive tool names."""
    if not raw or not raw.strip():
        return frozenset()
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def is_tool_restore_allowed(tool_name: str | None) -> bool:
    """Return True iff server tool policy permits restoring secrets into ``tool_name``.

    Policy always comes from ``vaultproxy.config.settings`` (never from request
    headers or body). Unknown, missing, differently-cased, or unexpected policy
    values fail closed in ``allowlist`` mode.
    """
    policy = settings.effective_tool_policy
    if policy == "all":
        return True
    if policy != "allowlist":
        return False
    if not isinstance(tool_name, str) or not tool_name:
        return False
    allowlist = parse_tool_allowlist(settings.VAULT_TOOL_ALLOWLIST)
    return tool_name in allowlist


_REPLY_SKIP_SCAN_KEYS = frozenset(
    {
        "id",
        "object",
        "model",
        "role",
        "type",
        "status",
        "finish_reason",
        "stop_reason",
        "event",
        "media_type",
        "tool_call_id",
        "name",
    }
)
_EXISTING_PLACEHOLDER_RE = re.compile(r"^\[[A-Za-z][A-Za-z0-9_]*_\d+\]$")


def scan_reply_text(text: str) -> str:
    """Scan model reply text for fresh secrets BEFORE placeholder restoration.

    Replaces detected spans with ``[REDACTED_<TYPE>]`` while leaving VaultProxy
    placeholders (``[PAN_1]``, ``[SECRET_1]``, ...) intact so user values restored
    afterward are never re-masked. Never logs raw matched values.
    """
    if not text:
        return text
    from vaultproxy.detectors.registry import run_rule_detectors
    from vaultproxy.merge import merge_spans

    spans = merge_spans(run_rule_detectors(text))
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for sp in spans:
        if sp.start < cursor:
            continue
        snippet = text[sp.start : sp.end]
        if _EXISTING_PLACEHOLDER_RE.match(snippet.rstrip(".,;:!?।")):
            continue
        out.append(text[cursor : sp.start])
        out.append(f"[REDACTED_{sp.type}]")
        cursor = sp.end
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _scan_json_obj_strings(obj: Any, vault: RequestVault, *, restore: bool = False) -> Any:
    """Recursively scan leaf strings in a JSON object (skipping opaque/metadata keys)."""
    if isinstance(obj, dict):
        if obj.get("type") in ("thinking", "redacted_thinking"):
            return obj
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if is_opaque_protected_field(obj, k) or k in _REPLY_SKIP_SCAN_KEYS:
                out[k] = v
                continue
            out[k] = _scan_json_obj_strings(v, vault, restore=restore)
        return out
    if isinstance(obj, list):
        return [_scan_json_obj_strings(item, vault, restore=restore) for item in obj]
    if isinstance(obj, str):
        return _scan_and_restore_text(obj, vault) if restore else scan_reply_text(obj)
    return obj


def _scan_and_restore_text(text: str, vault: RequestVault) -> str:
    if settings.VAULT_SCAN_REPLIES:
        text = scan_reply_text(text)
    return restore_text(text, vault)


def restore_text(text: str, vault: RequestVault) -> str:
    """Restore tokens in text in a single regex pass (case-insensitive)."""
    if not text or not vault.token_to_value:
        return text

    sorted_tokens = sorted(vault.token_to_value.keys(), key=len, reverse=True)
    lower_map = {token.lower(): val for token, val in vault.token_to_value.items()}
    pattern = re.compile("|".join(re.escape(t) for t in sorted_tokens), re.IGNORECASE)
    return pattern.sub(lambda m: lower_map[m.group(0).lower()], text)


def restore_json_text(text: str, vault: RequestVault) -> str:
    """Restore tokens inside a JSON string value in a single regex pass with JSON escaping."""
    if not text or not vault.token_to_value:
        return text

    sorted_tokens = sorted(vault.token_to_value.keys(), key=len, reverse=True)
    lower_map = {
        token.lower(): json.dumps(val)[1:-1]
        for token, val in vault.token_to_value.items()
    }
    pattern = re.compile("|".join(re.escape(t) for t in sorted_tokens), re.IGNORECASE)
    return pattern.sub(lambda m: lower_map[m.group(0).lower()], text)




class StreamRestorer:
    """Buffers streaming token output to restore tokens split across SSE chunks."""

    def __init__(
        self,
        vault: RequestVault,
        json_escape: bool = False,
        trace: Callable[[str, str, str], None] | None = None,
    ):
        self.vault = vault
        self.json_escape = json_escape
        self.buffer = ""
        self.trace = trace

    def _restore(self, text: str) -> str:
        if self.json_escape:
            return restore_json_text(text, self.vault)
        return restore_text(text, self.vault)

    def feed(self, text: str) -> str:
        self.buffer += text
        last_bracket = self.buffer.rfind("[")
        if last_bracket != -1:
            closing_bracket = self.buffer.find("]", last_bracket)
            if closing_bracket == -1:
                max_hold = max((len(t) for t in self.vault.token_to_value), default=0)
                held_len = len(self.buffer) - last_bracket
                if held_len <= max_hold:
                    to_process = self.buffer[:last_bracket]
                    self.buffer = self.buffer[last_bracket:]
                    emitted = self._restore(to_process)
                    if self.trace:
                        self.trace(text, self.buffer, emitted)
                    return emitted

        to_process = self.buffer
        self.buffer = ""
        emitted = self._restore(to_process)
        if self.trace:
            self.trace(text, self.buffer, emitted)
        return emitted

    def flush(self) -> str:
        to_process = self.buffer
        self.buffer = ""
        emitted = self._restore(to_process)
        if self.trace:
            self.trace("", self.buffer, emitted)
        return emitted


_NON_TOOL_ITEM_TYPES: frozenset[str] = frozenset(
    {
        "message",
        "output_text",
        "text",
        "reasoning",
        "summary_text",
        "thinking",
        "redacted_thinking",
        "refusal",
        "image",
        "image_url",
        "input_text",
        "input_image",
        "input_file",
        "input_audio",
        "file",
        "document",
    }
)
_EXPLICIT_TOOL_CALL_TYPES: frozenset[str] = frozenset(
    {
        "function_call",
        "custom_tool_call",
        "computer_call",
        "mcp_call",
        "tool_use",
        "server_tool_use",
        "mcp_tool_use",
        "code_interpreter_call",
        "file_search_call",
        "web_search_call",
        "image_generation_call",
        "local_shell_call",
        "mcp_approval_request",
    }
)
_TOOL_PAYLOAD_KEYS: tuple[str, ...] = (
    "arguments",
    "input",
    "action",
    "params",
    "parameters",
    "payload",
    "command",
    "code",
    "custom",
    "function",
    "partial_json",
)
_SAFE_TC_META_KEYS: frozenset[str] = frozenset(
    {"index", "id", "type", "name", "call_id", "status", "server_label"}
)


def _is_tool_call_item(node: Any, parent_key: str = "") -> bool:
    """Return True when ``node`` looks like a model-emitted tool call (fail-closed)."""
    if not isinstance(node, dict):
        return False
    if parent_key in ("tool_calls", "function_call"):
        return True
    raw_type = node.get("type")
    if isinstance(raw_type, str) and raw_type:
        tl = raw_type.lower()
        if tl in _NON_TOOL_ITEM_TYPES or tl.endswith("_output"):
            return False
        if (
            tl in _EXPLICIT_TOOL_CALL_TYPES
            or tl.endswith(("_call", "_tool_use", "tool_call"))
            or tl == "tool_call"
        ):
            return True
        if parent_key in ("output", "content", "content_block") and any(
            k in node for k in _TOOL_PAYLOAD_KEYS
        ):
            return True
        return False
    if parent_key == "output" and any(
        k in node for k in ("arguments", "action", "custom", "function")
    ):
        return True
    return False


def _extract_tool_name(node: dict[str, Any]) -> str | None:
    """Extract an exact tool name from a tool-call dict; ``computer_call`` always yields None."""
    raw_type = node.get("type")
    if isinstance(raw_type, str) and raw_type.lower() == "computer_call":
        return None
    direct = node.get("name")
    if isinstance(direct, str) and direct:
        return direct
    for sub_key in ("function", "custom"):
        sub = node.get(sub_key)
        if isinstance(sub, dict):
            sub_name = sub.get("name")
            if isinstance(sub_name, str) and sub_name:
                return sub_name
    if isinstance(raw_type, str) and raw_type and isinstance(node.get(raw_type), dict):
        typed_name = node[raw_type].get("name")
        if isinstance(typed_name, str) and typed_name:
            return typed_name
    return None


def _flush_restorer_events(
    restorers: dict[tuple[int, int, str], StreamRestorer],
    model_name: str,
) -> list[str]:
    """Flush all buffered StreamRestorers and emit proper OpenAI delta chunks."""
    events: list[str] = []
    for (c_idx, tc_idx, field), r in restorers.items():
        flushed_val = r.flush()
        if not flushed_val:
            continue
        if field == "content":
            delta_dict: dict[str, Any] = {"content": flushed_val}
        elif field == "arguments":
            delta_dict = {
                "tool_calls": [
                    {"index": tc_idx, "function": {"arguments": flushed_val}}
                ]
            }
        elif field == "custom_input":
            delta_dict = {
                "tool_calls": [
                    {"index": tc_idx, "custom": {"input": flushed_val}}
                ]
            }
        elif field == "function_call_arguments":
            delta_dict = {"function_call": {"arguments": flushed_val}}
        else:
            delta_dict = {"content": flushed_val}
        final_chunk = {
            "id": "chatcmpl-restored",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": model_name,
            "choices": [
                {
                    "index": c_idx,
                    "delta": delta_dict,
                    "finish_reason": None,
                }
            ],
        }
        events.append(f"data: {json.dumps(final_chunk)}\n\n")
    return events


async def process_sse_stream(
    upstream_resp: Any,
    client: Any,
    vault: RequestVault,
    model_name: str,
    *,
    on_stats: Callable[[int], None] | None = None,
) -> AsyncGenerator[str, None]:
    restorers: dict[tuple[int, int, str], StreamRestorer] = {}
    tool_names: dict[tuple[str, int, int], str] = {}
    tool_decisions: dict[tuple[str, int, int], bool] = {}
    withheld_keys: set[tuple[str, int, int]] = set()
    buffered_tcs: dict[tuple[int, int], dict[str, Any]] = {}
    buffered_fcs: dict[int, dict[str, Any]] = {}
    buffered_reply_fields: dict[tuple[int, str], list[str]] = {}
    buffered_reply_bytes = 0
    reply_overflowed = False
    pending_finish: dict[int, str] = {}
    allowed_by_choice: dict[int, bool] = {}
    last_model = model_name
    line_buffer = ""

    def _buffer_reply_field(c_idx: int, field: str, text_piece: str) -> list[str]:
        nonlocal buffered_reply_bytes, reply_overflowed
        if reply_overflowed:
            return []
        buffered_reply_bytes += len(text_piece.encode("utf-8", errors="ignore"))
        if buffered_reply_bytes > settings.MAX_RESPONSE_BYTES:
            buffered_reply_fields.clear()
            reply_overflowed = True
            return [
                f"data: {json.dumps({'error': {'message': 'Reply scan buffer exceeded MAX_RESPONSE_BYTES limit', 'type': 'response_too_large'}})}\n\n"
            ]
        buffered_reply_fields.setdefault((c_idx, field), []).append(text_piece)
        return []

    def _flush_buffered_reply_text(target_choice: int | None = None) -> list[str]:
        if not buffered_reply_fields:
            return []
        events: list[str] = []
        for c_idx, field in list(buffered_reply_fields.keys()):
            if target_choice is not None and c_idx != target_choice:
                continue
            parts = buffered_reply_fields.pop((c_idx, field))
            if not parts:
                continue
            cleaned = _scan_and_restore_text("".join(parts), vault)
            events.append(_emit_chat_chunk(c_idx, {field: cleaned}))
        return events

    def _emit_chat_chunk(c_idx: int, delta_dict: dict[str, Any], finish: str | None = None) -> str:
        chunk = {
            "id": "chatcmpl-gated",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": last_model,
            "choices": [{"index": c_idx, "delta": delta_dict, "finish_reason": finish}],
        }
        return f"data: {json.dumps(chunk)}\n\n"

    def _flush_buffered_chat_tools() -> list[str]:
        if not buffered_tcs and not buffered_fcs and not pending_finish:
            return []
        from vaultproxy.destination_gate import blocked_tool_notice, evaluate_tool_call

        gate_on_now = _destination_gate_active()
        events: list[str] = []
        for (c_idx, tc_idx), buf in list(buffered_tcs.items()):
            del buffered_tcs[(c_idx, tc_idx)]
            t_name: str | None = buf.get("name") or None
            raw_args = "".join(buf["arg_parts"])
            tool_allowed = is_tool_restore_allowed(t_name)
            if gate_on_now:
                decision = evaluate_tool_call(
                    t_name,
                    raw_args,
                    vault=vault,
                    restore_trusted=(None if tool_allowed else False),
                )
                if decision["decision"] == "block":
                    tkey = ("tc", c_idx, tc_idx)
                    if tkey not in withheld_keys:
                        withheld_keys.add(tkey)
                        emit_deny_event(
                            "tool_values_withheld",
                            "destination_not_allowlisted",
                            tool_name=t_name,
                            counts={"withheld": 1},
                        )
                    events.append(_emit_chat_chunk(c_idx, {"content": blocked_tool_notice(t_name)}))
                    continue
                payload_out = decision["payload"]
            else:
                scanned_args = scan_reply_text(raw_args) if settings.VAULT_SCAN_REPLIES else raw_args
                payload_out = restore_json_text(scanned_args, vault) if tool_allowed else scanned_args
            if not tool_allowed:
                tkey = ("tc", c_idx, tc_idx)
                if tkey not in withheld_keys:
                    withheld_keys.add(tkey)
                    emit_deny_event(
                        "tool_values_withheld",
                        _withhold_reason(t_name, args_before_name=(t_name is None)),
                        tool_name=t_name,
                        counts={"withheld": 1},
                    )
            allowed_by_choice[c_idx] = True
            tc_out: dict[str, Any] = {
                "index": tc_idx,
                "type": buf.get("type") or "function",
                "function": {"name": t_name or "", "arguments": payload_out},
            }
            if buf.get("id"):
                tc_out["id"] = buf["id"]
            events.append(_emit_chat_chunk(c_idx, {"tool_calls": [tc_out]}))

        for c_idx, buf in list(buffered_fcs.items()):
            del buffered_fcs[c_idx]
            fc_name: str | None = buf.get("name") or None
            raw_args = "".join(buf["arg_parts"])
            tool_allowed = is_tool_restore_allowed(fc_name)
            if gate_on_now:
                decision = evaluate_tool_call(
                    fc_name,
                    raw_args,
                    vault=vault,
                    restore_trusted=(None if tool_allowed else False),
                )
                if decision["decision"] == "block":
                    tkey = ("fc", c_idx, 0)
                    if tkey not in withheld_keys:
                        withheld_keys.add(tkey)
                        emit_deny_event(
                            "tool_values_withheld",
                            "destination_not_allowlisted",
                            tool_name=fc_name,
                            counts={"withheld": 1},
                        )
                    events.append(_emit_chat_chunk(c_idx, {"content": blocked_tool_notice(fc_name)}))
                    continue
                payload_out = decision["payload"]
            else:
                scanned_args = scan_reply_text(raw_args) if settings.VAULT_SCAN_REPLIES else raw_args
                payload_out = restore_json_text(scanned_args, vault) if tool_allowed else scanned_args
            if not tool_allowed:
                tkey = ("fc", c_idx, 0)
                if tkey not in withheld_keys:
                    withheld_keys.add(tkey)
                    emit_deny_event(
                        "tool_values_withheld",
                        _withhold_reason(fc_name, args_before_name=(fc_name is None)),
                        tool_name=fc_name,
                        counts={"withheld": 1},
                    )
            allowed_by_choice[c_idx] = True
            events.append(
                _emit_chat_chunk(
                    c_idx,
                    {"function_call": {"name": fc_name or "", "arguments": payload_out}},
                )
            )

        for c_idx, fin in list(pending_finish.items()):
            del pending_finish[c_idx]
            if gate_on_now and fin in ("tool_calls", "function_call") and not allowed_by_choice.get(c_idx):
                out_fin = "stop"
            else:
                out_fin = fin
            events.append(_emit_chat_chunk(c_idx, {}, finish=out_fin))
        return events

    def get_restorer(
        choice_idx: int, tool_idx: int, field: str, json_escape: bool = False
    ) -> StreamRestorer:
        key = (choice_idx, tool_idx, field)
        if key not in restorers:
            restorers[key] = StreamRestorer(vault, json_escape=json_escape)
        return restorers[key]

    def _allow_stream_tool(
        kind: str,
        choice_idx: int,
        tool_idx: int,
        raw_name: str | None,
        has_payload: bool,
    ) -> bool:
        tkey = (kind, choice_idx, tool_idx)
        if tkey not in tool_decisions and isinstance(raw_name, str) and raw_name:
            tool_names[tkey] = raw_name
        if not has_payload:
            return tool_decisions.get(tkey, False)
        if tkey not in tool_decisions:
            seen_name = tool_names.get(tkey)
            dest_blocked = _destination_gate_active()
            allowed = (not dest_blocked) and is_tool_restore_allowed(seen_name)
            tool_decisions[tkey] = allowed
            if not allowed and tkey not in withheld_keys:
                withheld_keys.add(tkey)
                emit_deny_event(
                    "tool_values_withheld",
                    _withhold_reason(
                        seen_name,
                        args_before_name=(tkey not in tool_names),
                        destination_blocked=dest_blocked,
                    ),
                    tool_name=seen_name,
                    counts={"withheld": 1},
                )
        return tool_decisions[tkey]

    def handle_data_payload(payload: str) -> list[str]:
        nonlocal last_model
        if payload == "[DONE]":
            out = _flush_restorer_events(restorers, model_name)
            out.extend(_flush_buffered_reply_text())
            out.extend(_flush_buffered_chat_tools())
            out.append("data: [DONE]\n\n")
            return out

        try:
            data_obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning(
                "Skipping malformed SSE JSON payload (%s)",
                type(exc).__name__,
            )
            return [f"data: {payload}\n\n"]

        if not isinstance(data_obj, dict):
            return [f"data: {json.dumps(data_obj)}\n\n"]

        if isinstance(data_obj.get("model"), str) and data_obj["model"]:
            last_model = data_obj["model"]

        gate_on = _destination_gate_active()
        emitted_events: list[str] = []
        suppress_chunk = False

        choices = data_obj.get("choices")
        if choices and isinstance(choices, list):
            for c in choices:
                if not isinstance(c, dict):
                    continue
                raw_c_idx = c.get("index", 0)
                c_idx = raw_c_idx if isinstance(raw_c_idx, int) else 0
                delta = c.get("delta")
                if not isinstance(delta, dict):
                    delta = {}
                for rfield in ("content", "reasoning_content", "refusal"):
                    if rfield in delta and isinstance(delta[rfield], str):
                        if settings.VAULT_SCAN_REPLIES:
                            emitted_events.extend(_buffer_reply_field(c_idx, rfield, delta[rfield]))
                            delta.pop(rfield, None)
                            suppress_chunk = True
                        elif rfield == "content":
                            r = get_restorer(c_idx, 0, "content", json_escape=False)
                            delta["content"] = r.feed(delta["content"])
                if "tool_calls" in delta and isinstance(delta["tool_calls"], list):
                    if gate_on or settings.VAULT_SCAN_REPLIES:
                        for t_idx, tc in enumerate(delta["tool_calls"]):
                            if not isinstance(tc, dict):
                                continue
                            raw_tc_idx = tc.get("index", t_idx)
                            tc_idx = raw_tc_idx if isinstance(raw_tc_idx, int) else t_idx
                            buf = buffered_tcs.setdefault(
                                (c_idx, tc_idx),
                                {"id": "", "type": "function", "name": "", "arg_parts": []},
                            )
                            if isinstance(tc.get("id"), str) and tc["id"]:
                                buf["id"] = tc["id"]
                            if isinstance(tc.get("type"), str) and tc["type"]:
                                buf["type"] = tc["type"]
                            tc_name = _extract_tool_name(tc)
                            if tc_name:
                                buf["name"] = tc_name
                            func = tc.get("function")
                            if isinstance(func, dict) and isinstance(func.get("arguments"), str):
                                buf["arg_parts"].append(func["arguments"])
                        delta.pop("tool_calls", None)
                        suppress_chunk = True
                    else:
                        for t_idx, tc in enumerate(delta["tool_calls"]):
                            if not isinstance(tc, dict):
                                continue
                            raw_tc_idx = tc.get("index", t_idx)
                            tc_idx = raw_tc_idx if isinstance(raw_tc_idx, int) else t_idx
                            tc_name = _extract_tool_name(tc)
                            func = tc.get("function")
                            custom = tc.get("custom")
                            if isinstance(func, dict):
                                raw_args = func.get("arguments")
                                has_args = isinstance(raw_args, str) and bool(raw_args)
                                allowed = _allow_stream_tool(
                                    "tc", c_idx, tc_idx, tc_name, has_args
                                )
                                if allowed and has_args and isinstance(raw_args, str):
                                    r = get_restorer(
                                        c_idx,
                                        tc_idx,
                                        "arguments",
                                        json_escape=True,
                                    )
                                    func["arguments"] = r.feed(raw_args)
                            elif isinstance(custom, dict):
                                raw_inp = custom.get("input")
                                has_inp = isinstance(raw_inp, str) and bool(raw_inp)
                                allowed = _allow_stream_tool(
                                    "tc", c_idx, tc_idx, tc_name, has_inp
                                )
                                if allowed and has_inp and isinstance(raw_inp, str):
                                    r = get_restorer(
                                        c_idx,
                                        tc_idx,
                                        "custom_input",
                                        json_escape=False,
                                    )
                                    custom["input"] = r.feed(raw_inp)
                            else:
                                # Unknown/future tool_calls shape: fail closed on any non-meta payload.
                                extra_keys = [
                                    k for k in tc if k not in _SAFE_TC_META_KEYS and bool(tc[k])
                                ]
                                allowed = _allow_stream_tool(
                                    "tc", c_idx, tc_idx, tc_name, bool(extra_keys)
                                )
                                if allowed:
                                    for k in extra_keys:
                                        tc[k] = _restore_nested_strings(tc[k], vault, k)
                if "function_call" in delta and isinstance(
                    delta["function_call"], dict
                ):
                    fc = delta["function_call"]
                    if gate_on or settings.VAULT_SCAN_REPLIES:
                        buf = buffered_fcs.setdefault(
                            c_idx, {"name": "", "arg_parts": []}
                        )
                        if isinstance(fc.get("name"), str) and fc["name"]:
                            buf["name"] = fc["name"]
                        if isinstance(fc.get("arguments"), str):
                            buf["arg_parts"].append(fc["arguments"])
                        delta.pop("function_call", None)
                        suppress_chunk = True
                    else:
                        fc_name = fc.get("name") if isinstance(fc.get("name"), str) else None
                        raw_fc_args = fc.get("arguments")
                        has_fc_args = isinstance(raw_fc_args, str) and bool(raw_fc_args)
                        allowed = _allow_stream_tool(
                            "fc", c_idx, 0, fc_name, has_fc_args
                        )
                        if allowed and has_fc_args and isinstance(raw_fc_args, str):
                            r = get_restorer(
                                c_idx,
                                0,
                                "function_call_arguments",
                                json_escape=True,
                            )
                            fc["arguments"] = r.feed(raw_fc_args)
                if c.get("finish_reason") is not None and (
                    (gate_on and (c.get("finish_reason") in ("tool_calls", "function_call") or buffered_tcs or buffered_fcs))
                    or (settings.VAULT_SCAN_REPLIES and (any(ci == c_idx for ci, _ in buffered_reply_fields) or buffered_tcs or buffered_fcs))
                ):
                    fin_val = str(c["finish_reason"])
                    emitted_events.extend(_flush_restorer_events(restorers, last_model))
                    emitted_events.extend(_flush_buffered_reply_text(c_idx))
                    if gate_on and (fin_val in ("tool_calls", "function_call") or buffered_tcs or buffered_fcs):
                        pending_finish[c_idx] = fin_val
                        c["finish_reason"] = None
                        emitted_events.extend(_flush_buffered_chat_tools())
                        suppress_chunk = True
                    else:
                        if buffered_tcs or buffered_fcs:
                            emitted_events.extend(_flush_buffered_chat_tools())
                        if data_obj.get("usage") is not None:
                            # Keep finish_reason and usage intact on the emitted chunk.
                            return [*emitted_events, f"data: {json.dumps(data_obj)}\n\n"]
                        pending_finish[c_idx] = fin_val
                        c["finish_reason"] = None
                        emitted_events.extend(_flush_buffered_chat_tools())
                        suppress_chunk = True
            if (gate_on or settings.VAULT_SCAN_REPLIES) and suppress_chunk:
                has_visible_content = any(
                    isinstance(c, dict)
                    and (
                        bool((c.get("delta") or {}).get("content"))
                        or bool((c.get("delta") or {}).get("role"))
                        or bool((c.get("delta") or {}).get("reasoning_content"))
                        or bool((c.get("delta") or {}).get("refusal"))
                        or c.get("finish_reason") is not None
                    )
                    for c in choices
                )
                if not has_visible_content and data_obj.get("usage") is None:
                    return emitted_events
        elif settings.VAULT_SCAN_REPLIES:
            data_obj = _scan_json_obj_strings(data_obj, vault, restore=False)
        return [*emitted_events, f"data: {json.dumps(data_obj)}\n\n"]

    done_emitted = False
    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    sse_meta_lines: list[str] = []
    sse_data_lines: list[str] = []

    def _flush_sse_event() -> list[str]:
        nonlocal done_emitted
        if not sse_data_lines:
            if sse_meta_lines:
                block = "\n".join(sse_meta_lines) + "\n\n"
                sse_meta_lines.clear()
                return [block]
            return []
        payload = "\n".join(sse_data_lines)
        sse_data_lines.clear()
        meta_prefix = ("\n".join(sse_meta_lines) + "\n") if sse_meta_lines else ""
        sse_meta_lines.clear()
        if payload == "[DONE]":
            done_emitted = True
        evs = handle_data_payload(payload)
        if meta_prefix and evs:
            evs[0] = meta_prefix + evs[0]
        return evs

    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
                line_buffer = ""
                sse_data_lines.clear()
                sse_meta_lines.clear()
                yield f"data: {json.dumps({'error': {'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit', 'type': 'response_too_large'}})}\n\n"
                return
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()

            for line in lines:
                line_str = line.rstrip("\r")
                if not line_str.strip():
                    for event in _flush_sse_event():
                        yield event
                    continue
                if len(line_str) > settings.MAX_RESPONSE_BYTES:
                    sse_data_lines.clear()
                    sse_meta_lines.clear()
                    yield f"data: {json.dumps({'error': {'message': 'SSE line exceeded MAX_RESPONSE_BYTES limit', 'type': 'response_too_large'}})}\n\n"
                    return
                if line_str.startswith(":"):
                    yield f"{line_str}\n\n"
                    continue
                if line_str.startswith("data:"):
                    val = line_str[5:]
                    piece = val[1:] if val.startswith(" ") else val
                    if sse_data_lines and piece.strip() == "[DONE]":
                        for event in _flush_sse_event():
                            yield event
                    sse_data_lines.append(piece)
                elif line_str.startswith(("event:", "id:", "retry:")):
                    sse_meta_lines.append(line_str)
                else:
                    if settings.VAULT_SCAN_REPLIES:
                        line_str = scan_reply_text(line_str)
                    yield f"{line_str}\n\n"

        line_buffer += utf8_decoder.decode(b"", final=True)
        if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
            yield f"data: {json.dumps({'error': {'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit', 'type': 'response_too_large'}})}\n\n"
            return
        if line_buffer.strip():
            lb = line_buffer.rstrip("\r")
            if lb.startswith("data:"):
                val = lb[5:]
                piece = val[1:] if val.startswith(" ") else val
                if sse_data_lines and piece.strip() == "[DONE]":
                    for event in _flush_sse_event():
                        yield event
                sse_data_lines.append(piece)
            elif lb.startswith(("event:", "id:", "retry:")):
                sse_meta_lines.append(lb)
            elif lb.startswith(":"):
                yield f"{lb}\n\n"
            else:
                if settings.VAULT_SCAN_REPLIES:
                    lb = scan_reply_text(lb)
                yield f"{lb}\n\n"
        for event in _flush_sse_event():
            yield event

        if not done_emitted:
            for event in _flush_restorer_events(restorers, model_name):
                yield event
            for event in _flush_buffered_reply_text():
                yield event
            for event in _flush_buffered_chat_tools():
                yield event

    except Exception as exc:
        logger.warning("SSE stream interrupted (%s)", type(exc).__name__)
        for event in _flush_restorer_events(restorers, model_name):
            yield event
        yield f"data: {json.dumps({'error': {'message': f'Stream error or timeout: {type(exc).__name__}', 'type': 'stream_error'}})}\n\n"

    finally:
        for r in restorers.values():
            r.flush()
        if on_stats is not None:
            on_stats(len(withheld_keys))
        await upstream_resp.aclose()


async def process_responses_sse_stream(
    upstream_resp: Any,
    vault: RequestVault,
    *,
    on_stats: Callable[[int], None] | None = None,
) -> AsyncGenerator[str, None]:
    """Restore split ``[TYPE_N]`` placeholders across OpenAI ``/v1/responses`` SSE events."""
    restorers: dict[tuple[str, int, int, str], StreamRestorer] = {}
    item_names_by_id: dict[str, str] = {}
    item_names_by_idx: dict[int, str] = {}
    item_decisions_by_id: dict[str, bool] = {}
    item_decisions_by_idx: dict[int, bool] = {}
    withheld_items: set[str] = set()
    buffered_items: dict[str, dict[str, Any]] = {}
    buffered_idx_to_id: dict[int, str] = {}
    buffered_resp_text: dict[tuple[str, int, int], list[str]] = {}
    buffered_resp_bytes = 0
    resp_overflowed = False
    line_buffer = ""
    pending_event_line: str | None = None

    def _buffer_resp_text(key: tuple[str, int, int], text_piece: str) -> list[str]:
        nonlocal buffered_resp_bytes, resp_overflowed
        if resp_overflowed:
            return []
        buffered_resp_bytes += len(text_piece.encode("utf-8", errors="ignore"))
        if buffered_resp_bytes > settings.MAX_RESPONSE_BYTES:
            buffered_resp_text.clear()
            resp_overflowed = True
            return [
                f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'Reply scan buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
            ]
        buffered_resp_text.setdefault(key, []).append(text_piece)
        return []

    def _flush_buffered_resp_text(key: tuple[str, int, int] | None = None) -> list[str]:
        keys = [key] if key is not None and key in buffered_resp_text else (list(buffered_resp_text.keys()) if key is None else [])
        out_evs: list[str] = []
        for k in keys:
            parts = buffered_resp_text.pop(k, [])
            if not parts:
                continue
            item_id_k, out_idx_k, c_idx_k = k
            cleaned = _scan_and_restore_text("".join(parts), vault)
            ev_obj = {
                "type": "response.output_text.delta",
                "item_id": item_id_k,
                "output_index": out_idx_k,
                "content_index": c_idx_k,
                "delta": cleaned,
            }
            out_evs.append(f"event: response.output_text.delta\ndata: {json.dumps(ev_obj)}\n\n")
        return out_evs

    def _finalize_buffered_response_item(key_id: str, done_item: dict[str, Any] | None = None) -> list[str]:
        from vaultproxy.destination_gate import blocked_tool_notice, evaluate_tool_call

        buf = buffered_items.pop(key_id, None)
        if buf is None:
            return []
        out_idx_local = int(buf["out_idx"])
        buffered_idx_to_id.pop(out_idx_local, None)
        item = dict(done_item if isinstance(done_item, dict) else buf["item"])
        name = _extract_tool_name(item) or _extract_tool_name(buf["item"])
        args: Any = None
        if buf.get("final_args") is not None:
            args = buf["final_args"]
        elif buf["arg_parts"]:
            args = "".join(buf["arg_parts"])
        else:
            args = _extract_tool_args(item)

        tool_allowed = is_tool_restore_allowed(name)
        if _destination_gate_active():
            decision = evaluate_tool_call(
                name,
                args,
                vault=vault,
                restore_trusted=(None if tool_allowed else False),
            )
            if decision["decision"] == "block":
                wid = key_id or f"idx:{out_idx_local}"
                if wid not in withheld_items:
                    withheld_items.add(wid)
                    emit_deny_event(
                        "tool_values_withheld",
                        "destination_not_allowlisted",
                        tool_name=name,
                        counts={"withheld": 1},
                    )
                item_decisions_by_id[key_id] = False
                item_decisions_by_idx[out_idx_local] = False
                notice = blocked_tool_notice(name)
                blocked_msg = {
                    "id": f"msg_blocked_{out_idx_local}",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": notice, "annotations": []}],
                }
                return [
                    f"event: response.output_item.added\ndata: {json.dumps({'type': 'response.output_item.added', 'output_index': out_idx_local, 'item': blocked_msg})}\n\n",
                    f"event: response.output_text.delta\ndata: {json.dumps({'type': 'response.output_text.delta', 'item_id': blocked_msg['id'], 'output_index': out_idx_local, 'content_index': 0, 'delta': notice})}\n\n",
                    f"event: response.output_item.done\ndata: {json.dumps({'type': 'response.output_item.done', 'output_index': out_idx_local, 'item': blocked_msg})}\n\n",
                ]
            payload_out = decision["payload"]
        else:
            raw_str = args if isinstance(args, str) else json.dumps(args or {})
            scanned = scan_reply_text(raw_str) if settings.VAULT_SCAN_REPLIES else raw_str
            payload_out = restore_json_text(scanned, vault) if tool_allowed else scanned

        if not tool_allowed:
            wid = key_id or f"idx:{out_idx_local}"
            if wid not in withheld_items:
                withheld_items.add(wid)
                emit_deny_event(
                    "tool_values_withheld",
                    _withhold_reason(name, args_before_name=(name is None)),
                    tool_name=name,
                    counts={"withheld": 1},
                )
        item = _apply_evaluated_tool_args(item, payload_out)
        item_decisions_by_id[key_id] = tool_allowed
        item_decisions_by_idx[out_idx_local] = tool_allowed
        return [
            f"event: response.output_item.added\ndata: {json.dumps({'type': 'response.output_item.added', 'output_index': out_idx_local, 'item': item})}\n\n",
            f"event: response.output_item.done\ndata: {json.dumps({'type': 'response.output_item.done', 'output_index': out_idx_local, 'item': item})}\n\n",
        ]

    def get_r(item_id: str, out_idx: int, c_idx: int, field: str, json_esc: bool = False) -> StreamRestorer:
        key = (item_id, out_idx, c_idx, field)
        if key not in restorers:
            restorers[key] = StreamRestorer(vault, json_escape=json_esc)
        return restorers[key]

    def _lookup_locked(item_id: str, out_idx: int | None) -> bool | None:
        id_dec = item_decisions_by_id.get(item_id) if item_id else None
        idx_dec = item_decisions_by_idx.get(out_idx) if out_idx is not None else None
        if id_dec is False or idx_dec is False:
            return False
        if id_dec is True or idx_dec is True:
            return True
        return None

    def _decide_item(
        item_id: str,
        out_idx: int | None,
        *,
        name_hint: str | None = None,
    ) -> bool:
        locked = _lookup_locked(item_id, out_idx)
        if locked is not None:
            return locked
        resolved_name: str | None = None
        if isinstance(name_hint, str) and name_hint:
            resolved_name = name_hint
        elif item_id and item_id in item_names_by_id:
            resolved_name = item_names_by_id[item_id]
        elif out_idx is not None and out_idx in item_names_by_idx:
            resolved_name = item_names_by_idx[out_idx]
        dest_blocked = _destination_gate_active()
        allowed = (not dest_blocked) and is_tool_restore_allowed(resolved_name)
        if item_id:
            item_decisions_by_id[item_id] = allowed
        if out_idx is not None:
            item_decisions_by_idx[out_idx] = allowed
        if not allowed:
            wid = item_id or f"idx:{out_idx}"
            if wid not in withheld_items:
                withheld_items.add(wid)
                emit_deny_event(
                    "tool_values_withheld",
                    _withhold_reason(
                        resolved_name,
                        args_before_name=(
                            name_hint is None
                            and not (item_id and item_id in item_names_by_id)
                            and not (out_idx is not None and out_idx in item_names_by_idx)
                        ),
                        destination_blocked=dest_blocked,
                    ),
                    tool_name=resolved_name,
                    counts={"withheld": 1},
                )
        return allowed

    def _record_item_name(item_id: str, out_idx: int | None, name: Any) -> None:
        if not isinstance(name, str) or not name:
            return
        if _lookup_locked(item_id, out_idx) is not None:
            return
        if item_id:
            item_names_by_id[item_id] = name
        if out_idx is not None:
            item_names_by_idx[out_idx] = name

    def _flush_all_events() -> list[str]:
        out: list[str] = []
        for (item_id, out_idx, c_idx, field), r in restorers.items():
            leftover = r.flush()
            if not leftover:
                continue
            if field == "arguments":
                ev_type = "response.function_call_arguments.delta"
            elif field == "mcp_arguments":
                ev_type = "response.mcp_call_arguments.delta"
            elif field == "custom_input":
                ev_type = "response.custom_tool_call_input.delta"
            elif field.startswith("ev:"):
                ev_type = field[3:]
            else:
                ev_type = "response.output_text.delta"
            payload = {
                "type": ev_type,
                "item_id": item_id,
                "output_index": out_idx,
                "content_index": c_idx,
                "delta": leftover,
            }
            out.append(f"event: {ev_type}\ndata: {json.dumps(payload)}\n\n")
        return out

    def _emit(data_str: str, ev_prefix: str | None) -> str:
        return f"{ev_prefix}\n{data_str}" if ev_prefix else data_str

    def _handle_line(line_str: str) -> list[str]:
        nonlocal pending_event_line
        if not line_str:
            return []
        if line_str.startswith("event:"):
            pending_event_line = line_str
            return []
        if not line_str.startswith("data:"):
            return [f"{line_str}\n\n"]
        ev_prefix = pending_event_line
        pending_event_line = None
        payload = line_str[5:].strip()
        if payload == "[DONE]":
            return [*_flush_all_events(), "data: [DONE]\n\n"]
        try:
            obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            return [_emit(f"data: {payload}\n\n", ev_prefix)]
        if not isinstance(obj, dict):
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

        ev_type = str(obj.get("type", ""))
        item_id = str(obj.get("item_id", "")) if obj.get("item_id") is not None else ""
        raw_out_idx = obj.get("output_index", 0)
        out_idx = raw_out_idx if isinstance(raw_out_idx, int) else 0
        raw_c_idx = obj.get("content_index", 0)
        c_idx = raw_c_idx if isinstance(raw_c_idx, int) else 0

        if _destination_gate_active() or settings.VAULT_SCAN_REPLIES:
            if ev_type == "response.output_item.added":
                item = obj.get("item")
                if isinstance(item, dict) and _is_tool_call_item(item, parent_key="output"):
                    added_id = str(item.get("id") or item_id or f"idx:{out_idx}")
                    buffered_items[added_id] = {
                        "out_idx": out_idx,
                        "item": item,
                        "added_obj": obj,
                        "arg_parts": [],
                        "final_args": None,
                    }
                    buffered_idx_to_id[out_idx] = added_id
                    return []
            # Fail closed on out-of-order tool-arg deltas with no preceding output_item.added.
            if ev_type in (
                "response.function_call_arguments.delta",
                "response.mcp_call_arguments.delta",
                "response.custom_tool_call_input.delta",
            ) and isinstance(obj.get("delta"), str):
                buf_key = item_id if item_id in buffered_items else buffered_idx_to_id.get(out_idx)
                if buf_key is None:
                    buf_key = item_id or f"idx:{out_idx}"
                    buffered_items[buf_key] = {
                        "out_idx": out_idx,
                        "item": {"id": item_id, "type": "function_call", "name": "", "arguments": ""},
                        "added_obj": obj,
                        "arg_parts": [],
                        "final_args": None,
                    }
                    buffered_idx_to_id[out_idx] = buf_key
                buffered_items[buf_key]["arg_parts"].append(obj["delta"])
                return []
            buf_key = item_id if item_id in buffered_items else buffered_idx_to_id.get(out_idx)
            if buf_key is not None and buf_key in buffered_items:
                buf = buffered_items[buf_key]
                if ev_type in (
                    "response.function_call_arguments.done",
                    "response.mcp_call_arguments.done",
                ) and isinstance(obj.get("arguments"), str):
                    buf["final_args"] = obj["arguments"]
                    return []
                if ev_type == "response.custom_tool_call_input.done" and isinstance(obj.get("input"), str):
                    buf["final_args"] = obj["input"]
                    return []
                if ev_type == "response.output_item.done":
                    done_item = obj.get("item") if isinstance(obj.get("item"), dict) else None
                    return _finalize_buffered_response_item(buf_key, done_item)
                if ev_type.endswith(".delta") and ("_call" in ev_type or "tool" in ev_type):
                    return []
            if ev_type in ("response.completed", "response.failed"):
                flushed_buf: list[str] = []
                for k_id in list(buffered_items.keys()):
                    flushed_buf.extend(_finalize_buffered_response_item(k_id))
                flushed = [*_flush_all_events(), *_flush_buffered_resp_text()]
                if ev_type == "response.failed" and settings.VAULT_SCAN_REPLIES:
                    obj = _scan_json_obj_strings(obj, vault, restore=False)
                restored_obj, _ = _restore_nested_strings_gated(
                    obj,
                    vault,
                    tool_decisions_by_id=item_decisions_by_id,
                    tool_decisions_by_idx=item_decisions_by_idx,
                    tool_names_by_id=item_names_by_id,
                    tool_names_by_idx=item_names_by_idx,
                    withheld_ids=withheld_items,
                )
                return [*flushed_buf, *flushed, _emit(f"data: {json.dumps(restored_obj)}\n\n", ev_prefix)]

        if ev_type == "response.output_item.added":
            item = obj.get("item")
            if isinstance(item, dict) and _is_tool_call_item(item, parent_key="output"):
                added_id = str(item.get("id") or item_id or "")
                added_name = _extract_tool_name(item)
                _record_item_name(added_id, out_idx, added_name)
                has_payload = (
                    str(item.get("type", "")).lower() == "computer_call"
                    or any(bool(item.get(k)) for k in _TOOL_PAYLOAD_KEYS if k in item)
                )
                if has_payload:
                    if _decide_item(added_id, out_idx, name_hint=added_name):
                        obj["item"] = _restore_nested_strings(item, vault)
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.output_text.delta" and isinstance(obj.get("delta"), str):
            if settings.VAULT_SCAN_REPLIES:
                return _buffer_resp_text((item_id, out_idx, c_idx), obj["delta"])
            obj["delta"] = get_r(item_id, out_idx, c_idx, "text", False).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.function_call_arguments.delta" and isinstance(obj.get("delta"), str):
            if obj["delta"] and _decide_item(item_id, out_idx):
                obj["delta"] = get_r(item_id, out_idx, c_idx, "arguments", True).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.mcp_call_arguments.delta" and isinstance(obj.get("delta"), str):
            if obj["delta"] and _decide_item(item_id, out_idx):
                obj["delta"] = get_r(item_id, out_idx, c_idx, "mcp_arguments", True).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.custom_tool_call_input.delta" and isinstance(obj.get("delta"), str):
            if obj["delta"] and _decide_item(item_id, out_idx):
                obj["delta"] = get_r(item_id, out_idx, c_idx, "custom_input", False).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if (
            ev_type.endswith(".delta")
            and ("_call" in ev_type or "tool" in ev_type)
            and isinstance(obj.get("delta"), str)
        ):
            if obj["delta"] and _decide_item(item_id, out_idx):
                obj["delta"] = get_r(item_id, out_idx, c_idx, f"ev:{ev_type}", False).feed(
                    obj["delta"]
                )
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.output_text.done":
            flushed = [*_flush_all_events(), *_flush_buffered_resp_text((item_id, out_idx, c_idx))]
            if isinstance(obj.get("text"), str):
                obj["text"] = _scan_and_restore_text(obj["text"], vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type in (
            "response.function_call_arguments.done",
            "response.mcp_call_arguments.done",
        ):
            flushed = _flush_all_events()
            if isinstance(obj.get("arguments"), str) and obj["arguments"]:
                if _decide_item(item_id, out_idx):
                    obj["arguments"] = restore_json_text(obj["arguments"], vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.custom_tool_call_input.done":
            flushed = _flush_all_events()
            if isinstance(obj.get("input"), str) and obj["input"]:
                if _decide_item(item_id, out_idx):
                    obj["input"] = restore_text(obj["input"], vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type.endswith(".done") and ev_type not in (
            "response.output_item.done",
            "response.content_part.done",
        ) and ("_call" in ev_type or "tool" in ev_type):
            flushed = _flush_all_events()
            if _decide_item(item_id, out_idx):
                obj = _restore_nested_strings(obj, vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.completed" or ev_type.endswith(".done"):
            flushed = [*_flush_all_events(), *_flush_buffered_resp_text()]
            restored_obj, _ = _restore_nested_strings_gated(
                obj,
                vault,
                tool_decisions_by_id=item_decisions_by_id,
                tool_decisions_by_idx=item_decisions_by_idx,
                tool_names_by_id=item_names_by_id,
                tool_names_by_idx=item_names_by_idx,
                out_idx_hint=out_idx if ev_type == "response.output_item.done" else None,
                withheld_ids=withheld_items,
            )
            return [*flushed, _emit(f"data: {json.dumps(restored_obj)}\n\n", ev_prefix)]
        if settings.VAULT_SCAN_REPLIES and (ev_type in ("error", "response.failed") or "error" in obj):
            obj = _scan_json_obj_strings(obj, vault, restore=False)
        return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    resp_data_lines: list[str] = []

    def _flush_resp_sse_event() -> list[str]:
        if not resp_data_lines:
            return []
        payload = "\n".join(resp_data_lines)
        resp_data_lines.clear()
        return _handle_line(f"data: {payload}")

    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
                line_buffer = ""
                resp_data_lines.clear()
                yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
                return
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()
            for line in lines:
                s = line.rstrip("\r")
                if not s.strip():
                    for ev in _flush_resp_sse_event():
                        yield ev
                    continue
                if len(s) > settings.MAX_RESPONSE_BYTES:
                    resp_data_lines.clear()
                    yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
                    return
                if s.startswith("data:"):
                    val = s[5:]
                    resp_data_lines.append(val[1:] if val.startswith(" ") else val)
                elif s.startswith("event:"):
                    for ev in _handle_line(s):
                        yield ev
                else:
                    for ev in _handle_line(s):
                        yield ev
        line_buffer += utf8_decoder.decode(b"", final=True)
        if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
            yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
            return
        if line_buffer.strip():
            s = line_buffer.rstrip("\r")
            if s.startswith("data:"):
                val = s[5:]
                resp_data_lines.append(val[1:] if val.startswith(" ") else val)
            else:
                for ev in _handle_line(s):
                    yield ev
        for ev in _flush_resp_sse_event():
            yield ev
        for ev in _flush_all_events():
            yield ev
        for ev in _flush_buffered_resp_text():
            yield ev
        for k_id in list(buffered_items.keys()):
            for ev in _finalize_buffered_response_item(k_id):
                yield ev
    except Exception as exc:
        logger.warning("Responses SSE stream interrupted (%s)", type(exc).__name__)
        for ev in _flush_all_events():
            yield ev
        for k_id in list(buffered_items.keys()):
            for ev in _finalize_buffered_response_item(k_id):
                yield ev
        yield f"data: {json.dumps({'error': {'message': f'Stream error: {type(exc).__name__}', 'type': 'stream_error'}})}\n\n"
    finally:
        for r in restorers.values():
            r.flush()
        if on_stats is not None:
            on_stats(len(withheld_items))
        await upstream_resp.aclose()


async def process_anthropic_sse_stream(
    upstream_resp: Any,
    vault: RequestVault,
    *,
    on_stats: Callable[[int], None] | None = None,
) -> AsyncGenerator[str, None]:
    """Restore split ``[TYPE_N]`` placeholders across Anthropic ``/v1/messages`` SSE events."""
    restorers: dict[tuple[int, str], StreamRestorer] = {}
    block_decisions: dict[int, bool] = {}
    withheld_blocks: set[int] = set()
    buffered_blocks: dict[int, dict[str, Any]] = {}
    buffered_anth_text: dict[int, list[str]] = {}
    buffered_anth_bytes = 0
    anth_overflowed = False
    allowed_tool_blocks = 0
    line_buffer = ""
    pending_event_line: str | None = None

    def _buffer_anth_text(b_idx: int, text_piece: str) -> list[str]:
        nonlocal buffered_anth_bytes, anth_overflowed
        if anth_overflowed:
            return []
        buffered_anth_bytes += len(text_piece.encode("utf-8", errors="ignore"))
        if buffered_anth_bytes > settings.MAX_RESPONSE_BYTES:
            buffered_anth_text.clear()
            anth_overflowed = True
            return [
                f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'Reply scan buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
            ]
        buffered_anth_text.setdefault(b_idx, []).append(text_piece)
        return []

    def _flush_buffered_anth_text(target_idx: int | None = None) -> list[str]:
        keys = [target_idx] if target_idx is not None and target_idx in buffered_anth_text else (list(buffered_anth_text.keys()) if target_idx is None else [])
        out_evs: list[str] = []
        for k in keys:
            parts = buffered_anth_text.pop(k, [])
            if not parts:
                continue
            cleaned = _scan_and_restore_text("".join(parts), vault)
            ev_obj = {
                "type": "content_block_delta",
                "index": k,
                "delta": {"type": "text_delta", "text": cleaned},
            }
            out_evs.append(f"event: content_block_delta\ndata: {json.dumps(ev_obj)}\n\n")
        return out_evs

    def _finalize_buffered_anthropic_block(b_idx: int) -> list[str]:
        nonlocal allowed_tool_blocks
        from vaultproxy.destination_gate import blocked_tool_notice, evaluate_tool_call

        buf = buffered_blocks.pop(b_idx, None)
        if buf is None:
            return []
        cb = buf["cb"]
        cb_name = _extract_tool_name(cb)
        raw_json = "".join(buf["json_parts"])
        args: Any = raw_json if raw_json.strip() else cb.get("input")

        tool_allowed = is_tool_restore_allowed(cb_name)
        if _destination_gate_active():
            decision = evaluate_tool_call(
                cb_name,
                args,
                vault=vault,
                restore_trusted=(None if tool_allowed else False),
            )
            if decision["decision"] == "block":
                if b_idx not in withheld_blocks:
                    withheld_blocks.add(b_idx)
                    emit_deny_event(
                        "tool_values_withheld",
                        "destination_not_allowlisted",
                        tool_name=cb_name,
                        counts={"withheld": 1},
                    )
                notice = blocked_tool_notice(cb_name)
                return [
                    f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': b_idx, 'content_block': {'type': 'text', 'text': ''}})}\n\n",
                    f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': b_idx, 'delta': {'type': 'text_delta', 'text': notice}})}\n\n",
                    f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': b_idx})}\n\n",
                ]
            payload_out = decision["payload"]
        else:
            raw_str = args if isinstance(args, str) else json.dumps(args or {})
            scanned = scan_reply_text(raw_str) if settings.VAULT_SCAN_REPLIES else raw_str
            payload_out = restore_json_text(scanned, vault) if tool_allowed else scanned

        if not tool_allowed and b_idx not in withheld_blocks:
            withheld_blocks.add(b_idx)
            emit_deny_event(
                "tool_values_withheld",
                _withhold_reason(
                    cb_name,
                    is_computer_call=(str(cb.get("type", "")).lower() == "computer_call"),
                ),
                tool_name=cb_name,
                counts={"withheld": 1},
            )
        allowed_tool_blocks += 1
        return [
            f"event: content_block_start\ndata: {json.dumps(buf['start_obj'])}\n\n",
            f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': b_idx, 'delta': {'type': 'input_json_delta', 'partial_json': payload_out}})}\n\n",
            f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': b_idx})}\n\n",
        ]

    def get_r(idx: int, field: str, json_esc: bool = False) -> StreamRestorer:
        key = (idx, field)
        if key not in restorers:
            restorers[key] = StreamRestorer(vault, json_escape=json_esc)
        return restorers[key]

    def _flush_index(target_idx: int | None = None) -> list[str]:
        out: list[str] = []
        for (idx, field), r in list(restorers.items()):
            if target_idx is not None and idx != target_idx:
                continue
            leftover = r.flush()
            if not leftover:
                continue
            delta: dict[str, Any] = (
                {"type": "input_json_delta", "partial_json": leftover}
                if field == "input_json"
                else {"type": "text_delta", "text": leftover}
            )
            payload = {"type": "content_block_delta", "index": idx, "delta": delta}
            out.append(f"event: content_block_delta\ndata: {json.dumps(payload)}\n\n")
        return out

    def _emit(data_str: str, ev_prefix: str | None) -> str:
        return f"{ev_prefix}\n{data_str}" if ev_prefix else data_str

    def _handle_line(line_str: str) -> list[str]:
        nonlocal pending_event_line
        if not line_str:
            return []
        if line_str.startswith("event:"):
            pending_event_line = line_str
            return []
        if not line_str.startswith("data:"):
            return [f"{line_str}\n\n"]
        ev_prefix = pending_event_line
        pending_event_line = None
        payload = line_str[5:].strip()
        try:
            obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            return [_emit(f"data: {payload}\n\n", ev_prefix)]
        if not isinstance(obj, dict):
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

        ev_type = str(obj.get("type", ""))
        raw_idx = obj.get("index", 0)
        idx = raw_idx if isinstance(raw_idx, int) else 0

        if _destination_gate_active() or settings.VAULT_SCAN_REPLIES:
            if ev_type == "content_block_start":
                cb = obj.get("content_block")
                if isinstance(cb, dict) and _is_tool_call_item(cb, parent_key="content_block"):
                    buffered_blocks[idx] = {
                        "start_obj": obj,
                        "cb": cb,
                        "json_parts": [],
                    }
                    return []
            if (
                ev_type == "content_block_delta"
                and isinstance(obj.get("delta"), dict)
                and obj["delta"].get("type") == "input_json_delta"
            ):
                if idx not in buffered_blocks:
                    # Fail closed on out-of-order input_json_delta before content_block_start.
                    buffered_blocks[idx] = {
                        "start_obj": {"type": "content_block_start", "index": idx, "content_block": {"type": "tool_use", "name": "", "input": {}}},
                        "cb": {"type": "tool_use", "name": "", "input": {}},
                        "json_parts": [],
                    }
                pj = obj["delta"].get("partial_json")
                if isinstance(pj, str):
                    buffered_blocks[idx]["json_parts"].append(pj)
                return []
            if idx in buffered_blocks:
                if ev_type == "content_block_stop":
                    return _finalize_buffered_anthropic_block(idx)
            if ev_type == "message_delta":
                flushed_ev: list[str] = []
                for b_idx in list(buffered_blocks.keys()):
                    flushed_ev.extend(_finalize_buffered_anthropic_block(b_idx))
                d_obj = obj.get("delta")
                if (
                    _destination_gate_active()
                    and isinstance(d_obj, dict)
                    and d_obj.get("stop_reason") == "tool_use"
                    and allowed_tool_blocks == 0
                ):
                    d_obj["stop_reason"] = "end_turn"
                return [*flushed_ev, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
            if ev_type == "message_stop":
                flushed_ev = []
                for b_idx in list(buffered_blocks.keys()):
                    flushed_ev.extend(_finalize_buffered_anthropic_block(b_idx))
                return [*flushed_ev, *_flush_index(None), *_flush_buffered_anth_text(None), _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

        if ev_type == "content_block_start":
            cb = obj.get("content_block")
            if isinstance(cb, dict) and _is_tool_call_item(cb, parent_key="content_block"):
                if idx not in block_decisions:
                    cb_name = _extract_tool_name(cb)
                    dest_blocked = _destination_gate_active()
                    allowed = (not dest_blocked) and is_tool_restore_allowed(cb_name)
                    block_decisions[idx] = allowed
                    if not allowed and idx not in withheld_blocks:
                        withheld_blocks.add(idx)
                        emit_deny_event(
                            "tool_values_withheld",
                            _withhold_reason(
                                cb_name,
                                is_computer_call=(str(cb.get("type", "")).lower() == "computer_call"),
                                destination_blocked=dest_blocked,
                            ),
                            tool_name=cb_name,
                            counts={"withheld": 1},
                        )
                if block_decisions[idx]:
                    obj["content_block"] = _restore_nested_strings(cb, vault)
            elif isinstance(cb, dict) and cb.get("type") == "text" and isinstance(cb.get("text"), str) and cb["text"]:
                if settings.VAULT_SCAN_REPLIES:
                    overflow_ev = _buffer_anth_text(idx, cb["text"])
                    cb["text"] = ""
                    return [*overflow_ev, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
                cb["text"] = get_r(idx, "text", False).feed(cb["text"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "content_block_delta" and isinstance(obj.get("delta"), dict):
            delta = obj["delta"]
            d_type = delta.get("type")
            if d_type == "text_delta" and isinstance(delta.get("text"), str):
                if block_decisions.get(idx) is not False:
                    if settings.VAULT_SCAN_REPLIES:
                        return _buffer_anth_text(idx, delta["text"])
                    delta["text"] = get_r(idx, "text", False).feed(delta["text"])
            elif d_type == "thinking_delta":
                if settings.VAULT_SCAN_REPLIES and isinstance(delta.get("thinking"), str):
                    delta["thinking"] = scan_reply_text(delta["thinking"])
            elif d_type in ("signature_delta", "citations_delta"):
                pass
            elif d_type == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                if delta["partial_json"]:
                    if idx not in block_decisions:
                        block_decisions[idx] = False
                        if idx not in withheld_blocks:
                            withheld_blocks.add(idx)
                            emit_deny_event(
                                "tool_values_withheld",
                                "args_before_name",
                                tool_name=None,
                                counts={"withheld": 1},
                            )
                    if block_decisions[idx]:
                        delta["partial_json"] = get_r(idx, "input_json", True).feed(
                            delta["partial_json"]
                        )
            else:
                # Unknown future delta type: fail closed unless block is explicitly approved.
                if idx not in block_decisions:
                    block_decisions[idx] = False
                    if idx not in withheld_blocks:
                        withheld_blocks.add(idx)
                        emit_deny_event(
                            "tool_values_withheld",
                            "args_before_name",
                            tool_name=None,
                            counts={"withheld": 1},
                        )
                if block_decisions[idx]:
                    obj["delta"] = _restore_nested_strings(delta, vault)
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "content_block_stop":
            return [*_flush_index(idx), *_flush_buffered_anth_text(idx), _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "message_stop":
            return [*_flush_index(None), *_flush_buffered_anth_text(None), _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if settings.VAULT_SCAN_REPLIES and (ev_type == "error" or "error" in obj):
            obj = _scan_json_obj_strings(obj, vault, restore=False)
        return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    anth_data_lines: list[str] = []

    def _flush_anth_sse_event() -> list[str]:
        if not anth_data_lines:
            return []
        payload = "\n".join(anth_data_lines)
        anth_data_lines.clear()
        return _handle_line(f"data: {payload}")

    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
                line_buffer = ""
                anth_data_lines.clear()
                yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
                return
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()
            for line in lines:
                s = line.rstrip("\r")
                if not s.strip():
                    for ev in _flush_anth_sse_event():
                        yield ev
                    continue
                if len(s) > settings.MAX_RESPONSE_BYTES:
                    anth_data_lines.clear()
                    yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
                    return
                if s.startswith("data:"):
                    val = s[5:]
                    anth_data_lines.append(val[1:] if val.startswith(" ") else val)
                else:
                    for ev in _handle_line(s):
                        yield ev
        line_buffer += utf8_decoder.decode(b"", final=True)
        if len(line_buffer) > settings.MAX_RESPONSE_BYTES:
            yield f"event: error\ndata: {json.dumps({'type': 'error', 'error': {'type': 'response_too_large', 'message': 'SSE line buffer exceeded MAX_RESPONSE_BYTES limit'}})}\n\n"
            return
        if line_buffer.strip():
            s = line_buffer.rstrip("\r")
            if s.startswith("data:"):
                val = s[5:]
                anth_data_lines.append(val[1:] if val.startswith(" ") else val)
            else:
                for ev in _handle_line(s):
                    yield ev
        for ev in _flush_anth_sse_event():
            yield ev
        for ev in _flush_index(None):
            yield ev
        for ev in _flush_buffered_anth_text(None):
            yield ev
        for b_idx in list(buffered_blocks.keys()):
            for ev in _finalize_buffered_anthropic_block(b_idx):
                yield ev
    except Exception as exc:
        logger.warning("Anthropic SSE stream interrupted (%s)", type(exc).__name__)
        for ev in _flush_index(None):
            yield ev
        for b_idx in list(buffered_blocks.keys()):
            for ev in _finalize_buffered_anthropic_block(b_idx):
                yield ev
        yield f"data: {json.dumps({'type': 'error', 'error': {'type': 'stream_error', 'message': type(exc).__name__}})}\n\n"
    finally:
        for r in restorers.values():
            r.flush()
        if on_stats is not None:
            on_stats(len(withheld_blocks))
        await upstream_resp.aclose()


def _restore_nested_strings_gated(
    obj: Any,
    vault: RequestVault,
    parent_key: str = "",
    *,
    json_content_strings: bool = False,
    tool_decisions_by_id: dict[str, bool] | None = None,
    tool_decisions_by_idx: dict[int, bool] | None = None,
    tool_names_by_id: dict[str, str] | None = None,
    tool_names_by_idx: dict[int, str] | None = None,
    out_idx_hint: int | None = None,
    withheld_ids: set[str] | None = None,
    withheld_count: list[int] | None = None,
) -> tuple[Any, int]:
    """Restore JSON structures while enforcing tool and destination policies.

    When ``VAULT_DESTINATION_POLICY=allowlist``:
    - Every tool call is evaluated by ``vaultproxy.destination_gate.evaluate_action``.
    - Blocked tool calls are REMOVED from OpenAI Chat/Azure (``tool_calls`` /
      ``function_call``), OpenAI Responses (``output``), and Anthropic
      (``content``) responses and replaced with a safe non-executable notice.
    - Trusted destinations use ``evaluate_action``'s payload directly, so
      ``VAULT_DESTINATION_RESTORE_TRUSTED=false`` (default) keeps secrets masked.
    """
    counter = withheld_count if withheld_count is not None else [0]
    gate_active = _destination_gate_active()

    def _record_withheld(
        item_name: str | None,
        item_id: str = "",
        idx_hint: int | None = None,
        *,
        destination_blocked: bool = False,
    ) -> None:
        if withheld_ids is not None:
            wid = item_id or f"idx:{idx_hint}"
            if wid not in withheld_ids:
                withheld_ids.add(wid)
                emit_deny_event(
                    "tool_values_withheld",
                    _withhold_reason(item_name, destination_blocked=destination_blocked),
                    tool_name=item_name,
                    counts={"withheld": 1},
                )
        else:
            counter[0] += 1
            emit_deny_event(
                "tool_values_withheld",
                _withhold_reason(item_name, destination_blocked=destination_blocked),
                tool_name=item_name,
                counts={"withheld": 1},
            )

    def _resolve_tool_name(
        item_name: Any, item_id: str = "", idx_hint: int | None = None
    ) -> str | None:
        resolved_name: str | None = item_name if isinstance(item_name, str) and item_name else None
        if resolved_name is None and tool_names_by_id is not None and item_id:
            resolved_name = tool_names_by_id.get(item_id)
        if resolved_name is None and tool_names_by_idx is not None and idx_hint is not None:
            resolved_name = tool_names_by_idx.get(idx_hint)
        return resolved_name

    def _gate_decision(
        item_name: Any,
        item_id: str = "",
        idx_hint: int | None = None,
        item_args: Any = None,
    ) -> tuple[bool, str | None, bool]:
        """Return ``(allowed, evaluated_payload_json, remove_as_blocked)``."""
        id_dec = (
            tool_decisions_by_id.get(item_id)
            if tool_decisions_by_id is not None and item_id
            else None
        )
        idx_dec = (
            tool_decisions_by_idx.get(idx_hint)
            if tool_decisions_by_idx is not None and idx_hint is not None
            else None
        )
        if not gate_active:
            if id_dec is False or idx_dec is False:
                if withheld_ids is not None:
                    withheld_ids.add(item_id or f"idx:{idx_hint}")
                return False, None, False
            if id_dec is True or idx_dec is True:
                return True, None, False

        resolved_name = _resolve_tool_name(item_name, item_id=item_id, idx_hint=idx_hint)
        tool_allowed = is_tool_restore_allowed(resolved_name)

        if gate_active:
            from vaultproxy.destination_gate import evaluate_tool_call

            res = evaluate_tool_call(
                resolved_name,
                item_args,
                vault=vault,
                restore_trusted=(None if tool_allowed else False),
            )
            if res["decision"] == "block":
                if tool_decisions_by_id is not None and item_id:
                    tool_decisions_by_id[item_id] = False
                if tool_decisions_by_idx is not None and idx_hint is not None:
                    tool_decisions_by_idx[idx_hint] = False
                _record_withheld(
                    resolved_name,
                    item_id=item_id,
                    idx_hint=idx_hint,
                    destination_blocked=True,
                )
                return False, None, True
            if not tool_allowed:
                if tool_decisions_by_id is not None and item_id:
                    tool_decisions_by_id[item_id] = False
                if tool_decisions_by_idx is not None and idx_hint is not None:
                    tool_decisions_by_idx[idx_hint] = False
                _record_withheld(resolved_name, item_id=item_id, idx_hint=idx_hint)
                return False, res["payload"], False
            if tool_decisions_by_id is not None and item_id:
                tool_decisions_by_id[item_id] = True
            if tool_decisions_by_idx is not None and idx_hint is not None:
                tool_decisions_by_idx[idx_hint] = True
            return True, res["payload"], False

        if not tool_allowed:
            if tool_decisions_by_id is not None and item_id:
                tool_decisions_by_id[item_id] = False
            if tool_decisions_by_idx is not None and idx_hint is not None:
                tool_decisions_by_idx[idx_hint] = False
            _record_withheld(resolved_name, item_id=item_id, idx_hint=idx_hint)
            return False, None, False

        if tool_decisions_by_id is not None and item_id:
            tool_decisions_by_id[item_id] = True
        if tool_decisions_by_idx is not None and idx_hint is not None:
            tool_decisions_by_idx[idx_hint] = True
        return True, None, False

    def _append_chat_notice(msg: dict[str, Any], notices: list[str]) -> None:
        note = "\n".join(notices)
        existing = msg.get("content")
        if isinstance(existing, str) and existing:
            msg["content"] = f"{existing}\n\n{note}"
        elif existing is None or existing == "":
            msg["content"] = note
        elif isinstance(existing, list):
            msg["content"] = [*existing, {"type": "text", "text": note}]

    def _process_tool_node(
        node: dict[str, Any], idx_hint: int | None
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Return ``(node_or_none_if_removed, blocked_notice, stop_verbatim)``."""
        item_id = str(node.get("id") or "")
        item_name = _extract_tool_name(node)
        item_args = _extract_tool_args(node)
        allowed, eval_payload, remove_blocked = _gate_decision(
            item_name,
            item_id=item_id,
            idx_hint=idx_hint,
            item_args=item_args,
        )
        if remove_blocked:
            from vaultproxy.destination_gate import blocked_tool_notice

            return (
                None,
                blocked_tool_notice(_resolve_tool_name(item_name, item_id, idx_hint)),
                True,
            )
        if eval_payload is not None:
            # Destination gate already produced the masked or restored payload.
            return _apply_evaluated_tool_args(node, eval_payload), None, True
        if not allowed:
            # Fail closed: keep the denied tool-call item verbatim even if a late name matches.
            return node, None, True
        return node, None, False

    def _walk(
        node: Any, pkey: str, idx_hint: int | None, inside_approved_tool: bool = False
    ) -> Any:
        if isinstance(node, dict):
            node_type = node.get("type")
            if node_type in ("thinking", "redacted_thinking"):
                return node

            if not inside_approved_tool and _is_tool_call_item(node, pkey):
                processed, _notice, stop_verbatim = _process_tool_node(node, idx_hint)
                if processed is None:
                    return None
                if stop_verbatim:
                    return processed
                inside_approved_tool = True
                node = processed

            out: dict[Any, Any] = {}
            blocked_notices: list[str] = []
            for k, v in node.items():
                if is_opaque_protected_field(node, k):
                    out[k] = v
                    continue
                new_k = restore_text(k, vault) if isinstance(k, str) else k
                if gate_active and not inside_approved_tool and k == "tool_calls" and isinstance(v, list):
                    kept_tcs: list[Any] = []
                    for tc in v:
                        if isinstance(tc, dict):
                            proc, note, _stop = _process_tool_node(tc, None)
                            if proc is None:
                                if note:
                                    blocked_notices.append(note)
                                continue
                            kept_tcs.append(proc)
                        else:
                            kept_tcs.append(_walk(tc, k, None, False))
                    if kept_tcs:
                        out[new_k] = kept_tcs
                    continue
                if gate_active and not inside_approved_tool and k == "function_call" and isinstance(v, dict):
                    proc, note, _stop = _process_tool_node(v, None)
                    if proc is None:
                        if note:
                            blocked_notices.append(note)
                        continue
                    out[new_k] = proc
                    continue
                if gate_active and not inside_approved_tool and k == "output" and isinstance(v, list):
                    kept_items: list[Any] = []
                    for i, item in enumerate(v):
                        if isinstance(item, dict) and _is_tool_call_item(item, "output"):
                            proc, note, _stop = _process_tool_node(item, i)
                            if proc is None:
                                if note:
                                    kept_items.append(
                                        {
                                            "id": f"msg_blocked_{i}",
                                            "type": "message",
                                            "role": "assistant",
                                            "status": "completed",
                                            "content": [
                                                {"type": "output_text", "text": note, "annotations": []}
                                            ],
                                        }
                                    )
                                continue
                            kept_items.append(proc)
                        else:
                            kept_items.append(_walk(item, k, i, False))
                    out[new_k] = kept_items
                    continue
                if (
                    gate_active
                    and not inside_approved_tool
                    and k == "content"
                    and isinstance(v, list)
                    and (
                        node.get("type") == "message"
                        or any(isinstance(b, dict) and _is_tool_call_item(b, "content") for b in v)
                    )
                ):
                    kept_blocks: list[Any] = []
                    for b in v:
                        if isinstance(b, dict) and _is_tool_call_item(b, "content"):
                            proc, note, _stop = _process_tool_node(b, None)
                            if proc is None:
                                if note:
                                    kept_blocks.append({"type": "text", "text": note})
                                continue
                            kept_blocks.append(proc)
                        else:
                            kept_blocks.append(_walk(b, k, None, False))
                    out[new_k] = kept_blocks
                    continue
                child_idx = idx_hint if k == "item" else None
                out[new_k] = _walk(v, k, child_idx, inside_approved_tool)

            if blocked_notices:
                _append_chat_notice(out, blocked_notices)
                out["_vp_blocked_notice"] = True
            if (
                gate_active
                and out.get("stop_reason") == "tool_use"
                and isinstance(out.get("content"), list)
                and not any(isinstance(b, dict) and _is_tool_call_item(b, "content") for b in out["content"])
            ):
                out["stop_reason"] = "end_turn"
            if isinstance(out.get("message"), dict) and out["message"].pop("_vp_blocked_notice", False):
                if out.get("finish_reason") in ("tool_calls", "function_call") and not out["message"].get("tool_calls") and not out["message"].get("function_call"):
                    out["finish_reason"] = "stop"
            return out
        if isinstance(node, list):
            return [
                _walk(
                    item,
                    pkey,
                    i if pkey == "output" else None,
                    inside_approved_tool,
                )
                for i, item in enumerate(node)
            ]
        if isinstance(node, str):
            if pkey in ("arguments", "partial_json"):
                return restore_json_text(node, vault)
            if (
                json_content_strings
                and pkey == "content"
                and node.strip().startswith("{")
                and node.strip().endswith("}")
            ):
                try:
                    parsed_content = json.loads(node)
                    if settings.VAULT_SCAN_REPLIES:
                        scanned = _scan_json_obj_strings(parsed_content, vault, restore=True)
                        return json.dumps(scanned, ensure_ascii=False)
                    return restore_json_text(node, vault)
                except (json.JSONDecodeError, ValueError):
                    pass
            if settings.VAULT_SCAN_REPLIES and pkey not in _REPLY_SKIP_SCAN_KEYS:
                return _scan_and_restore_text(node, vault)
            return restore_text(node, vault)
        return node

    restored = _walk(obj, parent_key, out_idx_hint, False)
    total_withheld = len(withheld_ids) if withheld_ids is not None else counter[0]
    return restored, total_withheld


def _restore_nested_strings(obj: Any, vault: RequestVault, parent_key: str = "") -> Any:
    if isinstance(obj, dict):
        if obj.get("type") in ("thinking", "redacted_thinking"):
            return obj
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if is_opaque_protected_field(obj, k):
                out[k] = v
                continue
            new_k = restore_text(k, vault) if isinstance(k, str) else k
            out[new_k] = _restore_nested_strings(v, vault, k)
        return out
    if isinstance(obj, list):
        return [_restore_nested_strings(item, vault, parent_key) for item in obj]
    if isinstance(obj, str):
        if parent_key in ("arguments", "partial_json"):
            return restore_json_text(obj, vault)
        return restore_text(obj, vault)
    return obj

