import codecs
import json
import logging
import re
from collections.abc import AsyncGenerator, Callable
from typing import Any

from vaultproxy.config import settings
from vaultproxy.vault import RequestVault

logger = logging.getLogger("vaultproxy.restore")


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
    policy = settings.VAULT_TOOL_POLICY.strip().lower()
    if policy == "all":
        return True
    if policy != "allowlist":
        return False
    if not isinstance(tool_name, str) or not tool_name:
        return False
    allowlist = parse_tool_allowlist(settings.VAULT_TOOL_ALLOWLIST)
    return tool_name in allowlist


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
                held_len = len(self.buffer) - last_bracket
                if held_len <= 24:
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
    line_buffer = ""

    def get_restorer(
        choice_idx: int, tool_idx: int, field: str, json_escape: bool = False
    ) -> StreamRestorer:
        key = (choice_idx, tool_idx, field)
        if key not in restorers:
            restorers[key] = StreamRestorer(vault, json_escape=json_escape)
        return restorers[key]

    def _allow_stream_tool(
        kind: str, choice_idx: int, tool_idx: int, func_obj: dict[str, Any]
    ) -> bool:
        tkey = (kind, choice_idx, tool_idx)
        raw_name = func_obj.get("name")
        if tkey not in tool_decisions and isinstance(raw_name, str) and raw_name:
            tool_names[tkey] = raw_name
        raw_args = func_obj.get("arguments")
        if not isinstance(raw_args, str) or not raw_args:
            return tool_decisions.get(tkey, False)
        if tkey not in tool_decisions:
            allowed = is_tool_restore_allowed(tool_names.get(tkey))
            tool_decisions[tkey] = allowed
            if not allowed:
                withheld_keys.add(tkey)
        return tool_decisions[tkey]

    def handle_data_payload(payload: str) -> list[str]:
        if payload == "[DONE]":
            out = _flush_restorer_events(restorers, model_name)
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

        choices = data_obj.get("choices")
        if choices and isinstance(choices, list):
            for c in choices:
                if not isinstance(c, dict):
                    continue
                raw_c_idx = c.get("index", 0)
                c_idx = raw_c_idx if isinstance(raw_c_idx, int) else 0
                delta = c.get("delta")
                if not isinstance(delta, dict):
                    continue
                if "content" in delta and isinstance(delta["content"], str):
                    r = get_restorer(c_idx, 0, "content", json_escape=False)
                    delta["content"] = r.feed(delta["content"])
                if "tool_calls" in delta and isinstance(delta["tool_calls"], list):
                    for t_idx, tc in enumerate(delta["tool_calls"]):
                        if not isinstance(tc, dict):
                            continue
                        raw_tc_idx = tc.get("index", t_idx)
                        tc_idx = raw_tc_idx if isinstance(raw_tc_idx, int) else t_idx
                        func = tc.get("function")
                        if isinstance(func, dict):
                            allowed = _allow_stream_tool("tc", c_idx, tc_idx, func)
                            if (
                                allowed
                                and "arguments" in func
                                and isinstance(func["arguments"], str)
                                and func["arguments"]
                            ):
                                r = get_restorer(
                                    c_idx,
                                    tc_idx,
                                    "arguments",
                                    json_escape=True,
                                )
                                func["arguments"] = r.feed(func["arguments"])
                if "function_call" in delta and isinstance(
                    delta["function_call"], dict
                ):
                    fc = delta["function_call"]
                    allowed = _allow_stream_tool("fc", c_idx, 0, fc)
                    if (
                        allowed
                        and "arguments" in fc
                        and isinstance(fc["arguments"], str)
                        and fc["arguments"]
                    ):
                        r = get_restorer(
                            c_idx,
                            0,
                            "function_call_arguments",
                            json_escape=True,
                        )
                        fc["arguments"] = r.feed(fc["arguments"])
        return [f"data: {json.dumps(data_obj)}\n\n"]

    done_emitted = False
    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()

            for line in lines:
                line_str = line.strip()
                if not line_str:
                    continue
                if line_str.startswith(":"):
                    yield f"{line_str}\n\n"
                    continue
                if line_str.startswith("data: "):
                    payload = line_str[6:].strip()
                    if payload == "[DONE]":
                        done_emitted = True
                    for event in handle_data_payload(payload):
                        yield event
                else:
                    yield f"{line_str}\n\n"

        line_buffer += utf8_decoder.decode(b"", final=True)
        if line_buffer.strip():
            lb = line_buffer.strip()
            if lb.startswith("data: "):
                payload = lb[6:].strip()
                if payload == "[DONE]":
                    done_emitted = True
                for event in handle_data_payload(payload):
                    yield event
            elif lb.startswith(":"):
                yield f"{lb}\n\n"
            else:
                yield f"{lb}\n\n"

        if not done_emitted:
            for event in _flush_restorer_events(restorers, model_name):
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
    line_buffer = ""
    pending_event_line: str | None = None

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
        allowed = is_tool_restore_allowed(resolved_name)
        if item_id:
            item_decisions_by_id[item_id] = allowed
        if out_idx is not None:
            item_decisions_by_idx[out_idx] = allowed
        if not allowed:
            withheld_items.add(item_id or f"idx:{out_idx}")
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
            ev_type = (
                "response.function_call_arguments.delta"
                if field == "arguments"
                else "response.output_text.delta"
            )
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

        if ev_type == "response.output_item.added":
            item = obj.get("item")
            if isinstance(item, dict) and item.get("type") in (
                "function_call",
                "custom_tool_call",
            ):
                added_id = str(item.get("id") or item_id or "")
                _record_item_name(added_id, out_idx, item.get("name"))
                raw_args = item.get("arguments")
                if isinstance(raw_args, str) and raw_args:
                    if _decide_item(added_id, out_idx, name_hint=item.get("name")):
                        item["arguments"] = restore_json_text(raw_args, vault)
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.output_text.delta" and isinstance(obj.get("delta"), str):
            obj["delta"] = get_r(item_id, out_idx, c_idx, "text", False).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.function_call_arguments.delta" and isinstance(obj.get("delta"), str):
            if obj["delta"] and _decide_item(item_id, out_idx):
                obj["delta"] = get_r(item_id, out_idx, c_idx, "arguments", True).feed(obj["delta"])
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.output_text.done":
            flushed = _flush_all_events()
            if isinstance(obj.get("text"), str):
                obj["text"] = restore_text(obj["text"], vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.function_call_arguments.done":
            flushed = _flush_all_events()
            if isinstance(obj.get("arguments"), str) and obj["arguments"]:
                if _decide_item(item_id, out_idx):
                    obj["arguments"] = restore_json_text(obj["arguments"], vault)
            return [*flushed, _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "response.completed" or ev_type.endswith(".done"):
            flushed = _flush_all_events()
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
        return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()
            for line in lines:
                for ev in _handle_line(line.strip()):
                    yield ev
        line_buffer += utf8_decoder.decode(b"", final=True)
        if line_buffer.strip():
            for ev in _handle_line(line_buffer.strip()):
                yield ev
        for ev in _flush_all_events():
            yield ev
    except Exception as exc:
        logger.warning("Responses SSE stream interrupted (%s)", type(exc).__name__)
        for ev in _flush_all_events():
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
    line_buffer = ""
    pending_event_line: str | None = None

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

        if ev_type == "content_block_start":
            cb = obj.get("content_block")
            if isinstance(cb, dict) and cb.get("type") == "tool_use":
                if idx not in block_decisions:
                    cb_name = cb.get("name")
                    allowed = is_tool_restore_allowed(
                        cb_name if isinstance(cb_name, str) else None
                    )
                    block_decisions[idx] = allowed
                    if not allowed:
                        withheld_blocks.add(idx)
                if block_decisions[idx] and "input" in cb:
                    cb["input"] = _restore_nested_strings(cb["input"], vault)
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "content_block_delta" and isinstance(obj.get("delta"), dict):
            delta = obj["delta"]
            if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                delta["text"] = get_r(idx, "text", False).feed(delta["text"])
            elif delta.get("type") == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                if delta["partial_json"]:
                    if idx not in block_decisions:
                        block_decisions[idx] = False
                        withheld_blocks.add(idx)
                    if block_decisions[idx]:
                        delta["partial_json"] = get_r(idx, "input_json", True).feed(
                            delta["partial_json"]
                        )
            return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "content_block_stop":
            return [*_flush_index(idx), _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        if ev_type == "message_stop":
            return [*_flush_index(None), _emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]
        return [_emit(f"data: {json.dumps(obj)}\n\n", ev_prefix)]

    utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        async for chunk in upstream_resp.aiter_bytes():
            line_buffer += utf8_decoder.decode(chunk, final=False)
            lines = line_buffer.split("\n")
            line_buffer = lines.pop()
            for line in lines:
                for ev in _handle_line(line.strip()):
                    yield ev
        line_buffer += utf8_decoder.decode(b"", final=True)
        if line_buffer.strip():
            for ev in _handle_line(line_buffer.strip()):
                yield ev
        for ev in _flush_index(None):
            yield ev
    except Exception as exc:
        logger.warning("Anthropic SSE stream interrupted (%s)", type(exc).__name__)
        for ev in _flush_index(None):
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
    """Restore JSON structures while enforcing ``is_tool_restore_allowed`` on tool arguments."""
    counter = withheld_count if withheld_count is not None else [0]

    def _gate_decision(
        item_name: Any, item_id: str = "", idx_hint: int | None = None
    ) -> bool:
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
        if id_dec is False or idx_dec is False:
            if withheld_ids is not None:
                withheld_ids.add(item_id or f"idx:{idx_hint}")
            return False
        if id_dec is True or idx_dec is True:
            return True

        resolved_name: str | None = item_name if isinstance(item_name, str) and item_name else None
        if resolved_name is None and tool_names_by_id is not None and item_id:
            resolved_name = tool_names_by_id.get(item_id)
        if resolved_name is None and tool_names_by_idx is not None and idx_hint is not None:
            resolved_name = tool_names_by_idx.get(idx_hint)
        allowed = is_tool_restore_allowed(resolved_name)
        if tool_decisions_by_id is not None and item_id:
            tool_decisions_by_id[item_id] = allowed
        if tool_decisions_by_idx is not None and idx_hint is not None:
            tool_decisions_by_idx[idx_hint] = allowed
        if not allowed:
            if withheld_ids is not None:
                withheld_ids.add(item_id or f"idx:{idx_hint}")
            else:
                counter[0] += 1
        return allowed

    def _walk(node: Any, pkey: str, idx_hint: int | None) -> Any:
        if isinstance(node, dict):
            node_type = node.get("type")
            if node_type in ("thinking", "redacted_thinking"):
                return node

            withheld_arg_keys: set[str] = set()
            if node_type == "tool_use":
                if not _gate_decision(node.get("name")):
                    withheld_arg_keys.add("input")
            elif node_type in ("function_call", "custom_tool_call"):
                item_id = str(node.get("id") or "")
                if not _gate_decision(node.get("name"), item_id=item_id, idx_hint=idx_hint):
                    withheld_arg_keys.add("arguments")
                    if node_type == "custom_tool_call":
                        withheld_arg_keys.add("input")
            elif pkey in ("function", "function_call") and "arguments" in node:
                if not _gate_decision(node.get("name")):
                    withheld_arg_keys.add("arguments")
            elif pkey == "tool_calls" and "arguments" in node and "function" not in node:
                if not _gate_decision(node.get("name")):
                    withheld_arg_keys.add("arguments")

            out: dict[Any, Any] = {}
            for k, v in node.items():
                if k in withheld_arg_keys:
                    out[k] = v
                    continue
                new_k = restore_text(k, vault) if isinstance(k, str) else k
                child_idx = idx_hint if k == "item" else None
                out[new_k] = _walk(v, k, child_idx)
            return out
        if isinstance(node, list):
            return [
                _walk(item, pkey, i if pkey == "output" else None)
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
                    json.loads(node)
                    return restore_json_text(node, vault)
                except (json.JSONDecodeError, ValueError):
                    pass
            return restore_text(node, vault)
        return node

    restored = _walk(obj, parent_key, out_idx_hint)
    total_withheld = len(withheld_ids) if withheld_ids is not None else counter[0]
    return restored, total_withheld


def _restore_nested_strings(obj: Any, vault: RequestVault, parent_key: str = "") -> Any:
    restored, _ = _restore_nested_strings_gated(obj, vault, parent_key=parent_key)
    return restored

