import asyncio
import json
import re
import time
from typing import Any

from vaultproxy.config import parse_exact_allowlist, settings
from vaultproxy.detectors import Span
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.secrets import sensitive_value_span
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.merge import merge_spans
from vaultproxy.vault import RequestVault, is_opaque_protected_field

SLM_CHUNK_CHARS = 6000
SLM_OVERLAP_CHARS = 300
SLM_MAX_CHUNKS = 4
MAX_INNER_JSON_DEPTH = 150


class PayloadDepthError(ValueError):
    """Raised when string-encoded JSON inside a request exceeds MAX_INNER_JSON_DEPTH."""


def _parse_bounded_inner_json(raw: str) -> Any:
    try:
        parsed = json.loads(raw)
    except RecursionError as exc:
        raise PayloadDepthError(
            f"Nested JSON string exceeds maximum depth ({MAX_INNER_JSON_DEPTH})."
        ) from exc
    except (json.JSONDecodeError, TypeError):
        return None
    if isinstance(parsed, (dict, list)):
        stack: list[tuple[Any, int]] = [(parsed, 1)]
        while stack:
            cur, depth = stack.pop()
            if depth > MAX_INNER_JSON_DEPTH:
                raise PayloadDepthError(
                    f"Nested JSON string exceeds maximum depth ({MAX_INNER_JSON_DEPTH})."
                )
            if isinstance(cur, dict):
                for val in cur.values():
                    if isinstance(val, (dict, list)):
                        stack.append((val, depth + 1))
            elif isinstance(cur, list):
                for item in cur:
                    if isinstance(item, (dict, list)):
                        stack.append((item, depth + 1))
    return parsed

HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{16,}$")
BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/=]{32,}$")


def is_candidate_for_slm(text: str) -> bool:
    """Check if a string qualifies for SLM inspection (length >= 4, has letters, not hex/base64)."""
    if not isinstance(text, str) or len(text) < 4:
        return False
    if not any(c.isalpha() for c in text):
        return False
    if HEX_PATTERN.match(text) or BASE64_PATTERN.match(text):
        return False
    return True


NON_TEXT_CONTENT_TYPES = {"image_url", "input_audio", "file"}
NON_IMAGE_NON_TEXT_CONTENT_TYPES = {"input_audio", "file"}
IMAGE_CONTENT_TYPES = {"image_url"}


def _has_part_types(obj: Any, part_types: set[str]) -> bool:
    if isinstance(obj, dict):
        t = obj.get("type")
        if isinstance(t, str) and t in part_types:
            return True
        return any(_has_part_types(v, part_types) for v in obj.values())
    elif isinstance(obj, list):
        return any(_has_part_types(item, part_types) for item in obj)
    return False


def has_non_text_parts(obj: Any) -> bool:
    """Check if payload contains non-text content parts (image_url, input_audio, file).

    Only flags objects where the 'type' field is explicitly set to one of the
    non-text content part types.  Dicts that merely *contain* a key named
    'file' or 'image_url' (e.g. tool schemas, metadata) are NOT flagged.
    """
    return _has_part_types(obj, NON_TEXT_CONTENT_TYPES)


def has_image_parts(obj: Any) -> bool:
    """Check if payload contains image_url content parts."""
    return _has_part_types(obj, IMAGE_CONTENT_TYPES)


def has_non_image_non_text_parts(obj: Any) -> bool:
    """Check if payload contains non-image binary content parts (input_audio, file)."""
    return _has_part_types(obj, NON_IMAGE_NON_TEXT_CONTENT_TYPES)


def is_exact_structural_allowlist_position(k: str, path: list[Any]) -> bool:
    """Check if (k, path) matches an exact structural allowlist position that must be skipped from masking.

    Allowed positions to skip:
    1. Top-level payload["model"]
    2. Message role: messages[i]["role"]
    3. Multimodal content part type: messages[i]["content"][j]["type"]
    """
    if len(path) == 0 and k == "model":
        return True
    if len(path) == 2 and path[0] == "messages" and k == "role":
        return True
    if (
        len(path) == 4
        and path[0] == "messages"
        and path[2] == "content"
        and k == "type"
    ):
        return True
    return False


def chunk_combined_text(
    text: str,
    max_chunk_size: int = SLM_CHUNK_CHARS,
    overlap_chars: int = SLM_OVERLAP_CHARS,
) -> list[tuple[int, int, str]]:
    """Split text into overlapping chunks of size <= max_chunk_size with overlap_chars overlap."""
    chunks: list[tuple[int, int, str]] = []
    start = 0
    n = len(text)
    min_progress = max(1, overlap_chars + 1)
    while start < n:
        if start + max_chunk_size >= n:
            chunks.append((start, n, text[start:n]))
            break
        target_end = start + max_chunk_size
        best = -1
        min_sep_pos = start + min_progress
        for sep in ("\n---\n", "\n\n", "\n", ". ", "? ", "! ", " "):
            idx = text.rfind(sep, min_sep_pos, target_end)
            if idx >= min_sep_pos:
                best = idx + len(sep) if sep in (". ", "? ", "! ") else idx
                break
        if best < min_sep_pos:
            best = target_end
        chunks.append((start, best, text[start:best]))
        next_start = max(start + 1, best - overlap_chars)
        if next_start >= n:
            break
        start = next_start
    return chunks


TOP_LEVEL_EXCLUDED_PARAMS = {
    "max_tokens",
    "max_completion_tokens",
    "n",
    "seed",
    "temperature",
    "top_p",
    "presence_penalty",
    "frequency_penalty",
    "logprobs",
    "top_logprobs",
    "model",
    "stream",
}

STRUCTURAL_DICT_KEYS = {
    "role",
    "content",
    "type",
    "id",
    "name",
    "function",
    "tool_calls",
    "arguments",
    "tools",
    "messages",
    "model",
    "stream",
    "parameters",
    "properties",
    "required",
    "description",
    "tool_call_id",
    "refusal",
    "audio",
}

# Routing, cache-bucket, and correlation ID fields: never apply context key-name
# or SLM/heuristic rules, while still running known-format rule detectors on values.
ROUTING_OR_ID_KEYS: frozenset[str] = frozenset(
    {
        "prompt_cache_key",
        "cache_key",
        "idempotency_key",
        "routing_key",
        "partition_key",
        "safety_identifier",
        "previous_response_id",
        "response_id",
        "thread_id",
        "assistant_id",
        "run_id",
        "file_id",
        "vector_store_ids",
        "prompt_id",
        "client_request_id",
        "correlation_id",
        "trace_id",
        "span_id",
        "conversation",
        "tool_call_id",
    }
)

PLACEHOLDER_INSTRUCTION = (
    "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] "
    "(e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. "
    "Do not modify, translate, or remove them."
)


def _is_scannable_scope(path: list[Any]) -> bool:
    """Check if current path should be scanned for keys, contextual secrets, and integer leaves.

    Covers all request fields outside excluded top-level numeric/structural params.
    """
    if not path:
        return False
    if path[0] in TOP_LEVEL_EXCLUDED_PARAMS:
        return False
    return True


def _is_numeric_logit_bias_entry(path: list[Any], key: Any, val: Any) -> bool:
    """Preserve legitimate OpenAI logit_bias token-ID -> weight pairs verbatim."""
    return (
        path == ["logit_bias"]
        and isinstance(key, str)
        and key.isascii()
        and key.isdigit()
        and isinstance(val, (int, float))
        and not isinstance(val, bool)
    )


_MAX_REQUEST_RULE_CACHE = 256


def _match_whole_detector(
    text: str,
    detector_fn: Any = None,
) -> Span | None:
    """Return Span if rule detectors match the ENTIRE string from index 0 to len(text)."""
    if not text:
        return None
    spans = run_rule_detectors(text) if detector_fn is None else detector_fn(text)
    whole = [s for s in spans if s.start == 0 and s.end == len(text)]
    if not whole:
        return None
    merged = merge_spans(whole)
    for s in merged:
        if s.start == 0 and s.end == len(text):
            return s
    return None


class MaskingEngine:
    """Handles request payload masking, structural allowlisting, and SLM chunking."""

    def __init__(self, vault: RequestVault) -> None:
        self.vault = vault

    def mask_text(self, text: str) -> str:
        """Scan and mask sensitive entities in a single text string."""
        if not text:
            return text
        spans = run_rule_detectors(text)
        merged = merge_spans(spans)
        return self.vault.mask_text(text, merged)

    async def mask_payload(
        self,
        body_json: dict[str, Any],
        skip_vision_data_uris: bool = False,
        *,
        inject_system_in_messages: bool = True,
    ) -> tuple[dict[str, Any], bool, bool, int]:
        """Deep-walk request payload, scanning every string value, integer leaf, and dictionary key."""
        self.vault.reserve_from_payload(body_json)
        raw_messages = body_json.get("messages")
        assistant_msg_indices = (
            {
                idx
                for idx, m in enumerate(raw_messages)
                if isinstance(m, dict) and m.get("role") == "assistant"
            }
            if isinstance(raw_messages, list)
            else set()
        )

        def _is_assistant_thinking_block(obj: dict[str, Any], path: list[Any]) -> bool:
            return (
                len(path) == 4
                and path[0] == "messages"
                and path[1] in assistant_msg_indices
                and path[2] == "content"
                and obj.get("type") in ("thinking", "redacted_thinking")
            )

        collected_strings: list[tuple[str, list[Any]]] = []
        sensitive_json_spans: dict[int, tuple[int, int]] = {}
        rule_cache: dict[str, list[Span]] = {}

        def _is_json_schema_dict(obj: dict[str, Any]) -> bool:
            if "$schema" in obj:
                return True
            props = obj.get("properties")
            if isinstance(props, dict) and (
                obj.get("type") == "object"
                or "required" in obj
                or "additionalProperties" in obj
            ):
                return True
            return False

        def _detect_cached(text: str) -> list[Span]:
            cached = rule_cache.get(text)
            if cached is not None:
                return cached
            spans = run_rule_detectors(text)
            if len(rule_cache) < _MAX_REQUEST_RULE_CACHE:
                rule_cache[text] = spans
            return spans

        def _is_vision_data_uri(
            k: str, v: Any, path: list[Any], parent: dict[str, Any]
        ) -> bool:
            if not skip_vision_data_uris or not isinstance(v, str):
                return False
            if (
                k == "url"
                and bool(path)
                and path[-1] == "image_url"
                and v.startswith("data:image/")
            ):
                return True
            if k == "image_url" and v.startswith("data:image/"):
                return True
            if (
                k == "data"
                and bool(path)
                and path[-1] == "source"
                and parent.get("type") == "base64"
                and str(parent.get("media_type", "")).lower().startswith("image/")
            ):
                return True
            return False

        def _collect(obj: Any, path: list[Any], *, in_schema: bool = False) -> None:
            if isinstance(obj, dict):
                if _is_assistant_thinking_block(obj, path):
                    return
                dict_is_schema = in_schema or _is_json_schema_dict(obj)
                for k, v in obj.items():
                    # Top-level excluded parameter check:
                    if len(path) == 0 and k in TOP_LEVEL_EXCLUDED_PARAMS:
                        continue
                    if _is_numeric_logit_bias_entry(path, k, v):
                        continue

                    # Scan dict key if inside scannable scope
                    if (
                        _is_scannable_scope(path + [k])
                        and isinstance(k, str)
                        and k not in STRUCTURAL_DICT_KEYS
                    ):
                        span = _match_whole_detector(k, _detect_cached)
                        if span is not None:
                            self.vault.get_or_create_token(k, span.type)

                    if is_exact_structural_allowlist_position(k, path) and isinstance(
                        v, str
                    ):
                        continue
                    if is_opaque_protected_field(obj, k):
                        continue
                    if _is_vision_data_uri(k, v, path, obj):
                        continue
                    if k == "arguments" and isinstance(v, str):
                        parsed_args = _parse_bounded_inner_json(v)
                        if isinstance(parsed_args, (dict, list)):
                            _collect(parsed_args, path + [k], in_schema=dict_is_schema)
                            continue
                    if (
                        len(path) == 2
                        and path[0] == "messages"
                        and obj.get("role") == "tool"
                        and k == "content"
                        and isinstance(v, str)
                    ):
                        parsed_tool = _parse_bounded_inner_json(v)
                        if isinstance(parsed_tool, (dict, list)):
                            _collect(parsed_tool, path + [k], in_schema=False)
                            continue
                    if (
                        k == "output"
                        and obj.get("type") == "function_call_output"
                        and isinstance(v, str)
                    ):
                        parsed_out = _parse_bounded_inner_json(v)
                        if isinstance(parsed_out, (dict, list)):
                            _collect(parsed_out, path + [k], in_schema=False)
                            continue

                    child_in_schema = dict_is_schema or k in (
                        "parameters",
                        "input_schema",
                        "$defs",
                        "definitions",
                    )
                    if (
                        not child_in_schema
                        and _is_scannable_scope(path + [k])
                        and isinstance(k, str)
                        and k not in STRUCTURAL_DICT_KEYS
                        and k.lower() not in ROUTING_OR_ID_KEYS
                        and isinstance(v, str)
                    ):
                        s_span = sensitive_value_span(k, v)
                        if s_span is not None:
                            allowlist = parse_exact_allowlist(settings.VAULT_ALLOWLIST_EXACT)
                            exact_val = v[s_span[0] : s_span[1]]
                            if not allowlist or exact_val not in allowlist:
                                sensitive_json_spans[len(collected_strings)] = s_span

                    _collect(v, path + [k], in_schema=child_in_schema)
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    _collect(item, path + [idx], in_schema=in_schema)
            elif isinstance(obj, str):
                collected_strings.append((obj, path))
            elif isinstance(obj, int) and not isinstance(obj, bool):
                if _is_scannable_scope(path):
                    span = _match_whole_detector(str(obj), _detect_cached)
                    if span is not None:
                        self.vault.get_or_create_token(str(obj), span.type)

        _collect(body_json, [])

        slm_candidates: list[tuple[int, str]] = []
        for idx, (str_val, str_path) in enumerate(collected_strings):
            if sensitive_json_spans.get(idx) == (0, len(str_val)):
                continue
            if str_path and (
                (isinstance(str_path[-1], str) and str_path[-1].lower() in ROUTING_OR_ID_KEYS)
                or (
                    len(str_path) >= 2
                    and isinstance(str_path[-1], int)
                    and isinstance(str_path[-2], str)
                    and str_path[-2].lower() in ROUTING_OR_ID_KEYS
                )
            ):
                continue
            if is_candidate_for_slm(str_val):
                slm_candidates.append((idx, str_val))

        slm_spans_per_string: dict[int, list[Span]] = {
            i: [] for i in range(len(collected_strings))
        }
        any_degraded = False
        any_gemma_used = False
        slm_chunks_count = 0

        if slm_candidates:
            combined_text_parts = [s for _, s in slm_candidates]
            combined_text = "\n---\n".join(combined_text_parts)

            chunks = chunk_combined_text(
                combined_text,
                max_chunk_size=SLM_CHUNK_CHARS,
                overlap_chars=SLM_OVERLAP_CHARS,
            )
            slm_chunks_count = len(chunks)
            time_budget = settings.GEMMA_TIMEOUT_SECONDS * 2.0

            if len(chunks) > SLM_MAX_CHUNKS:
                if settings.STRICT_MODE:
                    raise GemmaLayerError(
                        f"Payload text length requiring {len(chunks)} chunks exceeds maximum allowed chunks ({SLM_MAX_CHUNKS}) in STRICT_MODE."
                    )
                else:
                    any_degraded = True
            else:
                start_time = time.monotonic()
                offsets = []
                curr_pos = 0
                for original_idx, text in slm_candidates:
                    start_pos = curr_pos
                    end_pos = curr_pos + len(text)
                    offsets.append((start_pos, end_pos, original_idx, text))
                    curr_pos = end_pos + 5

                for chunk_start, _chunk_end, chunk_str in chunks:
                    if time.monotonic() - start_time > time_budget:
                        if settings.STRICT_MODE:
                            raise GemmaLayerError(
                                "SLM chunking inspection exceeded total time budget in STRICT_MODE."
                            )
                        else:
                            any_degraded = True
                            break

                    gemma_spans, deg, gem = await run_gemma_detection(chunk_str)
                    any_degraded = any_degraded or deg
                    any_gemma_used = any_gemma_used or gem

                    for span in gemma_spans:
                        adj_start = span.start + chunk_start
                        adj_end = span.end + chunk_start
                        for start_pos, end_pos, orig_idx, _text in offsets:
                            if adj_start >= start_pos and adj_end <= end_pos:
                                rel_start = adj_start - start_pos
                                rel_end = adj_end - start_pos
                                slm_spans_per_string[orig_idx].append(
                                    Span(
                                        start=rel_start,
                                        end=rel_end,
                                        type=span.type,
                                        score=span.score,
                                        source=span.source,
                                    )
                                )
                                break

        # Pre-compute rule spans off the event loop for larger payloads
        total_chars = sum(len(s) for s, _ in collected_strings)
        if total_chars >= 1024:
            unique_texts = list(dict.fromkeys(s for s, _ in collected_strings if s not in rule_cache))
            if unique_texts:
                def _batch_detect() -> list[tuple[str, list[Span]]]:
                    return [(t, run_rule_detectors(t)) for t in unique_texts]

                for t, sp in await asyncio.to_thread(_batch_detect):
                    if len(rule_cache) < _MAX_REQUEST_RULE_CACHE:
                        rule_cache[t] = sp

        masked_string_map: dict[int, str] = {}
        for idx, (str_val, _) in enumerate(collected_strings):
            rule_spans = list(_detect_cached(str_val))
            json_span = sensitive_json_spans.get(idx)
            if json_span is not None:
                rule_spans.append(
                    Span(
                        start=json_span[0],
                        end=json_span[1],
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )
            gemma_spans = slm_spans_per_string[idx]
            all_spans = merge_spans(rule_spans + gemma_spans)
            masked_string_map[idx] = self.vault.mask_text(str_val, all_spans)

        str_counter = 0

        def _reconstruct(obj: Any, path: list[Any]) -> Any:
            nonlocal str_counter
            if isinstance(obj, dict):
                if _is_assistant_thinking_block(obj, path):
                    return obj
                res: dict[str, Any] = {}
                for k, v in obj.items():
                    # Top-level excluded parameter check:
                    if len(path) == 0 and k in TOP_LEVEL_EXCLUDED_PARAMS:
                        res[k] = v
                        continue
                    if _is_numeric_logit_bias_entry(path, k, v):
                        res[k] = v
                        continue

                    # Mask dict key if eligible
                    new_k = k
                    if (
                        _is_scannable_scope(path + [k])
                        and isinstance(k, str)
                        and k not in STRUCTURAL_DICT_KEYS
                    ):
                        span = _match_whole_detector(k, _detect_cached)
                        if span is not None:
                            new_k = self.vault.get_or_create_token(k, span.type)

                    if len(path) == 0 and k == "messages" and isinstance(v, list):
                        reconstructed_messages = [
                            _reconstruct(m, path + [k, idx])
                            for idx, m in enumerate(v)
                        ]
                        if self.vault.has_tokens and inject_system_in_messages:
                            if (
                                reconstructed_messages
                                and isinstance(reconstructed_messages[0], dict)
                                and reconstructed_messages[0].get("role")
                                in ("system", "developer")
                            ):
                                first_msg = dict(reconstructed_messages[0])
                                existing_content = first_msg.get("content")
                                if (
                                    isinstance(existing_content, str)
                                    and existing_content.strip()
                                ):
                                    first_msg["content"] = (
                                        f"{existing_content}\n\n{PLACEHOLDER_INSTRUCTION}"
                                    )
                                elif isinstance(existing_content, list):
                                    first_msg["content"] = list(
                                        existing_content
                                    ) + [
                                        {
                                            "type": "text",
                                            "text": PLACEHOLDER_INSTRUCTION,
                                        }
                                    ]
                                else:
                                    first_msg["content"] = PLACEHOLDER_INSTRUCTION
                                reconstructed_messages[0] = first_msg
                            else:
                                system_msg = {
                                    "role": "system",
                                    "content": PLACEHOLDER_INSTRUCTION,
                                }
                                reconstructed_messages.insert(0, system_msg)
                        res[new_k] = reconstructed_messages
                    elif is_exact_structural_allowlist_position(k, path) and isinstance(
                        v, str
                    ):
                        res[new_k] = v
                    elif is_opaque_protected_field(obj, k):
                        res[new_k] = v
                    elif _is_vision_data_uri(k, v, path, obj):
                        res[new_k] = v
                    elif k == "arguments" and isinstance(v, str):
                        parsed_args = _parse_bounded_inner_json(v)
                        if isinstance(parsed_args, (dict, list)):
                            reconstructed_args = _reconstruct(
                                parsed_args, path + [k]
                            )
                            res[new_k] = json.dumps(reconstructed_args)
                            continue
                        res[new_k] = masked_string_map[str_counter]
                        str_counter += 1
                    elif (
                        len(path) == 2
                        and path[0] == "messages"
                        and obj.get("role") == "tool"
                        and k == "content"
                        and isinstance(v, str)
                    ):
                        parsed_tool = _parse_bounded_inner_json(v)
                        if isinstance(parsed_tool, (dict, list)):
                            reconstructed_tool = _reconstruct(
                                parsed_tool, path + [k]
                            )
                            res[new_k] = (
                                json.dumps(reconstructed_tool)
                                if reconstructed_tool != parsed_tool
                                else v
                            )
                            continue
                        res[new_k] = masked_string_map[str_counter]
                        str_counter += 1
                    elif (
                        k == "output"
                        and obj.get("type") == "function_call_output"
                        and isinstance(v, str)
                    ):
                        parsed_out = _parse_bounded_inner_json(v)
                        if isinstance(parsed_out, (dict, list)):
                            reconstructed_out = _reconstruct(
                                parsed_out, path + [k]
                            )
                            res[new_k] = (
                                json.dumps(reconstructed_out)
                                if reconstructed_out != parsed_out
                                else v
                            )
                            continue
                        res[new_k] = masked_string_map[str_counter]
                        str_counter += 1
                    else:
                        res[new_k] = _reconstruct(v, path + [k])
                return res
            elif isinstance(obj, list):
                return [
                    _reconstruct(item, path + [idx]) for idx, item in enumerate(obj)
                ]
            elif isinstance(obj, str):
                m_val = masked_string_map[str_counter]
                str_counter += 1
                return m_val
            elif isinstance(obj, int) and not isinstance(obj, bool):
                if _is_scannable_scope(path):
                    span = _match_whole_detector(str(obj), _detect_cached)
                    if span is not None:
                        return self.vault.get_or_create_token(str(obj), span.type)
                return obj
            return obj

        masked_payload = _reconstruct(body_json, [])
        rule_cache.clear()
        return masked_payload, any_degraded, any_gemma_used, slm_chunks_count

