"""Shared allowlist-based content inspector for all LLM proxy routes.

Every content part across OpenAI Chat Completions, Azure OpenAI Chat Completions,
OpenAI Responses, and Anthropic Messages passes through this single module before
forwarding upstream:

- Text parts (``text``, ``input_text``, ``output_text``, ``refusal``) pass through
  to ``MaskingEngine`` for rule + optional SLM masking.
- Tool call blocks (``tool_use``) pass through to ``MaskingEngine``.
- Tool result containers (``tool_result``) are recursively inspected part-by-part.
- Inline images (``image_url``, ``input_image``, Anthropic ``image``) are inspected
  and redacted by Antardhan Vision when ``VISION_ENABLED=true``.
- Inline files/documents (``file``, ``input_file``, Anthropic ``document``):
  - ``text/plain`` payloads (data URI, Anthropic base64, or Anthropic text source)
    are decoded, masked, and replaced with masked text parts.
  - ``application/pdf`` payloads are inspected by ``process_pdf_bytes_async`` when
    ``VISION_ENABLED=true``.
  - All other file formats, remote URLs, and ``file_id`` references are treated as
    uninspectable.
- Audio parts (``input_audio``) and ANY unknown or missing ``type`` in a content
  part position are treated as uninspectable.

Uninspectable content policy:
- Under ``NON_TEXT_POLICY=block`` (default in ``VAULT_PROFILE=production``):
  blocked with HTTP 400 (never forwarded upstream).
- Under ``STRICT_MODE=true`` (even with ``NON_TEXT_POLICY=allow``):
  blocked with HTTP 503 (never forwarded upstream).
- Under non-strict ``NON_TEXT_POLICY=allow``:
  replaced with an explicit omission text placeholder, ``degraded=True``, and an
  ``X-Vault-Warning`` header (preserving the legacy ``VISION_ENABLED=false``
  ``image_url`` warning-only behavior for existing characterization tests).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from vaultproxy.config import settings
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.merge import merge_spans
from vaultproxy.notify import emit_deny_event
from vaultproxy.vault import RequestVault

if TYPE_CHECKING:
    from vaultproxy.vision.pipeline import VisionReport

logger = logging.getLogger("vaultproxy.content_inspector")

# Canonical categories covered by tests/test_content_inspector_matrix.py drift guard.
ALL_CONTENT_TYPE_CATEGORIES: tuple[str, ...] = (
    "text",
    "image",
    "pdf",
    "text_file",
    "binary_file",
    "audio",
    "tool_result",
    "unknown_type",
)

TEXT_PART_TYPES = frozenset({"text", "input_text", "output_text", "refusal"})
IMAGE_PART_TYPES = frozenset({"image_url", "input_image", "image"})
FILE_PART_TYPES = frozenset({"file", "input_file", "document"})
AUDIO_PART_TYPES = frozenset({"input_audio"})
PASSTHROUGH_STRUCTURAL_BLOCKS = frozenset(
    {
        "tool_use",
        "server_tool_use",
        "mcp_tool_use",
        "tool_reference",
        "web_search_result",
        "web_search_tool_result_error",
        "web_fetch_tool_result_error",
        "code_execution_result",
        "code_execution_tool_result_error",
        "bash_code_execution_result",
        "bash_code_execution_tool_result_error",
        "text_editor_code_execution_view_result",
        "text_editor_code_execution_create_result",
        "text_editor_code_execution_str_replace_result",
        "text_editor_code_execution_tool_result_error",
        "advisor_result",
        "advisor_redacted_result",
        "compaction",
    }
)
CONTAINER_PART_TYPES = frozenset(
    {
        "tool_result",
        "web_search_tool_result",
        "web_fetch_tool_result",
        "web_fetch_result",
        "code_execution_tool_result",
        "bash_code_execution_tool_result",
        "text_editor_code_execution_tool_result",
        "mcp_tool_result",
        "tool_search_tool_result",
        "advisor_tool_result",
    }
)

# Top-level items inside Responses API ``input[]`` that are message/call wrappers
# rather than raw content parts.
RESPONSES_INPUT_ITEM_TYPES = frozenset(
    {
        "message",
        "additional_tools",
        "agent_message",
        "apply_patch_call",
        "apply_patch_call_output",
        "function_call",
        "function_call_output",
        "reasoning",
        "item_reference",
        "web_search_call",
        "file_search_call",
        "code_interpreter_call",
        "mcp_call",
        "mcp_list_tools",
        "mcp_approval_request",
        "mcp_approval_response",
        "local_shell_call",
        "local_shell_call_output",
        "custom_tool_call",
        "custom_tool_call_output",
        "compaction",
        "computer_call",
        "computer_call_output",
    }
)

_DATA_URI_RE = re.compile(
    r"^data:(?P<mime>[^;,]+)(?:;[^,]*)?;base64,(?P<data>.+)$",
    re.DOTALL | re.IGNORECASE,
)


class UninspectableContentError(Exception):
    """Raised when uninspectable content must be blocked before reaching upstream."""

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class InspectionResult:
    """Outcome of running the shared allowlist content inspector on a request body."""

    body_json: dict[str, Any]
    vision_report: VisionReport | None = None
    degraded: bool = False
    gemma_used: bool = False
    warning_parts: list[str] = field(default_factory=list)
    skip_vision_uris: bool = False

    @property
    def warning_header(self) -> str | None:
        if not self.warning_parts:
            return None
        deduped = list(dict.fromkeys(self.warning_parts))
        return "; ".join(deduped)


def _text_part_for_route(route_style: str, text: str) -> dict[str, Any]:
    if route_style == "responses":
        return {"type": "input_text", "text": text}
    return {"type": "text", "text": text}


def _image_part_for_route(route_style: str, png_bytes: bytes, orig_part: dict[str, Any]) -> dict[str, Any]:
    from vaultproxy.vision.pipeline import encode_png_data_uri

    new_uri = encode_png_data_uri(png_bytes)
    if route_style == "anthropic":
        return {
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": "image/png",
                "data": base64.b64encode(png_bytes).decode("ascii"),
            },
        }
    if route_style == "responses":
        new_part = dict(orig_part)
        new_part["type"] = "input_image"
        img_field = orig_part.get("image_url")
        if isinstance(img_field, dict):
            updated_field = dict(img_field)
            updated_field["url"] = new_uri
            new_part["image_url"] = updated_field
        else:
            new_part["image_url"] = new_uri
        return new_part
    new_part = dict(orig_part)
    new_part["type"] = "image_url"
    img_field = orig_part.get("image_url")
    if isinstance(img_field, dict):
        updated_field = dict(img_field)
        updated_field["url"] = new_uri
        new_part["image_url"] = updated_field
    else:
        new_part["image_url"] = {"url": new_uri}
    return new_part


def _decode_strict_base64(b64_text: str, max_bytes: int, label: str) -> bytes:
    from vaultproxy.vision.pipeline import VisionClientError

    compact = re.sub(r"\s+", "", b64_text)
    approx = (len(compact) * 3) // 4
    if approx > max_bytes + 4:
        raise VisionClientError(
            f"{label} size exceeds limit ({max_bytes} bytes).",
            status_code=413,
        )
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VisionClientError(f"Invalid base64 payload in {label}.", status_code=400) from exc
    if len(raw) > max_bytes:
        raise VisionClientError(
            f"Decoded {label} size ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).",
            status_code=413,
        )
    if not raw:
        raise VisionClientError(f"Decoded {label} payload is empty.", status_code=400)
    return raw


def _parse_data_uri(uri: str) -> tuple[str, str] | None:
    m = _DATA_URI_RE.match(uri.strip())
    if not m:
        return None
    return m.group("mime").strip().lower(), m.group("data")


def _handle_uninspectable(
    label: str,
    route_style: str,
    result: InspectionResult,
    *,
    block_detail: str | None = None,
    as_responses_item: bool = False,
) -> dict[str, Any]:
    detail = block_detail or (
        f"Uninspectable content part ({label}) cannot be verified for sensitive data in this profile."
    )
    if settings.effective_non_text_policy == "block":
        emit_deny_event(
            "content_blocked_uninspectable",
            "non_text_policy_block",
            tool_name=None,
            counts={"blocked": 1},
        )
        raise UninspectableContentError(detail, status_code=400)
    if settings.STRICT_MODE:
        emit_deny_event(
            "content_blocked_uninspectable",
            "strict_mode_block",
            tool_name=None,
            counts={"blocked": 1},
        )
        raise UninspectableContentError(f"VaultProxy fail-closed: {detail}", status_code=503)
    result.degraded = True
    result.warning_parts.append(f"Uninspectable content omitted ({label})")
    text = f"[{label} omitted: uninspectable content]"
    if as_responses_item and route_style == "responses":
        return {
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": text}],
        }
    return _text_part_for_route(route_style, text)


def _extract_inline_image_bytes(part: dict[str, Any]) -> tuple[bytes | None, bool, str | None]:
    """Return ``(raw_bytes_or_none, is_remote_or_file_id, error_reason)`` for image parts."""
    ptype = str(part.get("type", ""))
    if ptype == "image":
        src = part.get("source")
        if not isinstance(src, dict):
            return None, False, "missing image source"
        src_type = str(src.get("type", "")).lower()
        if src_type == "base64":
            data = src.get("data")
            if not isinstance(data, str) or not data.strip():
                return None, False, "empty base64 image data"
            return (
                _decode_strict_base64(data, settings.VISION_MAX_IMAGE_BYTES, "image"),
                False,
                None,
            )
        if src_type in ("url", "file"):
            return None, True, f"non-inline image source ({src_type})"
        return None, False, f"unsupported image source ({src_type or 'unknown'})"

    # OpenAI Chat image_url or Responses input_image
    if part.get("file_id") and not part.get("image_url"):
        return None, True, "file_id image reference"
    img_field = part.get("image_url")
    url_str = (
        img_field.get("url", "")
        if isinstance(img_field, dict)
        else (img_field if isinstance(img_field, str) else "")
    )
    if not isinstance(url_str, str) or not url_str.strip():
        return None, False, "empty image_url"
    if not url_str.strip().lower().startswith("data:image/"):
        return None, True, "remote or non-base64 image URL"
    from vaultproxy.vision.pipeline import decode_image_data_uri

    return decode_image_data_uri(url_str), False, None


async def _inspect_image_part(
    part: dict[str, Any],
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
) -> dict[str, Any]:
    from vaultproxy.vision.ocr import (
        VisionError,
        extract_ocr_lines_with_orientation,
    )
    from vaultproxy.vision.pipeline import (
        VisionClientError,
        VisionReport,
        VisionSecurityError,
        get_vision_semaphore,
        process_image_bytes,
    )

    ptype = str(part.get("type", ""))
    if not settings.VISION_ENABLED:
        # Preserve legacy characterization test behavior for chat/azure image_url in
        # development allow non-strict mode when VISION_ENABLED=false.
        if (
            ptype == "image_url"
            and settings.effective_non_text_policy == "allow"
            and not settings.STRICT_MODE
        ):
            result.degraded = True
            result.warning_parts.append("Uninspected non-text content present")
            return part
        return _handle_uninspectable(
            ptype,
            route_style,
            result,
            block_detail="Non-text content (image_url, input_audio, file) cannot be inspected for sensitive data in this profile.",
        )

    try:
        raw_bytes, is_remote, reason = _extract_inline_image_bytes(part)
    except VisionClientError:
        raise

    if raw_bytes is None:
        if ptype == "image_url":
            raise VisionClientError(
                "Remote or non-base64 image URLs cannot be inspected locally when VISION_ENABLED=true; provide a data:image/...;base64,... URI.",
                status_code=400,
            )
        if is_remote:
            return _handle_uninspectable(
                ptype,
                route_style,
                result,
                block_detail=f"Image reference ({reason}) cannot be inspected locally when VISION_ENABLED=true.",
            )
        return _handle_uninspectable(ptype, route_style, result, block_detail=reason)

    if result.vision_report is None:
        result.vision_report = VisionReport()
    report = result.vision_report
    img_idx = report.images_processed
    sem = get_vision_semaphore()

    async with sem:
        try:
            slm_spans = None
            pre_lines = None
            rot_ccw = 0
            ocr_ok = True
            if settings.GEMMA_BACKEND.lower() != "off":
                pre_lines, rot_ccw, ocr_ok = await asyncio.to_thread(
                    extract_ocr_lines_with_orientation,
                    raw_bytes,
                    settings.VISION_OCR_BACKEND,
                    langs=settings.VISION_OCR_LANGS or None,
                )
                full_ocr = "\n".join(line.text for line in pre_lines)
                if full_ocr.strip():
                    try:
                        s_spans, s_deg, s_used = await run_gemma_detection(full_ocr)
                        slm_spans = s_spans
                        result.degraded = result.degraded or s_deg
                        result.gemma_used = result.gemma_used or s_used
                    except GemmaLayerError as gle:
                        if settings.STRICT_MODE:
                            raise VisionSecurityError(
                                f"SLM inspection failed on image OCR text: {gle}"
                            ) from gle
                        result.degraded = True

            res = await asyncio.to_thread(
                process_image_bytes,
                raw_bytes,
                vault,
                ocr_backend=settings.VISION_OCR_BACKEND,
                qr_scan=settings.VISION_QR_SCAN,
                self_verify=settings.VISION_SELF_VERIFY,
                strict_mode=settings.STRICT_MODE,
                label_redaction=settings.VISION_LABEL_REDACTION,
                redact_faces=settings.VISION_REDACT_FACES,
                redact_signatures=settings.VISION_REDACT_SIGNATURES,
                redact_qr=settings.VISION_REDACT_QR,
                qr_policy=settings.VISION_QR_POLICY,
                ocr_langs=settings.VISION_OCR_LANGS or None,
                slm_spans=slm_spans,
                preextracted_lines=pre_lines,
                rotation_ccw=rot_ccw,
                ocr_reliable=ocr_ok,
            )
        except (VisionSecurityError, VisionClientError):
            raise
        except Exception as exc:
            logger.warning(
                "Vision processing error on image %d (%s); strict=%s policy=%s",
                img_idx,
                type(exc).__name__,
                settings.STRICT_MODE,
                settings.effective_non_text_policy,
            )
            if settings.STRICT_MODE or settings.effective_non_text_policy == "block":
                if isinstance(exc, VisionError):
                    raise
                raise VisionError(f"Vision processing failed: {type(exc).__name__}") from exc
            result.degraded = True
            report.images_processed += 1
            result.warning_parts.append("Vision inspection degraded; image omitted")
            return _text_part_for_route(
                route_style, "[Image omitted: vision inspection failed]"
            )

    report.images_processed += 1
    for etype, cnt in res.masked_entities.items():
        report.masked_entities[etype] = report.masked_entities.get(etype, 0) + cnt
    for flag in res.qr_flags:
        report.qr_flags.append({"image_index": img_idx, **flag})
    for flag in res.injection_flags:
        report.injection_flags.append({"image_index": img_idx, **flag})
    if res.face_redaction == "unavailable":
        report.face_redaction = "unavailable"
        result.warning_parts.append("Face redaction unavailable; no face detector installed")
    elif res.face_redaction == "ok" and report.face_redaction == "disabled":
        report.face_redaction = "ok"
    if res.degraded:
        result.degraded = True
    if res.total_masked > 0:
        # Track aggregate residual leak rate conservatively across images in the request.
        prev_total = report.images_processed - 1
        prev_rate = report.residual_leak_rate * prev_total
        report.residual_leak_rate = (prev_rate + res.residual_leak_rate) / max(
            report.images_processed, 1
        )
    result.skip_vision_uris = True
    return _image_part_for_route(route_style, res.masked_image_bytes, part)


def _extract_file_info(
    part: dict[str, Any],
) -> tuple[str, str | None, bytes | None, str | None, list[Any] | None]:
    """Classify a file/document/input_file part.

    Returns ``(kind, filename, raw_bytes, plain_text, nested_content_list)`` where
    ``kind`` is one of ``"pdf"``, ``"text"``, ``"nested"``, or ``"uninspectable"``.
    """
    ptype = str(part.get("type", ""))
    filename = "document"

    if ptype == "document":
        src = part.get("source")
        if not isinstance(src, dict):
            return "uninspectable", filename, None, None, None
        src_type = str(src.get("type", "")).lower()
        media_type = str(src.get("media_type", "")).lower().split(";")[0].strip()
        if src_type == "text":
            data = src.get("data")
            if isinstance(data, str):
                return "text", str(part.get("title") or "document.txt"), None, data, None
            return "uninspectable", filename, None, None, None
        if src_type == "content" and isinstance(src.get("content"), list):
            return "nested", filename, None, None, list(src["content"])
        if src_type == "base64":
            data = src.get("data")
            if not isinstance(data, str) or not data.strip():
                return "uninspectable", filename, None, None, None
            raw = _decode_strict_base64(data, settings.MAX_BODY_BYTES, "document")
            if media_type == "application/pdf":
                return "pdf", str(part.get("title") or "document.pdf"), raw, None, None
            if media_type in ("text/plain", "text/csv", "text/markdown", "application/json"):
                return (
                    "text",
                    str(part.get("title") or "document.txt"),
                    None,
                    raw.decode("utf-8", errors="replace"),
                    None,
                )
            return "uninspectable", filename, None, None, None
        return "uninspectable", filename, None, None, None

    # OpenAI Chat ``file`` or Responses ``input_file``
    data_str: str | None = None
    if ptype == "file":
        file_obj = part.get("file")
        if not isinstance(file_obj, dict):
            return "uninspectable", filename, None, None, None
        filename = str(file_obj.get("filename") or "file")
        for key in ("file_data", "url"):
            val = file_obj.get(key)
            if isinstance(val, str) and val.strip():
                data_str = val
                break
    else:
        filename = str(part.get("filename") or "input_file")
        val = part.get("file_data")
        if isinstance(val, str) and val.strip():
            data_str = val

    if not data_str:
        return "uninspectable", filename, None, None, None

    parsed = _parse_data_uri(data_str)
    if parsed is None:
        return "uninspectable", filename, None, None, None
    mime, b64_payload = parsed
    raw = _decode_strict_base64(b64_payload, settings.MAX_BODY_BYTES, ptype)
    if mime == "application/pdf":
        return "pdf", filename, raw, None, None
    if mime in ("text/plain", "text/csv", "text/markdown", "application/json"):
        return "text", filename, None, raw.decode("utf-8", errors="replace"), None
    return "uninspectable", filename, None, None, None


async def _inspect_file_part(
    part: dict[str, Any],
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
) -> list[dict[str, Any]]:
    ptype = str(part.get("type", ""))
    try:
        kind, filename, raw_bytes, plain_text, nested_content = _extract_file_info(part)
    except Exception:
        raise

    if kind == "nested" and nested_content is not None:
        return await _inspect_content_list(nested_content, route_style, vault, result)

    if kind == "text" and plain_text is not None:
        vault.reserve_existing_tokens(plain_text)
        spans = merge_spans(run_rule_detectors(plain_text))
        masked_text = vault.mask_text(plain_text, spans)
        return [_text_part_for_route(route_style, f"[File {filename} text]\n{masked_text}")]

    if kind == "pdf" and raw_bytes is not None:
        if not settings.VISION_ENABLED:
            return [
                _handle_uninspectable(
                    f"{ptype} (pdf)",
                    route_style,
                    result,
                    block_detail="PDF inspection requires VISION_ENABLED=true in this profile.",
                )
            ]
        from vaultproxy.vision.ocr import VisionError
        from vaultproxy.vision.pdf import process_pdf_bytes_async
        from vaultproxy.vision.pipeline import (
            VisionClientError,
            VisionReport,
            VisionSecurityError,
            decode_image_data_uri,
            get_vision_semaphore,
        )

        if result.vision_report is None:
            result.vision_report = VisionReport()
        sem = get_vision_semaphore()
        async with sem:
            try:
                pdf_parts, p_deg, p_gem = await process_pdf_bytes_async(
                    raw_bytes, vault, report=result.vision_report
                )
                result.degraded = result.degraded or p_deg
                result.gemma_used = result.gemma_used or p_gem
            except (VisionSecurityError, VisionClientError):
                raise
            except Exception as exc:
                logger.warning(
                    "PDF processing error (%s); strict=%s policy=%s",
                    type(exc).__name__,
                    settings.STRICT_MODE,
                    settings.effective_non_text_policy,
                )
                if settings.STRICT_MODE or settings.effective_non_text_policy == "block":
                    if isinstance(exc, VisionError):
                        raise
                    raise VisionError(f"PDF processing failed: {type(exc).__name__}") from exc
                result.degraded = True
                result.warning_parts.append("PDF inspection degraded; document omitted")
                return [
                    _text_part_for_route(
                        route_style, "[PDF omitted: inspection failed]"
                    )
                ]

        adapted: list[dict[str, Any]] = []
        for pp in pdf_parts:
            if pp.get("type") == "text":
                adapted.append(_text_part_for_route(route_style, str(pp.get("text", ""))))
            elif pp.get("type") == "image_url":
                img_field = pp.get("image_url")
                uri = (
                    img_field.get("url", "")
                    if isinstance(img_field, dict)
                    else str(img_field or "")
                )
                png_raw = decode_image_data_uri(uri)
                adapted.append(_image_part_for_route(route_style, png_raw, pp))
                result.skip_vision_uris = True
            else:
                adapted.append(pp)
        return adapted

    return [_handle_uninspectable(ptype, route_style, result)]


async def _inspect_content_part(
    part: Any,
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
    *,
    allow_responses_item_wrappers: bool = False,
    msg_role: str | None = None,
) -> list[dict[str, Any]] | Any:
    if not isinstance(part, dict):
        return part

    ptype = part.get("type")
    if not isinstance(ptype, str) or not ptype:
        return [
            _handle_uninspectable(
                "unknown_type",
                route_style,
                result,
                as_responses_item=allow_responses_item_wrappers,
            )
        ]

    # Top-level Responses API wrapper items (message, function_call_output, etc.)
    if allow_responses_item_wrappers and ptype in RESPONSES_INPUT_ITEM_TYPES:
        new_item = dict(part)
        if "content" in part:
            new_item["content"] = await _inspect_content_field(
                part["content"], route_style, vault, result
            )
        if "output" in part:
            new_item["output"] = await _inspect_output_value(
                part["output"], route_style, vault, result
            )
        if ptype == "reasoning" and "summary" in part:
            new_item["summary"] = await _inspect_reasoning_summary(
                part["summary"], route_style, vault, result
            )
        if ptype == "code_interpreter_call" and isinstance(part.get("outputs"), list):
            inspected_outputs: list[Any] = []
            for out_item in part["outputs"]:
                if isinstance(out_item, dict) and out_item.get("type") == "logs":
                    inspected_outputs.append(out_item)
                elif isinstance(out_item, dict) and "type" in out_item:
                    rep = await _inspect_content_part(
                        out_item, route_style, vault, result
                    )
                    if isinstance(rep, list):
                        inspected_outputs.extend(rep)
                    else:
                        inspected_outputs.append(rep)
                else:
                    inspected_outputs.append(out_item)
            new_item["outputs"] = inspected_outputs
        return [new_item]

    if ptype in TEXT_PART_TYPES:
        return [part]

    if ptype in PASSTHROUGH_STRUCTURAL_BLOCKS:
        return [part]

    if ptype in ("thinking", "redacted_thinking") and msg_role == "assistant":
        raw_field = part.get("thinking") if ptype == "thinking" else part.get("data")
        if isinstance(raw_field, str) and run_rule_detectors(raw_field):
            emit_deny_event(
                "content_blocked_uninspectable",
                "thinking_block_sensitive_data",
                tool_name=None,
                counts={"blocked": 1},
            )
            raise UninspectableContentError(
                "VaultProxy fail-closed: sensitive data detected in client-supplied thinking block.",
                status_code=503,
            )
        return [part]

    if ptype in CONTAINER_PART_TYPES:
        new_part = dict(part)
        if "content" in part:
            new_part["content"] = await _inspect_content_field(
                part["content"], route_style, vault, result
            )
        return [new_part]

    if ptype in IMAGE_PART_TYPES:
        return [await _inspect_image_part(part, route_style, vault, result)]

    if ptype in FILE_PART_TYPES:
        return await _inspect_file_part(part, route_style, vault, result)

    if ptype in AUDIO_PART_TYPES:
        return [
            _handle_uninspectable(
                ptype,
                route_style,
                result,
                block_detail="Non-text content (input_audio, non-PDF file) cannot be inspected for sensitive data in this profile.",
            )
        ]

    # Allowlist default-deny: any unknown content part type is uninspectable.
    return [
        _handle_uninspectable(
            f"unknown:{ptype}",
            route_style,
            result,
            block_detail=f"Unknown content part type '{ptype}' cannot be inspected for sensitive data in this profile.",
            as_responses_item=allow_responses_item_wrappers,
        )
    ]


async def _inspect_content_list(
    items: list[Any],
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
    *,
    allow_responses_item_wrappers: bool = False,
    msg_role: str | None = None,
) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if isinstance(item, dict):
            # Responses API input[] entries may be role-based messages without a "type" field.
            if (
                allow_responses_item_wrappers
                and "type" not in item
                and "role" in item
                and "content" in item
            ):
                new_msg = dict(item)
                item_role = item.get("role")
                new_msg["content"] = await _inspect_content_field(
                    item["content"],
                    route_style,
                    vault,
                    result,
                    msg_role=item_role if isinstance(item_role, str) else None,
                )
                out.append(new_msg)
                continue
            replaced = await _inspect_content_part(
                item,
                route_style,
                vault,
                result,
                allow_responses_item_wrappers=allow_responses_item_wrappers,
                msg_role=msg_role,
            )
            if isinstance(replaced, list):
                if allow_responses_item_wrappers and route_style == "responses":
                    out.extend(
                        {
                            "type": "message",
                            "role": "user",
                            "content": [entry],
                        }
                        if isinstance(entry, dict) and entry.get("type") == "input_text"
                        else entry
                        for entry in replaced
                    )
                else:
                    out.extend(replaced)
            else:
                out.append(replaced)
        else:
            out.append(item)
    return out


async def _inspect_output_value(
    value: Any,
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
) -> Any:
    """Inspect Responses wrapper ``output`` values (list, content-part dict, or nested dict)."""
    if isinstance(value, list):
        return await _inspect_content_list(value, route_style, vault, result)
    if isinstance(value, dict):
        if "type" in value:
            replaced = await _inspect_content_part(value, route_style, vault, result)
            if isinstance(replaced, list):
                return replaced[0] if len(replaced) == 1 else replaced
            return replaced
        new_dict: dict[str, Any] = {}
        for k, v in value.items():
            new_dict[k] = await _inspect_output_value(v, route_style, vault, result)
        return new_dict
    return value


async def _inspect_reasoning_summary(
    value: Any,
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
) -> Any:
    """Inspect ``reasoning.summary`` allowing ``summary_text``/``reasoning_text`` parts only."""
    if not isinstance(value, list):
        return await _inspect_output_value(value, route_style, vault, result)
    out: list[Any] = []
    for item in value:
        if isinstance(item, dict) and item.get("type") in (
            "summary_text",
            "reasoning_text",
        ):
            out.append(item)
            continue
        replaced = await _inspect_content_part(item, route_style, vault, result)
        if isinstance(replaced, list):
            out.extend(replaced)
        else:
            out.append(replaced)
    return out


async def _inspect_content_field(
    value: Any,
    route_style: str,
    vault: RequestVault,
    result: InspectionResult,
    *,
    msg_role: str | None = None,
) -> Any:
    if isinstance(value, list):
        return await _inspect_content_list(
            value, route_style, vault, result, msg_role=msg_role
        )
    if isinstance(value, dict) and "type" in value:
        replaced = await _inspect_content_part(
            value, route_style, vault, result, msg_role=msg_role
        )
        if isinstance(replaced, list):
            return replaced[0] if len(replaced) == 1 else replaced
        return replaced
    return value


async def inspect_request_content(
    body_json: dict[str, Any],
    vault: RequestVault,
    *,
    route_style: str,  # "chat" | "responses" | "anthropic"
) -> InspectionResult:
    """Inspect all content parts across messages, input, system, and tool_result blocks."""
    updated = copy.deepcopy(body_json)
    vault.reserve_from_payload(updated)
    result = InspectionResult(body_json=updated)

    if isinstance(updated.get("messages"), list):
        new_messages: list[Any] = []
        for msg in updated["messages"]:
            if isinstance(msg, dict) and "content" in msg:
                new_msg = dict(msg)
                raw_role = msg.get("role")
                new_msg["content"] = await _inspect_content_field(
                    msg["content"],
                    route_style,
                    vault,
                    result,
                    msg_role=raw_role if isinstance(raw_role, str) else None,
                )
                new_messages.append(new_msg)
            else:
                new_messages.append(msg)
        updated["messages"] = new_messages

    if isinstance(updated.get("input"), list):
        updated["input"] = await _inspect_content_list(
            updated["input"],
            route_style,
            vault,
            result,
            allow_responses_item_wrappers=True,
        )

    if isinstance(updated.get("system"), list):
        updated["system"] = await _inspect_content_list(
            updated["system"], route_style, vault, result
        )

    if (
        result.vision_report is not None
        and result.vision_report.images_processed == 0
        and not result.vision_report.masked_entities
        and not result.degraded
    ):
        result.vision_report = None

    return result
