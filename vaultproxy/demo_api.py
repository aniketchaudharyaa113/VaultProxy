"""Core text demo endpoints for the interactive VaultProxy console.

Vision and PDF routes live in :mod:`vaultproxy.demo_vision` and shared helpers
live in :mod:`vaultproxy.demo_common`. Public helpers and ``extract_ocr_lines``
are re-exported here for backwards compatibility.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from vaultproxy.config import build_upstream_url, settings
from vaultproxy.demo_common import (
    _CONSOLE_HTML_PATH,
    _VISION_SAMPLE_ALLOWLIST,
    _VISION_SAMPLES_DIR,
    _extract_reply_text,
    _require_demo_mode,
    _safe_error_label,
    is_simulated_gemma_down,
    resolve_repo_path,
    set_simulated_gemma_down,
)
from vaultproxy.demo_vision import _handle_demo_pdf_bytes_parts, vision_router
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.verhoeff import validate_verhoeff
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.merge import merge_spans
from vaultproxy.restore import StreamRestorer, restore_text
from vaultproxy.vault import RequestVault
from vaultproxy.vision.ocr import extract_ocr_lines

logger = logging.getLogger("vaultproxy.demo_api")
router = APIRouter(prefix="/demo", tags=["demo"])
router.include_router(vision_router)

SIMULATED_GEMMA_DOWN = False


def _resolve_repo_path(*parts: str) -> Path:
    return resolve_repo_path(*parts, module_file=__file__, sys_prefix=sys.prefix)


def _sync_simulated_down(value: bool) -> None:
    global SIMULATED_GEMMA_DOWN
    SIMULATED_GEMMA_DOWN = bool(value)
    set_simulated_gemma_down(value)


def _is_gemma_down() -> bool:
    return SIMULATED_GEMMA_DOWN or is_simulated_gemma_down()


@router.get("/status")
async def demo_status(request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    backend = settings.GEMMA_BACKEND.lower()
    reachable = False
    model_name = settings.GEMMA_MODEL

    if backend == "ollama":
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(f"{settings.OLLAMA_URL.rstrip('/')}/api/tags")
                if resp.status_code == 200:
                    models_data = resp.json().get("models", [])
                    model_names = [m.get("name", "") for m in models_data]
                    if model_names:
                        reachable = True
                        if not any(
                            settings.GEMMA_MODEL in name for name in model_names
                        ):
                            model_name = model_names[0]
        except (httpx.HTTPError, json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
            logger.debug("Demo Ollama status check failed (%s)", type(exc).__name__)
            reachable = False
    else:
        reachable = False

    upstream_host = (
        urlparse(settings.UPSTREAM_BASE_URL).netloc or settings.UPSTREAM_BASE_URL
    )

    return {
        "gemma_backend": settings.GEMMA_BACKEND,
        "model_name": model_name,
        "reachable": reachable,
        "strict_mode": settings.STRICT_MODE,
        "demo_mode": settings.DEMO_MODE,
        "upstream_host": upstream_host,
        "simulated_gemma_down": _is_gemma_down(),
        "vision_enabled": settings.VISION_ENABLED,
        "vision_ocr_backend": settings.VISION_OCR_BACKEND,
        "vision_max_image_bytes": settings.VISION_MAX_IMAGE_BYTES,
    }


@router.post("/simulate")
async def demo_simulate(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    mode = payload.get("mode")
    if mode == "gemma_down":
        _sync_simulated_down(True)
    elif mode == "reset":
        _sync_simulated_down(False)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown mode: {mode}")

    return {"status": "ok", "simulated_gemma_down": _is_gemma_down()}


@router.post("/analyze")
async def demo_analyze(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    text = payload.get("text", "")
    if not isinstance(text, str):
        raise HTTPException(status_code=400, detail="'text' must be a string.")
    use_gemma = bool(payload.get("use_gemma", False))

    # 1. Rules detection
    t0 = time.perf_counter()
    rule_spans = run_rule_detectors(text)
    rules_ms = (time.perf_counter() - t0) * 1000

    # 2. Gemma detection
    t1 = time.perf_counter()
    gemma_spans: list[Any] = []
    gemma_used = False
    gemma_err = None
    gemma_down = _is_gemma_down()

    if use_gemma and settings.GEMMA_BACKEND != "off" and not gemma_down:
        try:
            gemma_spans, g_deg, gemma_used = await run_gemma_detection(text)
            if g_deg:
                gemma_err = "Gemma detection degraded"
        except (GemmaLayerError, httpx.HTTPError, ValueError) as e:
            logger.warning("Demo analyze SLM error (%s)", type(e).__name__)
            gemma_err = _safe_error_label(e)
    elif gemma_down and use_gemma:
        gemma_err = "Simulated Gemma connection timeout"

    gemma_ms = (time.perf_counter() - t1) * 1000

    # 3. Merge spans
    t2 = time.perf_counter()
    merged_spans = merge_spans(rule_spans + gemma_spans)
    merge_ms = (time.perf_counter() - t2) * 1000

    vault = RequestVault()
    masked_text = vault.mask_text(text, merged_spans)

    spans_out = []
    for span in merged_spans:
        val = text[span.start : span.end]
        chk_valid = validate_verhoeff(val) if span.type == "AADHAAR" else True
        src = span.source
        if src.lower() == "rule":
            src_formatted = "RULE"
        elif src.lower() == "gemma":
            src_formatted = "GEMMA"
        elif src.lower().startswith("slm:"):
            src_formatted = f"SLM:{src[4:]}"
        elif src.lower() == "heuristic":
            src_formatted = "HEURISTIC"
        else:
            src_formatted = src.upper()

        spans_out.append(
            {
                "start": span.start,
                "end": span.end,
                "type": span.type,
                "source": src_formatted,
                "score": span.score,
                "text": val,
                "checksum_valid": chk_valid,
            }
        )

    slm_status = "OK" if (gemma_used and not gemma_err) else "Not assessed"

    return {
        "spans": spans_out,
        "masked_text": masked_text,
        "timings_ms": {
            "rules": round(rules_ms, 2),
            "gemma": round(gemma_ms, 2),
            "merge": round(merge_ms, 2),
        },
        "gemma": {
            "used": gemma_used,
            "status": slm_status,
            "error": gemma_err if not gemma_used else None,
        },
    }


@router.post("/run")
async def demo_run(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    text = payload.get("text", "")
    if not isinstance(text, str):
        raise HTTPException(status_code=400, detail="'text' must be a string.")
    proxy = bool(payload.get("proxy", True))
    use_gemma = bool(payload.get("use_gemma", False))
    strict = bool(payload.get("strict", False))
    stream = bool(payload.get("stream", False))
    simulate_timeout = bool(payload.get("simulate_timeout", False))

    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "chat/completions")

    if not proxy:
        # Send raw text directly to upstream to demonstrate the leak!
        req_payload = {
            "model": "gpt-4",
            "messages": [{"role": "user", "content": text}],
            "stream": stream,
        }
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=req_payload)
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Upstream connection error ({type(exc).__name__}): {settings.UPSTREAM_BASE_URL}",
            ) from exc
        upstream_ms = (time.perf_counter() - t0) * 1000
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Upstream returned HTTP {resp.status_code}.",
            )

        if stream:
            reply_text = ""
            async for line in resp.aiter_lines():
                line = line.strip()
                if not line.startswith("data: ") or line == "data: [DONE]":
                    continue
                try:
                    cdata = json.loads(line[6:])
                    choices = cdata.get("choices") if isinstance(cdata, dict) else None
                    first = choices[0] if isinstance(choices, list) and choices else {}
                    delta_obj = first.get("delta") if isinstance(first, dict) else {}
                    delta = delta_obj.get("content", "") if isinstance(delta_obj, dict) else ""
                    if isinstance(delta, str) and delta:
                        reply_text += delta
                except (json.JSONDecodeError, ValueError) as exc:
                    logger.debug("Skipping malformed demo SSE chunk (%s)", type(exc).__name__)
        else:
            reply_text = _extract_reply_text(resp)

        return {
            "typed_text": text,
            "cloud_saw": json.dumps(req_payload, indent=2, ensure_ascii=False),
            "restored_reply": reply_text,
            "receipt": {"masked": {}, "degraded": False, "gemma_used": False},
            "timings_ms": {
                "rules": 0.0,
                "gemma": 0.0,
                "upstream": round(upstream_ms, 2),
                "restore": 0.0,
            },
        }

    # Proxy mode = True
    vault = RequestVault()

    # Rule detection timing
    t0 = time.perf_counter()
    rule_spans = run_rule_detectors(text)
    rules_ms = (time.perf_counter() - t0) * 1000

    # Gemma detection timing
    t1 = time.perf_counter()
    gemma_spans: list[Any] = []
    degraded = False
    gemma_used = False

    if (_is_gemma_down() or simulate_timeout) and use_gemma:
        if strict:
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Gemma layer connection error in STRICT_MODE.",
            )
        else:
            degraded = True
            gemma_used = False
    elif use_gemma and settings.GEMMA_BACKEND != "off":
        try:
            gemma_spans, degraded, gemma_used = await run_gemma_detection(text)
        except GemmaLayerError as gle:
            if strict:
                raise HTTPException(
                    status_code=503,
                    detail=f"VaultProxy fail-closed: Gemma layer error in STRICT_MODE. {gle}",
                ) from gle
            degraded = True
            gemma_used = False

    gemma_ms = (time.perf_counter() - t1) * 1000

    all_spans = merge_spans(rule_spans + gemma_spans)
    masked_content = vault.mask_text(text, all_spans)

    system_msg = {
        "role": "system",
        "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them.",
    }
    req_messages = [system_msg, {"role": "user", "content": masked_content}]

    upstream_payload = {
        "model": "gpt-4",
        "messages": req_messages,
        "stream": stream,
    }

    t2 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=upstream_payload)
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"VaultProxy fail-closed: Upstream connection error ({type(exc).__name__}) at {settings.UPSTREAM_BASE_URL}",
        ) from exc
    upstream_ms = (time.perf_counter() - t2) * 1000
    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=f"Upstream returned HTTP {resp.status_code}.",
        )

    if stream:
        reply_raw = ""
        restorer = StreamRestorer(vault)
        restored_chunks = []
        async for line in resp.aiter_lines():
            line = line.strip()
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            try:
                cdata = json.loads(line[6:])
                choices = cdata.get("choices") if isinstance(cdata, dict) else None
                first = choices[0] if isinstance(choices, list) and choices else {}
                delta_obj = first.get("delta") if isinstance(first, dict) else {}
                delta = delta_obj.get("content", "") if isinstance(delta_obj, dict) else ""
                if isinstance(delta, str) and delta:
                    reply_raw += delta
                    restored_chunks.append(restorer.feed(delta))
            except (json.JSONDecodeError, ValueError) as exc:
                logger.debug("Skipping malformed demo SSE chunk (%s)", type(exc).__name__)
        restored_chunks.append(restorer.flush())
        restored_reply = "".join(restored_chunks)
    else:
        reply_raw = _extract_reply_text(resp)
        restored_reply = restore_text(reply_raw, vault)

    t3 = time.perf_counter()
    restore_ms = (time.perf_counter() - t3) * 1000

    return {
        "typed_text": text,
        "cloud_saw": json.dumps(upstream_payload, indent=2, ensure_ascii=False),
        "restored_reply": restored_reply,
        "receipt": {
            "masked": vault.type_counts,
            "degraded": degraded,
            "gemma_used": gemma_used,
        },
        "timings_ms": {
            "rules": round(rules_ms, 2),
            "gemma": round(gemma_ms, 2),
            "upstream": round(upstream_ms, 2),
            "restore": round(restore_ms, 2),
        },
    }


@router.post("/stream-trace")
async def demo_stream_trace(payload: dict[str, Any], request: Request) -> StreamingResponse:
    _require_demo_mode(request)

    text = payload.get("text", "")
    if not isinstance(text, str):
        raise HTTPException(status_code=400, detail="'text' must be a string.")
    vault = RequestVault()
    spans = merge_spans(run_rule_detectors(text))
    masked_text = vault.mask_text(text, spans)

    async def event_generator() -> Any:
        restorer = StreamRestorer(vault)

        chunk_size = 4
        for i in range(0, len(masked_text), chunk_size):
            chunk = masked_text[i : i + chunk_size]
            emitted = restorer.feed(chunk)
            event_data = {
                "upstream_chunk": chunk,
                "held_buffer": restorer.buffer,
                "emitted": emitted,
            }
            yield f"data: {json.dumps(event_data)}\n\n"

        final_emitted = restorer.flush()
        if final_emitted:
            yield f"data: {json.dumps({'upstream_chunk': '', 'held_buffer': '', 'emitted': final_emitted})}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.get("/benchmark")
async def demo_benchmark(request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    res_path = _resolve_repo_path("bench", "results.json")
    vision_path = _resolve_repo_path("bench", "vision_results.json")
    out: dict[str, Any] = {}
    errors: list[str] = []
    if res_path.is_file():
        try:
            with res_path.open(encoding="utf-8") as f:
                res_dict: dict[str, Any] = json.load(f)
                out.update(res_dict)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Failed reading %s (%s)", res_path, type(exc).__name__)
            errors.append(f"Could not read {res_path} ({type(exc).__name__}).")
    if vision_path.is_file():
        try:
            with vision_path.open(encoding="utf-8") as vf:
                out["vision_benchmark"] = json.load(vf)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Failed reading %s (%s)", vision_path, type(exc).__name__)
            errors.append(f"Could not read {vision_path} ({type(exc).__name__}).")
    if errors and not out:
        return {"error": " ".join(errors)}
    if errors:
        out["warnings"] = errors
    if out:
        return out

    return {
        "error": (
            "Benchmark results not found. Run `python bench/run.py` and "
            "`python bench/run.py --vision` to generate local snapshots."
        )
    }


__all__ = [
    "SIMULATED_GEMMA_DOWN",
    "_CONSOLE_HTML_PATH",
    "_VISION_SAMPLES_DIR",
    "_VISION_SAMPLE_ALLOWLIST",
    "_extract_reply_text",
    "_handle_demo_pdf_bytes_parts",
    "_require_demo_mode",
    "_resolve_repo_path",
    "_safe_error_label",
    "extract_ocr_lines",
    "is_simulated_gemma_down",
    "router",
]
