import base64
import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse

from vaultproxy.config import build_upstream_url, settings
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.detectors.verhoeff import validate_verhoeff
from vaultproxy.gemma_layer import GemmaLayerError, run_gemma_detection
from vaultproxy.merge import merge_spans
from vaultproxy.restore import StreamRestorer, restore_text
from vaultproxy.vault import RequestVault
from vaultproxy.vision import pdf as pdf_mod
from vaultproxy.vision.detect import detect_entities_in_lines
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import (
    VisionError,
    VisionOcrError,
    decode_image_rgb,
    extract_ocr_lines,
)
from vaultproxy.vision.pdf import decode_pdf_data_uri, is_pdf_data_uri
from vaultproxy.vision.pipeline import (
    VisionClientError,
    VisionReport,
    VisionSecurityError,
    decode_image_data_uri,
    encode_png_data_uri,
)
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.redact import detect_signatures, qr_findings_to_entities
from vaultproxy.vision.verify import verify_masked_image


def _resolve_repo_path(*parts: str) -> Path:
    candidates = (
        Path(__file__).resolve().parent.parent.joinpath(*parts),
        Path.cwd().joinpath(*parts),
        Path(sys.prefix).joinpath("share", "vaultproxy", *parts),
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


_CONSOLE_HTML_PATH = _resolve_repo_path("demo", "console", "index.html")
_VISION_SAMPLES_DIR = _resolve_repo_path("demo", "vision_samples")
_VISION_SAMPLE_ALLOWLIST: dict[str, str] = {
    "01_sample_bank_statement.png": "1. Bank Statement",
    "02_sample_aadhaar_card.png": "2. Aadhaar Card",
    "03_sample_qr_injection.png": "3. QR + Injection",
}

logger = logging.getLogger("vaultproxy.demo_api")
router = APIRouter(prefix="/demo", tags=["demo"])

SIMULATED_GEMMA_DOWN = False


def _require_demo_mode(request: Request | None = None) -> None:
    if not settings.DEMO_MODE or settings.VAULT_PROFILE.lower() == "production":
        raise HTTPException(status_code=404, detail="Demo mode disabled.")
    if request is not None and settings.VAULT_AUTH_TOKEN:
        from vaultproxy.health import is_authenticated_request

        if not is_authenticated_request(request):
            raise HTTPException(
                status_code=401,
                detail={
                    "error": {
                        "message": "Invalid API key provided.",
                        "type": "invalid_request_error",
                        "code": "invalid_api_key",
                    }
                },
            )


def _safe_error_label(exc: Exception) -> str:
    msg = str(exc)
    if (
        "http" in msg.lower()
        or "://" in msg
        or "key=" in msg.lower()
        or len(msg) > 160
    ):
        return type(exc).__name__
    return msg or type(exc).__name__


def _extract_reply_text(resp: httpx.Response) -> str:
    try:
        resp_data = resp.json()
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Upstream returned invalid JSON ({type(exc).__name__}).",
        ) from exc
    if not isinstance(resp_data, dict):
        raise HTTPException(
            status_code=502, detail="Upstream returned unexpected JSON structure."
        )
    choices = resp_data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return ""
    msg = choices[0].get("message")
    if not isinstance(msg, dict):
        return ""
    content = msg.get("content", "")
    return content if isinstance(content, str) else ""


def is_simulated_gemma_down() -> bool:
    return SIMULATED_GEMMA_DOWN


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
    elif backend == "gemini":
        reachable = bool(settings.GEMINI_API_KEY)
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
        "simulated_gemma_down": SIMULATED_GEMMA_DOWN,
        "vision_enabled": settings.VISION_ENABLED,
        "vision_ocr_backend": settings.VISION_OCR_BACKEND,
        "vision_max_image_bytes": settings.VISION_MAX_IMAGE_BYTES,
    }


@router.post("/simulate")
async def demo_simulate(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    global SIMULATED_GEMMA_DOWN
    mode = payload.get("mode")
    if mode == "gemma_down":
        SIMULATED_GEMMA_DOWN = True
    elif mode == "reset":
        SIMULATED_GEMMA_DOWN = False
    else:
        raise HTTPException(status_code=400, detail=f"Unknown mode: {mode}")

    return {"status": "ok", "simulated_gemma_down": SIMULATED_GEMMA_DOWN}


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

    if use_gemma and settings.GEMMA_BACKEND != "off" and not SIMULATED_GEMMA_DOWN:
        try:
            gemma_spans, g_deg, gemma_used = await run_gemma_detection(text)
            if g_deg:
                gemma_err = "Gemma detection degraded"
        except (GemmaLayerError, httpx.HTTPError, ValueError) as e:
            logger.warning("Demo analyze SLM error (%s)", type(e).__name__)
            gemma_err = _safe_error_label(e)
    elif SIMULATED_GEMMA_DOWN and use_gemma:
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

    if (SIMULATED_GEMMA_DOWN or simulate_timeout) and use_gemma:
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

    return {"error": "Benchmark results not found. Run benchmark script first."}


@router.get("/vision", response_class=HTMLResponse)
async def demo_vision_page() -> HTMLResponse:
    _require_demo_mode()
    if not _CONSOLE_HTML_PATH.is_file():
        raise HTTPException(status_code=404, detail="demo/console/index.html not found.")
    return HTMLResponse(
        content=_CONSOLE_HTML_PATH.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
    )


@router.get("/vision-samples")
async def demo_vision_samples(request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    samples = []
    for filename, label in _VISION_SAMPLE_ALLOWLIST.items():
        path = _VISION_SAMPLES_DIR / filename
        if path.is_file():
            samples.append(
                {
                    "filename": filename,
                    "label": label,
                    "url": f"/demo/vision-samples/{filename}",
                    "bytes": path.stat().st_size,
                }
            )
    return {"samples": samples}


@router.get("/vision-samples/{filename}")
async def demo_vision_sample_file(filename: str, request: Request) -> FileResponse:
    _require_demo_mode(request)
    if filename not in _VISION_SAMPLE_ALLOWLIST:
        raise HTTPException(status_code=404, detail="Unknown sample image.")
    path = _VISION_SAMPLES_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Sample image file not found on disk.")
    return FileResponse(path, media_type="image/png", filename=filename)


_PDF_TEXT_PART_PREFIX_RE = re.compile(r"^\[PDF page \d+ text\]\n", re.DOTALL)


def _handle_demo_pdf_bytes_parts(
    pdf_parts: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, int]:
    """Convert ``process_pdf_bytes_async`` output parts into demo UI page entries."""
    pdf_pages: list[dict[str, Any]] = []
    preview_parts: list[dict[str, Any]] = []
    first_masked_uri = ""
    first_masked_bytes = 0

    for idx, part in enumerate(pdf_parts, start=1):
        ptype = part.get("type")
        if ptype == "text":
            raw_text = str(part.get("text") or "")
            masked_text = _PDF_TEXT_PART_PREFIX_RE.sub("", raw_text, count=1)
            pdf_pages.append(
                {
                    "page": idx,
                    "mode": "text",
                    "masked_text": masked_text,
                }
            )
            preview_parts.append({"type": "text", "text": raw_text})
        elif ptype == "image_url":
            img_obj = part.get("image_url") or {}
            uri = str(img_obj.get("url") or "")
            nbytes = 0
            if "," in uri:
                try:
                    nbytes = len(base64.b64decode(uri.split(",", 1)[1]))
                except (ValueError, TypeError):
                    nbytes = 0
            if not first_masked_uri and uri:
                first_masked_uri = uri
                first_masked_bytes = nbytes
            pdf_pages.append(
                {
                    "page": idx,
                    "mode": "image",
                    "image_data_uri": uri,
                    "bytes": nbytes,
                }
            )
            preview_parts.append(
                {
                    "type": "image_url",
                    "image_url": {
                        "url": f"<MASKED PDF page {idx} PNG data:image/png;base64 ({nbytes} bytes)>"
                    },
                }
            )
    return pdf_pages, preview_parts, first_masked_uri, first_masked_bytes


@router.post("/vision-run")
async def demo_vision_run(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    image_data_uri = payload.get("image_data_uri") or payload.get("file_data_uri") or ""
    prompt = str(
        payload.get("prompt") or "Summarize the identifiers on this sample document."
    )
    proxy = bool(payload.get("proxy", True))
    vision_enabled = bool(payload.get("vision_enabled", True))
    self_verify = bool(payload.get("self_verify", True))
    qr_scan = bool(payload.get("qr_scan", True))
    redact_qr = bool(payload.get("redact_qr", settings.VISION_REDACT_QR))
    qr_policy = str(payload.get("qr_policy") or settings.VISION_QR_POLICY).strip().lower()
    if qr_policy not in {"redact", "block_suspicious", "block"}:
        raise HTTPException(
            status_code=400,
            detail="Invalid qr_policy. Allowed values are: redact, block_suspicious, block.",
        )
    strict = bool(payload.get("strict", False))

    if not isinstance(image_data_uri, str) or not image_data_uri.strip():
        raise HTTPException(status_code=400, detail="Please upload or select an image or PDF first.")

    is_pdf = is_pdf_data_uri(image_data_uri)
    try:
        raw_bytes = (
            decode_pdf_data_uri(image_data_uri, settings.VISION_MAX_IMAGE_BYTES)
            if is_pdf
            else decode_image_data_uri(image_data_uri, settings.VISION_MAX_IMAGE_BYTES)
        )
    except VisionClientError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "chat/completions")
    t_total0 = time.perf_counter()

    # PDF path: always reuse process_pdf_bytes_async (no second masking path)
    if is_pdf:
        if not proxy:
            unprotected_part = {
                "type": "file",
                "file": {"filename": "upload.pdf", "file_data": image_data_uri},
            }
            unprotected_payload = {
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "text", "text": prompt}, unprotected_part],
                    }
                ],
                "stream": False,
            }
            t_up0 = time.perf_counter()
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.post(url, json=unprotected_payload)
            except httpx.RequestError as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Upstream connection error ({type(exc).__name__}): {settings.UPSTREAM_BASE_URL}",
                ) from exc
            upstream_ms = (time.perf_counter() - t_up0) * 1000.0
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=resp.status_code,
                    detail=f"Upstream returned HTTP {resp.status_code}.",
                )
            reply_raw = _extract_reply_text(resp)
            total_ms = (time.perf_counter() - t_total0) * 1000.0
            preview_payload = {
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {
                                "type": "file",
                                "file": {
                                    "filename": "upload.pdf",
                                    "file_data": f"<UNMASKED PDF data URI, {len(raw_bytes)} raw bytes leaked>",
                                },
                            },
                        ],
                    }
                ],
            }
            return {
                "proxy_used": False,
                "vision_enabled": False,
                "content_kind": "pdf",
                "pdf_pages": [],
                "ocr_lines": [],
                "entities": [],
                "masked_image_data_uri": "",
                "masked_image_bytes": 0,
                "masked_prompt": prompt,
                "upstream_raw_reply": reply_raw,
                "restored_reply": reply_raw,
                "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
                "receipt": {
                    "masked": {},
                    "degraded": False,
                    "gemma_used": False,
                    "vision": {
                        "images_processed": 0,
                        "masked_entities": {},
                        "residual_leak_rate": 1.0,
                        "recovered": 0,
                        "total_masked": 0,
                        "qr_flags": [],
                        "injection_flags": [],
                    },
                },
                "timings_ms": {
                    "ocr": 0.0,
                    "detect_mask": 0.0,
                    "qr_injection": 0.0,
                    "verify": 0.0,
                    "upstream": round(upstream_ms, 2),
                    "restore": 0.0,
                    "total": round(total_ms, 2),
                },
            }

        if not vision_enabled:
            if strict or settings.effective_non_text_policy == "block":
                raise HTTPException(
                    status_code=400,
                    detail="PDF rejected: VISION_ENABLED is OFF and policy blocks uninspected PDFs.",
                )
            raise HTTPException(
                status_code=400,
                detail="Enable Antardhan Vision Masking toggle to inspect and redact PDFs.",
            )

        vault = RequestVault()
        prompt_spans = merge_spans(run_rule_detectors(prompt))
        masked_prompt = vault.mask_text(prompt, prompt_spans)
        report = VisionReport()
        page_results: list[pdf_mod.PdfPageResult] = []

        t_pdf0 = time.perf_counter()
        try:
            pdf_parts, pdf_degraded, gemma_used = await pdf_mod.process_pdf_bytes_async(
                raw_bytes,
                vault,
                report=report,
                strict_mode=strict,
                self_verify=self_verify,
                qr_scan=qr_scan,
                redact_qr=redact_qr,
                qr_policy=qr_policy,
                redact_visual_previews=True,
                page_results=page_results,
            )
        except VisionClientError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        except VisionSecurityError as exc:
            raise HTTPException(
                status_code=503, detail=f"VaultProxy fail-closed: {exc}"
            ) from exc
        except VisionOcrError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: {exc}",
            ) from exc
        except VisionError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: PDF processing failure ({exc}).",
            ) from exc
        pdf_ms = (time.perf_counter() - t_pdf0) * 1000.0

        pdf_pages, preview_parts, first_masked_uri, first_masked_bytes = (
            _handle_demo_pdf_bytes_parts(pdf_parts)
        )
        redacted_page_pngs: list[bytes] = []
        if page_results:
            pdf_pages = []
            for pr in page_results:
                entry: dict[str, Any] = {
                    "page": pr.page_number,
                    "mode": "text" if pr.mode == "text" else "image",
                    "masked_counts": dict(pr.masked_counts),
                }
                if pr.mode == "text":
                    entry["masked_text"] = pr.masked_text
                if pr.masked_image_bytes is not None:
                    png_uri = encode_png_data_uri(pr.masked_image_bytes)
                    entry["image_data_uri"] = png_uri
                    entry["bytes"] = len(pr.masked_image_bytes)
                    redacted_page_pngs.append(pr.masked_image_bytes)
                    if not first_masked_uri:
                        first_masked_uri = png_uri
                        first_masked_bytes = len(pr.masked_image_bytes)
                pdf_pages.append(entry)

        masked_pdf_uri = ""
        masked_pdf_bytes = 0
        if redacted_page_pngs:
            redacted_pdf_raw = pdf_mod.build_redacted_pdf_bytes(redacted_page_pngs)
            masked_pdf_uri = pdf_mod.encode_pdf_data_uri(redacted_pdf_raw)
            masked_pdf_bytes = len(redacted_pdf_raw)
        system_msg = {
            "role": "system",
            "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them.",
        }
        pdf_messages_to_upstream: list[dict[str, Any]] = []
        if vault.type_counts:
            pdf_messages_to_upstream.append(system_msg)
        pdf_messages_to_upstream.append(
            {
                "role": "user",
                "content": [{"type": "text", "text": masked_prompt}, *pdf_parts],
            }
        )
        upstream_payload = {
            "model": "gpt-4o",
            "messages": pdf_messages_to_upstream,
            "stream": False,
        }

        t_up0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=upstream_payload)
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Upstream connection error ({type(exc).__name__}) at {settings.UPSTREAM_BASE_URL}",
            ) from exc
        upstream_ms = (time.perf_counter() - t_up0) * 1000.0

        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Upstream returned HTTP {resp.status_code}.",
            )

        raw_reply = _extract_reply_text(resp)
        t_res0 = time.perf_counter()
        restored_reply = restore_text(raw_reply, vault)
        restore_ms = (time.perf_counter() - t_res0) * 1000.0
        total_ms = (time.perf_counter() - t_total0) * 1000.0

        preview_payload = {
            "model": "gpt-4o",
            "messages": [
                *([system_msg] if vault.type_counts else []),
                {
                    "role": "user",
                    "content": [{"type": "text", "text": masked_prompt}, *preview_parts],
                },
            ],
        }
        total_masked = sum(report.masked_entities.values())

        return {
            "proxy_used": True,
            "vision_enabled": True,
            "content_kind": "pdf",
            "pdf_pages": pdf_pages,
            "self_verify_enabled": self_verify,
            "qr_scan_enabled": qr_scan,
            "qr_policy": qr_policy,
            "ocr_lines": [],
            "entities": [],
            "masked_image_data_uri": first_masked_uri,
            "masked_image_bytes": first_masked_bytes,
            "masked_pdf_data_uri": masked_pdf_uri,
            "masked_pdf_bytes": masked_pdf_bytes,
            "masked_prompt": masked_prompt,
            "upstream_raw_reply": raw_reply,
            "restored_reply": restored_reply,
            "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
            "receipt": {
                "masked": dict(vault.type_counts),
                "degraded": pdf_degraded,
                "gemma_used": gemma_used,
                "vision": {
                    "images_processed": report.images_processed,
                    "masked_entities": dict(report.masked_entities),
                    "residual_leak_rate": round(report.residual_leak_rate, 4),
                    "recovered": 0,
                    "total_masked": total_masked,
                    "qr_flags": list(report.qr_flags),
                    "injection_flags": list(report.injection_flags),
                },
            },
            "timings_ms": {
                "ocr": 0.0,
                "detect_mask": round(pdf_ms, 2),
                "qr_injection": 0.0,
                "verify": 0.0,
                "upstream": round(upstream_ms, 2),
                "restore": round(restore_ms, 2),
                "total": round(total_ms, 2),
            },
        }

    # Bypass proxy completely to demonstrate raw unmasked leak vs Antardhan protection
    if not proxy:
        unprotected_payload = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": image_data_uri}},
                    ],
                }
            ],
            "stream": False,
        }
        t_up0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=unprotected_payload)
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Upstream connection error ({type(exc).__name__}): {settings.UPSTREAM_BASE_URL}",
            ) from exc
        upstream_ms = (time.perf_counter() - t_up0) * 1000.0
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Upstream returned HTTP {resp.status_code}.",
            )
        reply_raw = _extract_reply_text(resp)
        total_ms = (time.perf_counter() - t_total0) * 1000.0
        preview_payload = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"<UNMASKED image data URI, {len(raw_bytes)} raw bytes leaked>"
                            },
                        },
                    ],
                }
            ],
        }
        return {
            "proxy_used": False,
            "vision_enabled": False,
            "ocr_lines": [],
            "entities": [],
            "masked_image_data_uri": image_data_uri,
            "masked_image_bytes": len(raw_bytes),
            "masked_prompt": prompt,
            "upstream_raw_reply": reply_raw,
            "restored_reply": reply_raw,
            "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
            "receipt": {
                "masked": {},
                "degraded": False,
                "gemma_used": False,
                "vision": {
                    "images_processed": 0,
                    "masked_entities": {},
                    "residual_leak_rate": 1.0,
                    "recovered": 0,
                    "total_masked": 0,
                    "qr_flags": [],
                    "injection_flags": [],
                },
            },
            "timings_ms": {
                "ocr": 0.0,
                "detect_mask": 0.0,
                "qr_injection": 0.0,
                "verify": 0.0,
                "upstream": round(upstream_ms, 2),
                "restore": 0.0,
                "total": round(total_ms, 2),
            },
        }

    # Proxy ON + Vision OFF enforces policy
    if not vision_enabled:
        if strict or settings.effective_non_text_policy == "block":
            raise HTTPException(
                status_code=400,
                detail="Image rejected: VISION_ENABLED is OFF and policy blocks uninspected images.",
            )
        raise HTTPException(
            status_code=400,
            detail="Enable Antardhan Vision Masking toggle to inspect and redact images.",
        )

    vault = RequestVault()
    prompt_spans = merge_spans(run_rule_detectors(prompt))
    masked_prompt = vault.mask_text(prompt, prompt_spans)

    ocr_lines_out: list[dict[str, Any]] = []
    entities_out: list[dict[str, Any]] = []
    masked_bytes = b""
    masked_uri = ""
    entity_counts: dict[str, int] = {}
    masked_values: list[str] = []
    qr_flags: list[dict[str, Any]] = []
    injection_flags: list[dict[str, Any]] = []
    residual_leak_rate = 0.0
    recovered = 0
    degraded = False
    ocr_ms = 0.0
    detect_mask_ms = 0.0
    qr_inj_ms = 0.0
    verify_ms = 0.0

    try:
        t_ocr0 = time.perf_counter()
        ocr_lines = extract_ocr_lines(raw_bytes)
        ocr_ms = (time.perf_counter() - t_ocr0) * 1000.0
        ocr_lines_out = [
            {
                "text": line.text,
                "bbox": list(line.bbox),
                "confidence": round(line.confidence, 3),
            }
            for line in ocr_lines
        ]

        t_qi0 = time.perf_counter()
        full_ocr_text = "\n".join(line.text for line in ocr_lines)
        inj_findings = scan_prompt_injection(full_ocr_text)
        injection_flags = [
            {"image_index": 0, **flag.to_report_dict()} for flag in inj_findings
        ]
        qr_entities = []
        if qr_scan or redact_qr or qr_policy != "redact":
            qr_findings = scan_qr_codes(raw_bytes)
            qr_flags = [
                {"image_index": 0, **finding.to_report_dict()}
                for finding in qr_findings
            ]
            if qr_findings:
                has_suspicious_qr = any(f.suspicious for f in qr_findings)
                if qr_policy == "block":
                    raise VisionSecurityError(
                        "QR code detected and restricted by VISION_QR_POLICY=block."
                    )
                if qr_policy == "block_suspicious" and has_suspicious_qr:
                    raise VisionSecurityError(
                        "Suspicious QR code detected and restricted by VISION_QR_POLICY=block_suspicious."
                    )
                if strict and has_suspicious_qr:
                    raise VisionSecurityError(
                        "Suspicious QR code detected in image under STRICT_MODE."
                    )
            if redact_qr and qr_findings:
                img = decode_image_rgb(raw_bytes)
                qr_entities = qr_findings_to_entities(qr_findings, img.width, img.height)
                if len(qr_entities) < len(qr_findings):
                    if strict:
                        raise VisionSecurityError(
                            "QR code detected without bounding box; cannot redact safely under STRICT_MODE."
                        )
                    degraded = True
        qr_inj_ms = (time.perf_counter() - t_qi0) * 1000.0

        if strict and injection_flags:
            raise VisionSecurityError(
                "Potential prompt injection detected in image under STRICT_MODE."
            )

        t_dm0 = time.perf_counter()
        entities = detect_entities_in_lines(
            ocr_lines, include_labels=settings.VISION_LABEL_REDACTION
        )
        sig_entities = (
            detect_signatures(raw_bytes, ocr_lines)
            if settings.VISION_REDACT_SIGNATURES
            else []
        )
        all_entities = [*entities, *qr_entities, *sig_entities]
        masked_bytes, entity_counts, masked_values = mask_image(
            raw_bytes, all_entities, vault
        )
        masked_uri = encode_png_data_uri(masked_bytes)
        detect_mask_ms = (time.perf_counter() - t_dm0) * 1000.0

        entities_out = [
            {
                "type": ent.entity_type,
                "token": vault.value_to_token.get(ent.text, f"[{ent.entity_type}]"),
                "text": (
                    "[QR redacted]"
                    if ent.entity_type == "QR"
                    else (
                        "[Signature redacted]"
                        if ent.entity_type == "SIGNATURE"
                        else ent.text
                    )
                ),
                "bbox": list(ent.bbox),
                "confidence": round(ent.confidence, 3),
            }
            for ent in all_entities
        ]

        text_masked_values = [
            ent.text
            for ent in all_entities
            if ent.entity_type not in ("QR", "SIGNATURE", "FACE")
        ]
        t_ver0 = time.perf_counter()
        if self_verify and text_masked_values:
            ver = verify_masked_image(masked_bytes, text_masked_values)
            residual_leak_rate = ver.residual_leak_rate
            recovered = ver.recovered
            if strict and residual_leak_rate > 0.0:
                raise VisionSecurityError(
                    f"Vision self-verification detected residual leak rate {residual_leak_rate:.2f} under STRICT_MODE."
                )
        if self_verify and redact_qr and qr_entities:
            surviving_qrs = scan_qr_codes(masked_bytes)
            if surviving_qrs:
                recovered += len(surviving_qrs)
                total_checked = max(len(text_masked_values) + len(qr_entities), 1)
                residual_leak_rate = recovered / total_checked
                if strict:
                    raise VisionSecurityError(
                        "QR code remained readable after redaction under STRICT_MODE."
                    )
        verify_ms = (time.perf_counter() - t_ver0) * 1000.0

    except VisionSecurityError as exc:
        raise HTTPException(
            status_code=503, detail=f"VaultProxy fail-closed: {exc}"
        ) from exc
    except VisionError as exc:
        if strict:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Vision processing failure ({exc}).",
            ) from exc
        degraded = True

    user_content: list[dict[str, Any]] = [{"type": "text", "text": masked_prompt}]
    if degraded:
        user_content.append(
            {"type": "text", "text": "[Image omitted: vision inspection failed]"}
        )
        cloud_image_summary = "[Image omitted: vision inspection failed]"
    else:
        user_content.append({"type": "image_url", "image_url": {"url": masked_uri}})
        cloud_image_summary = f"<MASKED PNG data:image/png;base64 ({len(masked_bytes)} bytes)>"

    system_msg = {
        "role": "system",
        "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them.",
    }
    messages_to_upstream: list[dict[str, Any]] = []
    if vault.type_counts:
        messages_to_upstream.append(system_msg)
    messages_to_upstream.append({"role": "user", "content": user_content})

    upstream_payload = {
        "model": "gpt-4o",
        "messages": messages_to_upstream,
        "stream": False,
    }

    t_up0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=upstream_payload)
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"VaultProxy fail-closed: Upstream connection error ({type(exc).__name__}) at {settings.UPSTREAM_BASE_URL}",
        ) from exc
    upstream_ms = (time.perf_counter() - t_up0) * 1000.0

    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=f"Upstream returned HTTP {resp.status_code}.",
        )

    raw_reply = _extract_reply_text(resp)
    t_res0 = time.perf_counter()
    restored_reply = restore_text(raw_reply, vault)
    restore_ms = (time.perf_counter() - t_res0) * 1000.0
    total_ms = (time.perf_counter() - t_total0) * 1000.0

    preview_payload = {
        "model": "gpt-4o",
        "messages": [
            *([system_msg] if vault.type_counts else []),
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": masked_prompt},
                    {"type": "image_url", "image_url": {"url": cloud_image_summary}},
                ],
            },
        ],
    }

    return {
        "proxy_used": True,
        "vision_enabled": True,
        "self_verify_enabled": self_verify,
        "qr_scan_enabled": qr_scan,
        "qr_policy": qr_policy,
        "ocr_lines": ocr_lines_out,
        "entities": entities_out,
        "masked_image_data_uri": masked_uri,
        "masked_image_bytes": len(masked_bytes),
        "masked_prompt": masked_prompt,
        "upstream_raw_reply": raw_reply,
        "restored_reply": restored_reply,
        "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
        "receipt": {
            "masked": dict(vault.type_counts),
            "degraded": degraded,
            "gemma_used": False,
            "vision": {
                "images_processed": 0 if degraded else 1,
                "masked_entities": entity_counts,
                "residual_leak_rate": round(residual_leak_rate, 4),
                "recovered": recovered,
                "total_masked": len(masked_values),
                "qr_flags": qr_flags,
                "injection_flags": injection_flags,
            },
        },
        "timings_ms": {
            "ocr": round(ocr_ms, 2),
            "detect_mask": round(detect_mask_ms, 2),
            "qr_injection": round(qr_inj_ms, 2),
            "verify": round(verify_ms, 2),
            "upstream": round(upstream_ms, 2),
            "restore": round(restore_ms, 2),
            "total": round(total_ms, 2),
        },
    }
