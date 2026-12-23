import asyncio
import json
import logging
import os
import sys
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from vaultproxy.config import build_upstream_url, settings
from vaultproxy.demo_api import router as demo_router
from vaultproxy.gemma_layer import GemmaLayerError, circuit_breaker
from vaultproxy.health import is_authenticated_request
from vaultproxy.health import router as health_router
from vaultproxy.masking import (
    PLACEHOLDER_INSTRUCTION,
    MaskingEngine,
    has_image_parts,
    has_non_text_parts,
)
from vaultproxy.metrics import (
    METRICS_AVAILABLE,
    generate_latest,
    record_request_metrics,
)
from vaultproxy.report import create_vault_report_header
from vaultproxy.restore import (
    process_anthropic_sse_stream,
    process_responses_sse_stream,
    process_sse_stream,
    restore_json_text,
    restore_text,
)
from vaultproxy.vault import RequestVault
from vaultproxy.vision import (
    VisionClientError,
    VisionError,
    VisionReport,
    VisionSecurityError,
    has_inline_pdf_parts,
    has_non_inspectable_non_text_parts,
    process_payload_images_async,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("vaultproxy")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

_httpx_client: httpx.AsyncClient | None = None


async def startup_event() -> None:
    protection_str = (
        "rules only"
        if settings.GEMMA_BACKEND.lower() == "off"
        else f"rules + {settings.GEMMA_MODEL}"
    )
    logger.info(f"Protection: {protection_str}")
    logger.info(
        f"VaultProxy starting up. Profile: {settings.VAULT_PROFILE}. "
        "Maximum SLM input size: 24,000 chars (4 chunks x 6,000 chars with 300-char overlap). "
        "Inputs exceeding limit fail-closed with 503 in STRICT_MODE, or mark degraded=true in non-STRICT mode."
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    await startup_event()
    yield
    global _httpx_client
    if _httpx_client is not None and not _httpx_client.is_closed:
        await _httpx_client.aclose()


app = FastAPI(title="VaultProxy", lifespan=lifespan)
app.include_router(demo_router)
app.include_router(health_router)


@app.exception_handler(HTTPException)
async def _http_exception_with_request_id(
    request: Request, exc: HTTPException
) -> JSONResponse:
    """Wrap all HTTPException responses with an x-request-id header and ensure
    the body is an OpenAI-compatible error object for 4xx/5xx responses."""
    req_id = str(uuid.uuid4())
    detail = exc.detail
    if isinstance(detail, str):
        body = {
            "error": {
                "message": detail,
                "type": "invalid_request_error" if exc.status_code < 500 else "server_error",
            },
            "detail": detail,
        }
    elif isinstance(detail, dict) and "error" in detail:
        body = dict(detail)
        body.setdefault("detail", detail["error"].get("message", str(detail)))
    else:
        body = {
            "error": {"message": str(detail), "type": "server_error"},
            "detail": str(detail),
        }
    return JSONResponse(
        status_code=exc.status_code,
        content=body,
        headers={"x-request-id": req_id},
    )

class _NoCacheStaticFiles(StaticFiles):
    """Serve console assets without stale browser disk caching."""

    async def get_response(self, path: str, scope: Any) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response


if os.path.exists("demo/console"):
    app.mount(
        "/demo/console",
        _NoCacheStaticFiles(directory="demo/console", html=True),
        name="console_static",
    )

HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
}

CLIENT_HEADER_ALLOWLIST = {
    "content-type",
    "accept",
    "user-agent",
    "openai-organization",
    "openai-project",
    "openai-beta",
}

RESPONSE_DROP_HEADERS = HOP_BY_HOP_HEADERS | {
    "set-cookie",
    "content-encoding",
    "content-length",
    "transfer-encoding",
}

PRODUCTION_ALLOWED_ROUTES = {
    ("POST", "/v1/chat/completions"),
    ("POST", "/chat/completions"),
    ("POST", "/v1/responses"),
    ("POST", "/responses"),
    ("POST", "/v1/messages"),
    ("POST", "/v1/embeddings"),
    ("POST", "/embeddings"),
    ("GET", "/v1/models"),
    ("GET", "/models"),
    ("GET", "/healthz"),
    ("GET", "/readyz"),
    ("GET", "/metrics"),
}


def _is_azure_deployment_chat_path(path: str) -> bool:
    return (
        path.startswith("/openai/deployments/")
        and path.endswith("/chat/completions")
        and len(path.split("/")) == 6
    )

_concurrency_semaphore: asyncio.Semaphore | None = None
_concurrency_loop: asyncio.AbstractEventLoop | None = None


def get_httpx_client() -> httpx.AsyncClient:
    global _httpx_client
    if _httpx_client is None or _httpx_client.is_closed:
        timeout_cfg = httpx.Timeout(
            connect=settings.REQUEST_TIMEOUT_SECONDS,
            read=settings.REQUEST_TIMEOUT_SECONDS,
            write=settings.REQUEST_TIMEOUT_SECONDS,
            pool=settings.REQUEST_TIMEOUT_SECONDS,
        )
        _httpx_client = httpx.AsyncClient(timeout=timeout_cfg, verify=True)
    return _httpx_client


def get_concurrency_semaphore() -> asyncio.Semaphore:
    global _concurrency_semaphore, _concurrency_loop
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if _concurrency_semaphore is None or _concurrency_loop != loop:
        _concurrency_semaphore = asyncio.Semaphore(settings.MAX_CONCURRENT_REQUESTS)
        _concurrency_loop = loop
    return _concurrency_semaphore


def _auth_error_response() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        headers={"x-request-id": str(uuid.uuid4())},
        content={
            "error": {
                "message": "Invalid API key provided.",
                "type": "invalid_request_error",
                "code": "invalid_api_key",
            }
        },
    )


@app.middleware("http")
async def production_route_filter(request: Request, call_next: Any) -> Response:
    if settings.VAULT_PROFILE.lower() == "production":
        method = request.method.upper()
        path = request.url.path
        allowed = (method, path) in PRODUCTION_ALLOWED_ROUTES or (
            method == "POST" and _is_azure_deployment_chat_path(path)
        )
        if not allowed:
            return JSONResponse(
                status_code=404,
                headers={"x-content-type-options": "nosniff"},
                content={
                    "error": {
                        "message": "Route not permitted in production profile.",
                        "type": "not_found_error",
                    }
                },
            )
    res: Response = await call_next(request)
    res.headers.setdefault("x-content-type-options", "nosniff")
    return res


def clean_headers(request_headers: Any) -> dict[str, str]:
    headers = {
        k.lower(): v
        for k, v in request_headers.items()
        if k.lower() in CLIENT_HEADER_ALLOWLIST
    }
    if settings.UPSTREAM_API_KEY:
        headers["authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"
    return headers


def clean_response_headers(upstream_headers: Any) -> dict[str, str]:
    return {
        k: v
        for k, v in upstream_headers.items()
        if k.lower() not in RESPONSE_DROP_HEADERS
    }


def restore_json_payload(obj: Any, vault: RequestVault, parent_key: str = "") -> Any:
    if isinstance(obj, dict):
        return {k: restore_json_payload(v, vault, k) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [restore_json_payload(item, vault, parent_key) for item in obj]
    elif isinstance(obj, str):
        if parent_key == "arguments":
            return restore_json_text(obj, vault)
        if (
            parent_key == "content"
            and obj.strip().startswith("{")
            and obj.strip().endswith("}")
        ):
            try:
                json.loads(obj)
                return restore_json_text(obj, vault)
            except (json.JSONDecodeError, ValueError):
                pass
        return restore_text(obj, vault)
    return obj


async def parse_and_validate_request_body(request: Request) -> tuple[bytes, dict[str, Any]]:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > settings.MAX_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Request body size exceeds maximum allowed limit.",
                )
        except ValueError:
            logger.debug("Ignoring malformed Content-Length header.")

    body_chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > settings.MAX_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Request body size exceeds maximum allowed limit.",
            )
        body_chunks.append(chunk)

    body_bytes = b"".join(body_chunks)
    if not body_bytes:
        return b"", {}

    try:
        body_json = json.loads(body_bytes.decode("utf-8"))
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400, detail="Invalid UTF-8 encoding in request body."
        ) from None
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400, detail="Request body is not valid JSON."
        ) from None

    return body_bytes, body_json


@app.get("/metrics")
async def get_metrics(request: Request) -> Response:
    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
        return _auth_error_response()

    if not METRICS_AVAILABLE:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "message": "Metrics feature not installed.",
                    "type": "not_found_error",
                }
            },
        )


    return Response(content=generate_latest(), media_type="text/plain; version=0.0.4")


@app.get("/v1/models")
@app.get("/models")
async def get_models(request: Request) -> Response:
    t0 = time.perf_counter()
    req_id = str(uuid.uuid4())

    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
        return _auth_error_response()

    headers = clean_headers(request.headers)
    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "models")
    client = get_httpx_client()

    try:
        resp = await client.get(url, headers=headers)
        status_code = resp.status_code
        res = Response(
            content=resp.content,
            status_code=resp.status_code,
            headers=clean_response_headers(resp.headers),
            media_type=resp.headers.get("content-type"),
        )
    except httpx.HTTPError as e:
        logger.error("Upstream models error: %s", type(e).__name__)
        status_code = 503
        raise HTTPException(
            status_code=503,
            detail="VaultProxy fail-closed: Upstream models endpoint error.",
        ) from e
    except Exception as e:
        logger.error("Unexpected models proxy error: %s", type(e).__name__)
        status_code = 503
        raise HTTPException(
            status_code=503,
            detail="VaultProxy fail-closed: Upstream models endpoint error.",
        ) from e

    ms = round((time.perf_counter() - t0) * 1000, 2)
    logger.info(
        json.dumps(
            {
                "request_id": req_id,
                "status": status_code,
                "milliseconds": ms,
                "counts": {},
                "degraded": False,
                "strict": settings.STRICT_MODE,
            }
        )
    )
    record_request_metrics(ms / 1000.0, 0, False, circuit_breaker.state)
    return res


@app.post("/v1/embeddings")
@app.post("/embeddings")
async def embeddings(request: Request) -> Response:
    t0 = time.perf_counter()
    req_id = str(uuid.uuid4())

    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
        return _auth_error_response()

    sem = get_concurrency_semaphore()
    if sem.locked():
        return JSONResponse(
            status_code=429,
            headers={"retry-after": "5"},
            content={
                "error": {
                    "message": "Too many concurrent requests.",
                    "type": "rate_limit_error",
                }
            },
        )

    async with sem:
        vault = RequestVault()
        degraded = False
        counts: dict[str, int] = {}
        try:
            _, body_json = await parse_and_validate_request_body(request)

            if settings.VAULT_PROFILE.lower() == "production" and (
                not isinstance(body_json, dict) or "input" not in body_json
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid request body shape for embeddings. Must contain 'input'.",
                )

            inp = body_json.get("input") if isinstance(body_json, dict) else None
            is_token_ids = (
                isinstance(inp, list) and len(inp) > 0 and isinstance(inp[0], int)
            )
            token_id_warning = None

            if is_token_ids:
                if settings.VAULT_PROFILE.lower() == "production":
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": {
                                "message": "Token ID embeddings input cannot be inspected for sensitive data in production profile.",
                                "type": "invalid_request_error",
                            }
                        },
                    )
                else:
                    token_id_warning = "Token ID embeddings input uninspected"

            engine = MaskingEngine(vault)
            (
                masked_body_json,
                degraded,
                gemma_used,
                slm_chunks,
            ) = await engine.mask_payload(body_json)
            counts = vault.type_counts
            masked_bytes = json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Error in embeddings masking: %s", type(e).__name__)
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from e

        headers = clean_headers(request.headers)
        headers["content-type"] = "application/json"
        url = build_upstream_url(settings.UPSTREAM_BASE_URL, "embeddings")
        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
        )

        client = get_httpx_client()
        try:
            resp = await client.post(url, headers=headers, content=masked_bytes)
            status_code = resp.status_code
            resp_headers = clean_response_headers(resp.headers)
            resp_headers["x-vault-report"] = report_header
            resp_headers["x-vault-warning"] = (
                f"{token_id_warning}; Embeddings of masked text are not comparable across requests"
                if token_id_warning
                else "Embeddings of masked text are not comparable across requests"
            )
            res = Response(
                content=resp.content,
                status_code=resp.status_code,
                headers=resp_headers,
                media_type=resp.headers.get("content-type"),
            )
        except httpx.HTTPError as e:
            logger.error("Upstream embeddings error: %s", type(e).__name__)
            status_code = 503
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error.",
            ) from e
        except Exception as e:
            logger.error("Unexpected embeddings proxy error: %s", type(e).__name__)
            status_code = 503
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error.",
            ) from e

        ms = round((time.perf_counter() - t0) * 1000, 2)
        logger.info(
            json.dumps(
                {
                    "request_id": req_id,
                    "status": status_code,
                    "milliseconds": ms,
                    "counts": counts,
                    "degraded": degraded,
                    "strict": settings.STRICT_MODE,
                }
            )
        )
        record_request_metrics(
            ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
        )
        return res


@app.post("/v1/chat/completions")
@app.post("/chat/completions")
async def chat_completions(request: Request) -> Response:
    t0 = time.perf_counter()
    req_id = str(uuid.uuid4())

    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
        return _auth_error_response()

    sem = get_concurrency_semaphore()
    if sem.locked():
        return JSONResponse(
            status_code=429,
            headers={"retry-after": "5"},
            content={
                "error": {
                    "message": "Too many concurrent requests.",
                    "type": "rate_limit_error",
                }
            },
        )

    await sem.acquire()
    slot_held = True

    try:
        vault = RequestVault()
        degraded = False
        counts: dict[str, int] = {}
        try:
            _, body_json = await parse_and_validate_request_body(request)

            if settings.VAULT_PROFILE.lower() == "production" and (
                not isinstance(body_json, dict)
                or "messages" not in body_json
                or not isinstance(body_json.get("messages"), list)
            ):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid request body shape for chat completions. Must contain a 'messages' array.",
                )

            warning_header = None
            vision_report: VisionReport | None = None
            vision_degraded = False
            vision_gemma_used = False
            skip_vision_uris = False

            if settings.VISION_ENABLED:
                if has_non_inspectable_non_text_parts(body_json):
                    if settings.effective_non_text_policy == "block":
                        raise HTTPException(
                            status_code=400,
                            detail="Non-text content (input_audio, non-PDF file) cannot be inspected for sensitive data in this profile.",
                        )
                    else:
                        warning_header = "Uninspected non-text content present"

                if has_image_parts(body_json) or has_inline_pdf_parts(body_json):
                    try:
                        (
                            body_json,
                            vision_report,
                            vision_degraded,
                            vision_gemma_used,
                        ) = await process_payload_images_async(body_json, vault)
                        skip_vision_uris = True
                        if vision_degraded:
                            vision_warn = (
                                "Face redaction unavailable; no face detector installed"
                                if (
                                    vision_report is not None
                                    and vision_report.face_redaction == "unavailable"
                                )
                                else "Vision inspection degraded; image omitted"
                            )
                            warning_header = (
                                f"{warning_header}; {vision_warn}"
                                if warning_header
                                else vision_warn
                            )
                    except VisionClientError as vce:
                        raise HTTPException(
                            status_code=vce.status_code,
                            detail=str(vce),
                        ) from vce
                    except VisionSecurityError as vse:
                        logger.error(f"Fail-closed: Vision security check triggered: {type(vse).__name__}")
                        raise HTTPException(
                            status_code=503,
                            detail=f"VaultProxy fail-closed: {vse}",
                        ) from vse
                    except VisionError as ve:
                        logger.error(f"Fail-closed: Vision processing error: {type(ve).__name__}")
                        raise HTTPException(
                            status_code=503,
                            detail="VaultProxy fail-closed: Vision processing failure.",
                        ) from ve
            else:
                if has_non_text_parts(body_json):
                    if settings.effective_non_text_policy == "block":
                        raise HTTPException(
                            status_code=400,
                            detail="Non-text content (image_url, input_audio, file) cannot be inspected for sensitive data in this profile.",
                        )
                    else:
                        warning_header = "Uninspected non-text content present"

            engine = MaskingEngine(vault)
            (
                masked_body_json,
                degraded,
                gemma_used,
                slm_chunks,
            ) = await engine.mask_payload(
                body_json, skip_vision_data_uris=skip_vision_uris
            )
            degraded = degraded or vision_degraded
            gemma_used = gemma_used or vision_gemma_used
            counts = vault.type_counts

            if settings.DEMO_MODE:
                from vaultproxy.health import LAST_MASKED_REQUEST

                LAST_MASKED_REQUEST.clear()
                LAST_MASKED_REQUEST.update(masked_body_json)

            masked_body = json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except GemmaLayerError as gle:
            logger.error(f"Fail-closed: Gemma layer error in STRICT_MODE: {gle}")
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Gemma layer error in STRICT_MODE. {gle}",
            ) from gle
        except Exception as e:
            logger.error(f"Fail-closed: Error during request masking: {type(e).__name__}")
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from e

        headers = clean_headers(request.headers)
        headers["content-type"] = "application/json"
        url = build_upstream_url(settings.UPSTREAM_BASE_URL, "chat/completions")
        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
            vision=vision_report.to_dict() if vision_report is not None else None,
        )

        client = get_httpx_client()
        try:
            req = client.build_request("POST", url, headers=headers, content=masked_body)
            upstream_resp = await client.send(req, stream=True)
            status_code = upstream_resp.status_code

            resp_headers = clean_response_headers(upstream_resp.headers)
            resp_headers["x-vault-report"] = report_header
            if warning_header:
                resp_headers["x-vault-warning"] = warning_header

            res: Response
            if (
                upstream_resp.headers.get("content-type", "")
                .lower()
                .startswith("text/event-stream")
            ):
                model_name = (
                    body_json.get("model", "proxy-model")
                    if isinstance(body_json, dict)
                    else "proxy-model"
                )

                async def sem_holding_stream() -> AsyncGenerator[str, None]:
                    # Note: slot_held is NOT checked here — we unconditionally
                    # release because the outer finally already set slot_held=False
                    # to signal it handed ownership to this generator.
                    try:
                        async for chunk in process_sse_stream(
                            upstream_resp, client, vault, model_name
                        ):
                            yield chunk
                    finally:
                        # Always release: this generator now owns the slot.
                        sem.release()
                        ms = round((time.perf_counter() - t0) * 1000, 2)
                        logger.info(
                            json.dumps(
                                {
                                    "request_id": req_id,
                                    "status": status_code,
                                    "milliseconds": ms,
                                    "counts": counts,
                                    "degraded": degraded,
                                    "strict": settings.STRICT_MODE,
                                }
                            )
                        )
                        record_request_metrics(
                            ms / 1000.0,
                            sum(counts.values()),
                            degraded,
                            circuit_breaker.state,
                        )

                # Transfer slot ownership to the generator; clear slot_held so
                # the outer finally does NOT double-release.
                slot_held = False
                res = StreamingResponse(
                    sem_holding_stream(),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type="text/event-stream",
                )
                return res

            else:
                content = await upstream_resp.aread()
                await upstream_resp.aclose()

                try:
                    resp_json = json.loads(content.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    logger.debug(
                        "Passing through non-JSON upstream body (%s)",
                        type(exc).__name__,
                    )
                    restored_content = content
                else:
                    restored_json = restore_json_payload(resp_json, vault)
                    restored_content = json.dumps(restored_json).encode("utf-8")

                res = Response(
                    content=restored_content,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type=upstream_resp.headers.get("content-type"),
                )
        except httpx.HTTPError as e:
            logger.error("Upstream chat completions error: %s", type(e).__name__)
            status_code = 503
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error.",
            ) from e
        except Exception as e:
            logger.error("Unexpected error in proxy server: %s", type(e).__name__)
            status_code = 503
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error or internal failure.",
            ) from e

        ms = round((time.perf_counter() - t0) * 1000, 2)
        logger.info(
            json.dumps(
                {
                    "request_id": req_id,
                    "status": status_code,
                    "milliseconds": ms,
                    "counts": counts,
                    "degraded": degraded,
                    "strict": settings.STRICT_MODE,
                }
            )
        )
        record_request_metrics(
            ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
        )
        return res
    finally:
        if slot_held:
            sem.release()
            slot_held = False


async def _proxy_generic_llm_post(
    request: Request,
    *,
    upstream_url: str,
    stream_mode: str,  # "chat" | "responses" | "anthropic"
    inject_system_in_messages: bool,
    extra_header_allowlist: tuple[str, ...] = (),
    auth_style: str = "bearer",  # "bearer" | "anthropic" | "azure"
    instruction_field: str | None = None,  # None | "instructions" | "system"
) -> Response:
    t0 = time.perf_counter()
    req_id = str(uuid.uuid4())

    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
        return _auth_error_response()

    sem = get_concurrency_semaphore()
    if sem.locked():
        return JSONResponse(
            status_code=429,
            headers={"retry-after": "5"},
            content={
                "error": {
                    "message": "Too many concurrent requests.",
                    "type": "rate_limit_error",
                }
            },
        )

    await sem.acquire()
    slot_held = True
    try:
        vault = RequestVault()
        degraded = False
        gemma_used = False
        counts: dict[str, int] = {}
        try:
            _, body_json = await parse_and_validate_request_body(request)
            if not isinstance(body_json, dict):
                raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

            warning_header = None
            vision_report: VisionReport | None = None
            vision_degraded = False
            vision_gemma_used = False
            skip_vision_uris = False

            if settings.VISION_ENABLED:
                if has_non_inspectable_non_text_parts(body_json):
                    if settings.effective_non_text_policy == "block":
                        raise HTTPException(
                            status_code=400,
                            detail="Non-text content (input_audio, non-PDF file) cannot be inspected for sensitive data in this profile.",
                        )
                    warning_header = "Uninspected non-text content present"
                if has_image_parts(body_json) or has_inline_pdf_parts(body_json):
                    try:
                        (
                            body_json,
                            vision_report,
                            vision_degraded,
                            vision_gemma_used,
                        ) = await process_payload_images_async(body_json, vault)
                        skip_vision_uris = True
                        if (
                            vision_degraded
                            and vision_report is not None
                            and vision_report.face_redaction == "unavailable"
                        ):
                            face_warn = "Face redaction unavailable; no face detector installed"
                            warning_header = (
                                f"{warning_header}; {face_warn}"
                                if warning_header
                                else face_warn
                            )
                    except VisionClientError as vce:
                        raise HTTPException(status_code=vce.status_code, detail=str(vce)) from vce
                    except VisionSecurityError as vse:
                        raise HTTPException(
                            status_code=503,
                            detail=f"VaultProxy fail-closed: {vse}",
                        ) from vse
                    except VisionError as ve:
                        raise HTTPException(
                            status_code=503,
                            detail="VaultProxy fail-closed: Vision processing failure.",
                        ) from ve
            elif has_non_text_parts(body_json):
                if settings.effective_non_text_policy == "block":
                    raise HTTPException(
                        status_code=400,
                        detail="Non-text content (image_url, input_audio, file) cannot be inspected for sensitive data in this profile.",
                    )
                warning_header = "Uninspected non-text content present"

            engine = MaskingEngine(vault)
            masked_body_json, deg, g_used, slm_chunks = await engine.mask_payload(
                body_json,
                skip_vision_data_uris=skip_vision_uris,
                inject_system_in_messages=inject_system_in_messages,
            )
            degraded = deg or vision_degraded
            gemma_used = g_used or vision_gemma_used

            if vault.has_tokens and instruction_field:
                existing = masked_body_json.get(instruction_field)
                if isinstance(existing, str) and existing.strip():
                    masked_body_json[instruction_field] = f"{existing}\n\n{PLACEHOLDER_INSTRUCTION}"
                elif isinstance(existing, list):
                    masked_body_json[instruction_field] = [
                        *existing,
                        {"type": "text", "text": PLACEHOLDER_INSTRUCTION},
                    ]
                else:
                    masked_body_json[instruction_field] = PLACEHOLDER_INSTRUCTION

            counts = vault.type_counts
            masked_body = json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except GemmaLayerError as gle:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Gemma layer error in STRICT_MODE. {gle}",
            ) from gle
        except Exception as exc:
            logger.error("Fail-closed masking error (%s)", type(exc).__name__)
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from exc

        headers = {
            k.lower(): v
            for k, v in request.headers.items()
            if k.lower() in (CLIENT_HEADER_ALLOWLIST | set(extra_header_allowlist))
        }
        headers["content-type"] = "application/json"
        if settings.UPSTREAM_API_KEY:
            if auth_style == "anthropic":
                headers["x-api-key"] = settings.UPSTREAM_API_KEY
            elif auth_style == "azure":
                headers["api-key"] = settings.UPSTREAM_API_KEY
            else:
                headers["authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"

        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
            vision=vision_report.to_dict() if vision_report is not None else None,
        )

        client = get_httpx_client()
        try:
            req = client.build_request("POST", upstream_url, headers=headers, content=masked_body)
            upstream_resp = await client.send(req, stream=True)
            status_code = upstream_resp.status_code

            resp_headers = clean_response_headers(upstream_resp.headers)
            resp_headers["x-vault-report"] = report_header
            if warning_header:
                resp_headers["x-vault-warning"] = warning_header

            if (
                upstream_resp.headers.get("content-type", "")
                .lower()
                .startswith("text/event-stream")
            ):
                model_name = (
                    body_json.get("model", "proxy-model")
                    if isinstance(body_json, dict)
                    else "proxy-model"
                )

                async def _stream_wrapper() -> AsyncGenerator[str, None]:
                    try:
                        if stream_mode == "responses":
                            gen = process_responses_sse_stream(upstream_resp, vault)
                        elif stream_mode == "anthropic":
                            gen = process_anthropic_sse_stream(upstream_resp, vault)
                        else:
                            gen = process_sse_stream(upstream_resp, client, vault, model_name)
                        async for chunk in gen:
                            yield chunk
                    finally:
                        sem.release()
                        ms = round((time.perf_counter() - t0) * 1000, 2)
                        logger.info(
                            json.dumps(
                                {
                                    "request_id": req_id,
                                    "status": status_code,
                                    "milliseconds": ms,
                                    "counts": counts,
                                    "degraded": degraded,
                                    "strict": settings.STRICT_MODE,
                                }
                            )
                        )
                        record_request_metrics(
                            ms / 1000.0,
                            sum(counts.values()),
                            degraded,
                            circuit_breaker.state,
                        )

                slot_held = False
                return StreamingResponse(
                    _stream_wrapper(),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type="text/event-stream",
                )

            content = await upstream_resp.aread()
            await upstream_resp.aclose()
            try:
                resp_json = json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                restored_content = content
            else:
                restored_content = json.dumps(
                    restore_json_payload(resp_json, vault)
                ).encode("utf-8")

            ms = round((time.perf_counter() - t0) * 1000, 2)
            record_request_metrics(
                ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
            )
            return Response(
                content=restored_content,
                status_code=upstream_resp.status_code,
                headers=resp_headers,
                media_type=upstream_resp.headers.get("content-type"),
            )
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error.",
            ) from exc
    finally:
        if slot_held:
            sem.release()


@app.post("/v1/responses")
@app.post("/responses")
async def openai_responses(request: Request) -> Response:
    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "responses")
    return await _proxy_generic_llm_post(
        request,
        upstream_url=url,
        stream_mode="responses",
        inject_system_in_messages=False,
        auth_style="bearer",
        instruction_field="instructions",
    )


@app.post("/v1/messages")
async def anthropic_messages(request: Request) -> Response:
    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "messages")
    return await _proxy_generic_llm_post(
        request,
        upstream_url=url,
        stream_mode="anthropic",
        inject_system_in_messages=False,
        extra_header_allowlist=("anthropic-version", "anthropic-beta"),
        auth_style="anthropic",
        instruction_field="system",
    )


@app.post("/openai/deployments/{deployment}/chat/completions")
async def azure_openai_chat_completions(deployment: str, request: Request) -> Response:
    base = settings.UPSTREAM_BASE_URL.rstrip("/")
    url = f"{base}/openai/deployments/{deployment}/chat/completions"
    if request.url.query:
        url = f"{url}?{request.url.query}"
    return await _proxy_generic_llm_post(
        request,
        upstream_url=url,
        stream_mode="chat",
        inject_system_in_messages=True,
        auth_style="azure",
    )



def main() -> None:
    from vaultproxy.cli import main as cli_main

    sys.exit(cli_main())


if __name__ == "__main__":
    main()
