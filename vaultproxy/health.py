import hmac
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse

from vaultproxy.config import settings
from vaultproxy.demo_common import resolve_repo_path as _resolve_repo_path

router = APIRouter()

LAST_MASKED_REQUEST: dict[str, Any] = {}


def is_authenticated_request(
    request: Request,
    *,
    extra_header: str | None = None,
) -> bool:
    if not settings.VAULT_AUTH_TOKEN:
        return True
    expected = settings.VAULT_AUTH_TOKEN.encode("utf-8")
    if settings.PASS_THROUGH_CLIENT_AUTH:
        # When forwarding client upstream credentials, authenticate VaultProxy
        # exclusively via a dedicated header so VAULT_AUTH_TOKEN is never conflated
        # with or forwarded as an upstream Authorization / x-api-key credential.
        vault_hdr = request.headers.get(settings.VAULT_AUTH_HEADER.lower())
        if vault_hdr is None:
            return False
        return hmac.compare_digest(vault_hdr.strip().encode("utf-8"), expected)
    auth_header = request.headers.get("authorization")
    if auth_header is not None:
        parts = auth_header.split(maxsplit=1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        token = parts[1].strip()
        return hmac.compare_digest(token.encode("utf-8"), expected)
    if extra_header is not None:
        alt_header = request.headers.get(extra_header)
        if alt_header is not None:
            return hmac.compare_digest(alt_header.strip().encode("utf-8"), expected)
    return False


@router.get("/health")
@router.get("/healthz")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/readyz")
async def readyz(request: Request) -> dict[str, Any]:
    from vaultproxy.gemma_layer import (
        LAST_SLM_LATENCY_MS,
        check_slm_readiness,
        circuit_breaker,
    )

    slm_ok, verified_model = await check_slm_readiness()

    if circuit_breaker.state == "OPEN" or not slm_ok:
        status_val = "not_ready" if settings.STRICT_MODE else "degraded"
        model_name = None
    else:
        status_val = "ready"
        model_name = verified_model if verified_model != "off" else None

    if settings.VAULT_PROFILE == "production" or settings.VAULT_AUTH_TOKEN:
        if not is_authenticated_request(request):
            return {"status": status_val}

    return {
        "status": status_val,
        "slm_backend": settings.GEMMA_BACKEND,
        "slm_model": model_name,
        "slm_latency_ms": LAST_SLM_LATENCY_MS,
        "circuit_breaker": circuit_breaker.state,
        "strict_mode": settings.STRICT_MODE,
        "profile": settings.VAULT_PROFILE,
    }


@router.get("/stats")
async def get_stats(request: Request) -> dict[str, Any]:
    """Return local masked entity counts by type (zero raw values)."""
    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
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
    from vaultproxy.stats import snapshot

    return snapshot()


@router.get("/favicon.ico")
async def favicon() -> Response:
    return Response(status_code=204)


@router.get("/demo/last")
async def demo_last(request: Request) -> dict[str, Any]:
    if not settings.DEMO_MODE or settings.VAULT_PROFILE.lower() == "production":
        raise HTTPException(status_code=404, detail="Demo mode disabled.")
    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(request):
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
    return LAST_MASKED_REQUEST


@router.get("/demo", response_class=HTMLResponse)
async def demo_page() -> Response:
    if not settings.DEMO_MODE or settings.VAULT_PROFILE.lower() == "production":
        raise HTTPException(status_code=404, detail="Demo mode disabled.")
    headers = {"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"}
    try:
        console_html = _resolve_repo_path("demo", "console", "index.html")
        if console_html.is_file():
            return HTMLResponse(
                content=console_html.read_text(encoding="utf-8"), headers=headers
            )
        legacy_html = _resolve_repo_path("demo", "index.html")
        if legacy_html.is_file():
            return HTMLResponse(
                content=legacy_html.read_text(encoding="utf-8"), headers=headers
            )
        raise HTTPException(
            status_code=404, detail="demo/console/index.html not found."
        )
    except FileNotFoundError:
        raise HTTPException(
            status_code=404, detail="demo/console/index.html not found."
        ) from None
