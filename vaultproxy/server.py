import asyncio
import ipaddress
import json
import logging
import os
import re
import sys
import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from vaultproxy.config import (
    blocked_types_in_counts,
    build_upstream_url,
    config_error,
    parse_exact_allowlist,
    settings,
)
from vaultproxy.detectors.registry import run_rule_detectors

if config_error is not None:
    sys.stderr.write(f"{config_error}\n")
    raise SystemExit(1)
from vaultproxy.content_inspector import (
    UninspectableContentError,
    inspect_request_content,
)
from vaultproxy.demo_common import resolve_repo_path as _resolve_repo_path
from vaultproxy.gemma_layer import GemmaLayerError, circuit_breaker
from vaultproxy.health import is_authenticated_request
from vaultproxy.health import router as health_router
from vaultproxy.masking import (
    PLACEHOLDER_INSTRUCTION,
    MaskingEngine,
    PayloadDepthError,
)
from vaultproxy.metrics import (
    METRICS_AVAILABLE,
    generate_latest,
    record_request_metrics,
)
from vaultproxy.report import create_vault_report_header, format_request_summary_line
from vaultproxy.restore import (
    _restore_nested_strings_gated,
    _scan_json_obj_strings,
    process_anthropic_sse_stream,
    process_responses_sse_stream,
    process_sse_stream,
    scan_reply_text,
)
from vaultproxy.stats import record_masked_counts
from vaultproxy.vault import RequestVault

if TYPE_CHECKING:
    from vaultproxy.vision.pipeline import VisionReport


def _vision_exception_to_http(exc: Exception) -> HTTPException | None:
    cls_names = {c.__name__ for c in type(exc).__mro__}
    if "VisionClientError" in cls_names:
        status = int(getattr(exc, "status_code", 400))
        return HTTPException(status_code=status, detail=str(exc))
    if "VisionSecurityError" in cls_names:
        logger.error(f"Fail-closed: Vision security check triggered: {type(exc).__name__}")
        return HTTPException(status_code=503, detail=f"VaultProxy fail-closed: {exc}")
    if "VisionError" in cls_names:
        logger.error(f"Fail-closed: Vision processing error: {type(exc).__name__}")
        return HTTPException(
            status_code=503, detail="VaultProxy fail-closed: Vision processing failure."
        )
    return None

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
    if settings.VAULT_DRY_RUN:
        logger.warning(
            "DRY-RUN MODE ACTIVE — NOTHING IS PROTECTED. Outbound requests are forwarded unmasked."
        )
    allowlist_count = len(parse_exact_allowlist(settings.VAULT_ALLOWLIST_EXACT))
    if allowlist_count:
        logger.warning(
            "Allowlist active: %d exact value(s) excluded from masking (weakens protection).",
            allowlist_count,
        )
    if settings.VAULT_BLOCK_TYPES:
        logger.info(
            "Block mode active: requests containing %s return HTTP 400.",
            settings.VAULT_BLOCK_TYPES,
        )
    if settings.effective_tool_policy == "all":
        logger.warning(
            "VAULT_TOOL_POLICY=all is active: masked values will be restored into any tool call. "
            "Set VAULT_TOOL_POLICY=allowlist and VAULT_TOOL_ALLOWLIST=<tools> to restrict tool restores "
            "(default in VAULT_PROFILE=production)."
        )
    logger.info(
        f"VaultProxy starting up. Profile: {settings.VAULT_PROFILE}. "
        "Maximum SLM input size: 24,000 chars (4 chunks x 6,000 chars with 300-char overlap). "
        "Inputs exceeding limit fail-closed with 503 in STRICT_MODE, or mark degraded=true in non-STRICT mode."
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    await startup_event()
    yield
    from vaultproxy.gemma_layer import close_ollama_client

    await close_ollama_client()
    global _httpx_client
    if _httpx_client is not None and not _httpx_client.is_closed:
        await _httpx_client.aclose()


app = FastAPI(
    title="VaultProxy",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.include_router(health_router)
_demo_mounted = False


def _ensure_demo_mounted() -> bool:
    """Lazily import and mount demo API + console only when DEMO_MODE is enabled."""
    global _demo_mounted
    if _demo_mounted:
        return True
    if not settings.DEMO_MODE or settings.VAULT_PROFILE.lower() == "production":
        return False
    try:
        from vaultproxy.demo_api import router as demo_router
    except ImportError as exc:
        logger.warning("Demo API extra not installed (%s).", type(exc).__name__)
        return False
    app.include_router(demo_router)
    demo_console_dir = _resolve_repo_path("demo", "console")
    if demo_console_dir.is_dir():
        app.mount(
            "/demo/console",
            _NoCacheStaticFiles(directory=str(demo_console_dir), html=True),
            name="console_static",
        )
    _demo_mounted = True
    return True


@app.middleware("http")
async def lazy_demo_loader(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    path = request.url.path
    if path.startswith("/demo/") and path != "/demo/last":
        if not settings.DEMO_MODE or settings.VAULT_PROFILE.lower() == "production":
            return JSONResponse(status_code=404, content={"detail": "Demo mode disabled."})
        if not _ensure_demo_mounted():
            return JSONResponse(
                status_code=404,
                content={"detail": "Demo API is unavailable. Install optional demo/vision extras."},
            )
    return await call_next(request)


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

class _SlotReleasingStreamingResponse(StreamingResponse):
    """StreamingResponse that guarantees semaphore release and upstream close
    exactly once, even if the client disconnects before body iteration starts."""

    def __init__(
        self,
        *args: Any,
        on_done: Callable[[], Awaitable[None]],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_done = on_done
        self._done_called = False

    async def _finish_once(self) -> None:
        if not self._done_called:
            self._done_called = True
            await self._on_done()

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._finish_once()


class _NoCacheStaticFiles(StaticFiles):
    """Serve console assets without stale browser disk caching."""

    async def get_response(self, path: str, scope: Any) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response


# Demo console static files are mounted lazily in _ensure_demo_mounted()
# so core server startup never imports vaultproxy.demo_api or vision code.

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
    ("GET", "/v1/responses"),
    ("POST", "/responses"),
    ("GET", "/responses"),
    ("POST", "/v1/messages"),
    ("POST", "/v1/messages/count_tokens"),
    ("POST", "/v1/embeddings"),
    ("POST", "/embeddings"),
    ("GET", "/v1/models"),
    ("GET", "/models"),
    ("GET", "/healthz"),
    ("GET", "/readyz"),
    ("GET", "/metrics"),
    ("GET", "/stats"),
}


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HOST_CHECK_EXEMPT_PATHS = frozenset({"/health", "/healthz"})
_MAX_JSON_DEPTH = 150

_SAFE_QUERY_PATTERNS: dict[str, re.Pattern[str]] = {
    "beta": re.compile(r"^(?:true|false)$", re.IGNORECASE),
    "api-version": re.compile(
        r"^[0-9]{4}(?:-[0-9]{2}(?:-[0-9]{2})?)?(?:-(?:preview|alpha|beta|rc|v[0-9]+))?$",
        re.IGNORECASE,
    ),
    "client_version": re.compile(
        r"^[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}(?:-[A-Za-z0-9.]{1,24})?$"
    ),
    "limit": re.compile(r"^[0-9]{1,6}$"),
    "order": re.compile(r"^(?:asc|desc)$", re.IGNORECASE),
}
_SAFE_CURSOR_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_DEPLOYMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _is_safe_azure_deployment(deployment: str) -> bool:
    if not _SAFE_DEPLOYMENT_RE.match(deployment):
        return False
    if deployment in (".", "..") or ".." in deployment:
        return False
    return not run_rule_detectors(deployment)


def _filter_query_string(query: str) -> str:
    """Forward only allowlisted query parameters with safe value shapes.

    Drops unrecognized keys (such as ``api_key``) and any cursor value that
    triggers rule detectors so secrets in URLs never reach upstream providers.
    """
    if not query:
        return ""
    kept: list[tuple[str, str]] = []
    dropped = 0
    for key, val in parse_qsl(query, keep_blank_values=False):
        key_l = key.lower()
        pat = _SAFE_QUERY_PATTERNS.get(key_l)
        if pat is not None and pat.match(val) and not run_rule_detectors(val):
            kept.append((key, val))
        elif (
            key_l in ("after", "before")
            and _SAFE_CURSOR_RE.match(val)
            and not run_rule_detectors(val)
        ):
            kept.append((key, val))
        else:
            dropped += 1
    if dropped:
        logger.debug("Dropped %d unrecognized or disallowed query parameter(s).", dropped)
    return urlencode(kept)


def _append_query_string(url: str, query: str) -> str:
    filtered = _filter_query_string(query)
    return f"{url}?{filtered}" if filtered else url


def _parse_host_header(raw_host: str) -> tuple[str, int | None] | None:
    """Parse an HTTP Host header into ``(hostname_lower, port_or_none)``."""
    value = raw_host.strip()
    if not value or any(ch.isspace() or ch in "@/,\\" for ch in value):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        host = value[1:end].lower()
        rest = value[end + 1 :]
        if not host:
            return None
        if not rest:
            return host, None
        if not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit():
            return None
        port = int(rest[1:])
        return (host, port) if 1 <= port <= 65535 else None
    if value.count(":") > 1:
        return None
    if ":" in value:
        host, port_str = value.split(":", 1)
        if not host or not port_str.isascii() or not port_str.isdigit():
            return None
        port = int(port_str)
        return (host.lower(), port) if 1 <= port <= 65535 else None
    return value.lower(), None


def _is_allowed_host(host: str, port: int | None) -> bool:
    if host in _LOOPBACK_HOSTS:
        return True
    raw_cfg = settings.VAULT_ALLOWED_HOSTS.strip()
    if not raw_cfg:
        return False
    for entry in raw_cfg.split(","):
        token = entry.strip()
        if not token:
            continue
        if token == "*":
            return True
        parsed = _parse_host_header(token)
        if parsed is None:
            continue
        allowed_host, allowed_port = parsed
        if host == allowed_host and (allowed_port is None or port == allowed_port):
            return True
    return False


def _is_origin_allowed(origin: str, req_host: str, req_port: int | None) -> bool:
    """Verify Origin matches the request Host/port (blocks CSRF & cross-port local web apps)."""
    if not origin or origin.strip().lower() == "null":
        return False
    parsed = urlparse(origin.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    origin_host = parsed.hostname.lower()
    if not _is_allowed_host(origin_host, parsed.port):
        return False
    if origin_host != req_host:
        return False
    default_port = 443 if parsed.scheme == "https" else 80
    origin_port = parsed.port if parsed.port is not None else default_port
    effective_req_port = req_port if req_port is not None else default_port
    return origin_port == effective_req_port


def _check_json_depth(obj: Any, max_depth: int = _MAX_JSON_DEPTH) -> None:
    """Iteratively reject JSON values nested deeper than ``max_depth``."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(
                status_code=400,
                detail=f"Request JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _is_azure_deployment_chat_path(path: str) -> bool:
    parts = path.split("/")
    return (
        len(parts) == 6
        and parts[1] == "openai"
        and parts[2] == "deployments"
        and parts[4] == "chat"
        and parts[5] == "completions"
        and _is_safe_azure_deployment(parts[3])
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


_DRY_RUN_WARNING = "DRY-RUN ACTIVE: NOTHING IS PROTECTED (outbound request sent unmasked)"


def _emit_request_line(
    counts: dict[str, int],
    *,
    dry_run: bool = False,
    blocked: dict[str, int] | None = None,
    http_status: int | None = None,
) -> None:
    print(
        format_request_summary_line(
            counts, dry_run=dry_run, blocked=blocked, http_status=http_status
        ),
        flush=True,
    )


def _policy_block_response(
    req_id: str,
    counts: dict[str, int],
    blocked: dict[str, int],
    *,
    degraded: bool,
    gemma_used: bool,
    slm_chunks: int,
    vision: dict[str, Any] | None = None,
) -> JSONResponse:
    types_str = ", ".join(f"{k}={v}" for k, v in sorted(blocked.items()))
    msg = (
        f"Request blocked by VaultProxy policy (types: {types_str}). "
        "Remove or redact these values before retrying."
    )
    report_hdr = create_vault_report_header(
        masked_counts=counts,
        degraded=degraded,
        gemma_used=gemma_used,
        slm_chunks=slm_chunks,
        vision=vision,
        blocked_types=blocked,
    )
    return JSONResponse(
        status_code=400,
        headers={"x-request-id": req_id, "x-vault-report": report_hdr},
        content={
            "error": {
                "message": msg,
                "type": "invalid_request_error",
                "code": "vaultproxy_policy_block",
            },
            "detail": msg,
        },
    )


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
    path = request.url.path
    if path not in _HOST_CHECK_EXEMPT_PATHS:
        raw_host = request.headers.get("host", "")
        parsed_host = _parse_host_header(raw_host)
        if parsed_host is None or not _is_allowed_host(parsed_host[0], parsed_host[1]):
            return JSONResponse(
                status_code=403,
                headers={"x-content-type-options": "nosniff"},
                content={
                    "error": {
                        "message": "Forbidden Host header. Add trusted hostnames via VAULT_ALLOWED_HOSTS if running behind a proxy or in Docker.",
                        "type": "invalid_request_error",
                    },
                    "detail": "Forbidden Host header.",
                },
            )
        sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        if sec_fetch_site == "cross-site":
            return JSONResponse(
                status_code=403,
                headers={"x-content-type-options": "nosniff"},
                content={
                    "error": {
                        "message": "Cross-site browser request blocked.",
                        "type": "invalid_request_error",
                    },
                    "detail": "Cross-site browser request blocked.",
                },
            )
        origins = request.headers.getlist("origin")
        if len(origins) > 1 or (
            len(origins) == 1
            and not _is_origin_allowed(origins[0], parsed_host[0], parsed_host[1])
        ):
            return JSONResponse(
                status_code=403,
                headers={"x-content-type-options": "nosniff"},
                content={
                    "error": {
                        "message": "Forbidden Origin header.",
                        "type": "invalid_request_error",
                    },
                    "detail": "Forbidden Origin header.",
                },
            )

    if settings.VAULT_PROFILE.lower() == "production":
        raw_path = request.scope.get("raw_path")
        if isinstance(raw_path, (bytes, bytearray)) and b"%" in raw_path:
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
        method = request.method.upper()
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


def _is_loopback_bind(host: str | None) -> bool:
    if not host:
        return False
    clean = host.strip().strip("[]").lower()
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _is_loopback_server(server_host: str | None, client_host: str | None = None) -> bool:
    env_bind = os.getenv("VAULT_SERVER_BIND_HOST", "").strip()
    if env_bind and not _is_loopback_bind(env_bind):
        return False
    if server_host is None:
        return True
    clean = server_host.strip().strip("[]").lower()
    if _is_loopback_bind(clean):
        return True
    if clean == "testserver" and client_host == "testclient":
        return True
    return False


def _scope_hosts(request: Request) -> tuple[str | None, str | None]:
    server = request.scope.get("server")
    client = request.scope.get("client")
    server_host = server[0] if isinstance(server, (tuple, list)) and server and isinstance(server[0], str) else None
    client_host = client[0] if isinstance(client, (tuple, list)) and client and isinstance(client[0], str) else None
    return server_host, client_host


def _is_chatgpt_codex_host(url: str | None) -> bool:
    if not url:
        return False
    parsed = urlparse(url.strip())
    if not parsed.hostname:
        return False
    host = parsed.hostname.strip().strip("[]").lower()
    if parsed.scheme == "https" and host == "chatgpt.com":
        return parsed.path == "/backend-api/codex" or parsed.path.startswith("/backend-api/codex/")
    if os.getenv("VAULT_ALLOW_LOOPBACK_UPSTREAM") == "1" and _is_loopback_bind(host):
        return True
    return False


def _build_upstream_headers(
    request_headers: Any,
    *,
    extra_header_allowlist: tuple[str, ...] = (),
    auth_style: str = "bearer",
    server_host: str | None = None,
    client_host: str | None = None,
    target_upstream_url: str | None = None,
) -> dict[str, str]:
    vault_auth_hdr = settings.VAULT_AUTH_HEADER.lower()
    vault_tok = settings.VAULT_AUTH_TOKEN
    effective_target = target_upstream_url or settings.UPSTREAM_BASE_URL
    chatgpt_target_ok = _is_chatgpt_codex_host(effective_target)
    chatgpt_only = os.getenv("VAULT_CHATGPT_HOST_ONLY") == "1"
    chatgpt_hdr_present = any(k.lower() == "chatgpt-account-id" for k, _ in request_headers.items())
    # Restrict ChatGPT-only headers strictly to chatgpt.com/backend-api/codex (or loopback opt-in)
    filtered_extra = tuple(
        h
        for h in extra_header_allowlist
        if h.lower() not in ("chatgpt-account-id", "originator") or chatgpt_target_ok
    )
    allowed = (CLIENT_HEADER_ALLOWLIST | set(filtered_extra)) - {vault_auth_hdr}
    headers = {
        k.lower(): v
        for k, v in request_headers.items()
        if k.lower() in allowed and not (vault_tok and vault_tok in v)
    }
    if settings.UPSTREAM_API_KEY:
        if auth_style == "anthropic":
            headers["x-api-key"] = settings.UPSTREAM_API_KEY
        elif auth_style == "azure":
            headers["api-key"] = settings.UPSTREAM_API_KEY
        else:
            headers["authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"
    elif settings.PASS_THROUGH_CLIENT_AUTH:
        if not _is_loopback_server(server_host, client_host):
            logger.warning(
                "Refusing to forward client API key headers because server is not bound to loopback."
            )
            return headers
        if (chatgpt_only or chatgpt_hdr_present) and not chatgpt_target_ok:
            logger.warning(
                "Refusing to forward ChatGPT auth headers to a non-ChatGPT upstream host."
            )
            headers.pop("chatgpt-account-id", None)
            headers.pop("originator", None)
            return headers
        pass_keys = ["authorization", "x-api-key"]
        if auth_style == "azure":
            pass_keys.append("api-key")
        for k, v in request_headers.items():
            kl = k.lower()
            if kl == vault_auth_hdr or kl not in pass_keys:
                continue
            if vault_tok and vault_tok in v:
                continue
            headers[kl] = v
    return headers


def _scan_non_chat_response_bytes(content: bytes, vault: RequestVault) -> bytes:
    """Redact fresh secrets from non-streaming /models and /embeddings replies when opt-in is enabled."""
    if not settings.VAULT_SCAN_REPLIES or not content:
        return content
    try:
        parsed = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return scan_reply_text(content.decode("utf-8", errors="replace")).encode("utf-8")
    scanned = _scan_json_obj_strings(parsed, vault, restore=False)
    return json.dumps(scanned).encode("utf-8")


def clean_headers(
    request_headers: Any,
    *,
    extra_header_allowlist: tuple[str, ...] = (),
    server_host: str | None = None,
    client_host: str | None = None,
    target_upstream_url: str | None = None,
) -> dict[str, str]:
    return _build_upstream_headers(
        request_headers,
        extra_header_allowlist=extra_header_allowlist,
        auth_style="bearer",
        server_host=server_host,
        client_host=client_host,
        target_upstream_url=target_upstream_url,
    )


def clean_response_headers(upstream_headers: Any) -> dict[str, str]:
    return {
        k: v
        for k, v in upstream_headers.items()
        if k.lower() not in RESPONSE_DROP_HEADERS
    }


def restore_json_payload_gated(
    obj: Any, vault: RequestVault, parent_key: str = ""
) -> tuple[Any, int]:
    return _restore_nested_strings_gated(
        obj, vault, parent_key=parent_key, json_content_strings=True
    )


def restore_json_payload(obj: Any, vault: RequestVault, parent_key: str = "") -> Any:
    restored, _ = restore_json_payload_gated(obj, vault, parent_key=parent_key)
    return restored


async def _read_bounded_response(upstream_resp: httpx.Response, max_bytes: int) -> bytes:
    """Read a non-streaming upstream response while enforcing ``max_bytes``."""
    try:
        cl_header = upstream_resp.headers.get("content-length")
        if cl_header is not None:
            try:
                if int(cl_header) > max_bytes:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Upstream response exceeds MAX_RESPONSE_BYTES ({max_bytes} bytes).",
                    )
            except ValueError:
                logger.debug("Ignoring malformed upstream Content-Length header.")

        chunks: list[bytes] = []
        total = 0
        async for chunk in upstream_resp.aiter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=502,
                    detail=f"Upstream response exceeds MAX_RESPONSE_BYTES ({max_bytes} bytes).",
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        await upstream_resp.aclose()


async def parse_and_validate_request_body(request: Request) -> tuple[bytes, dict[str, Any]]:
    raw_ct = request.headers.get("content-type", "")
    media_type = raw_ct.split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(
            status_code=415,
            detail="Content-Type must be application/json.",
        )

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
    except RecursionError:
        raise HTTPException(
            status_code=400,
            detail=f"Request JSON nesting depth exceeds maximum allowed limit ({_MAX_JSON_DEPTH}).",
        ) from None

    if not isinstance(body_json, dict):
        raise HTTPException(
            status_code=400,
            detail="Request body must be a JSON object.",
        )
    _check_json_depth(body_json)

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

    s_host, c_host = _scope_hosts(request)
    url = _append_query_string(
        build_upstream_url(settings.UPSTREAM_BASE_URL, "models"),
        request.url.query,
    )
    headers = clean_headers(
        request.headers,
        extra_header_allowlist=("chatgpt-account-id", "originator"),
        server_host=s_host,
        client_host=c_host,
        target_upstream_url=url,
    )
    client = get_httpx_client()

    try:
        req = client.build_request("GET", url, headers=headers)
        upstream_resp = await client.send(req, stream=True)
        status_code = upstream_resp.status_code
        content = await _read_bounded_response(upstream_resp, settings.MAX_RESPONSE_BYTES)
        content = _scan_non_chat_response_bytes(content, RequestVault())
        res = Response(
            content=content,
            status_code=status_code,
            headers=clean_response_headers(upstream_resp.headers),
            media_type=upstream_resp.headers.get("content-type"),
        )
    except HTTPException:
        raise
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
            raw_body, body_json = await parse_and_validate_request_body(request)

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
            blocked = blocked_types_in_counts(counts, settings.VAULT_BLOCK_TYPES)
            dry_run = bool(settings.VAULT_DRY_RUN)
            if blocked and not dry_run:
                ms = round((time.perf_counter() - t0) * 1000, 2)
                _emit_request_line(counts, blocked=blocked, http_status=400)
                record_request_metrics(
                    ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
                )
                record_masked_counts(counts, degraded=degraded)
                return _policy_block_response(
                    req_id,
                    counts,
                    blocked,
                    degraded=degraded,
                    gemma_used=gemma_used,
                    slm_chunks=slm_chunks,
                )
            masked_bytes = raw_body if dry_run else json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except PayloadDepthError as pde:
            raise HTTPException(status_code=400, detail=str(pde)) from pde
        except Exception as e:
            logger.error("Error in embeddings masking: %s", type(e).__name__)
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from e

        s_host, c_host = _scope_hosts(request)
        url = _append_query_string(
            build_upstream_url(settings.UPSTREAM_BASE_URL, "embeddings"),
            request.url.query,
        )
        headers = clean_headers(
            request.headers,
            server_host=s_host,
            client_host=c_host,
            target_upstream_url=url,
        )
        headers["content-type"] = "application/json"
        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
            dry_run=dry_run,
            blocked_types=blocked if (dry_run and blocked) else None,
        )

        client = get_httpx_client()
        try:
            req = client.build_request("POST", url, headers=headers, content=masked_bytes)
            upstream_resp = await client.send(req, stream=True)
            status_code = upstream_resp.status_code
            content = await _read_bounded_response(
                upstream_resp, settings.MAX_RESPONSE_BYTES
            )
            if not dry_run:
                content = _scan_non_chat_response_bytes(content, vault)
            resp_headers = clean_response_headers(upstream_resp.headers)
            resp_headers["x-vault-report"] = report_header
            if dry_run:
                resp_headers["x-vault-dry-run"] = "true"
                resp_headers["x-vault-warning"] = _DRY_RUN_WARNING
            else:
                resp_headers["x-vault-warning"] = (
                    f"{token_id_warning}; Embeddings of masked text are not comparable across requests"
                    if token_id_warning
                    else "Embeddings of masked text are not comparable across requests"
                )
            res = Response(
                content=content,
                status_code=status_code,
                headers=resp_headers,
                media_type=upstream_resp.headers.get("content-type"),
            )
        except HTTPException:
            raise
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
        _emit_request_line(counts, dry_run=dry_run, blocked=blocked if dry_run else None)
        logger.info(
            json.dumps(
                {
                    "request_id": req_id,
                    "status": status_code,
                    "milliseconds": ms,
                    "counts": counts,
                    "degraded": degraded,
                    "strict": settings.STRICT_MODE,
                    **({"dry_run": True} if dry_run else {}),
                }
            )
        )
        record_request_metrics(
            ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
        )
        record_masked_counts(counts, degraded=degraded)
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
            raw_body, body_json = await parse_and_validate_request_body(request)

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

            try:
                insp = await inspect_request_content(
                    body_json, vault, route_style="chat"
                )
                body_json = insp.body_json
                vision_report = insp.vision_report
                vision_degraded = insp.degraded
                vision_gemma_used = insp.gemma_used
                skip_vision_uris = insp.skip_vision_uris
                warning_header = insp.warning_header
            except UninspectableContentError as uce:
                raise HTTPException(
                    status_code=uce.status_code,
                    detail=str(uce),
                ) from uce
            except Exception as vexc:
                http_err = _vision_exception_to_http(vexc)
                if http_err is not None:
                    raise http_err from vexc
                raise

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
            blocked = blocked_types_in_counts(counts, settings.VAULT_BLOCK_TYPES)
            dry_run = bool(settings.VAULT_DRY_RUN)
            if blocked and not dry_run:
                ms = round((time.perf_counter() - t0) * 1000, 2)
                _emit_request_line(counts, blocked=blocked, http_status=400)
                record_request_metrics(
                    ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
                )
                record_masked_counts(counts, degraded=degraded)
                return _policy_block_response(
                    req_id,
                    counts,
                    blocked,
                    degraded=degraded,
                    gemma_used=gemma_used,
                    slm_chunks=slm_chunks,
                    vision=vision_report.to_dict() if vision_report is not None else None,
                )

            if settings.DEMO_MODE and not dry_run:
                from vaultproxy.health import LAST_MASKED_REQUEST

                LAST_MASKED_REQUEST.clear()
                LAST_MASKED_REQUEST.update(masked_body_json)

            masked_body = raw_body if dry_run else json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except PayloadDepthError as pde:
            raise HTTPException(status_code=400, detail=str(pde)) from pde
        except GemmaLayerError as gle:
            logger.error(f"Fail-closed: Gemma layer error in STRICT_MODE: {gle}")
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Gemma layer error in STRICT_MODE. {gle}",
            ) from gle
        except Exception as e:
            err_name = type(e).__name__
            if err_name == "GlinerBackendError":
                logger.error("Fail-closed: GLiNER backend error in STRICT_MODE.")
                raise HTTPException(
                    status_code=503,
                    detail="VaultProxy fail-closed: GLiNER backend error in STRICT_MODE. Install [gliner] or disable GLINER_ENABLED.",
                ) from e
            if err_name == "PresidioBackendError":
                logger.error("Fail-closed: Presidio backend error in STRICT_MODE.")
                raise HTTPException(
                    status_code=503,
                    detail="VaultProxy fail-closed: Presidio backend error in STRICT_MODE. Install [presidio] or disable PRESIDIO_ENABLED.",
                ) from e
            logger.error(f"Fail-closed: Error during request masking: {err_name}")
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from e

        s_host, c_host = _scope_hosts(request)
        url = _append_query_string(
            build_upstream_url(settings.UPSTREAM_BASE_URL, "chat/completions"),
            request.url.query,
        )
        headers = clean_headers(
            request.headers,
            server_host=s_host,
            client_host=c_host,
            target_upstream_url=url,
        )
        headers["content-type"] = "application/json"
        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
            vision=vision_report.to_dict() if vision_report is not None else None,
            dry_run=dry_run,
            blocked_types=blocked if (dry_run and blocked) else None,
        )

        client = get_httpx_client()
        try:
            req = client.build_request("POST", url, headers=headers, content=masked_body)
            upstream_resp = await client.send(req, stream=True)
            status_code = upstream_resp.status_code

            resp_headers = clean_response_headers(upstream_resp.headers)
            resp_headers["x-vault-report"] = report_header
            if dry_run:
                resp_headers["x-vault-dry-run"] = "true"
                resp_headers["x-vault-warning"] = (
                    f"{_DRY_RUN_WARNING}; {warning_header}"
                    if warning_header
                    else _DRY_RUN_WARNING
                )
            elif warning_header:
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

                stream_stats = {"tools_withheld": 0}

                def _record_chat_stream_stats(count: int) -> None:
                    stream_stats["tools_withheld"] = count

                async def _finalize_chat_stream() -> None:
                    # Release synchronously first so cancellation during aclose
                    # can never leave the concurrency slot held.
                    sem.release()
                    ms = round((time.perf_counter() - t0) * 1000, 2)
                    withheld = stream_stats["tools_withheld"]
                    _emit_request_line(
                        counts, dry_run=dry_run, blocked=blocked if dry_run else None
                    )
                    logger.info(
                        json.dumps(
                            {
                                "request_id": req_id,
                                "status": status_code,
                                "milliseconds": ms,
                                "counts": counts,
                                "tools_withheld": withheld,
                                "degraded": degraded,
                                "strict": settings.STRICT_MODE,
                                **({"dry_run": True} if dry_run else {}),
                            }
                        )
                    )
                    record_request_metrics(
                        ms / 1000.0,
                        sum(counts.values()),
                        degraded,
                        circuit_breaker.state,
                        tools_withheld=withheld,
                    )
                    record_masked_counts(
                        counts, degraded=degraded, tools_withheld=withheld
                    )
                    try:
                        await upstream_resp.aclose()
                    except Exception:
                        pass

                async def sem_holding_stream() -> AsyncGenerator[str, None]:
                    if dry_run:
                        async for raw_chunk in upstream_resp.aiter_text():
                            yield raw_chunk
                    else:
                        async for chunk in process_sse_stream(
                            upstream_resp,
                            client,
                            vault,
                            model_name,
                            on_stats=_record_chat_stream_stats,
                        ):
                            yield chunk

                # Transfer slot ownership to _SlotReleasingStreamingResponse;
                # clear slot_held so the outer finally does NOT double-release.
                slot_held = False
                res = _SlotReleasingStreamingResponse(
                    sem_holding_stream(),
                    on_done=_finalize_chat_stream,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type="text/event-stream",
                )
                return res

            else:
                content = await _read_bounded_response(
                    upstream_resp, settings.MAX_RESPONSE_BYTES
                )
                tools_withheld_ns: int | None = None
                if dry_run:
                    restored_content = content
                else:
                    try:
                        resp_json = json.loads(content.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        logger.debug(
                            "Passing through non-JSON upstream body (%s)",
                            type(exc).__name__,
                        )
                        if settings.VAULT_SCAN_REPLIES:
                            restored_content = scan_reply_text(
                                content.decode("utf-8", errors="replace")
                            ).encode("utf-8")
                        else:
                            restored_content = content
                    else:
                        restored_json, tools_withheld_ns = restore_json_payload_gated(
                            resp_json, vault
                        )
                        restored_content = json.dumps(restored_json).encode("utf-8")

                resp_headers["x-vault-report"] = create_vault_report_header(
                    masked_counts=vault.type_counts,
                    degraded=degraded,
                    gemma_used=gemma_used,
                    slm_chunks=slm_chunks,
                    vision=vision_report.to_dict() if vision_report is not None else None,
                    tools_withheld=tools_withheld_ns,
                    dry_run=dry_run,
                    blocked_types=blocked if (dry_run and blocked) else None,
                )
                res = Response(
                    content=restored_content,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type=upstream_resp.headers.get("content-type"),
                )
        except HTTPException:
            raise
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
        ns_withheld = tools_withheld_ns or 0
        _emit_request_line(counts, dry_run=dry_run, blocked=blocked if dry_run else None)
        logger.info(
            json.dumps(
                {
                    "request_id": req_id,
                    "status": status_code,
                    "milliseconds": ms,
                    "counts": counts,
                    "tools_withheld": ns_withheld,
                    "degraded": degraded,
                    "strict": settings.STRICT_MODE,
                    **({"dry_run": True} if dry_run else {}),
                }
            )
        )
        record_request_metrics(
            ms / 1000.0,
            sum(counts.values()),
            degraded,
            circuit_breaker.state,
            tools_withheld=ns_withheld,
        )
        record_masked_counts(counts, degraded=degraded, tools_withheld=ns_withheld)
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

    extra_auth_header = (
        "x-api-key"
        if auth_style == "anthropic"
        else "api-key"
        if auth_style == "azure"
        else None
    )
    if settings.VAULT_AUTH_TOKEN and not is_authenticated_request(
        request, extra_header=extra_auth_header
    ):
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
            raw_body, body_json = await parse_and_validate_request_body(request)
            if not isinstance(body_json, dict):
                raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

            warning_header = None
            vision_report: VisionReport | None = None
            vision_degraded = False
            vision_gemma_used = False
            skip_vision_uris = False

            try:
                insp = await inspect_request_content(
                    body_json, vault, route_style=stream_mode
                )
                body_json = insp.body_json
                vision_report = insp.vision_report
                vision_degraded = insp.degraded
                vision_gemma_used = insp.gemma_used
                skip_vision_uris = insp.skip_vision_uris
                warning_header = insp.warning_header
            except UninspectableContentError as uce:
                raise HTTPException(
                    status_code=uce.status_code,
                    detail=str(uce),
                ) from uce
            except Exception as vexc:
                http_err = _vision_exception_to_http(vexc)
                if http_err is not None:
                    raise http_err from vexc
                raise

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
            blocked = blocked_types_in_counts(counts, settings.VAULT_BLOCK_TYPES)
            dry_run = bool(settings.VAULT_DRY_RUN)
            if blocked and not dry_run:
                ms = round((time.perf_counter() - t0) * 1000, 2)
                _emit_request_line(counts, blocked=blocked, http_status=400)
                record_request_metrics(
                    ms / 1000.0, sum(counts.values()), degraded, circuit_breaker.state
                )
                record_masked_counts(counts, degraded=degraded)
                return _policy_block_response(
                    req_id,
                    counts,
                    blocked,
                    degraded=degraded,
                    gemma_used=gemma_used,
                    slm_chunks=slm_chunks,
                    vision=vision_report.to_dict() if vision_report is not None else None,
                )
            masked_body = raw_body if dry_run else json.dumps(masked_body_json).encode("utf-8")
        except HTTPException:
            raise
        except PayloadDepthError as pde:
            raise HTTPException(status_code=400, detail=str(pde)) from pde
        except GemmaLayerError as gle:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Gemma layer error in STRICT_MODE. {gle}",
            ) from gle
        except Exception as exc:
            err_name = type(exc).__name__
            if err_name == "GlinerBackendError":
                logger.error("Fail-closed: GLiNER backend error in STRICT_MODE.")
                raise HTTPException(
                    status_code=503,
                    detail="VaultProxy fail-closed: GLiNER backend error in STRICT_MODE. Install [gliner] or disable GLINER_ENABLED.",
                ) from exc
            if err_name == "PresidioBackendError":
                logger.error("Fail-closed: Presidio backend error in STRICT_MODE.")
                raise HTTPException(
                    status_code=503,
                    detail="VaultProxy fail-closed: Presidio backend error in STRICT_MODE. Install [presidio] or disable PRESIDIO_ENABLED.",
                ) from exc
            logger.error("Fail-closed masking error (%s)", err_name)
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Internal masking failure.",
            ) from exc

        s_host, c_host = _scope_hosts(request)
        headers = _build_upstream_headers(
            request.headers,
            extra_header_allowlist=extra_header_allowlist,
            auth_style=auth_style,
            server_host=s_host,
            client_host=c_host,
            target_upstream_url=upstream_url,
        )
        headers["content-type"] = "application/json"

        report_header = create_vault_report_header(
            masked_counts=vault.type_counts,
            degraded=degraded,
            gemma_used=gemma_used,
            slm_chunks=slm_chunks,
            vision=vision_report.to_dict() if vision_report is not None else None,
            dry_run=dry_run,
            blocked_types=blocked if (dry_run and blocked) else None,
        )

        client = get_httpx_client()
        try:
            req = client.build_request("POST", upstream_url, headers=headers, content=masked_body)
            upstream_resp = await client.send(req, stream=True)
            status_code = upstream_resp.status_code

            resp_headers = clean_response_headers(upstream_resp.headers)
            resp_headers["x-vault-report"] = report_header
            if dry_run:
                resp_headers["x-vault-dry-run"] = "true"
                resp_headers["x-vault-warning"] = (
                    f"{_DRY_RUN_WARNING}; {warning_header}"
                    if warning_header
                    else _DRY_RUN_WARNING
                )
            elif warning_header:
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

                generic_stats = {"tools_withheld": 0}

                def _record_generic_stream_stats(count: int) -> None:
                    generic_stats["tools_withheld"] = count

                async def _finalize_generic_stream() -> None:
                    sem.release()
                    ms = round((time.perf_counter() - t0) * 1000, 2)
                    withheld = generic_stats["tools_withheld"]
                    _emit_request_line(
                        counts, dry_run=dry_run, blocked=blocked if dry_run else None
                    )
                    logger.info(
                        json.dumps(
                            {
                                "request_id": req_id,
                                "status": status_code,
                                "milliseconds": ms,
                                "counts": counts,
                                "tools_withheld": withheld,
                                "degraded": degraded,
                                "strict": settings.STRICT_MODE,
                                **({"dry_run": True} if dry_run else {}),
                            }
                        )
                    )
                    record_request_metrics(
                        ms / 1000.0,
                        sum(counts.values()),
                        degraded,
                        circuit_breaker.state,
                        tools_withheld=withheld,
                    )
                    record_masked_counts(
                        counts, degraded=degraded, tools_withheld=withheld
                    )
                    try:
                        await upstream_resp.aclose()
                    except Exception:
                        pass

                async def _stream_wrapper() -> AsyncGenerator[str, None]:
                    if dry_run:
                        async for raw_chunk in upstream_resp.aiter_text():
                            yield raw_chunk
                        return
                    if stream_mode == "responses":
                        gen = process_responses_sse_stream(
                            upstream_resp, vault, on_stats=_record_generic_stream_stats
                        )
                    elif stream_mode == "anthropic":
                        gen = process_anthropic_sse_stream(
                            upstream_resp, vault, on_stats=_record_generic_stream_stats
                        )
                    else:
                        gen = process_sse_stream(
                            upstream_resp,
                            client,
                            vault,
                            model_name,
                            on_stats=_record_generic_stream_stats,
                        )
                    async for chunk in gen:
                        yield chunk

                slot_held = False
                return _SlotReleasingStreamingResponse(
                    _stream_wrapper(),
                    on_done=_finalize_generic_stream,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type="text/event-stream",
                )

            content = await _read_bounded_response(
                upstream_resp, settings.MAX_RESPONSE_BYTES
            )
            tools_withheld_ns: int | None = None
            if dry_run:
                restored_content = content
            else:
                try:
                    resp_json = json.loads(content.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    if settings.VAULT_SCAN_REPLIES:
                        restored_content = scan_reply_text(
                            content.decode("utf-8", errors="replace")
                        ).encode("utf-8")
                    else:
                        restored_content = content
                else:
                    restored_json, tools_withheld_ns = restore_json_payload_gated(
                        resp_json, vault
                    )
                    restored_content = json.dumps(restored_json).encode("utf-8")

            resp_headers["x-vault-report"] = create_vault_report_header(
                masked_counts=vault.type_counts,
                degraded=degraded,
                gemma_used=gemma_used,
                slm_chunks=slm_chunks,
                vision=vision_report.to_dict() if vision_report is not None else None,
                tools_withheld=tools_withheld_ns,
                dry_run=dry_run,
                blocked_types=blocked if (dry_run and blocked) else None,
            )
            ms = round((time.perf_counter() - t0) * 1000, 2)
            ns_withheld = tools_withheld_ns or 0
            _emit_request_line(counts, dry_run=dry_run, blocked=blocked if dry_run else None)
            logger.info(
                json.dumps(
                    {
                        "request_id": req_id,
                        "status": status_code,
                        "milliseconds": ms,
                        "counts": counts,
                        "tools_withheld": ns_withheld,
                        "degraded": degraded,
                        "strict": settings.STRICT_MODE,
                        **({"dry_run": True} if dry_run else {}),
                    }
                )
            )
            record_request_metrics(
                ms / 1000.0,
                sum(counts.values()),
                degraded,
                circuit_breaker.state,
                tools_withheld=ns_withheld,
            )
            record_masked_counts(counts, degraded=degraded, tools_withheld=ns_withheld)
            return Response(
                content=restored_content,
                status_code=upstream_resp.status_code,
                headers=resp_headers,
                media_type=upstream_resp.headers.get("content-type"),
            )
        except HTTPException:
            raise
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=503,
                detail="VaultProxy fail-closed: Upstream connection error.",
            ) from exc
    finally:
        if slot_held:
            sem.release()


@app.get("/v1/responses")
@app.get("/responses")
async def responses_websocket_rejected() -> JSONResponse:
    """Reject Responses WebSocket upgrades cleanly so clients fall back to HTTP POST SSE."""
    return JSONResponse(
        status_code=426,
        headers={"x-content-type-options": "nosniff"},
        content={
            "error": {
                "message": "Responses WebSocket transport is not supported by VaultProxy; use HTTP POST /v1/responses (SSE).",
                "type": "invalid_request_error",
                "code": "websocket_not_supported",
            }
        },
    )


@app.post("/v1/responses")
@app.post("/responses")
async def openai_responses(request: Request) -> Response:
    url = _append_query_string(
        build_upstream_url(settings.UPSTREAM_BASE_URL, "responses"),
        request.url.query,
    )
    return await _proxy_generic_llm_post(
        request,
        upstream_url=url,
        stream_mode="responses",
        inject_system_in_messages=False,
        extra_header_allowlist=("chatgpt-account-id", "originator"),
        auth_style="bearer",
        instruction_field="instructions",
    )


@app.post("/v1/messages")
async def anthropic_messages(request: Request) -> Response:
    url = _append_query_string(
        build_upstream_url(settings.UPSTREAM_BASE_URL, "messages"),
        request.url.query,
    )
    return await _proxy_generic_llm_post(
        request,
        upstream_url=url,
        stream_mode="anthropic",
        inject_system_in_messages=False,
        extra_header_allowlist=("anthropic-version", "anthropic-beta"),
        auth_style="anthropic",
        instruction_field="system",
    )


@app.post("/v1/messages/count_tokens")
async def anthropic_count_tokens(request: Request) -> Response:
    url = _append_query_string(
        build_upstream_url(settings.UPSTREAM_BASE_URL, "messages/count_tokens"),
        request.url.query,
    )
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
    if not _is_safe_azure_deployment(deployment):
        raise HTTPException(status_code=400, detail="Invalid deployment identifier.")
    base = settings.UPSTREAM_BASE_URL.rstrip("/")
    url = _append_query_string(
        f"{base}/openai/deployments/{deployment}/chat/completions",
        request.url.query,
    )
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
