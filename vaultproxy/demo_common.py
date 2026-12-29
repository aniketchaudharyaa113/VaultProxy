"""Shared helpers and asset constants for VaultProxy demo endpoints."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import HTTPException, Request

from vaultproxy.config import settings

if TYPE_CHECKING:
    import httpx


def resolve_repo_path(
    *parts: str,
    module_file: str | None = None,
    sys_prefix: str | None = None,
) -> Path:
    """Resolve a repository or installed-wheel share asset path."""
    base_file = Path(module_file if module_file is not None else __file__).resolve()
    prefix = Path(sys_prefix if sys_prefix is not None else sys.prefix)
    candidates = (
        base_file.parent.parent.joinpath(*parts),
        Path.cwd().joinpath(*parts),
        prefix.joinpath("share", "vaultproxy", *parts),
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


_CONSOLE_HTML_PATH = resolve_repo_path("demo", "console", "index.html")
_VISION_SAMPLES_DIR = resolve_repo_path("demo", "vision_samples")
_VISION_SAMPLE_ALLOWLIST: dict[str, str] = {
    "01_sample_bank_statement.png": "1. Bank Statement",
    "02_sample_aadhaar_card.png": "2. Aadhaar Card",
    "03_sample_qr_injection.png": "3. QR + Injection",
}

SIMULATED_GEMMA_DOWN = False


def is_simulated_gemma_down() -> bool:
    return SIMULATED_GEMMA_DOWN


def set_simulated_gemma_down(value: bool) -> None:
    global SIMULATED_GEMMA_DOWN
    SIMULATED_GEMMA_DOWN = bool(value)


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
