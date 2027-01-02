"""`vaultproxy doctor` command implementation."""

from __future__ import annotations

import argparse
import asyncio
import socket
import sys
import time
from urllib.parse import urlparse, urlunparse

from vaultproxy.cli_output import _tag


def _redact_url_userinfo(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.username is None and parsed.password is None:
        return raw_url
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"***@{host}" + (f":{parsed.port}" if parsed.port is not None else "")
    return urlunparse(parsed._replace(netloc=netloc))


def _check_port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


async def run_doctor(port: int = 8000, *, json_output: bool = False) -> int:
    import httpx

    from vaultproxy.config import build_upstream_url, settings

    checks: list[dict[str, str]] = []
    notes: list[str] = []
    all_ok = True

    def _record(
        name: str,
        status: str,
        message: str,
        *,
        cause: str = "",
        fix: str = "",
    ) -> None:
        nonlocal all_ok
        entry: dict[str, str] = {"name": name, "status": status, "message": message}
        if cause:
            entry["cause"] = cause
        if fix:
            entry["fix"] = fix
        checks.append(entry)
        if status == "FAIL":
            all_ok = False

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):  # noqa: UP036
        _record("python_version", "PASS", f"Python version: {py_ver}")
    else:
        _record(
            "python_version",
            "FAIL",
            f"Python version: {py_ver} (Python >= 3.11 required)",
            cause=f"Running unsupported Python {py_ver}.",
            fix="Install Python 3.11 or 3.12 and recreate the virtual environment.",
        )

    if _check_port_free("127.0.0.1", port):
        _record("port", "PASS", f"Port {port}: Free")
    else:
        _record(
            "port",
            "WARN",
            f"Port {port}: In use",
            cause=f"Another process is already bound to 127.0.0.1:{port}.",
            fix="Stop the process using that port or run `vaultproxy run --port <other_port>`.",
        )

    upstream_url = settings.UPSTREAM_BASE_URL
    if upstream_url:
        parsed = urlparse(upstream_url)
        safe_upstream_url = _redact_url_userinfo(upstream_url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            _record("upstream_url", "PASS", f"UPSTREAM_BASE_URL format: Valid ({safe_upstream_url})")
            models_url = build_upstream_url(upstream_url, "models")
            safe_models_url = _redact_url_userinfo(models_url)
            try:
                headers = {}
                if settings.UPSTREAM_API_KEY:
                    headers["Authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"
                async with httpx.AsyncClient(timeout=2.0) as client:
                    resp = await client.get(models_url, headers=headers)
                    if resp.status_code in (200, 401, 403):
                        _record("upstream_reachability", "PASS", f"Upstream endpoint responds (status {resp.status_code})")
                    else:
                        _record(
                            "upstream_reachability",
                            "WARN",
                            f"Upstream endpoint returned status {resp.status_code} at {safe_models_url}",
                            cause=f"HTTP {resp.status_code} from {safe_models_url}.",
                            fix="Verify UPSTREAM_BASE_URL points to a compatible API base URL.",
                        )
            except httpx.HTTPError as e:
                _record(
                    "upstream_reachability",
                    "WARN",
                    f"Upstream reachability probe failed: {type(e).__name__}",
                    cause=f"{type(e).__name__} contacting {safe_models_url}.",
                    fix=f"Verify upstream is running and reachable at {safe_models_url}.",
                )
        else:
            _record(
                "upstream_url",
                "FAIL",
                f"UPSTREAM_BASE_URL format invalid: {safe_upstream_url}",
                cause="URL must use http:// or https:// and include a host.",
                fix="Set UPSTREAM_BASE_URL to e.g. https://api.openai.com/v1 in .env.",
            )
    else:
        _record(
            "upstream_url",
            "WARN",
            "UPSTREAM_BASE_URL is not set",
            cause="Missing UPSTREAM_BASE_URL configuration.",
            fix="Set UPSTREAM_BASE_URL in .env or pass --upstream to `vaultproxy run`.",
        )

    if settings.UPSTREAM_API_KEY:
        _record("upstream_api_key", "PASS", "UPSTREAM_API_KEY is configured (value withheld)")
    else:
        _record("upstream_api_key", "INFO", "UPSTREAM_API_KEY is not set (optional for local upstreams or pass-through mode)")

    token = settings.VAULT_AUTH_TOKEN
    is_prod = settings.VAULT_PROFILE.lower() == "production"
    if token:
        if len(token) >= 24:
            _record("vault_auth_token", "PASS", f"VAULT_AUTH_TOKEN configured ({len(token)} chars)")
        else:
            _record(
                "vault_auth_token",
                "FAIL",
                f"VAULT_AUTH_TOKEN too short ({len(token)} chars; min 24 required).",
                cause=f"Token length {len(token)} is below the 24-character minimum.",
                fix="Run `vaultproxy init` or set a random VAULT_AUTH_TOKEN (>= 24 chars).",
            )
    else:
        if is_prod:
            _record(
                "vault_auth_token",
                "FAIL",
                "VAULT_AUTH_TOKEN required in production profile",
                cause="VAULT_PROFILE=production requires client authentication.",
                fix="Set VAULT_AUTH_TOKEN (>= 24 chars) in .env or your environment.",
            )
        else:
            _record("vault_auth_token", "INFO", "VAULT_AUTH_TOKEN not set (development profile allows unauthenticated access)")

    backend = settings.GEMMA_BACKEND.lower()
    if backend == "off":
        _record("slm_backend", "PASS", "GEMMA_BACKEND=off (rules-only mode, offline)")
    elif backend == "ollama":
        ollama_url = settings.OLLAMA_URL.rstrip("/")
        safe_ollama_url = _redact_url_userinfo(ollama_url)
        try:
            t_start = time.perf_counter()
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(f"{ollama_url}/api/tags")
                t_latency = (time.perf_counter() - t_start) * 1000.0
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                model_present = any(settings.GEMMA_MODEL in name for name in models)
                if model_present:
                    _record(
                        "slm_backend",
                        "PASS",
                        f"Ollama reachable at {safe_ollama_url}, model '{settings.GEMMA_MODEL}' installed (latency: {t_latency:.1f}ms)",
                    )
                else:
                    _record(
                        "slm_backend",
                        "WARN",
                        f"Ollama reachable, but model '{settings.GEMMA_MODEL}' not found.",
                        cause=f"Model '{settings.GEMMA_MODEL}' is missing from Ollama /api/tags.",
                        fix=f"Run `ollama pull {settings.GEMMA_MODEL}` or change GEMMA_MODEL.",
                    )

                concurrency = getattr(settings, "GEMMA_CONCURRENCY_LIMIT", 4)
                latency_sec = max(t_latency / 1000.0, 0.05)
                est_throughput = concurrency / latency_sec
                notes.append(
                    f"SLM concurrency limit: {concurrency} slots, estimated max throughput: {est_throughput:.1f} req/s"
                )
                if settings.STRICT_MODE:
                    _record(
                        "slm_strict_capacity",
                        "WARN",
                        "STRICT_MODE is ON: requests exceeding SLM throughput will return 503.",
                        cause="Fail-closed strict mode rejects SLM queue timeouts.",
                        fix="Scale GEMMA_CONCURRENCY_LIMIT or disable STRICT_MODE if soft degradation is acceptable.",
                    )
            else:
                _record(
                    "slm_backend",
                    "WARN",
                    f"Ollama returned status {resp.status_code} at {safe_ollama_url}",
                    cause=f"Unexpected HTTP {resp.status_code} from local Ollama.",
                    fix="Check Ollama logs or switch GEMMA_BACKEND=off.",
                )
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            _record(
                "slm_backend",
                "WARN",
                f"Ollama unreachable at {safe_ollama_url}: {type(e).__name__}",
                cause=f"{type(e).__name__} contacting {safe_ollama_url}.",
                fix="Start Ollama or set GEMMA_BACKEND=off.",
            )
    elif backend == "gemini":
        _record(
            "slm_backend",
            "FAIL",
            "GEMMA_BACKEND=gemini has been removed because it sent unmasked text to Google.",
            cause="Remote SLM backend leaked unmasked text before masking.",
            fix="Switch GEMMA_BACKEND=ollama (local) or GEMMA_BACKEND=off.",
        )
    else:
        _record(
            "slm_backend",
            "FAIL",
            f"Unknown GEMMA_BACKEND: {backend} (allowed: off, ollama)",
            cause=f"Unsupported GEMMA_BACKEND value '{backend}'.",
            fix="Set GEMMA_BACKEND to 'off' or 'ollama'.",
        )

    if settings.VISION_ENABLED:
        import importlib.util

        has_pil = importlib.util.find_spec("PIL") is not None
        has_rapid = importlib.util.find_spec("rapidocr_onnxruntime") is not None
        if has_pil and (settings.VISION_OCR_BACKEND != "rapidocr" or has_rapid):
            _record(
                "vision",
                "PASS",
                f"VISION_ENABLED=true (backend={settings.VISION_OCR_BACKEND}, self_verify={settings.VISION_SELF_VERIFY}, qr_scan={settings.VISION_QR_SCAN})",
            )
        else:
            _record(
                "vision",
                "WARN",
                "VISION_ENABLED=true but optional vision dependencies are missing",
                cause="Required OCR/image packages are not installed.",
                fix='Install extras with `pip install "vaultproxy[vision]"` or set VISION_ENABLED=false.',
            )
    else:
        _record(
            "vision",
            "INFO",
            f"VISION_ENABLED=false (images governed by NON_TEXT_POLICY={settings.effective_non_text_policy})",
        )

    if is_prod:
        prod_issues = []
        if settings.DEMO_MODE:
            prod_issues.append("DEMO_MODE=true is forbidden in production.")
        placeholder_substrings = ["your_", "changeme", "example", "token_here", "1234567890"]
        if token and any(s in token.lower() for s in placeholder_substrings):
            prod_issues.append(f"VAULT_AUTH_TOKEN contains placeholder text: '{token[:8]}...'")
        if prod_issues:
            _record(
                "production_profile",
                "FAIL",
                "; ".join(prod_issues),
                cause="One or more production safety constraints were violated.",
                fix="Set DEMO_MODE=false and generate a random VAULT_AUTH_TOKEN with `vaultproxy init`.",
            )
        else:
            _record("production_profile", "PASS", "Production profile validation checks passed")

    if json_output:
        import json as _json

        payload = {
            "ok": all_ok,
            "port": port,
            "profile": settings.VAULT_PROFILE,
            "locales": settings.VAULT_LOCALES,
            "tool_policy": settings.effective_tool_policy,
            "checks": checks,
            "notes": notes,
        }
        print(_json.dumps(payload, indent=2))
        return 0 if all_ok else 1

    print("=== VaultProxy Doctor Diagnostics ===")
    for c in checks:
        line = f"{_tag(c['status'])} {c['message']}"
        if "fix" in c:
            line += f" (Fix hint: {c['fix']})"
        print(line)
    for note in notes:
        print(f"{_tag('INFO')} {note}")

    print("--------------------------------------")
    if all_ok:
        print("Doctor Result: PASS (System ready for VaultProxy)")
        print(f"Next: vaultproxy run --port {port}  (or print a client snippet: vaultproxy run --print-sdk-snippet python)")
        if settings.DEMO_MODE:
            print(f"Demo Workbench: http://127.0.0.1:{port}/demo/console/")
        return 0
    print("Doctor Result: ISSUES FOUND (See fix hints above)")
    return 1


def cmd_doctor(args: argparse.Namespace) -> int:
    return asyncio.run(
        run_doctor(port=args.port, json_output=bool(getattr(args, "json", False)))
    )
