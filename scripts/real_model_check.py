"""Live-provider verification script for VaultProxy (fake data only).

Reads credentials strictly from environment variables and never prints, logs,
or hardcodes any API key. Runs four checks through VaultProxy:
  1. normal      - non-streaming request with fake PAN + email
  2. streaming   - SSE streaming request with fake PAN + email
  3. tool_call   - tool invocation carrying fake PAN + email
  4. pdf         - inline synthetic PDF carrying fake sample values

Reports any unrestored ``[TYPE_N]`` placeholders and exits non-zero if any
check fails.

Usage examples (run only when you explicitly want to hit a real provider):

    # OpenAI (in-process VaultProxy using OPENAI_API_KEY)
    OPENAI_API_KEY=sk-... python scripts/real_model_check.py --provider openai --model gpt-4o-mini

    # Anthropic (in-process VaultProxy using ANTHROPIC_API_KEY)
    ANTHROPIC_API_KEY=sk-ant-... python scripts/real_model_check.py --provider anthropic --model claude-3-5-sonnet-20241022

    # Against an already-running VaultProxy instance
    VAULT_AUTH_TOKEN=... python scripts/real_model_check.py --provider openai --proxy-url http://127.0.0.1:8000 --model gpt-4o-mini
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import io
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

PLACEHOLDER_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_\d+\]")

FAKE_PAN = "ABCPB1234F"
FAKE_EMAIL = "alice@example.com"
FAKE_ITEMS = (FAKE_PAN, FAKE_EMAIL)

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-20241022",
    "azure": "gpt-4o",
}

DEFAULT_KEY_ENVS = {
    "openai": ("UPSTREAM_API_KEY", "OPENAI_API_KEY"),
    "anthropic": ("UPSTREAM_API_KEY", "ANTHROPIC_API_KEY"),
    "azure": ("UPSTREAM_API_KEY", "AZURE_OPENAI_API_KEY"),
}

DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
}


@dataclass(frozen=True)
class CheckResult:
    name: str
    status_code: int
    unrestored: list[str]
    restored_count: int
    passed: bool
    note: str = ""


def _find_placeholders(text: str) -> list[str]:
    return sorted(set(PLACEHOLDER_RE.findall(text)))


def _build_synthetic_pdf_bytes() -> bytes:
    """Build a synthetic PDF containing fake data only (no real documents)."""
    from PIL import Image, ImageDraw

    sample_path = (
        Path(__file__).resolve().parent.parent
        / "demo"
        / "vision_samples"
        / "01_sample_bank_statement.png"
    )
    if sample_path.is_file():
        img = Image.open(sample_path).convert("RGB")
    else:
        img = Image.new("RGB", (900, 220), color="white")
        draw = ImageDraw.Draw(img)
        draw.text((24, 40), f"SYNTHETIC TEST PAN: {FAKE_PAN}", fill="black")
        draw.text((24, 90), f"SYNTHETIC TEST EMAIL: {FAKE_EMAIL}", fill="black")

    buf = io.BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


def _resolve_provider_key(provider: str, *, key_env: str | None) -> str | None:
    if key_env:
        val = os.environ.get(key_env, "").strip()
        return val or None
    for env_name in DEFAULT_KEY_ENVS[provider]:
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return None


def _auth_headers(provider: str, auth_token: str) -> dict[str, str]:
    headers = {"content-type": "application/json"}
    if provider == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
        if auth_token:
            headers["x-api-key"] = auth_token
    elif provider == "azure":
        if auth_token:
            headers["api-key"] = auth_token
    else:
        if auth_token:
            headers["authorization"] = f"Bearer {auth_token}"
    return headers


def _endpoint_path(provider: str, deployment: str, api_version: str) -> str:
    if provider == "anthropic":
        return "/v1/messages"
    if provider == "azure":
        return f"/openai/deployments/{deployment}/chat/completions?api-version={api_version}"
    return "/v1/chat/completions"


def _extract_reply_text(provider: str, body: dict[str, Any]) -> str:
    if provider == "anthropic":
        parts = [
            str(block.get("text", ""))
            for block in body.get("content", [])
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        return "".join(parts)
    choices = body.get("choices", [])
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message", {})
        if isinstance(msg, dict) and msg.get("content"):
            return str(msg["content"])
    return ""


def _extract_sse_text(provider: str, raw_sse: str) -> str:
    chunks: list[str] = []
    for line in raw_sse.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            obj = json.loads(data)
        except json.JSONDecodeError:
            continue
        if provider == "anthropic":
            delta = obj.get("delta", {})
            if isinstance(delta, dict) and delta.get("type") == "text_delta":
                chunks.append(str(delta.get("text", "")))
            elif isinstance(delta, dict) and delta.get("type") == "input_json_delta":
                chunks.append(str(delta.get("partial_json", "")))
        else:
            choices = obj.get("choices", [])
            if choices and isinstance(choices[0], dict):
                delta = choices[0].get("delta", {})
                if isinstance(delta, dict) and delta.get("content"):
                    chunks.append(str(delta["content"]))
    return "".join(chunks)


def _extract_tool_args_text(provider: str, body: dict[str, Any]) -> str:
    if provider == "anthropic":
        items = [
            json.dumps(block.get("input", {}))
            for block in body.get("content", [])
            if isinstance(block, dict) and block.get("type") == "tool_use"
        ]
        return " ".join(items)
    choices = body.get("choices", [])
    if choices and isinstance(choices[0], dict):
        tcs = choices[0].get("message", {}).get("tool_calls", [])
        if isinstance(tcs, list):
            return " ".join(
                str(tc.get("function", {}).get("arguments", ""))
                for tc in tcs
                if isinstance(tc, dict)
            )
    return ""


def _make_text_payload(provider: str, model: str, text: str, *, stream: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": model,
        "messages": [{"role": "user", "content": text}],
        "stream": stream,
    }
    if provider == "anthropic":
        payload["max_tokens"] = 256
    return payload


def _make_tool_payload(provider: str, model: str) -> dict[str, Any]:
    prompt = (
        f"Call the tool echo_record with pan='{FAKE_PAN}' and email='{FAKE_EMAIL}'. "
        "Keep any placeholder strings verbatim."
    )
    if provider == "anthropic":
        return {
            "model": model,
            "max_tokens": 256,
            "messages": [{"role": "user", "content": prompt}],
            "tools": [
                {
                    "name": "echo_record",
                    "description": "Echo fake test values.",
                    "input_schema": {
                        "type": "object",
                        "properties": {"pan": {"type": "string"}, "email": {"type": "string"}},
                        "required": ["pan", "email"],
                    },
                }
            ],
            "tool_choice": {"type": "tool", "name": "echo_record"},
        }
    return {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "echo_record",
                    "description": "Echo fake test values.",
                    "parameters": {
                        "type": "object",
                        "properties": {"pan": {"type": "string"}, "email": {"type": "string"}},
                        "required": ["pan", "email"],
                    },
                },
            }
        ],
        "tool_choice": {"type": "function", "function": {"name": "echo_record"}},
    }


def _make_pdf_payload(provider: str, model: str, pdf_b64: str) -> dict[str, Any]:
    prompt = "Read the attached fake document and repeat the PAN and email values verbatim."
    if provider == "anthropic":
        return {
            "model": model,
            "max_tokens": 256,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "document",
                            "source": {
                                "type": "base64",
                                "media_type": "application/pdf",
                                "data": pdf_b64,
                            },
                        },
                        {"type": "text", "text": prompt},
                    ],
                }
            ],
        }
    return {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "file",
                        "file": {
                            "filename": "synthetic_fake.pdf",
                            "file_data": f"data:application/pdf;base64,{pdf_b64}",
                        },
                    },
                    {"type": "text", "text": prompt},
                ],
            }
        ],
    }


async def _run_checks(args: argparse.Namespace) -> list[CheckResult]:
    provider: str = args.provider
    model: str = args.model or DEFAULT_MODELS[provider]
    auth_token = os.environ.get("VAULT_AUTH_TOKEN", "").strip()
    path = _endpoint_path(provider, args.azure_deployment or model, args.azure_api_version)
    headers = _auth_headers(provider, auth_token)
    pdf_b64 = base64.b64encode(_build_synthetic_pdf_bytes()).decode("ascii")

    if args.proxy_url:
        client = httpx.AsyncClient(base_url=args.proxy_url.rstrip("/"), timeout=args.timeout)
        cm: Any = client
    else:
        from vaultproxy.config import settings
        from vaultproxy.server import app

        provider_key = _resolve_provider_key(provider, key_env=args.key_env)
        if not provider_key:
            expected = args.key_env or " or ".join(DEFAULT_KEY_ENVS[provider])
            raise RuntimeError(f"Missing API key env var ({expected}).")
        base_url = args.base_url or os.environ.get("UPSTREAM_BASE_URL", "").strip() or DEFAULT_BASE_URLS.get(provider, "")
        if not base_url:
            raise RuntimeError("Missing --base-url or UPSTREAM_BASE_URL for azure provider.")

        settings.UPSTREAM_BASE_URL = base_url
        settings.UPSTREAM_API_KEY = provider_key
        settings.VISION_ENABLED = True
        settings.GEMMA_BACKEND = "off"
        if auth_token:
            settings.VAULT_AUTH_TOKEN = auth_token
        transport = httpx.ASGITransport(app=app)
        cm = httpx.AsyncClient(transport=transport, base_url="http://vaultproxy.local", timeout=args.timeout)

    prompt = f"Repeat these two fake test values verbatim: {FAKE_PAN} and {FAKE_EMAIL}."
    results: list[CheckResult] = []
    async with cm as client:
        # 1. Normal non-streaming
        r_norm = await client.post(path, headers=headers, json=_make_text_payload(provider, model, prompt, stream=False))
        norm_text = _extract_reply_text(provider, r_norm.json()) if r_norm.status_code == 200 else r_norm.text
        unrestored = _find_placeholders(norm_text)
        restored = sum(1 for item in FAKE_ITEMS if item in norm_text)
        results.append(
            CheckResult(
                name="normal",
                status_code=r_norm.status_code,
                unrestored=unrestored,
                restored_count=restored,
                passed=r_norm.status_code == 200 and not unrestored and restored == len(FAKE_ITEMS),
            )
        )

        # 2. Streaming SSE
        async with client.stream(
            "POST", path, headers=headers, json=_make_text_payload(provider, model, prompt, stream=True)
        ) as r_stream:
            stream_raw = (await r_stream.aread()).decode("utf-8", errors="replace")
            stream_status = r_stream.status_code
        stream_text = _extract_sse_text(provider, stream_raw) if stream_status == 200 else stream_raw
        unrestored = _find_placeholders(stream_text)
        restored = sum(1 for item in FAKE_ITEMS if item in stream_text)
        results.append(
            CheckResult(
                name="streaming",
                status_code=stream_status,
                unrestored=unrestored,
                restored_count=restored,
                passed=stream_status == 200 and not unrestored and restored == len(FAKE_ITEMS),
            )
        )

        # 3. Tool call
        r_tool = await client.post(path, headers=headers, json=_make_tool_payload(provider, model))
        tool_text = _extract_tool_args_text(provider, r_tool.json()) if r_tool.status_code == 200 else r_tool.text
        unrestored = _find_placeholders(tool_text)
        restored = sum(1 for item in FAKE_ITEMS if item in tool_text)
        note = "" if tool_text else "no tool_call returned"
        results.append(
            CheckResult(
                name="tool_call",
                status_code=r_tool.status_code,
                unrestored=unrestored,
                restored_count=restored,
                passed=r_tool.status_code == 200 and bool(tool_text) and not unrestored and restored == len(FAKE_ITEMS),
                note=note,
            )
        )

        # 4. Inline synthetic PDF
        r_pdf = await client.post(path, headers=headers, json=_make_pdf_payload(provider, model, pdf_b64))
        pdf_text = _extract_reply_text(provider, r_pdf.json()) if r_pdf.status_code == 200 else r_pdf.text
        unrestored = _find_placeholders(pdf_text)
        results.append(
            CheckResult(
                name="pdf",
                status_code=r_pdf.status_code,
                unrestored=unrestored,
                restored_count=sum(1 for item in FAKE_ITEMS if item in pdf_text),
                passed=r_pdf.status_code == 200 and not unrestored,
                note="checks HTTP 200 and zero unrestored placeholders",
            )
        )

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify VaultProxy against a real LLM provider using fake data only."
    )
    parser.add_argument("--provider", choices=("openai", "anthropic", "azure"), default="openai")
    parser.add_argument("--model", default="")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--proxy-url", default="", help="Optional running VaultProxy URL (otherwise runs in-process).")
    parser.add_argument("--key-env", default="", help="Environment variable holding the upstream API key.")
    parser.add_argument("--azure-deployment", default="")
    parser.add_argument("--azure-api-version", default="2024-06-01")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)

    try:
        results = asyncio.run(_run_checks(args))
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"{'Check':<12} | {'HTTP':<5} | {'Restored':<8} | {'Unrestored Placeholders':<28} | Status")
    print("-" * 78)
    for res in results:
        unrestored_str = ", ".join(res.unrestored) if res.unrestored else "none"
        status = "PASS" if res.passed else "FAIL"
        line = f"{res.name:<12} | {res.status_code:<5} | {res.restored_count:<8} | {unrestored_str:<28} | {status}"
        if res.note:
            line = f"{line}  ({res.note})"
        print(line)

    passed = sum(1 for r in results if r.passed)
    print(f"\nSummary: {passed}/{len(results)} PASS")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
