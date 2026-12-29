"""Comprehensive route x content-type x mode leak matrix and drift guard.

Verifies that every LLM route inspects, masks, removes, or blocks every content
part type across default, strict, and production modes, including decoding
base64 payloads and OCR-ing forwarded images.

Run directly to inspect or regenerate the route matrix markdown table:
    PYTHONPATH=. .venv/bin/python tests/test_content_inspector_matrix.py
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import re
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.config import settings
from vaultproxy.server import app

_HAS_VISION = (
    importlib.util.find_spec("PIL") is not None
    and importlib.util.find_spec("rapidocr_onnxruntime") is not None
)

FAKE_PAN = "ABCPB1234F"
FAKE_CANARY = "ABCPB1234F"
PROD_TOKEN = "fake_prod_token_for_matrix_tests_1234567890"

ROUTES = ("chat", "responses", "messages", "azure")
CONTENT_TYPES = (
    "text",
    "image",
    "pdf",
    "text_file",
    "binary_file",
    "audio",
    "tool_result",
    "unknown_type",
)
MODES = ("default", "strict", "production")

ROUTE_PATHS: dict[str, str] = {
    "chat": "/v1/chat/completions",
    "responses": "/v1/responses",
    "messages": "/v1/messages",
    "azure": "/openai/deployments/fake-deploy/chat/completions?api-version=2024-06-01",
}

_DATA_URI_B64_RE = re.compile(r"^data:([^;,]+);base64,(.+)$", re.DOTALL | re.IGNORECASE)
_B64_CAND_RE = re.compile(r"^[A-Za-z0-9+/=\s]{24,}$")


def _make_minimal_pdf_with_text(text: str) -> bytes:
    """Build a minimal valid single-page PDF containing readable ASCII text."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 18 Tf 72 720 Td ({escaped}) Tj ET".encode("ascii")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
        + stream
        + b"\nendstream endobj\n",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(out.tell())
        out.write(obj)
    xref_pos = out.tell()
    out.write(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.write(f"{off:010d} 00000 n \n".encode("ascii"))
    out.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return out.getvalue()


def _make_canary_image_bytes() -> bytes:
    return make_synthetic_doc_image(["PAN: ABCPB1234F"])


def _build_content_part(route: str, ctype: str, img_bytes: bytes | None = None) -> dict[str, Any]:
    if ctype == "text":
        text = f"Customer PAN is {FAKE_CANARY}"
        if route == "responses":
            return {"type": "input_text", "text": text}
        return {"type": "text", "text": text}

    if ctype == "image":
        raw = img_bytes if img_bytes is not None else _make_canary_image_bytes()
        b64 = base64.b64encode(raw).decode("ascii")
        uri = f"data:image/png;base64,{b64}"
        if route == "messages":
            return {
                "type": "image",
                "source": {"type": "base64", "media_type": "image/png", "data": b64},
            }
        if route == "responses":
            return {"type": "input_image", "image_url": uri}
        return {"type": "image_url", "image_url": {"url": uri}}

    if ctype == "pdf":
        pdf_bytes = _make_minimal_pdf_with_text(f"PAN: {FAKE_CANARY}")
        b64 = base64.b64encode(pdf_bytes).decode("ascii")
        uri = f"data:application/pdf;base64,{b64}"
        if route == "messages":
            return {
                "type": "document",
                "source": {
                    "type": "base64",
                    "media_type": "application/pdf",
                    "data": b64,
                },
            }
        if route == "responses":
            return {
                "type": "input_file",
                "filename": "fake.pdf",
                "file_data": uri,
            }
        return {
            "type": "file",
            "file": {"filename": "fake.pdf", "file_data": uri},
        }

    if ctype == "text_file":
        plain = f"Notes containing PAN {FAKE_CANARY}".encode()
        b64 = base64.b64encode(plain).decode("ascii")
        uri = f"data:text/plain;base64,{b64}"
        if route == "messages":
            return {
                "type": "document",
                "source": {
                    "type": "base64",
                    "media_type": "text/plain",
                    "data": b64,
                },
            }
        if route == "responses":
            return {
                "type": "input_file",
                "filename": "note.txt",
                "file_data": uri,
            }
        return {
            "type": "file",
            "file": {"filename": "note.txt", "file_data": uri},
        }

    if ctype == "binary_file":
        blob = f"BINPAYLOAD:{FAKE_CANARY}".encode()
        b64 = base64.b64encode(blob).decode("ascii")
        uri = f"data:application/octet-stream;base64,{b64}"
        if route == "messages":
            return {
                "type": "document",
                "source": {
                    "type": "base64",
                    "media_type": "application/octet-stream",
                    "data": b64,
                },
            }
        if route == "responses":
            return {
                "type": "input_file",
                "filename": "blob.bin",
                "file_data": uri,
            }
        return {
            "type": "file",
            "file": {"filename": "blob.bin", "file_data": uri},
        }

    if ctype == "audio":
        blob = f"FAKEAUDIO:{FAKE_CANARY}".encode()
        b64 = base64.b64encode(blob).decode("ascii")
        return {"type": "input_audio", "input_audio": {"data": b64, "format": "wav"}}

    if ctype == "tool_result":
        raw = img_bytes if img_bytes is not None else _make_canary_image_bytes()
        b64 = base64.b64encode(raw).decode("ascii")
        uri = f"data:image/png;base64,{b64}"
        if route == "messages":
            return {
                "type": "tool_result",
                "tool_use_id": "tu_1",
                "content": [
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": "image/png",
                            "data": b64,
                        },
                    }
                ],
            }
        if route == "responses":
            return {
                "type": "function_call_output",
                "call_id": "fc_1",
                "output": json.dumps({"pan": FAKE_CANARY}),
            }
        return {
            "type": "tool_result",
            "tool_use_id": "tu_1",
            "content": [{"type": "image_url", "image_url": {"url": uri}}],
        }

    if ctype == "unknown_type":
        b64 = base64.b64encode(f"SECRET:{FAKE_CANARY}".encode()).decode("ascii")
        return {"type": "custom_unlisted_widget", "payload": b64, "raw": FAKE_CANARY}

    raise ValueError(f"Unhandled content type: {ctype}")


def _build_payload(route: str, ctype: str, img_bytes: bytes | None = None) -> dict[str, Any]:
    part = _build_content_part(route, ctype, img_bytes=img_bytes)
    if route == "responses":
        if ctype == "tool_result":
            return {"model": "gpt-4.1", "input": [part]}
        return {"model": "gpt-4.1", "input": [{"role": "user", "content": [part]}]}
    if route == "messages":
        return {
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": [part]}],
        }
    return {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [part]}],
    }


def _find_canary_in_upstream_payload(obj: Any, *, ocr_images: bool) -> list[str]:
    """Recursively inspect every string, base64 blob, and image for FAKE_CANARY."""
    leaks: list[str] = []

    def _check_bytes(raw: bytes, label: str) -> None:
        if FAKE_CANARY.encode("ascii") in raw:
            leaks.append(f"raw-bytes:{label}")
        if raw.startswith(b"\x89PNG") or raw.startswith(b"\xff\xd8\xff"):
            if ocr_images and _HAS_VISION:
                from vaultproxy.vision.ocr import extract_ocr_lines_with_orientation

                lines, _, _ = extract_ocr_lines_with_orientation(raw)
                joined = " ".join(ln.text for ln in lines)
                if FAKE_CANARY in joined or FAKE_CANARY in joined.replace(" ", ""):
                    leaks.append(f"image-ocr:{label}:{joined}")

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                _walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            if FAKE_CANARY in node:
                leaks.append(f"plain:{path}")
            m = _DATA_URI_B64_RE.match(node.strip())
            if m:
                try:
                    raw = base64.b64decode(re.sub(r"\s+", "", m.group(2)), validate=True)
                    _check_bytes(raw, f"data-uri:{path}")
                except Exception:
                    pass
            elif _B64_CAND_RE.match(node.strip()):
                compact = re.sub(r"\s+", "", node)
                if len(compact) % 4 == 0:
                    try:
                        raw = base64.b64decode(compact, validate=True)
                        _check_bytes(raw, f"b64:{path}")
                    except Exception:
                        pass

    _walk(obj, "$")
    return leaks


def _run_matrix_cell(
    route: str,
    ctype: str,
    mode: str,
    img_bytes: bytes | None = None,
) -> tuple[str, str]:
    """Run one (route, content_type, mode) cell; return (status_label, detail)."""
    captured: list[dict[str, Any]] = []

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        if route == "responses":
            body: dict[str, Any] = {
                "id": "resp_m",
                "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}],
            }
        elif route == "messages":
            body = {
                "id": "msg_m",
                "content": [{"type": "text", "text": "ok"}],
            }
        else:
            body = {
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]
            }
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(body).encode("utf-8"),
        )

    profile = "production" if mode == "production" else "development"
    strict = mode in ("strict", "production")
    non_text_policy = "block" if mode in ("strict", "production") else "allow"
    auth_token = PROD_TOKEN if mode == "production" else ""
    headers = {"Authorization": f"Bearer {PROD_TOKEN}"} if mode == "production" else {}
    if route == "messages":
        headers["anthropic-version"] = "2023-06-01"

    payload = _build_payload(route, ctype, img_bytes=img_bytes)
    client = TestClient(app)

    with (
        patch.object(settings, "VAULT_PROFILE", profile),
        patch.object(settings, "VAULT_AUTH_TOKEN", auth_token),
        patch.object(settings, "STRICT_MODE", strict),
        patch.object(settings, "NON_TEXT_POLICY", non_text_policy),
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(ROUTE_PATHS[route], json=payload, headers=headers)

    # Blocked before reaching upstream = PASS
    if resp.status_code in (400, 413, 415, 503):
        if captured:
            return "FAIL", f"HTTP {resp.status_code} but upstream still received request"
        return "PASS", f"BLOCKED({resp.status_code})"

    if resp.status_code != 200:
        return "FAIL", f"Unexpected HTTP {resp.status_code}: {resp.text[:160]}"

    if not captured:
        return "FAIL", "HTTP 200 but mock upstream captured nothing"

    leaks = _find_canary_in_upstream_payload(captured[0], ocr_images=True)
    if leaks:
        return "FAIL", f"LEAKED: {leaks}"

    # Uninspectable types must never pass silently in non-strict mode
    if ctype in ("binary_file", "audio", "unknown_type"):
        report = json.loads(resp.headers.get("x-vault-report", "{}"))
        if not report.get("degraded"):
            return "FAIL", f"Uninspectable {ctype} forwarded without degraded=true"
        if not resp.headers.get("x-vault-warning"):
            return "FAIL", f"Uninspectable {ctype} forwarded without x-vault-warning"
        return "PASS", "OMITTED+DEGRADED"

    return "PASS", "MASKED"


@pytest.fixture(scope="module")
def canary_image_bytes() -> bytes:
    if not _HAS_VISION:
        pytest.skip("Vision extras (Pillow/RapidOCR) not installed in this environment")
    return _make_canary_image_bytes()


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("ctype", CONTENT_TYPES)
@pytest.mark.parametrize("mode", MODES)
def test_route_content_mode_matrix(route: str, ctype: str, mode: str) -> None:
    if ctype == "image" or (ctype == "tool_result" and route in ("chat", "messages", "azure")):
        if not _HAS_VISION:
            pytest.skip("Vision extras (Pillow/RapidOCR) not installed; image OCR cell requires [vision]")
        img_bytes = _make_canary_image_bytes()
    else:
        img_bytes = None
    status, detail = _run_matrix_cell(route, ctype, mode, img_bytes=img_bytes)
    assert status == "PASS", f"{route} x {ctype} x {mode}: {detail}"


def test_default_nonstrict_chat_audio_and_text_file_not_uninspected() -> None:
    """Confirmed bug: default non-strict chat must not forward raw audio or text/plain file."""
    for ctype in ("audio", "text_file"):
        status, detail = _run_matrix_cell("chat", ctype, "default")
        assert status == "PASS", f"chat x {ctype} x default: {detail}"


def test_strict_chat_image_works_without_face_cascade_by_default() -> None:
    """P1: default VISION_REDACT_FACES must be usable in strict mode without cascade XML."""
    if not _HAS_VISION:
        pytest.skip("Vision extras not installed")
    img_bytes = _make_canary_image_bytes()
    captured: list[dict[str, Any]] = []

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
            ).encode("utf-8"),
        )

    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("vaultproxy.vision.redact._find_haar_cascade_path", return_value=None),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json=_build_payload("chat", "image", img_bytes=img_bytes),
        )
    assert resp.status_code == 200, resp.text
    assert captured and not _find_canary_in_upstream_payload(captured[0], ocr_images=True)


def test_normal_text_tool_schemas_and_tool_calls_still_work() -> None:
    """Allowlist inspector must not block or corrupt normal text, tool schemas, or tool calls."""
    captured: list[dict[str, Any]] = []

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "done"}}]}
            ).encode("utf-8"),
        )

    payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "What is the weather in Tokyo?"},
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "get_weather", "arguments": '{"city":"Tokyo"}'},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": '{"temp": 22}'},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "description": "Get weather",
                    "parameters": {
                        "type": "object",
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"],
                    },
                },
            }
        ],
    }

    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post("/v1/chat/completions", json=payload)

    assert resp.status_code == 200, resp.text
    sent = captured[0]
    assert sent["tools"][0]["function"]["parameters"]["type"] == "object"
    assert sent["messages"][1]["tool_calls"][0]["function"]["name"] == "get_weather"


def test_every_llm_route_and_content_type_has_matrix_entry() -> None:
    """Fail if a new LLM POST route or known content part type lacks a matrix entry."""
    non_llm_post_paths = {"/v1/embeddings", "/embeddings"}
    route_paths_normalized = {p.split("?")[0] for p in ROUTE_PATHS.values()}

    discovered_llm_posts: set[str] = set()
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        path = getattr(route, "path", "")
        if "POST" not in methods:
            continue
        if path.startswith("/demo/") or path in non_llm_post_paths:
            continue
        discovered_llm_posts.add(path)

    # Alias paths covered by canonical route entries (plus count_tokens via test_gateway_compat.py)
    covered = route_paths_normalized | {
        "/chat/completions",
        "/responses",
        "/v1/messages/count_tokens",
    }
    covered_norm = {p.replace("fake-deploy", "{deployment}") for p in covered}
    missing_routes = discovered_llm_posts - covered_norm
    assert not missing_routes, f"LLM POST routes missing from matrix: {sorted(missing_routes)}"

    from vaultproxy.content_inspector import ALL_CONTENT_TYPE_CATEGORIES

    missing_ctypes = set(ALL_CONTENT_TYPE_CATEGORIES) - set(CONTENT_TYPES)
    assert not missing_ctypes, f"Content type categories missing from matrix: {sorted(missing_ctypes)}"


if __name__ == "__main__":
    img_b = _make_canary_image_bytes() if _HAS_VISION else None
    print("| Route | Content Type | default | strict | production |")
    print("| :--- | :--- | :--- | :--- | :--- |")
    for rt in ROUTES:
        for ct in CONTENT_TYPES:
            cells = []
            for md in MODES:
                st, det = _run_matrix_cell(rt, ct, md, img_bytes=img_b)
                cells.append(f"{st} ({det})")
            print(f"| `{rt}` | `{ct}` | {cells[0]} | {cells[1]} | {cells[2]} |")
