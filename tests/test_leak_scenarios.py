"""Judge-facing end-to-end leak scenarios with capturing mock upstream and log audit.

Scenarios (fake synthetic data only):
  1. prompt             - user message with structured PII & API key
  2. retrieved_document - RAG context block embedded in a message
  3. tool_result        - JSON role="tool" output (including ZWSP-obfuscated PAN)
  4. pdf                - inline base64 PDF containing fake PII (VISION_ENABLED=true)
  5. history_repeat     - multi-turn history repeating fake PII across turns
  6. normal_request     - harmless prompt that must pass unchanged

Run one command to print the Markdown pass/fail table:
    PYTHONPATH=. python tests/test_leak_scenarios.py
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import logging
import re
import sys
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.server import app

FAKE_AADHAAR_DIGITS = "36759834120" + str(generate_verhoeff("36759834120"))
FAKE_AADHAAR_SPACED = (
    f"{FAKE_AADHAAR_DIGITS[:4]} {FAKE_AADHAAR_DIGITS[4:8]} {FAKE_AADHAAR_DIGITS[8:]}"
)
FAKE_PAN = "ABCPB1234F"
FAKE_GSTIN = "27AAPFU0939F1ZV"
FAKE_MOBILE = "9876543210"
FAKE_EMAIL = "alice.tester@example.com"
FAKE_CARD = "4111 1111 1111 1111"
FAKE_AWS_KEY = "AK" + "IAIOSFODNN7EXAMPLE"

_DATA_URI_RE = re.compile(r"^data:[^;,]+;base64,(.+)$", re.DOTALL | re.IGNORECASE)


def _make_pdf_bytes(text: str) -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 14 Tf 50 720 Td ({escaped}) Tj ET".encode("ascii")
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
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(buf.tell())
        buf.write(obj)
    xref = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return buf.getvalue()


class _ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))


@dataclass(frozen=True)
class ScenarioResult:
    scenario: str
    status: str  # "PASS" | "FAIL"
    upstream_leak: str
    log_leak: str
    client_result: str
    notes: str


def _find_leaks(obj: Any, secrets: tuple[str, ...]) -> list[str]:
    hits: list[str] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if any(s in str(k) for s in secrets):
                    hits.append(f"key:{path}.{k}")
                _walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for s in secrets:
                if s in node:
                    hits.append(f"str:{path}")
            m = _DATA_URI_RE.match(node.strip())
            if m:
                try:
                    raw = base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=True)
                except Exception:
                    return
                for s in secrets:
                    if s.encode("utf-8") in raw:
                        hits.append(f"b64:{path}")

    _walk(obj, "$")
    return sorted(set(hits))


def _echo_tokens_from_payload(sent_body: dict[str, Any]) -> str:
    """Return every placeholder token observed upstream so restore can be verified."""
    found = re.findall(r"\[[A-Z_]+_\d+\]", json.dumps(sent_body))
    deduped = list(dict.fromkeys(found))
    return "Echo: " + " ".join(deduped) if deduped else "Clean response"


def _run_scenario(name: str) -> ScenarioResult:
    captured: list[dict[str, Any]] = []
    log_handler = _ListLogHandler()
    root_logger = logging.getLogger("vaultproxy")
    prev_level = root_logger.level
    root_logger.addHandler(log_handler)
    root_logger.setLevel(logging.DEBUG)

    secrets: tuple[str, ...] = ()
    expect_restore: tuple[str, ...] = ()
    vision_enabled = False

    if name == "prompt":
        secrets = (FAKE_PAN, FAKE_AADHAAR_SPACED, FAKE_AADHAAR_DIGITS, FAKE_MOBILE, FAKE_EMAIL, FAKE_AWS_KEY)
        expect_restore = (FAKE_PAN, FAKE_AADHAAR_SPACED, FAKE_MOBILE, FAKE_EMAIL, FAKE_AWS_KEY)
        payload: dict[str, Any] = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        f"PAN {FAKE_PAN}, Aadhaar {FAKE_AADHAAR_SPACED}, mobile {FAKE_MOBILE}, "
                        f"email {FAKE_EMAIL}, key {FAKE_AWS_KEY}"
                    ),
                }
            ],
        }
    elif name == "retrieved_document":
        secrets = (FAKE_GSTIN, FAKE_CARD, "4111111111111111", FAKE_PAN, FAKE_EMAIL)
        expect_restore = (FAKE_GSTIN, FAKE_CARD, FAKE_PAN, FAKE_EMAIL)
        doc = (
            f"[Retrieved doc #1]\nVendor GSTIN: {FAKE_GSTIN}\nCard: {FAKE_CARD}\n"
            f"Contact: {FAKE_EMAIL}\nPAN: {FAKE_PAN}"
        )
        payload = {
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": "Answer using retrieved documents only."},
                {"role": "user", "content": f"Summarize:\n{doc}"},
            ],
        }
    elif name == "tool_result":
        zw_pan = "ABC\u200bPB1234F"
        secrets = (FAKE_PAN, zw_pan, FAKE_MOBILE, FAKE_EMAIL)
        expect_restore = (FAKE_MOBILE, FAKE_EMAIL)
        payload = {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Check customer record"},
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "get_customer", "arguments": "{}"},
                        }
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "content": json.dumps(
                        {"pan": zw_pan, "mobile": FAKE_MOBILE, "email": FAKE_EMAIL}
                    ),
                },
            ],
        }
    elif name == "pdf":
        vision_enabled = True
        secrets = (FAKE_PAN, FAKE_EMAIL, FAKE_MOBILE)
        expect_restore = (FAKE_PAN, FAKE_EMAIL, FAKE_MOBILE)
        pdf_bytes = _make_pdf_bytes(
            f"Synthetic Report PAN {FAKE_PAN} Email {FAKE_EMAIL} Mobile {FAKE_MOBILE}"
        )
        pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")
        payload = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Summarize the attached PDF."},
                        {
                            "type": "file",
                            "file": {
                                "filename": "fake_report.pdf",
                                "file_data": f"data:application/pdf;base64,{pdf_b64}",
                            },
                        },
                    ],
                }
            ],
        }
    elif name == "history_repeat":
        secrets = (FAKE_PAN, FAKE_AADHAAR_SPACED, FAKE_AADHAAR_DIGITS, FAKE_EMAIL, FAKE_MOBILE)
        expect_restore = (FAKE_PAN, FAKE_AADHAAR_SPACED, FAKE_EMAIL, FAKE_MOBILE)
        payload = {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": f"My PAN is {FAKE_PAN} and Aadhaar {FAKE_AADHAAR_SPACED}."},
                {"role": "assistant", "content": f"Noted {FAKE_PAN} and {FAKE_AADHAAR_SPACED}."},
                {
                    "role": "user",
                    "content": (
                        f"Repeating: PAN {FAKE_PAN}, email {FAKE_EMAIL}, mobile {FAKE_MOBILE}. "
                        "Confirm all values."
                    ),
                },
            ],
        }
    elif name == "normal_request":
        payload = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Explain how HTTP status 429 works."}],
        }
    else:
        raise ValueError(f"Unknown scenario: {name}")

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        sent = json.loads(req.content.decode("utf-8"))
        captured.append(sent)
        reply = (
            "HTTP 429 means Too Many Requests."
            if name == "normal_request"
            else _echo_tokens_from_payload(sent)
        )
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}]}
            ).encode("utf-8"),
        )

    client = TestClient(app)
    try:
        with (
            patch.object(settings, "VISION_ENABLED", vision_enabled),
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch.object(settings, "STRICT_MODE", True),
            patch.object(settings, "NON_TEXT_POLICY", "block"),
            patch("httpx.AsyncClient.send", side_effect=_mock_send),
        ):
            resp = client.post("/v1/chat/completions", json=payload)
    finally:
        root_logger.removeHandler(log_handler)
        root_logger.setLevel(prev_level)

    if resp.status_code != 200 or not captured:
        return ScenarioResult(
            name,
            "FAIL",
            "N/A",
            "N/A",
            f"HTTP {resp.status_code}",
            resp.text[:120],
        )

    sent = captured[0]
    report = json.loads(resp.headers.get("x-vault-report", "{}"))
    reply_text = resp.json()["choices"][0]["message"]["content"]
    log_blob = "\n".join(log_handler.records)

    if name == "normal_request":
        unchanged = sent["messages"] == payload["messages"]
        clean_report = report.get("masked", {}) == {}
        ok = unchanged and clean_report and "429" in reply_text
        return ScenarioResult(
            name,
            "PASS" if ok else "FAIL",
            "None (no PII)",
            "None (no PII)",
            "Unchanged" if ok else "Altered",
            f"masked={report.get('masked', {})}",
        )

    up_leaks = _find_leaks(sent, secrets)
    log_leaks = [s for s in secrets if s in log_blob]
    missing_restores = [s for s in expect_restore if s not in reply_text]
    ok = not up_leaks and not log_leaks and not missing_restores and bool(report.get("masked"))
    return ScenarioResult(
        name,
        "PASS" if ok else "FAIL",
        "NONE" if not up_leaks else f"LEAK({','.join(up_leaks)})",
        "NONE" if not log_leaks else f"LEAK({len(log_leaks)})",
        "Restored" if not missing_restores else f"Missing({len(missing_restores)})",
        f"masked={report.get('masked', {})}",
    )


SCENARIOS = (
    "prompt",
    "retrieved_document",
    "tool_result",
    "pdf",
    "history_repeat",
    "normal_request",
)


def _pdf_ocr_available() -> bool:
    has_pdf = (
        importlib.util.find_spec("pypdf") is not None
        and importlib.util.find_spec("pypdfium2") is not None
    )
    has_img = importlib.util.find_spec("PIL") is not None
    has_ocr = (
        importlib.util.find_spec("rapidocr_onnxruntime") is not None
        or importlib.util.find_spec("pytesseract") is not None
    )
    return has_pdf and has_img and has_ocr


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_leak_scenario(scenario: str) -> None:
    if scenario == "pdf" and not _pdf_ocr_available():
        pytest.skip(
            "optional PDF/OCR dependencies not installed (requires [pdf] and [vision] OCR)"
        )
    res = _run_scenario(scenario)
    assert res.status == "PASS", (
        f"{res.scenario} failed: upstream={res.upstream_leak}, "
        f"logs={res.log_leak}, client={res.client_result}, notes={res.notes}"
    )


def test_pdf_fails_closed_without_ocr() -> None:
    from vaultproxy.vision.ocr import VisionOcrError

    captured: list[dict[str, Any]] = []
    pdf_bytes = _make_pdf_bytes(
        f"Synthetic Report PAN {FAKE_PAN} Email {FAKE_EMAIL} Mobile {FAKE_MOBILE}"
    )
    pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")
    payload: dict[str, Any] = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Summarize the attached PDF."},
                    {
                        "type": "file",
                        "file": {
                            "filename": "fake_report.pdf",
                            "file_data": f"data:application/pdf;base64,{pdf_b64}",
                        },
                    },
                ],
            }
        ],
    }

    async def _capture_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"choices": []})

    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "NON_TEXT_POLICY", "block"),
        patch(
            "vaultproxy.vision.pdf.extract_pdf_text_pages",
            side_effect=VisionOcrError("No PDF text extractor available."),
        ),
        patch(
            "vaultproxy.vision.pdf.render_pdf_page_png",
            side_effect=VisionOcrError("No PDF renderer available."),
        ),
        patch("httpx.AsyncClient.send", side_effect=_capture_send),
    ):
        resp = client.post("/v1/chat/completions", json=payload)

    assert resp.status_code == 503
    assert "fail-closed" in resp.text.lower()
    assert not captured
    for secret in (FAKE_PAN, FAKE_EMAIL, FAKE_MOBILE):
        assert secret not in resp.text


def main() -> int:
    results = [_run_scenario(s) for s in SCENARIOS]
    print("| Scenario | Status | Upstream Leak | Log Leak | Client Reply | Details |")
    print("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for r in results:
        print(
            f"| `{r.scenario}` | **{r.status}** | {r.upstream_leak} | "
            f"{r.log_leak} | {r.client_result} | `{r.notes}` |"
        )
    passed = sum(1 for r in results if r.status == "PASS")
    print(f"\nSummary: {passed}/{len(results)} PASS")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
