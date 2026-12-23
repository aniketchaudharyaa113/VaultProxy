"""End-to-end leak matrix test across delivery channels and entity types.

Tests what a capturing mock upstream actually receives (and what Python logs emit)
for every combination of:
- Channels: user_prompt, retrieved_document, tool_result, tool_call_arguments,
  follow_up_turn, logs, image
- Entities: every rule detector entity type (plus representative SECRET sub-types
  and DENYLIST), plus Unicode-obfuscated variants (text/log channels)
- Harmless requests across every channel that must pass unchanged

All test values are fake / synthetic only. Secret-looking values are assembled
from fragments at runtime so static secret scanners do not trigger.

Run directly to regenerate docs/LEAK_MATRIX.md:
    PYTHONPATH=. python tests/test_leak_matrix.py --write docs/LEAK_MATRIX.md
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.server import app

_HAS_VISION = (
    importlib.util.find_spec("PIL") is not None
    and importlib.util.find_spec("rapidocr_onnxruntime") is not None
)

TEXT_CHANNELS = (
    "user_prompt",
    "retrieved_document",
    "tool_result",
    "tool_call_arguments",
    "follow_up_turn",
    "logs",
)
ALL_CHANNELS = (*TEXT_CHANNELS, "image")


@dataclass(frozen=True)
class EntityCase:
    name: str
    entity_type: str
    value: str
    label: str
    compact_check: bool = False
    denylist_term: str = ""
    check_image: bool = True
    # Optional substring fragments that must not appear in upstream JSON/logs
    # (for example, embedded passwords or digit-only representations).
    extra_forbidden: tuple[str, ...] = ()


def _build_valid_aadhaar() -> str:
    prefix = "36759834120"
    return prefix + str(generate_verhoeff(prefix))


def _build_entity_cases() -> list[EntityCase]:
    aadhaar_digits = _build_valid_aadhaar()
    aadhaar_spaced = f"{aadhaar_digits[:4]} {aadhaar_digits[4:8]} {aadhaar_digits[8:]}"
    aws_key = "AK" + "IAIOSFODNN7EXAMPLE"
    gh_token = "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwxyz"
    jwt_token = (
        "eyJhbGciOiJIUzI1NiJ9"
        + "."
        + "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        + "."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    db_url = "postgres" + "://appuser:FakePass9876@db.internal:5432/orders"

    return [
        EntityCase(
            name="AADHAAR",
            entity_type="AADHAAR",
            value=aadhaar_spaced,
            label="ID",
            compact_check=True,
            extra_forbidden=(aadhaar_digits,),
        ),
        EntityCase(
            name="PAN",
            entity_type="PAN",
            value="ABCPB1234F",
            label="PAN",
        ),
        EntityCase(
            name="GSTIN",
            entity_type="GSTIN",
            value="27AAPFU0939F1ZV",
            label="GSTIN",
        ),
        EntityCase(
            name="CARD",
            entity_type="CARD",
            value="4111 1111 1111 1111",
            label="CARD",
            compact_check=True,
            extra_forbidden=("4111111111111111",),
        ),
        EntityCase(
            name="EPIC",
            entity_type="EPIC",
            value="DLH0123456",
            label="EPIC",
        ),
        EntityCase(
            name="PASSPORT",
            entity_type="PASSPORT",
            value="J8369854",
            label="Passport",
        ),
        EntityCase(
            name="MOBILE",
            entity_type="MOBILE",
            value="9876543210",
            label="Mobile",
        ),
        EntityCase(
            name="EMAIL",
            entity_type="EMAIL",
            value="alice.tester@example.com",
            label="Email",
        ),
        EntityCase(
            name="IFSC",
            entity_type="IFSC",
            value="SBIN0001234",
            label="IFSC",
        ),
        EntityCase(
            name="UPI_ID",
            entity_type="UPI_ID",
            value="tester.pay@oksbi",
            label="UPI",
        ),
        EntityCase(
            name="SECRET (AWS)",
            entity_type="SECRET",
            value=aws_key,
            label="AWS",
        ),
        EntityCase(
            name="SECRET (GitHub)",
            entity_type="SECRET",
            value=gh_token,
            label="GH",
        ),
        EntityCase(
            name="SECRET (JWT)",
            entity_type="SECRET",
            value=jwt_token,
            label="JWT",
        ),
        EntityCase(
            name="SECRET (DB URL)",
            entity_type="SECRET",
            value=db_url,
            label="DB",
            extra_forbidden=("FakePass9876",),
        ),
        EntityCase(
            name="DENYLIST",
            entity_type="DENYLIST",
            value="PROJECT-TITAN",
            label="Codename",
            denylist_term="PROJECT-TITAN",
        ),
    ]


def _build_unicode_cases() -> list[EntityCase]:
    aadhaar_digits = _build_valid_aadhaar()
    fw_aadhaar = aadhaar_digits.translate(str.maketrans("0123456789", "０１２３４５６７８９"))
    return [
        EntityCase(
            name="PAN (ZWSP)",
            entity_type="PAN",
            value="ABC\u200bPB1234F",
            label="PAN",
            check_image=False,
        ),
        EntityCase(
            name="AADHAAR (full-width)",
            entity_type="AADHAAR",
            value=fw_aadhaar,
            label="ID",
            check_image=False,
        ),
    ]


ENTITY_CASES = _build_entity_cases()
UNICODE_CASES = _build_unicode_cases()


def _normalize_cmp(text: str) -> str:
    return re.sub(r"\s+", "", text).lower()


def _make_payload_for_channel(
    channel: str,
    label: str,
    value: str,
    *,
    image_bytes: bytes | None = None,
) -> dict[str, Any]:
    snippet = f"{label}: {value}"
    if channel in ("user_prompt", "logs"):
        return {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": f"Please review {snippet}."}],
            "stream": False,
        }
    if channel == "retrieved_document":
        return {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "system",
                    "content": f"Retrieved document [doc-1]: {snippet}. End of document.",
                },
                {"role": "user", "content": "Summarize the retrieved document."},
            ],
            "stream": False,
        }
    if channel == "tool_result":
        return {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Fetch the customer record."},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "get_record", "arguments": "{}"},
                        }
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": "call_1",
                    "content": json.dumps({"note": snippet}),
                },
            ],
            "stream": False,
        }
    if channel == "tool_call_arguments":
        return {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Look up this identifier."},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_2",
                            "type": "function",
                            "function": {
                                "name": "lookup_record",
                                "arguments": json.dumps({"value": value, "note": snippet}),
                            },
                        }
                    ],
                },
            ],
            "stream": False,
        }
    if channel == "follow_up_turn":
        return {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": f"Remember {snippet} for this chat."},
                {"role": "assistant", "content": "Got it, saved for reference."},
                {"role": "user", "content": "Now confirm you received it."},
            ],
            "stream": False,
        }
    if channel == "image":
        assert image_bytes is not None
        uri = "data:image/png;base64," + base64.b64encode(image_bytes).decode("ascii")
        return {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Read the attached sample image."},
                        {"type": "image_url", "image_url": {"url": uri}},
                    ],
                }
            ],
            "stream": False,
        }
    raise ValueError(f"Unknown channel: {channel}")


def _make_capturing_send(captured: list[dict[str, Any]]) -> Any:
    async def _send(req: httpx.Request, **kwargs: Any) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "chatcmpl-matrix",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": body.get("model", "gpt-4o"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            ).encode("utf-8"),
        )

    return _send


def _render_entity_image(label: str, value: str) -> bytes:
    from tests.vision.helpers import make_synthetic_doc_image

    line = f"{label}: {value}"
    width = max(960, 120 + len(line) * 18)
    return make_synthetic_doc_image([line], width=width, font_size=26)


def _extract_image_url_from_payload(payload: dict[str, Any]) -> str:
    for msg in payload.get("messages", []):
        content = msg.get("content")
        if isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "image_url":
                    img_field = part.get("image_url")
                    if isinstance(img_field, dict) and isinstance(img_field.get("url"), str):
                        return img_field["url"]
    return ""


def _forbidden_strings(case: EntityCase) -> list[str]:
    items = [case.value, *case.extra_forbidden]
    # Also check JSON-escaped form (e.g., \u200b for ZWSP or full-width digits).
    escaped = json.dumps(case.value)[1:-1]
    if escaped != case.value:
        items.append(escaped)
    return items


@dataclass(frozen=True)
class MatrixCellResult:
    row: str
    channel: str
    status: str  # PASS | FAIL | N/A | SKIP
    detail: str = ""


def _run_entity_cell(
    case: EntityCase,
    channel: str,
    *,
    caplog_text: str | None = None,
) -> MatrixCellResult:
    if channel == "image" and not case.check_image:
        return MatrixCellResult(case.name, channel, "N/A", "non-visual / font-dependent")
    if channel == "image" and not _HAS_VISION:
        return MatrixCellResult(case.name, channel, "SKIP", "vision extras not installed")

    captured: list[dict[str, Any]] = []
    client = TestClient(app)

    image_bytes: bytes | None = None
    if channel == "image":
        image_bytes = _render_entity_image(case.label, case.value)

    payload = _make_payload_for_channel(
        channel, case.label, case.value, image_bytes=image_bytes
    )

    vision_on = channel == "image"
    denylist_val = case.denylist_term

    log_handler: _MemoryLogHandler | None = None
    root_logger = logging.getLogger()
    prev_level = root_logger.level
    if channel == "logs" and caplog_text is None:
        log_handler = _MemoryLogHandler()
        root_logger.addHandler(log_handler)
        root_logger.setLevel(logging.DEBUG)

    try:
        with (
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch.object(settings, "VISION_ENABLED", vision_on),
            patch.object(settings, "VAULT_DENYLIST_EXACT", denylist_val),
            patch("httpx.AsyncClient.send", side_effect=_make_capturing_send(captured)),
        ):
            resp = client.post("/v1/chat/completions", json=payload)
    finally:
        if log_handler is not None:
            root_logger.removeHandler(log_handler)
            root_logger.setLevel(prev_level)

    if resp.status_code != 200:
        return MatrixCellResult(case.name, channel, "FAIL", f"HTTP {resp.status_code}")
    if len(captured) != 1:
        return MatrixCellResult(
            case.name, channel, "FAIL", f"upstream saw {len(captured)} requests"
        )

    upstream_body = captured[0]
    upstream_str = json.dumps(upstream_body)
    report_str = resp.headers.get("x-vault-report", "")
    report = json.loads(report_str) if report_str else {}
    masked_counts = report.get("masked", {})
    forbidden = _forbidden_strings(case)

    if channel == "logs":
        logs_text = caplog_text if caplog_text is not None else (
            log_handler.text if log_handler is not None else ""
        )
        leaked_log = [f for f in forbidden if f in logs_text]
        leaked_hdr = [f for f in forbidden if f in report_str]
        if leaked_log or leaked_hdr:
            return MatrixCellResult(
                case.name,
                channel,
                "FAIL",
                f"leaked in logs={bool(leaked_log)} header={bool(leaked_hdr)}",
            )
        if masked_counts.get(case.entity_type, 0) < 1:
            return MatrixCellResult(
                case.name, channel, "FAIL", f"entity not masked: {masked_counts}"
            )
        return MatrixCellResult(case.name, channel, "PASS", "0 raw leaks in logs/header")

    if channel == "image":
        from vaultproxy.vision.ocr import extract_text

        assert image_bytes is not None
        # Check serialized JSON (excluding base64 image data) did not leak raw text
        scrubbed_copy = json.loads(upstream_str)
        img_url = _extract_image_url_from_payload(scrubbed_copy)
        if not img_url or ";base64," not in img_url:
            return MatrixCellResult(case.name, channel, "FAIL", "masked image missing")
        masked_png = base64.b64decode(img_url.split(";base64,", 1)[1])
        upstream_ocr = " ".join(seg[0] for seg in extract_text(masked_png))
        raw_ocr = " ".join(seg[0] for seg in extract_text(image_bytes))
        norm_val = _normalize_cmp(case.value)
        norm_up = _normalize_cmp(upstream_ocr)
        norm_raw = _normalize_cmp(raw_ocr)

        # Fail if raw entity survived in upstream OCR
        if case.value in upstream_ocr or norm_val in norm_up:
            return MatrixCellResult(
                case.name, channel, "FAIL", "raw value recovered by OCR on masked image"
            )
        # Fail if OCR could not detect/mask the entity at all (raw image visually unchanged!)
        if masked_counts.get(case.entity_type, 0) < 1:
            reason = (
                "OCR misread raw text; unmasked image forwarded"
                if norm_val not in norm_raw
                else "entity seen by OCR but not masked"
            )
            return MatrixCellResult(case.name, channel, "FAIL", reason)
        return MatrixCellResult(
            case.name, channel, "PASS", f"masked [{case.entity_type}] box; 0 OCR recovery"
        )

    # Standard JSON / text channels
    leaked = [f for f in forbidden if f in upstream_str]
    if leaked:
        return MatrixCellResult(case.name, channel, "FAIL", "raw value in upstream JSON")
    if case.compact_check:
        compact_up = _normalize_cmp(upstream_str)
        if _normalize_cmp(case.value) in compact_up:
            return MatrixCellResult(
                case.name, channel, "FAIL", "compact value in upstream JSON"
            )
    expected_token = f"[{case.entity_type}_1]"
    if expected_token not in upstream_str:
        return MatrixCellResult(
            case.name, channel, "FAIL", f"missing token {expected_token}"
        )
    if masked_counts.get(case.entity_type, 0) < 1:
        return MatrixCellResult(
            case.name, channel, "FAIL", f"missing count in X-Vault-Report: {masked_counts}"
        )
    return MatrixCellResult(case.name, channel, "PASS", f"replaced with {expected_token}")


def _run_harmless_cell(channel: str) -> MatrixCellResult:
    if channel == "image" and not _HAS_VISION:
        return MatrixCellResult("HARMLESS", channel, "SKIP", "vision extras not installed")

    harmless_text = (
        "Order ORD1234567, release V1234567, barcode 98765432109876, "
        "invalid ID 123456789012, PORT=8080"
    )
    captured: list[dict[str, Any]] = []
    client = TestClient(app)

    image_bytes: bytes | None = None
    if channel == "image":
        image_bytes = _render_entity_image("Status", "Release V1234567 Order ORD1234567")

    payload = _make_payload_for_channel(
        channel, "Info", harmless_text, image_bytes=image_bytes
    )
    vision_on = channel == "image"

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VISION_ENABLED", vision_on),
        patch.object(settings, "VAULT_DENYLIST_EXACT", ""),
        patch("httpx.AsyncClient.send", side_effect=_make_capturing_send(captured)),
    ):
        resp = client.post("/v1/chat/completions", json=payload)

    if resp.status_code != 200 or len(captured) != 1:
        return MatrixCellResult("HARMLESS", channel, "FAIL", f"HTTP {resp.status_code}")

    upstream_body = captured[0]
    report = json.loads(resp.headers.get("x-vault-report", "{}"))
    if report.get("masked") != {}:
        return MatrixCellResult(
            "HARMLESS", channel, "FAIL", f"false positive masked={report.get('masked')}"
        )

    if channel == "image":
        # No entities masked -> no placeholder instruction injected; image count = 1, 0 masked
        vis = report.get("vision", {})
        if vis.get("masked_entities") != {}:
            return MatrixCellResult(
                "HARMLESS", channel, "FAIL", f"image FP: {vis.get('masked_entities')}"
            )
        if any(
            "placeholder" in json.dumps(m).lower()
            for m in upstream_body.get("messages", [])
        ):
            return MatrixCellResult(
                "HARMLESS", channel, "FAIL", "placeholder instruction injected"
            )
        return MatrixCellResult("HARMLESS", channel, "PASS", "0 false positives")

    if upstream_body != payload:
        return MatrixCellResult(
            "HARMLESS", channel, "FAIL", "upstream payload modified unexpectedly"
        )
    return MatrixCellResult("HARMLESS", channel, "PASS", "forwarded byte-for-byte identical")


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))

    @property
    def text(self) -> str:
        return "\n".join(self.records)


def _format_cell(res: MatrixCellResult) -> str:
    if res.status == "PASS":
        return "PASS"
    if res.status == "N/A":
        return "N/A"
    if res.status == "SKIP":
        return "SKIP"
    return f"MISS ({res.detail})"


def build_leak_matrix_markdown(results: list[MatrixCellResult]) -> str:
    by_key = {(r.row, r.channel): r for r in results}
    row_order = [c.name for c in (*ENTITY_CASES, *UNICODE_CASES)] + ["HARMLESS"]

    lines = [
        "# VaultProxy Leak Matrix Results",
        "",
        "Generated by `PYTHONPATH=. python tests/test_leak_matrix.py --write docs/LEAK_MATRIX.md` against the real FastAPI app with a capturing mock upstream (`GEMMA_BACKEND=off`, synthetic fake data only).",
        "",
        "> **Scope note:** Image cells use clean, upright computer-rendered synthetic `SAMPLE` PNGs (not rotated, blurred, low-light, or small-text photos). Text-only Unicode evasion rows are marked `N/A` for `image`. Passing these synthetic checks is not a claim of zero residual leaks on real-world inputs.",
        "",
        "| Entity / Case | " + " | ".join(ALL_CHANNELS) + " |",
        "| :--- | " + " | ".join(":---" for _ in ALL_CHANNELS) + " |",
    ]

    for row_name in row_order:
        cells = [_format_cell(by_key[(row_name, ch)]) for ch in ALL_CHANNELS]
        lines.append(f"| `{row_name}` | " + " | ".join(cells) + " |")

    passes = sum(1 for r in results if r.status == "PASS")
    fails = [r for r in results if r.status == "FAIL"]
    nas = sum(1 for r in results if r.status == "N/A")
    skips = sum(1 for r in results if r.status == "SKIP")
    lines.extend(
        [
            "",
            "## Summary",
            "",
            f"- **PASS**: {passes}",
            f"- **MISS / FAIL**: {len(fails)}",
            f"- **N/A**: {nas}",
            f"- **SKIP**: {skips}",
        ]
    )
    if fails:
        lines.extend(["", "## Known Misses Observed in This Matrix", ""])
        for f in fails:
            lines.append(f"- `{f.row}` via `{f.channel}`: {f.detail}")
    lines.append("")
    return "\n".join(lines)


@pytest.mark.parametrize("case", ENTITY_CASES, ids=lambda c: c.name)
@pytest.mark.parametrize("channel", TEXT_CHANNELS)
def test_leak_matrix_text_and_logs(
    case: EntityCase,
    channel: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        res = _run_entity_cell(case, channel)
    if channel == "logs":
        for forbidden in _forbidden_strings(case):
            assert forbidden not in caplog.text, (
                f"{case.name} leaked {forbidden!r} into pytest caplog"
            )
    assert res.status == "PASS", f"{case.name} via {channel}: {res.status} ({res.detail})"


@pytest.mark.parametrize("case", UNICODE_CASES, ids=lambda c: c.name)
@pytest.mark.parametrize("channel", TEXT_CHANNELS)
def test_leak_matrix_unicode_variants(
    case: EntityCase,
    channel: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        res = _run_entity_cell(case, channel)
    if channel == "logs":
        for forbidden in _forbidden_strings(case):
            assert forbidden not in caplog.text, (
                f"{case.name} leaked {forbidden!r} into pytest caplog"
            )
    assert res.status == "PASS", f"{case.name} via {channel}: {res.status} ({res.detail})"


@pytest.mark.skipif(not _HAS_VISION, reason="optional vision extras not installed")
@pytest.mark.parametrize("case", ENTITY_CASES, ids=lambda c: c.name)
def test_leak_matrix_image(case: EntityCase) -> None:
    res = _run_entity_cell(case, "image")
    assert res.status == "PASS", f"{case.name} via image: {res.status} ({res.detail})"


@pytest.mark.parametrize("channel", ALL_CHANNELS)
def test_leak_matrix_harmless_unchanged(channel: str) -> None:
    if channel == "image" and not _HAS_VISION:
        pytest.skip("optional vision extras not installed")
    res = _run_harmless_cell(channel)
    assert res.status == "PASS", f"HARMLESS via {channel}: {res.status} ({res.detail})"


def run_all_cells() -> list[MatrixCellResult]:
    results: list[MatrixCellResult] = []
    for case in (*ENTITY_CASES, *UNICODE_CASES):
        for ch in ALL_CHANNELS:
            results.append(_run_entity_cell(case, ch))
    for ch in ALL_CHANNELS:
        results.append(_run_harmless_cell(ch))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate VaultProxy leak matrix table.")
    parser.add_argument("--write", help="Output Markdown file path.")
    args = parser.parse_args()

    results = run_all_cells()
    md = build_leak_matrix_markdown(results)
    if args.write:
        Path(args.write).write_text(md, encoding="utf-8")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
