"""Tests for the local Paste Safe example (examples/paste_safe.py)."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import io
import json
import threading
from collections.abc import Iterator
from http.server import HTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_paste_safe() -> Any:
    spec = importlib.util.spec_from_file_location(
        "paste_safe_example",
        REPO_ROOT / "examples" / "paste_safe.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _vision_available() -> bool:
    return all(
        importlib.util.find_spec(pkg) is not None
        for pkg in ("PIL", "rapidocr_onnxruntime")
    )


def _pdf_available() -> bool:
    return _vision_available() and all(
        importlib.util.find_spec(pkg) is not None for pkg in ("pypdf", "pypdfium2")
    )


def _fake_api_key() -> str:
    return "sk" + "-" + "proj-" + "fake1234567890abcdef1234567890"


def _make_sample_png_bytes(lines: list[str]) -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (900, 300), "white")
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=32)
    for idx, line in enumerate(lines):
        draw.text((40, 60 + idx * 80), line, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_text_pdf_bytes(lines: list[str]) -> bytes:
    stream_lines = ["BT", "/F1 18 Tf", "50 720 Td"]
    for idx, line in enumerate(lines):
        esc = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx > 0:
            stream_lines.append("0 -28 Td")
        stream_lines.append(f"({esc}) Tj")
    stream_lines.append("ET")
    stream = ("\n".join(stream_lines) + "\n").encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
        + stream
        + b"endstream endobj\n",
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(buf.tell())
        buf.write(obj)
    xref = buf.tell()
    buf.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return buf.getvalue()


@pytest.fixture
def paste_safe_server(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[Any, int]]:
    mod = _load_paste_safe()
    server = HTTPServer(("127.0.0.1", 0), mod.Handler)
    port = int(server.server_port)
    monkeypatch.setattr(mod, "PORT", port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield mod, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(
    port: int,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    host: str | None = None,
    header_token: str | None = "1",
    content_length: str | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{port}" if host is None else host)
        if header_token is not None:
            conn.putheader("X-Paste-Safe", header_token)
        if method == "POST":
            cl = str(len(body)) if content_length is None else content_length
            conn.putheader("Content-Length", cl)
        conn.endheaders(body if method == "POST" else None)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _post_json(
    port: int,
    path: str,
    payload: dict[str, Any],
    **kwargs: Any,
) -> tuple[int, dict[str, Any]]:
    status, raw = _request(port, "POST", path, json.dumps(payload).encode(), **kwargs)
    return status, json.loads(raw)


def test_text_masks_and_restores(paste_safe_server: tuple[Any, int]) -> None:
    _, port = paste_safe_server
    key = _fake_api_key()
    status, data = _post_json(
        port,
        "/hide",
        {"text": f"PAN ABCPB1234F email alice@example.com key {key}"},
    )
    assert status == 200
    masked = data["text"]
    assert "ABCPB1234F" not in masked
    assert "alice@example.com" not in masked
    assert key not in masked
    assert "[PAN_1]" in masked
    assert "[EMAIL_1]" in masked
    assert "[SECRET_1]" in masked
    assert data["images"] == []

    status, restored = _post_json(port, "/restore", {"text": f"Reply: {masked}"})
    assert status == 200
    assert restored["text"] == f"Reply: PAN ABCPB1234F email alice@example.com key {key}"


def test_text_file_masks(paste_safe_server: tuple[Any, int]) -> None:
    _, port = paste_safe_server
    key = _fake_api_key()
    raw = f"PAN: ABCPB1234F\nKey: {key}\n".encode()
    status, data = _post_json(
        port,
        "/hide",
        {"name": "notes.txt", "data": base64.b64encode(raw).decode()},
    )
    assert status == 200
    assert "ABCPB1234F" not in data["text"]
    assert key not in data["text"]
    assert "[PAN_1]" in data["text"]
    assert "[SECRET_1]" in data["text"]


def test_missing_header_or_wrong_host_returns_403(
    paste_safe_server: tuple[Any, int],
) -> None:
    _, port = paste_safe_server
    status, _ = _post_json(
        port,
        "/hide",
        {"text": "PAN ABCPB1234F"},
        header_token=None,
    )
    assert status == 403

    status, _ = _post_json(
        port,
        "/hide",
        {"text": "PAN ABCPB1234F"},
        host=f"evil.invalid:{port}",
    )
    assert status == 403


def test_unsupported_binary_file_is_refused(
    paste_safe_server: tuple[Any, int],
) -> None:
    _, port = paste_safe_server
    payload = b"\x89\x50\x4e\x47\x00\xff\xfe\xfd" + b"ABCPB1234F"
    status, data = _post_json(
        port,
        "/hide",
        {"name": "bad.bin", "data": base64.b64encode(payload).decode()},
    )
    assert status == 400
    assert "ABCPB1234F" not in json.dumps(data)

    # Valid UTF-8 containing NUL byte is also refused.
    nul_bytes = b"ABCPB1234F\x00tail"
    status, data = _post_json(
        port,
        "/hide",
        {"name": "nul.txt", "data": base64.b64encode(nul_bytes).decode()},
    )
    assert status == 400
    assert "unsupported file type" in data["error"]
    assert "ABCPB1234F" not in json.dumps(data)


def test_forget_clears_vault(paste_safe_server: tuple[Any, int]) -> None:
    _, port = paste_safe_server
    status, data = _post_json(port, "/hide", {"text": "PAN ABCPB1234F"})
    assert status == 200
    assert "[PAN_1]" in data["text"]

    status, _ = _post_json(port, "/forget", {})
    assert status == 200

    status, restored = _post_json(port, "/restore", {"text": "Got [PAN_1]"})
    assert status == 200
    assert restored["text"] == "Got [PAN_1]"


def test_unknown_post_path_returns_404_without_clearing_vault(
    paste_safe_server: tuple[Any, int],
) -> None:
    _, port = paste_safe_server
    status, _ = _post_json(port, "/hide", {"text": "PAN ABCPB1234F"})
    assert status == 200

    status, _ = _post_json(port, "/unknown", {})
    assert status == 404

    status, restored = _post_json(port, "/restore", {"text": "[PAN_1]"})
    assert status == 200
    assert restored["text"] == "ABCPB1234F"


def test_negative_or_invalid_content_length_is_rejected(
    paste_safe_server: tuple[Any, int],
) -> None:
    _, port = paste_safe_server
    status, raw = _request(port, "POST", "/hide", b"", content_length="-1")
    assert status == 400
    assert json.loads(raw)["error"] == "invalid Content-Length"

    status, raw = _request(port, "POST", "/hide", b"", content_length="bad-len")
    assert status == 400
    body = json.loads(raw)
    assert body["error"] == "invalid Content-Length"
    assert "bad-len" not in json.dumps(body)


def test_mask_error_never_returns_original_and_logs_nothing(
    paste_safe_server: tuple[Any, int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod, port = paste_safe_server

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("ABCPB1234F")

    monkeypatch.setattr(mod, "mask", boom)
    status, data = _post_json(port, "/hide", {"text": "PAN ABCPB1234F"})
    assert status == 400
    assert "ABCPB1234F" not in json.dumps(data)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


@pytest.mark.skipif(
    not _vision_available(),
    reason="optional vision packages (pillow, rapidocr-onnxruntime) not installed",
)
def test_png_image_masks(paste_safe_server: tuple[Any, int]) -> None:
    _, port = paste_safe_server
    png = _make_sample_png_bytes(["PAN: ABCPB1234F", "Email: alice@example.com"])
    status, data = _post_json(
        port,
        "/hide",
        {"name": "sample.png", "data": base64.b64encode(png).decode()},
    )
    assert status == 200
    assert len(data["images"]) == 1
    assert data["images"][0].startswith("data:image/png;base64,")
    assert "Check images by eye." in data["note"]


@pytest.mark.skipif(
    not _pdf_available(),
    reason="optional vision/pdf packages (pillow, rapidocr-onnxruntime, pypdf, pypdfium2) not installed",
)
def test_pdf_text_and_scanned_pages_mask(paste_safe_server: tuple[Any, int]) -> None:
    from PIL import Image

    _, port = paste_safe_server

    text_pdf = _make_text_pdf_bytes(["Sample PAN: ABCPB1234F", "Email: alice@example.com"])
    status, data = _post_json(
        port,
        "/hide",
        {"name": "text.pdf", "data": base64.b64encode(text_pdf).decode()},
    )
    assert status == 200
    assert "ABCPB1234F" not in data["text"]
    assert "alice@example.com" not in data["text"]
    assert "[PAN_1]" in data["text"]
    assert "[EMAIL_1]" in data["text"]

    img_bytes = _make_sample_png_bytes(["Sample PAN: ABCPB1234F", "Email: alice@example.com"])
    with Image.open(io.BytesIO(img_bytes)) as img:
        buf = io.BytesIO()
        img.convert("RGB").save(buf, format="PDF", resolution=150.0)
    scan_pdf = buf.getvalue()
    status, data = _post_json(
        port,
        "/hide",
        {"name": "scan.pdf", "data": base64.b64encode(scan_pdf).decode()},
    )
    assert status == 200
    assert len(data["images"]) == 1
    assert data["images"][0].startswith("data:image/png;base64,")
    assert "Check images by eye." in data["note"]
