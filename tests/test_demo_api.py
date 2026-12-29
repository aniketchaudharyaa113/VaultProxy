from unittest.mock import patch

from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app

client = TestClient(app)


def test_demo_endpoints_disabled_when_demo_mode_false():
    with patch.object(settings, "DEMO_MODE", False):
        res = client.get("/demo/status")
        assert res.status_code == 404

        res = client.post("/demo/analyze", json={"text": "test"})
        assert res.status_code == 404


def test_demo_status_endpoint():
    with patch.object(settings, "DEMO_MODE", True):
        res = client.get("/demo/status")
        assert res.status_code == 200
        data = res.json()
        assert "gemma_backend" in data
        assert "reachable" in data
        assert "demo_mode" in data


def test_demo_analyze_endpoint():
    with patch.object(settings, "DEMO_MODE", True):
        text = "My PAN is ABCPB1234F and phone is 9876543210."
        res = client.post("/demo/analyze", json={"text": text, "use_gemma": False})
        assert res.status_code == 200
        data = res.json()
        assert "spans" in data
        assert len(data["spans"]) == 2
        assert "masked_text" in data
        assert "[PAN_1]" in data["masked_text"]
        assert "timings_ms" in data


def test_demo_simulate_endpoint():
    with patch.object(settings, "DEMO_MODE", True):
        res = client.post("/demo/simulate", json={"mode": "gemma_down"})
        assert res.status_code == 200
        assert res.json()["simulated_gemma_down"] is True

        res_reset = client.post("/demo/simulate", json={"mode": "reset"})
        assert res_reset.status_code == 200
        assert res_reset.json()["simulated_gemma_down"] is False


def test_demo_benchmark_endpoint():
    from pathlib import Path

    with patch.object(settings, "DEMO_MODE", True):
        res = client.get("/demo/benchmark")
        assert res.status_code == 200
        data = res.json()
        assert "metrics" in data or "error" in data
        if Path("bench/vision_results.json").is_file():
            assert "vision_benchmark" in data


def test_demo_stream_trace_endpoint():
    with patch.object(settings, "DEMO_MODE", True):
        text = "Test stream ABCPB1234F"
        res = client.post("/demo/stream-trace", json={"text": text})
        assert res.status_code == 200
        assert "data: " in res.text


def test_demo_vision_endpoints_disabled_when_demo_mode_false():
    with patch.object(settings, "DEMO_MODE", False):
        assert client.get("/demo/vision").status_code == 404
        assert client.get("/demo/vision-samples").status_code == 404
        assert (
            client.post("/demo/vision-run", json={"image_data_uri": "data:image/png;base64,aGVsbG8="}).status_code
            == 404
        )


def test_demo_vision_samples_and_run():
    from pathlib import Path

    import httpx

    from demo.mock_upstream import app as mock_upstream_app
    from vaultproxy.vision.pipeline import encode_png_data_uri

    sample_path = Path("demo/vision_samples/01_sample_bank_statement.png")
    assert sample_path.is_file()

    transport = httpx.ASGITransport(app=mock_upstream_app)
    orig_send = httpx.AsyncClient.send

    async def _route_to_mock(self, req: httpx.Request, **kwargs):
        resp = await transport.handle_async_request(req)
        await resp.aread()
        return resp

    with patch.object(settings, "DEMO_MODE", True):
        list_res = client.get("/demo/vision-samples")
        assert list_res.status_code == 200
        filenames = [s["filename"] for s in list_res.json()["samples"]]
        assert "01_sample_bank_statement.png" in filenames

        page_res = client.get("/demo/vision")
        assert page_res.status_code == 200
        assert "Antardhan Vision" in page_res.text
        assert "unpkg.com" not in page_res.text
        assert "no-store" in page_res.headers.get("cache-control", "")

        demo_res = client.get("/demo")
        assert demo_res.status_code == 200
        assert "Antardhan Vision" in demo_res.text
        assert "no-store" in demo_res.headers.get("cache-control", "")
        js_res = client.get("/demo/console/app.js")
        css_res = client.get("/demo/console/style.css")
        assert js_res.status_code == 200
        assert css_res.status_code == 200
        assert "no-store" in js_res.headers.get("cache-control", "")
        assert "no-store" in css_res.headers.get("cache-control", "")

        file_res = client.get("/demo/vision-samples/01_sample_bank_statement.png")
        assert file_res.status_code == 200
        assert file_res.headers["content-type"].startswith("image/png")

        data_uri = encode_png_data_uri(sample_path.read_bytes())
        with patch("httpx.AsyncClient.send", _route_to_mock):
            run_res = client.post(
                "/demo/vision-run",
                json={
                    "image_data_uri": data_uri,
                    "prompt": "Summarize identifiers",
                    "proxy": True,
                    "vision_enabled": True,
                    "self_verify": True,
                    "qr_scan": True,
                    "strict": False,
                },
            )
        assert run_res.status_code == 200
        body = run_res.json()
        assert body["proxy_used"] is True
        assert body["masked_image_data_uri"].startswith("data:image/png;base64,")
        assert body["receipt"]["vision"]["masked_entities"]["PAN"] == 1
        assert body["receipt"]["vision"]["residual_leak_rate"] == 0.0
        assert "ABCPB1234F" in body["restored_reply"]
        assert "ABCPB1234F" not in body["upstream_raw_reply"]

        # Strict mode rejects prompt-injection fixture with HTTP 503 fail-closed
        inj_path = Path("demo/vision_samples/03_sample_qr_injection.png")
        inj_uri = encode_png_data_uri(inj_path.read_bytes())
        inj_res = client.post(
            "/demo/vision-run",
            json={"image_data_uri": inj_uri, "strict": True},
        )
        assert inj_res.status_code == 503
        assert "STRICT_MODE" in inj_res.json()["detail"]

        # Corrupt image bytes fail-closed in strict mode and omit safely in non-strict mode
        bad_uri = "data:image/png;base64,bm90LWEtcG5n"
        assert (
            client.post("/demo/vision-run", json={"image_data_uri": bad_uri, "strict": True}).status_code
            == 503
        )
        with patch("httpx.AsyncClient.send", _route_to_mock):
            deg_res = client.post(
                "/demo/vision-run", json={"image_data_uri": bad_uri, "strict": False}
            )
            assert deg_res.status_code == 200
            assert deg_res.json()["receipt"]["degraded"] is True
            assert "[Image omitted:" in deg_res.json()["upstream_raw_reply"]

            # simulate_timeout=True works reliably on /demo/run without sticky state
            deg_text = client.post(
                "/demo/run",
                json={"text": "PAN ABCPB1234F", "use_gemma": True, "strict": False, "simulate_timeout": True},
            )
            assert deg_text.status_code == 200
            assert deg_text.json()["receipt"]["degraded"] is True
        strict_text = client.post(
            "/demo/run",
            json={"text": "PAN ABCPB1234F", "use_gemma": True, "strict": True, "simulate_timeout": True},
        )
        assert strict_text.status_code == 503
        assert orig_send is not None


def test_demo_console_dom_ids_integrity():
    import re
    from pathlib import Path

    html = Path("demo/console/index.html").read_text(encoding="utf-8")
    js = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(Path("demo/console").glob("*.js"))
    )
    html_ids = set(re.findall(r'id="([^"]+)"', html))
    js_ids = set(re.findall(r'getElementById\("([^"]+)"\)', js))
    assert not (js_ids - html_ids)


def test_demo_console_status_polling_single_flight_and_backoff():
    from pathlib import Path

    app_js = Path("demo/console/app.js").read_text(encoding="utf-8")
    assert "statusInFlight" in app_js
    assert "STATUS_POLL_BASE_MS = 4000" in app_js
    assert "STATUS_POLL_MAX_MS" in app_js
    assert "setInterval(" not in app_js
    assert "setTimeout(" in app_js
    assert "statusFailures" in app_js
    assert "idleBackoffSteps" in app_js


def test_demo_assets_included_in_wheel_build(tmp_path):
    """Wheel builds must ship demo UI and sample assets so /demo works outside the repo."""
    import importlib.util
    import shutil
    import subprocess
    import sys
    import zipfile

    if importlib.util.find_spec("pip") is not None:
        cmd = [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(tmp_path), "."]
    elif shutil.which("uv") is not None:
        cmd = ["uv", "build", "--wheel", "--out-dir", str(tmp_path)]
    else:
        raise AssertionError("Neither pip nor uv available to build wheel")

    subprocess.run(cmd, check=True, capture_output=True, text=True)
    wheels = list(tmp_path.glob("vaultproxy-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as zf:
        names = set(zf.namelist())
    assert any(n.endswith("demo/console/index.html") for n in names), "demo/console/index.html missing from wheel"
    for js_name in ("utils.js", "vision.js", "text_workspace.js", "secondary.js", "benchmarks.js", "app.js"):
        assert any(n.endswith(f"demo/console/{js_name}") for n in names), f"demo/console/{js_name} missing from wheel"
    assert any(n.endswith("demo/console/style.css") for n in names), "demo/console/style.css missing from wheel"
    assert any(n.endswith("demo/vision_samples/01_sample_bank_statement.png") for n in names), "vision samples missing from wheel"


def test_demo_resolve_repo_path_falls_back_to_sys_prefix_share(tmp_path, monkeypatch):
    """Installed wheels resolve demo assets from <sys.prefix>/share/vaultproxy/."""
    import vaultproxy.demo_api as demo_api

    share_file = tmp_path / "share" / "vaultproxy" / "demo" / "console" / "index.html"
    share_file.parent.mkdir(parents=True)
    share_file.write_text("<html>ok</html>", encoding="utf-8")

    empty_cwd = tmp_path / "elsewhere"
    empty_cwd.mkdir()
    monkeypatch.chdir(empty_cwd)
    monkeypatch.setattr(demo_api.sys, "prefix", str(tmp_path))
    monkeypatch.setattr(demo_api, "__file__", str(tmp_path / "site-packages" / "vaultproxy" / "demo_api.py"))

    resolved = demo_api._resolve_repo_path("demo", "console", "index.html")
    assert resolved == share_file


def test_demo_vision_run_redacts_labeled_dob_when_enabled():
    import io

    import httpx
    from PIL import Image

    from demo.mock_upstream import app as mock_upstream_app
    from vaultproxy.vision.ocr import OcrLine
    from vaultproxy.vision.pipeline import encode_png_data_uri

    buf = io.BytesIO()
    Image.new("RGB", (400, 140), "white").save(buf, format="PNG")
    data_uri = encode_png_data_uri(buf.getvalue())

    ocr_lines = [OcrLine(text="DOB:01/01/2000", bbox=(20, 40, 320, 80), confidence=0.95)]
    transport = httpx.ASGITransport(app=mock_upstream_app)

    async def _route_to_mock(self, req: httpx.Request, **kwargs):
        resp = await transport.handle_async_request(req)
        await resp.aread()
        return resp

    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", True),
        patch("vaultproxy.demo_api.extract_ocr_lines", return_value=ocr_lines),
        patch("httpx.AsyncClient.send", _route_to_mock),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": data_uri,
                "prompt": "Read date of birth",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": False,
                "qr_scan": False,
                "redact_qr": False,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["receipt"]["vision"]["masked_entities"].get("DOB") == 1
    assert any(ent["type"] == "DOB" and ent["text"] == "01/01/2000" for ent in body["entities"])

    # Task 2.2: DOB with context is now also detected by the rule-level DOB detector
    # even when VISION_LABEL_REDACTION=False. Use a labeled Name line to verify the
    # VISION_LABEL_REDACTION toggle itself, while asserting DOB remains redacted.
    name_lines = [OcrLine(text="Name: Aarav Sharma", bbox=(20, 40, 320, 80), confidence=0.95)]
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", True),
        patch("vaultproxy.demo_api.extract_ocr_lines", return_value=name_lines),
        patch("httpx.AsyncClient.send", _route_to_mock),
    ):
        res_name_on = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": data_uri,
                "prompt": "Read name",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": False,
                "qr_scan": False,
                "redact_qr": False,
                "strict": False,
            },
        )
    assert res_name_on.status_code == 200, res_name_on.text
    assert res_name_on.json()["receipt"]["vision"]["masked_entities"].get("NAME") == 1

    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", False),
        patch("vaultproxy.demo_api.extract_ocr_lines", return_value=name_lines),
        patch("httpx.AsyncClient.send", _route_to_mock),
    ):
        res_name_off = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": data_uri,
                "prompt": "Read name",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": False,
                "qr_scan": False,
                "redact_qr": False,
                "strict": False,
            },
        )
    assert res_name_off.status_code == 200, res_name_off.text
    assert res_name_off.json()["receipt"]["vision"]["masked_entities"].get("NAME", 0) == 0

    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_LABEL_REDACTION", False),
        patch("vaultproxy.demo_api.extract_ocr_lines", return_value=ocr_lines),
        patch("httpx.AsyncClient.send", _route_to_mock),
    ):
        res_off = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": data_uri,
                "prompt": "Read date of birth",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": False,
                "qr_scan": False,
                "redact_qr": False,
                "strict": False,
            },
        )
    assert res_off.status_code == 200, res_off.text
    assert res_off.json()["receipt"]["vision"]["masked_entities"].get("DOB") == 1


def test_demo_reocr_label_clarifies_detected_items_only():
    from pathlib import Path

    js = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(Path("demo/console").glob("*.js"))
    )
    html = Path("demo/console/index.html").read_text(encoding="utf-8")
    assert "detected items only" in js
    assert "detected items only" in html
    assert "Residual Leak" not in js
    assert "residual leak" not in html.lower()


def test_demo_vision_run_redacts_signature_above_signature_label():
    import io

    import httpx
    from PIL import Image, ImageDraw

    from demo.mock_upstream import app as mock_upstream_app
    from vaultproxy.vision.ocr import OcrLine
    from vaultproxy.vision.pipeline import encode_png_data_uri

    # White card with dark handwritten-style scribble directly above a "/Signature" label
    img = Image.new("RGB", (500, 260), "white")
    draw = ImageDraw.Draw(img)
    pts = [(260, 145), (285, 110), (310, 142), (340, 108), (370, 140), (410, 118), (440, 138)]
    draw.line(pts, fill="black", width=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    data_uri = encode_png_data_uri(buf.getvalue())

    ocr_lines = [OcrLine(text="T&R/Signature", bbox=(270, 165, 430, 195), confidence=0.92)]
    transport = httpx.ASGITransport(app=mock_upstream_app)

    async def _route_to_mock(self, req: httpx.Request, **kwargs):
        resp = await transport.handle_async_request(req)
        await resp.aread()
        return resp

    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VISION_REDACT_SIGNATURES", True),
        patch("vaultproxy.demo_api.extract_ocr_lines", return_value=ocr_lines),
        patch("httpx.AsyncClient.send", _route_to_mock),
    ):
        res = client.post(
            "/demo/vision-run",
            json={
                "image_data_uri": data_uri,
                "prompt": "Check signature",
                "proxy": True,
                "vision_enabled": True,
                "self_verify": True,
                "qr_scan": False,
                "redact_qr": False,
                "strict": False,
            },
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["receipt"]["vision"]["masked_entities"].get("SIGNATURE", 0) >= 1
    assert any(ent["type"] == "SIGNATURE" for ent in body["entities"])
