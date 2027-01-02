"""Repeatable single-command demo runner for Antardhan vision masking.

Usage:
    python demo/run_vision_demo.py demo/vision_samples/01_sample_bank_statement.png
    python demo/run_vision_demo.py --all
    python demo/run_vision_demo.py demo/vision_samples/02_sample_aadhaar_card.png --strict
    python demo/run_vision_demo.py demo/vision_samples/01_sample_bank_statement.png --upstream http://127.0.0.1:9
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from demo.mock_upstream import app as mock_upstream_app  # noqa: E402
from vaultproxy.config import settings  # noqa: E402
from vaultproxy.health import LAST_MASKED_REQUEST  # noqa: E402
from vaultproxy.server import app as proxy_app  # noqa: E402
from vaultproxy.vault import RequestVault  # noqa: E402
from vaultproxy.vision.detect import detect_entities_in_lines  # noqa: E402
from vaultproxy.vision.injection_scan import scan_prompt_injection  # noqa: E402
from vaultproxy.vision.mask import mask_image  # noqa: E402
from vaultproxy.vision.ocr import extract_ocr_lines  # noqa: E402
from vaultproxy.vision.pipeline import encode_png_data_uri  # noqa: E402
from vaultproxy.vision.qr_scan import scan_qr_codes  # noqa: E402
from vaultproxy.vision.verify import verify_masked_image  # noqa: E402


def _extract_masked_image_bytes(upstream_req_json: dict[str, Any]) -> bytes | None:
    for msg in reversed(upstream_req_json.get("messages", [])):
        content = msg.get("content")
        if isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "image_url":
                    url = part.get("image_url", {}).get("url", "")
                    if ";base64," in url:
                        return base64.b64decode(url.split(";base64,", 1)[1])
    return None


def run_single_demo(
    image_path: Path,
    *,
    out_dir: Path,
    strict: bool = False,
    upstream_url: str | None = None,
) -> int:
    if not image_path.exists():
        print(f"[FAIL] Demo image not found: {image_path}", file=sys.stderr)
        return 1

    raw_bytes = image_path.read_bytes()
    out_dir.mkdir(parents=True, exist_ok=True)
    masked_out_path = out_dir / f"{image_path.stem}_masked.png"

    print("\n==================================================================")
    print(f"VaultProxy Antardhan Vision Demo: {image_path}")
    print(f"Mode: strict={strict}, upstream={'local-mock' if not upstream_url else upstream_url}")
    print("==================================================================")

    t_total_start = time.perf_counter()

    # Local stage-by-stage breakdown for (a) and (b)
    t_ocr0 = time.perf_counter()
    ocr_lines = extract_ocr_lines(raw_bytes)
    t_ocr_ms = (time.perf_counter() - t_ocr0) * 1000.0

    print("\n(a) What OCR Found:")
    if not ocr_lines:
        print("  (no text segments detected)")
    for idx, line in enumerate(ocr_lines, start=1):
        print(
            f"  [{idx}] text={line.text!r} bbox={line.bbox} conf={line.confidence:.3f}"
        )

    t_det0 = time.perf_counter()
    entities = detect_entities_in_lines(ocr_lines)
    preview_vault = RequestVault()
    preview_masked_bytes, preview_counts, preview_values = mask_image(
        raw_bytes, entities, preview_vault
    )
    t_det_mask_ms = (time.perf_counter() - t_det0) * 1000.0

    # End-to-end proxy call (routes either to local mock_upstream ASGI or remote upstream_url)
    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Summarize the identifiers on this sample document."},
                    {"type": "image_url", "image_url": {"url": encode_png_data_uri(raw_bytes)}},
                ],
            }
        ],
        "stream": False,
    }

    captured_upstream_reply: dict[str, Any] = {}
    mock_transport = httpx.ASGITransport(app=mock_upstream_app)
    orig_async_send = httpx.AsyncClient.send

    async def _local_or_remote_send(req: httpx.Request, **kwargs: Any) -> httpx.Response:
        if upstream_url:
            async with httpx.AsyncClient(timeout=5.0) as ext_client:
                resp = await orig_async_send(ext_client, req, **kwargs)
        else:
            resp = await mock_transport.handle_async_request(req)
        await resp.aread()
        try:
            captured_upstream_reply.update(resp.json())
        except Exception:
            captured_upstream_reply["raw_text"] = resp.text
        return resp

    LAST_MASKED_REQUEST.clear()
    effective_upstream_base = upstream_url or "http://mock-upstream.local"

    t_proxy0 = time.perf_counter()
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "VISION_QR_SCAN", True),
        patch.object(settings, "VISION_SELF_VERIFY", True),
        patch.object(settings, "STRICT_MODE", strict),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "UPSTREAM_BASE_URL", effective_upstream_base),
        patch("httpx.AsyncClient.send", side_effect=_local_or_remote_send),
    ):
        client = TestClient(proxy_app, base_url="http://127.0.0.1:8000")
        # Silence mock_upstream's verbose base64 stderr dump during stage output
        with contextlib.redirect_stderr(io.StringIO()):
            proxy_resp = client.post("/v1/chat/completions", json=payload)
    t_proxy_ms = (time.perf_counter() - t_proxy0) * 1000.0

    # Save masked PNG bytes sent upstream if proxy produced them, else save preview masked bytes
    upstream_seen = dict(LAST_MASKED_REQUEST)
    sent_masked_bytes = _extract_masked_image_bytes(upstream_seen)
    final_masked_bytes = sent_masked_bytes or preview_masked_bytes
    masked_out_path.write_bytes(final_masked_bytes)

    print("\n(b) What Got Masked & Resulting Image Path:")
    print(f"  Counts: {preview_counts}")
    for ent in entities:
        tok = preview_vault.value_to_token.get(ent.text, "?")
        print(f"  - {tok} <- {ent.entity_type} {ent.text!r} at bbox={ent.bbox}")
    print(f"  Masked image saved to: {masked_out_path}")

    if proxy_resp.status_code != 200:
        print("\n(c) Masked Image & Upstream Request / Proxy Block:")
        print(f"  [BLOCKED / FAIL-CLOSED] Proxy returned HTTP {proxy_resp.status_code}")
        print(f"  Upstream called: {bool(captured_upstream_reply)}")
        print(f"  Proxy error body: {proxy_resp.text}")

        # Run local verifier + scanners so (e) and (f) still print clearly on strict blocks
        ver_local = verify_masked_image(final_masked_bytes, preview_values)
        qr_local = [f.to_report_dict() for f in scan_qr_codes(raw_bytes)]
        inj_local = [
            f.to_report_dict()
            for f in scan_prompt_injection("\n".join(line.text for line in ocr_lines))
        ]
        print("\n(d) Restored Final Response:")
        print("  (none - request failed closed before/at upstream)")
        print("\n(e) Self-Attack Verifier Residual-Leak Result:")
        print(
            f"  residual_leak_rate={ver_local.residual_leak_rate:.4f} ({ver_local.recovered}/{ver_local.total_masked} recovered)"
        )
        print("\n(f) QR & Prompt-Injection Flags:")
        print(f"  qr_flags={json.dumps(qr_local)}")
        print(f"  injection_flags={json.dumps(inj_local)}")
        total_ms = (time.perf_counter() - t_total_start) * 1000.0
        print(f"\n[TIMINGS] ocr={t_ocr_ms:.1f}ms detect+mask={t_det_mask_ms:.1f}ms proxy={t_proxy_ms:.1f}ms total={total_ms:.1f}ms")
        return 1

    print("\n(c) Masked Image Sent to Mock Upstream & Its Raw Response:")
    raw_up_content = (
        captured_upstream_reply.get("choices", [{}])[0]
        .get("message", {})
        .get("content", "")
    )
    leaked_into_upstream = [
        val for val in preview_values if val in json.dumps(upstream_seen)
    ]
    print(f"  Masked PNG size sent: {len(final_masked_bytes)} bytes")
    print(f"  Raw values leaked in upstream JSON: {leaked_into_upstream}")
    print(f"  Mock upstream raw assistant content (tokens only): {raw_up_content!r}")

    print("\n(d) Restored Final Response Received by Client:")
    restored_content = (
        proxy_resp.json().get("choices", [{}])[0].get("message", {}).get("content", "")
    )
    print(f"  HTTP {proxy_resp.status_code}: {restored_content!r}")

    report = json.loads(proxy_resp.headers.get("x-vault-report", "{}"))
    vision_rep = report.get("vision", {})

    print("\n(e) Self-Attack Verifier Residual-Leak Result:")
    print(
        f"  residual_leak_rate={vision_rep.get('residual_leak_rate')} "
        f"(full X-Vault-Report['vision']={json.dumps(vision_rep)})"
    )

    print("\n(f) QR & Prompt-Injection Flags:")
    print(f"  qr_flags={json.dumps(vision_rep.get('qr_flags', []))}")
    print(f"  injection_flags={json.dumps(vision_rep.get('injection_flags', []))}")

    total_ms = (time.perf_counter() - t_total_start) * 1000.0
    print(
        f"\n[TIMINGS] ocr={t_ocr_ms:.1f}ms detect+mask={t_det_mask_ms:.1f}ms "
        f"proxy_e2e={t_proxy_ms:.1f}ms total={total_ms:.1f}ms"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Single-command repeatable demo runner for Antardhan vision masking"
    )
    parser.add_argument(
        "image",
        nargs="?",
        default=None,
        help="Path to synthetic SAMPLE demo image",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all 3 demo images in demo/vision_samples/ sequentially",
    )
    parser.add_argument(
        "--out-dir",
        default="/tmp/vaultproxy_vision_demo",
        help="Directory to write masked output images",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Run proxy in STRICT_MODE=true (fail-closed on injection/leak)",
    )
    parser.add_argument(
        "--upstream",
        default=None,
        help="Optional upstream base URL to test remote network failure handling",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    if args.all:
        targets = sorted((REPO_ROOT / "demo" / "vision_samples").glob("*.png"))
        if not targets:
            print("[FAIL] No demo images found in demo/vision_samples/", file=sys.stderr)
            return 1
        rc = 0
        for target in targets:
            code = run_single_demo(
                target,
                out_dir=out_dir,
                strict=args.strict,
                upstream_url=args.upstream,
            )
            if code != 0:
                rc = code
        return rc

    if not args.image:
        parser.print_help()
        return 1

    return run_single_demo(
        Path(args.image),
        out_dir=out_dir,
        strict=args.strict,
        upstream_url=args.upstream,
    )


if __name__ == "__main__":
    sys.exit(main())
