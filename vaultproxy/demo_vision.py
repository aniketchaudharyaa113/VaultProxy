"""Vision and PDF demo endpoints for the interactive VaultProxy console."""

from __future__ import annotations

import base64
import json
import re
import sys
import time
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse

from vaultproxy.config import build_upstream_url, settings
from vaultproxy.demo_common import (
    _CONSOLE_HTML_PATH,
    _VISION_SAMPLE_ALLOWLIST,
    _VISION_SAMPLES_DIR,
    _extract_reply_text,
    _require_demo_mode,
)
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.restore import restore_text
from vaultproxy.vault import RequestVault
from vaultproxy.vision import pdf as pdf_mod
from vaultproxy.vision.detect import detect_entities_in_lines
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import (
    VisionError,
    VisionOcrError,
    decode_image_rgb,
    extract_ocr_lines,
)
from vaultproxy.vision.pdf import decode_pdf_data_uri, is_pdf_data_uri
from vaultproxy.vision.pipeline import (
    VisionClientError,
    VisionReport,
    VisionSecurityError,
    decode_image_data_uri,
    encode_png_data_uri,
)
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.redact import detect_signatures, qr_findings_to_entities
from vaultproxy.vision.verify import verify_masked_image

vision_router = APIRouter(tags=["demo"])

_PDF_TEXT_PART_PREFIX_RE = re.compile(r"^\[PDF page \d+ text\]\n", re.DOTALL)


def _get_extract_ocr_lines() -> Any:
    """Resolve ``extract_ocr_lines`` via ``vaultproxy.demo_api`` so test patches apply."""
    demo_api_mod = sys.modules.get("vaultproxy.demo_api")
    if demo_api_mod is not None and hasattr(demo_api_mod, "extract_ocr_lines"):
        return demo_api_mod.extract_ocr_lines
    return extract_ocr_lines


@vision_router.get("/vision", response_class=HTMLResponse)
async def demo_vision_page() -> HTMLResponse:
    _require_demo_mode()
    if not _CONSOLE_HTML_PATH.is_file():
        raise HTTPException(status_code=404, detail="demo/console/index.html not found.")
    return HTMLResponse(
        content=_CONSOLE_HTML_PATH.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
    )


@vision_router.get("/vision-samples")
async def demo_vision_samples(request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    samples = []
    for filename, label in _VISION_SAMPLE_ALLOWLIST.items():
        path = _VISION_SAMPLES_DIR / filename
        if path.is_file():
            samples.append(
                {
                    "filename": filename,
                    "label": label,
                    "url": f"/demo/vision-samples/{filename}",
                    "bytes": path.stat().st_size,
                }
            )
    return {"samples": samples}


@vision_router.get("/vision-samples/{filename}")
async def demo_vision_sample_file(filename: str, request: Request) -> FileResponse:
    _require_demo_mode(request)
    if filename not in _VISION_SAMPLE_ALLOWLIST:
        raise HTTPException(status_code=404, detail="Unknown sample image.")
    path = _VISION_SAMPLES_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Sample image file not found on disk.")
    return FileResponse(path, media_type="image/png", filename=filename)


def _handle_demo_pdf_bytes_parts(
    pdf_parts: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str, int]:
    """Convert ``process_pdf_bytes_async`` output parts into demo UI page entries."""
    pdf_pages: list[dict[str, Any]] = []
    preview_parts: list[dict[str, Any]] = []
    first_masked_uri = ""
    first_masked_bytes = 0

    for idx, part in enumerate(pdf_parts, start=1):
        ptype = part.get("type")
        if ptype == "text":
            raw_text = str(part.get("text") or "")
            masked_text = _PDF_TEXT_PART_PREFIX_RE.sub("", raw_text, count=1)
            pdf_pages.append(
                {
                    "page": idx,
                    "mode": "text",
                    "masked_text": masked_text,
                }
            )
            preview_parts.append({"type": "text", "text": raw_text})
        elif ptype == "image_url":
            img_obj = part.get("image_url") or {}
            uri = str(img_obj.get("url") or "")
            nbytes = 0
            if "," in uri:
                try:
                    nbytes = len(base64.b64decode(uri.split(",", 1)[1]))
                except (ValueError, TypeError):
                    nbytes = 0
            if not first_masked_uri and uri:
                first_masked_uri = uri
                first_masked_bytes = nbytes
            pdf_pages.append(
                {
                    "page": idx,
                    "mode": "image",
                    "image_data_uri": uri,
                    "bytes": nbytes,
                }
            )
            preview_parts.append(
                {
                    "type": "image_url",
                    "image_url": {
                        "url": f"<MASKED PDF page {idx} PNG data:image/png;base64 ({nbytes} bytes)>"
                    },
                }
            )
    return pdf_pages, preview_parts, first_masked_uri, first_masked_bytes


@vision_router.post("/vision-run")
async def demo_vision_run(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    _require_demo_mode(request)

    image_data_uri = payload.get("image_data_uri") or payload.get("file_data_uri") or ""
    prompt = str(
        payload.get("prompt") or "Summarize the identifiers on this sample document."
    )
    proxy = bool(payload.get("proxy", True))
    vision_enabled = bool(payload.get("vision_enabled", True))
    self_verify = bool(payload.get("self_verify", True))
    qr_scan = bool(payload.get("qr_scan", True))
    redact_qr = bool(payload.get("redact_qr", settings.VISION_REDACT_QR))
    qr_policy = str(payload.get("qr_policy") or settings.VISION_QR_POLICY).strip().lower()
    if qr_policy not in {"redact", "block_suspicious", "block"}:
        raise HTTPException(
            status_code=400,
            detail="Invalid qr_policy. Allowed values are: redact, block_suspicious, block.",
        )
    strict = bool(payload.get("strict", False))

    if not isinstance(image_data_uri, str) or not image_data_uri.strip():
        raise HTTPException(status_code=400, detail="Please upload or select an image or PDF first.")

    is_pdf = is_pdf_data_uri(image_data_uri)
    try:
        raw_bytes = (
            decode_pdf_data_uri(image_data_uri, settings.VISION_MAX_IMAGE_BYTES)
            if is_pdf
            else decode_image_data_uri(image_data_uri, settings.VISION_MAX_IMAGE_BYTES)
        )
    except VisionClientError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    url = build_upstream_url(settings.UPSTREAM_BASE_URL, "chat/completions")
    t_total0 = time.perf_counter()

    # PDF path: always reuse process_pdf_bytes_async (no second masking path)
    if is_pdf:
        if not proxy:
            unprotected_part = {
                "type": "file",
                "file": {"filename": "upload.pdf", "file_data": image_data_uri},
            }
            unprotected_payload = {
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [{"type": "text", "text": prompt}, unprotected_part],
                    }
                ],
                "stream": False,
            }
            t_up0 = time.perf_counter()
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.post(url, json=unprotected_payload)
            except httpx.RequestError as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Upstream connection error ({type(exc).__name__}): {settings.UPSTREAM_BASE_URL}",
                ) from exc
            upstream_ms = (time.perf_counter() - t_up0) * 1000.0
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=resp.status_code,
                    detail=f"Upstream returned HTTP {resp.status_code}.",
                )
            reply_raw = _extract_reply_text(resp)
            total_ms = (time.perf_counter() - t_total0) * 1000.0
            preview_payload = {
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": prompt},
                            {
                                "type": "file",
                                "file": {
                                    "filename": "upload.pdf",
                                    "file_data": f"<UNMASKED PDF data URI, {len(raw_bytes)} raw bytes leaked>",
                                },
                            },
                        ],
                    }
                ],
            }
            return {
                "proxy_used": False,
                "vision_enabled": False,
                "content_kind": "pdf",
                "pdf_pages": [],
                "ocr_lines": [],
                "entities": [],
                "masked_image_data_uri": "",
                "masked_image_bytes": 0,
                "masked_prompt": prompt,
                "upstream_raw_reply": reply_raw,
                "restored_reply": reply_raw,
                "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
                "receipt": {
                    "masked": {},
                    "degraded": False,
                    "gemma_used": False,
                    "vision": {
                        "images_processed": 0,
                        "masked_entities": {},
                        "residual_leak_rate": 1.0,
                        "recovered": 0,
                        "total_masked": 0,
                        "qr_flags": [],
                        "injection_flags": [],
                    },
                },
                "timings_ms": {
                    "ocr": 0.0,
                    "detect_mask": 0.0,
                    "qr_injection": 0.0,
                    "verify": 0.0,
                    "upstream": round(upstream_ms, 2),
                    "restore": 0.0,
                    "total": round(total_ms, 2),
                },
            }

        if not vision_enabled:
            if strict or settings.effective_non_text_policy == "block":
                raise HTTPException(
                    status_code=400,
                    detail="PDF rejected: VISION_ENABLED is OFF and policy blocks uninspected PDFs.",
                )
            raise HTTPException(
                status_code=400,
                detail="Enable Antardhan Vision Masking toggle to inspect and redact PDFs.",
            )

        vault = RequestVault()
        prompt_spans = merge_spans(run_rule_detectors(prompt))
        masked_prompt = vault.mask_text(prompt, prompt_spans)
        report = VisionReport()
        page_results: list[pdf_mod.PdfPageResult] = []

        t_pdf0 = time.perf_counter()
        try:
            pdf_parts, pdf_degraded, gemma_used = await pdf_mod.process_pdf_bytes_async(
                raw_bytes,
                vault,
                report=report,
                strict_mode=strict,
                self_verify=self_verify,
                qr_scan=qr_scan,
                redact_qr=redact_qr,
                qr_policy=qr_policy,
                redact_visual_previews=True,
                page_results=page_results,
            )
        except VisionClientError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        except VisionSecurityError as exc:
            raise HTTPException(
                status_code=503, detail=f"VaultProxy fail-closed: {exc}"
            ) from exc
        except VisionOcrError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: {exc}",
            ) from exc
        except VisionError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: PDF processing failure ({exc}).",
            ) from exc
        pdf_ms = (time.perf_counter() - t_pdf0) * 1000.0

        pdf_pages, preview_parts, first_masked_uri, first_masked_bytes = (
            _handle_demo_pdf_bytes_parts(pdf_parts)
        )
        redacted_page_pngs: list[bytes] = []
        if page_results:
            pdf_pages = []
            for pr in page_results:
                entry: dict[str, Any] = {
                    "page": pr.page_number,
                    "mode": "text" if pr.mode == "text" else "image",
                    "masked_counts": dict(pr.masked_counts),
                }
                if pr.mode == "text":
                    entry["masked_text"] = pr.masked_text
                if pr.masked_image_bytes is not None:
                    png_uri = encode_png_data_uri(pr.masked_image_bytes)
                    entry["image_data_uri"] = png_uri
                    entry["bytes"] = len(pr.masked_image_bytes)
                    redacted_page_pngs.append(pr.masked_image_bytes)
                    if not first_masked_uri:
                        first_masked_uri = png_uri
                        first_masked_bytes = len(pr.masked_image_bytes)
                pdf_pages.append(entry)

        masked_pdf_uri = ""
        masked_pdf_bytes = 0
        if redacted_page_pngs:
            redacted_pdf_raw = pdf_mod.build_redacted_pdf_bytes(redacted_page_pngs)
            masked_pdf_uri = pdf_mod.encode_pdf_data_uri(redacted_pdf_raw)
            masked_pdf_bytes = len(redacted_pdf_raw)
        system_msg = {
            "role": "system",
            "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them.",
        }
        pdf_messages_to_upstream: list[dict[str, Any]] = []
        if vault.type_counts:
            pdf_messages_to_upstream.append(system_msg)
        pdf_messages_to_upstream.append(
            {
                "role": "user",
                "content": [{"type": "text", "text": masked_prompt}, *pdf_parts],
            }
        )
        upstream_payload = {
            "model": "gpt-4o",
            "messages": pdf_messages_to_upstream,
            "stream": False,
        }

        t_up0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=upstream_payload)
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Upstream connection error ({type(exc).__name__}) at {settings.UPSTREAM_BASE_URL}",
            ) from exc
        upstream_ms = (time.perf_counter() - t_up0) * 1000.0

        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Upstream returned HTTP {resp.status_code}.",
            )

        raw_reply = _extract_reply_text(resp)
        t_res0 = time.perf_counter()
        restored_reply = restore_text(raw_reply, vault)
        restore_ms = (time.perf_counter() - t_res0) * 1000.0
        total_ms = (time.perf_counter() - t_total0) * 1000.0

        preview_payload = {
            "model": "gpt-4o",
            "messages": [
                *([system_msg] if vault.type_counts else []),
                {
                    "role": "user",
                    "content": [{"type": "text", "text": masked_prompt}, *preview_parts],
                },
            ],
        }
        total_masked = sum(report.masked_entities.values())

        return {
            "proxy_used": True,
            "vision_enabled": True,
            "content_kind": "pdf",
            "pdf_pages": pdf_pages,
            "self_verify_enabled": self_verify,
            "qr_scan_enabled": qr_scan,
            "qr_policy": qr_policy,
            "ocr_lines": [],
            "entities": [],
            "masked_image_data_uri": first_masked_uri,
            "masked_image_bytes": first_masked_bytes,
            "masked_pdf_data_uri": masked_pdf_uri,
            "masked_pdf_bytes": masked_pdf_bytes,
            "masked_prompt": masked_prompt,
            "upstream_raw_reply": raw_reply,
            "restored_reply": restored_reply,
            "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
            "receipt": {
                "masked": dict(vault.type_counts),
                "degraded": pdf_degraded,
                "gemma_used": gemma_used,
                "vision": {
                    "images_processed": report.images_processed,
                    "masked_entities": dict(report.masked_entities),
                    "residual_leak_rate": round(report.residual_leak_rate, 4),
                    "recovered": 0,
                    "total_masked": total_masked,
                    "qr_flags": list(report.qr_flags),
                    "injection_flags": list(report.injection_flags),
                },
            },
            "timings_ms": {
                "ocr": 0.0,
                "detect_mask": round(pdf_ms, 2),
                "qr_injection": 0.0,
                "verify": 0.0,
                "upstream": round(upstream_ms, 2),
                "restore": round(restore_ms, 2),
                "total": round(total_ms, 2),
            },
        }

    # Bypass proxy completely to demonstrate raw unmasked leak vs Antardhan protection
    if not proxy:
        unprotected_payload = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": image_data_uri}},
                    ],
                }
            ],
            "stream": False,
        }
        t_up0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json=unprotected_payload)
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Upstream connection error ({type(exc).__name__}): {settings.UPSTREAM_BASE_URL}",
            ) from exc
        upstream_ms = (time.perf_counter() - t_up0) * 1000.0
        if resp.status_code != 200:
            raise HTTPException(
                status_code=resp.status_code,
                detail=f"Upstream returned HTTP {resp.status_code}.",
            )
        reply_raw = _extract_reply_text(resp)
        total_ms = (time.perf_counter() - t_total0) * 1000.0
        preview_payload = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"<UNMASKED image data URI, {len(raw_bytes)} raw bytes leaked>"
                            },
                        },
                    ],
                }
            ],
        }
        return {
            "proxy_used": False,
            "vision_enabled": False,
            "ocr_lines": [],
            "entities": [],
            "masked_image_data_uri": image_data_uri,
            "masked_image_bytes": len(raw_bytes),
            "masked_prompt": prompt,
            "upstream_raw_reply": reply_raw,
            "restored_reply": reply_raw,
            "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
            "receipt": {
                "masked": {},
                "degraded": False,
                "gemma_used": False,
                "vision": {
                    "images_processed": 0,
                    "masked_entities": {},
                    "residual_leak_rate": 1.0,
                    "recovered": 0,
                    "total_masked": 0,
                    "qr_flags": [],
                    "injection_flags": [],
                },
            },
            "timings_ms": {
                "ocr": 0.0,
                "detect_mask": 0.0,
                "qr_injection": 0.0,
                "verify": 0.0,
                "upstream": round(upstream_ms, 2),
                "restore": 0.0,
                "total": round(total_ms, 2),
            },
        }

    # Proxy ON + Vision OFF enforces policy
    if not vision_enabled:
        if strict or settings.effective_non_text_policy == "block":
            raise HTTPException(
                status_code=400,
                detail="Image rejected: VISION_ENABLED is OFF and policy blocks uninspected images.",
            )
        raise HTTPException(
            status_code=400,
            detail="Enable Antardhan Vision Masking toggle to inspect and redact images.",
        )

    vault = RequestVault()
    prompt_spans = merge_spans(run_rule_detectors(prompt))
    masked_prompt = vault.mask_text(prompt, prompt_spans)

    ocr_lines_out: list[dict[str, Any]] = []
    entities_out: list[dict[str, Any]] = []
    masked_bytes = b""
    masked_uri = ""
    entity_counts: dict[str, int] = {}
    masked_values: list[str] = []
    qr_flags: list[dict[str, Any]] = []
    injection_flags: list[dict[str, Any]] = []
    residual_leak_rate = 0.0
    recovered = 0
    degraded = False
    ocr_ms = 0.0
    detect_mask_ms = 0.0
    qr_inj_ms = 0.0
    verify_ms = 0.0

    try:
        t_ocr0 = time.perf_counter()
        ocr_lines = _get_extract_ocr_lines()(raw_bytes)
        ocr_ms = (time.perf_counter() - t_ocr0) * 1000.0
        ocr_lines_out = [
            {
                "text": line.text,
                "bbox": list(line.bbox),
                "confidence": round(line.confidence, 3),
            }
            for line in ocr_lines
        ]

        t_qi0 = time.perf_counter()
        full_ocr_text = "\n".join(line.text for line in ocr_lines)
        inj_findings = scan_prompt_injection(full_ocr_text)
        injection_flags = [
            {"image_index": 0, **flag.to_report_dict()} for flag in inj_findings
        ]
        qr_entities = []
        if qr_scan or redact_qr or qr_policy != "redact":
            qr_findings = scan_qr_codes(raw_bytes)
            qr_flags = [
                {"image_index": 0, **finding.to_report_dict()}
                for finding in qr_findings
            ]
            if qr_findings:
                has_suspicious_qr = any(f.suspicious for f in qr_findings)
                if qr_policy == "block":
                    raise VisionSecurityError(
                        "QR code detected and restricted by VISION_QR_POLICY=block."
                    )
                if qr_policy == "block_suspicious" and has_suspicious_qr:
                    raise VisionSecurityError(
                        "Suspicious QR code detected and restricted by VISION_QR_POLICY=block_suspicious."
                    )
                if strict and has_suspicious_qr:
                    raise VisionSecurityError(
                        "Suspicious QR code detected in image under STRICT_MODE."
                    )
            if redact_qr and qr_findings:
                img = decode_image_rgb(raw_bytes)
                qr_entities = qr_findings_to_entities(qr_findings, img.width, img.height)
                if len(qr_entities) < len(qr_findings):
                    if strict:
                        raise VisionSecurityError(
                            "QR code detected without bounding box; cannot redact safely under STRICT_MODE."
                        )
                    degraded = True
        qr_inj_ms = (time.perf_counter() - t_qi0) * 1000.0

        if strict and injection_flags:
            raise VisionSecurityError(
                "Potential prompt injection detected in image under STRICT_MODE."
            )

        t_dm0 = time.perf_counter()
        entities = detect_entities_in_lines(
            ocr_lines, include_labels=settings.VISION_LABEL_REDACTION
        )
        sig_entities = (
            detect_signatures(raw_bytes, ocr_lines)
            if settings.VISION_REDACT_SIGNATURES
            else []
        )
        all_entities = [*entities, *qr_entities, *sig_entities]
        masked_bytes, entity_counts, masked_values = mask_image(
            raw_bytes, all_entities, vault
        )
        masked_uri = encode_png_data_uri(masked_bytes)
        detect_mask_ms = (time.perf_counter() - t_dm0) * 1000.0

        entities_out = [
            {
                "type": ent.entity_type,
                "token": vault.value_to_token.get(ent.text, f"[{ent.entity_type}]"),
                "text": (
                    "[QR redacted]"
                    if ent.entity_type == "QR"
                    else (
                        "[Signature redacted]"
                        if ent.entity_type == "SIGNATURE"
                        else ent.text
                    )
                ),
                "bbox": list(ent.bbox),
                "confidence": round(ent.confidence, 3),
            }
            for ent in all_entities
        ]

        text_masked_values = [
            ent.text
            for ent in all_entities
            if ent.entity_type not in ("QR", "SIGNATURE", "FACE")
        ]
        t_ver0 = time.perf_counter()
        if self_verify and text_masked_values:
            ver = verify_masked_image(masked_bytes, text_masked_values)
            residual_leak_rate = ver.residual_leak_rate
            recovered = ver.recovered
            if strict and residual_leak_rate > 0.0:
                raise VisionSecurityError(
                    f"Vision self-verification detected residual leak rate {residual_leak_rate:.2f} under STRICT_MODE."
                )
        if self_verify and redact_qr and qr_entities:
            surviving_qrs = scan_qr_codes(masked_bytes)
            if surviving_qrs:
                recovered += len(surviving_qrs)
                total_checked = max(len(text_masked_values) + len(qr_entities), 1)
                residual_leak_rate = recovered / total_checked
                if strict:
                    raise VisionSecurityError(
                        "QR code remained readable after redaction under STRICT_MODE."
                    )
        verify_ms = (time.perf_counter() - t_ver0) * 1000.0

    except VisionSecurityError as exc:
        raise HTTPException(
            status_code=503, detail=f"VaultProxy fail-closed: {exc}"
        ) from exc
    except VisionError as exc:
        if strict:
            raise HTTPException(
                status_code=503,
                detail=f"VaultProxy fail-closed: Vision processing failure ({exc}).",
            ) from exc
        degraded = True

    user_content: list[dict[str, Any]] = [{"type": "text", "text": masked_prompt}]
    if degraded:
        user_content.append(
            {"type": "text", "text": "[Image omitted: vision inspection failed]"}
        )
        cloud_image_summary = "[Image omitted: vision inspection failed]"
    else:
        user_content.append({"type": "image_url", "image_url": {"url": masked_uri}})
        cloud_image_summary = f"<MASKED PNG data:image/png;base64 ({len(masked_bytes)} bytes)>"

    system_msg = {
        "role": "system",
        "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them.",
    }
    messages_to_upstream: list[dict[str, Any]] = []
    if vault.type_counts:
        messages_to_upstream.append(system_msg)
    messages_to_upstream.append({"role": "user", "content": user_content})

    upstream_payload = {
        "model": "gpt-4o",
        "messages": messages_to_upstream,
        "stream": False,
    }

    t_up0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(url, json=upstream_payload)
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"VaultProxy fail-closed: Upstream connection error ({type(exc).__name__}) at {settings.UPSTREAM_BASE_URL}",
        ) from exc
    upstream_ms = (time.perf_counter() - t_up0) * 1000.0

    if resp.status_code != 200:
        raise HTTPException(
            status_code=resp.status_code,
            detail=f"Upstream returned HTTP {resp.status_code}.",
        )

    raw_reply = _extract_reply_text(resp)
    t_res0 = time.perf_counter()
    restored_reply = restore_text(raw_reply, vault)
    restore_ms = (time.perf_counter() - t_res0) * 1000.0
    total_ms = (time.perf_counter() - t_total0) * 1000.0

    preview_payload = {
        "model": "gpt-4o",
        "messages": [
            *([system_msg] if vault.type_counts else []),
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": masked_prompt},
                    {"type": "image_url", "image_url": {"url": cloud_image_summary}},
                ],
            },
        ],
    }

    return {
        "proxy_used": True,
        "vision_enabled": True,
        "self_verify_enabled": self_verify,
        "qr_scan_enabled": qr_scan,
        "qr_policy": qr_policy,
        "ocr_lines": ocr_lines_out,
        "entities": entities_out,
        "masked_image_data_uri": masked_uri,
        "masked_image_bytes": len(masked_bytes),
        "masked_prompt": masked_prompt,
        "upstream_raw_reply": raw_reply,
        "restored_reply": restored_reply,
        "cloud_saw": json.dumps(preview_payload, indent=2, ensure_ascii=False),
        "receipt": {
            "masked": dict(vault.type_counts),
            "degraded": degraded,
            "gemma_used": False,
            "vision": {
                "images_processed": 0 if degraded else 1,
                "masked_entities": entity_counts,
                "residual_leak_rate": round(residual_leak_rate, 4),
                "recovered": recovered,
                "total_masked": len(masked_values),
                "qr_flags": qr_flags,
                "injection_flags": injection_flags,
            },
        },
        "timings_ms": {
            "ocr": round(ocr_ms, 2),
            "detect_mask": round(detect_mask_ms, 2),
            "qr_injection": round(qr_inj_ms, 2),
            "verify": round(verify_ms, 2),
            "upstream": round(upstream_ms, 2),
            "restore": round(restore_ms, 2),
            "total": round(total_ms, 2),
        },
    }
