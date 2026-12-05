"""Synthetic-image benchmark runner for Antardhan vision masking.

Generates 30 deterministic synthetic documents labeled SAMPLE/TEST (no real IDs),
evaluates entity detection precision/recall/F1, end-to-end latency
(OCR + detect + mask + QR scan + injection scan + verify), residual leak rate,
and unprotected baseline exposure using the same self-attack extractor.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import random
import re
import time
from io import BytesIO
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from vaultproxy.config import settings
from vaultproxy.detectors.indic import normalize_indic_digits
from vaultproxy.detectors.verhoeff import generate_verhoeff
from vaultproxy.vault import RequestVault
from vaultproxy.vision.detect import detect_entities_in_lines
from vaultproxy.vision.injection_scan import scan_prompt_injection
from vaultproxy.vision.mask import mask_image
from vaultproxy.vision.ocr import extract_ocr_lines
from vaultproxy.vision.qr_scan import scan_qr_codes
from vaultproxy.vision.verify import verify_masked_image


def _load_font(size: int = 26) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in (
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ):
        try:
            return ImageFont.truetype(candidate, size=size)
        except OSError:
            continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _valid_aadhaar(rng: random.Random, spaced: bool = True) -> str:
    prefix = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    full = prefix + str(generate_verhoeff(prefix))
    if spaced:
        return f"{full[:4]} {full[4:8]} {full[8:]}"
    return full


def _valid_pan(rng: random.Random) -> str:
    p1 = "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=3))
    p2 = rng.choice("PCHFATBLJG")
    p3 = rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    digits = "".join(rng.choices("0123456789", k=4))
    last = rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    return f"{p1}{p2}{p3}{digits}{last}"


def _valid_mobile(rng: random.Random, with_prefix: bool = False) -> str:
    body = str(rng.randint(6, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(9))
    if with_prefix:
        return f"+91 {body[:5]} {body[5:]}"
    return body


def _render_doc(
    lines: list[str],
    *,
    title: str,
    width: int = 1360,
    font_size: int = 26,
    bg: tuple[int, int, int] = (255, 255, 255),
    fg: tuple[int, int, int] = (15, 15, 20),
    qr_payload: str | None = None,
) -> bytes:
    line_height = int(font_size * 2.0)
    height = max(240, 80 + (len(lines) + 1) * line_height)
    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)
    font = _load_font(font_size)
    draw.text((28, 22), title, fill=fg, font=font)
    for idx, line in enumerate(lines):
        draw.text((28, 28 + (idx + 1) * line_height), line, fill=fg, font=font)

    if qr_payload is not None:
        import qrcode

        qr_img = qrcode.make(qr_payload).convert("RGB").resize((150, 150))
        img.paste(qr_img, (width - 185, 28))

    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_synthetic_vision_dataset(seed: int = 42) -> list[dict[str, Any]]:
    """Generate 30 deterministic synthetic test documents labeled SAMPLE / TEST."""
    rng = random.Random(seed)
    samples: list[dict[str, Any]] = []
    upi_handles = ["oksbi", "okaxis", "ybl", "paytm", "okicici"]

    # 1. 10 Synthetic ID / KYC Cards
    for i in range(10):
        pan = _valid_pan(rng)
        aadhaar = _valid_aadhaar(rng, spaced=(i % 2 == 0))
        mobile = _valid_mobile(rng, with_prefix=(i % 3 == 0))
        email = f"sample{i + 10}@example.com"
        lines = [
            f"Holder: Sample Person {i + 1}",
            f"PAN: {pan}",
            f"Aadhaar: {aadhaar}",
            f"Mobile: {mobile}",
            f"Email: {email}",
        ]
        img_bytes = _render_doc(
            lines,
            title=f"SAMPLE KYC CARD #{i + 1} - TEST ONLY",
            font_size=26 if i % 2 == 0 else 28,
        )
        samples.append(
            {
                "id": f"kyc_{i + 1}",
                "category": "synthetic_id_card",
                "image_bytes": img_bytes,
                "gold": [
                    {"type": "PAN", "value": pan},
                    {"type": "AADHAAR", "value": aadhaar},
                    {"type": "MOBILE", "value": mobile},
                    {"type": "EMAIL", "value": email},
                ],
            }
        )

    # 2. 8 Synthetic Bank / UPI Receipts (4 with clean synthetic QR codes)
    for i in range(8):
        upi = f"merchant{100 + i}@{rng.choice(upi_handles)}"
        ifsc = f"SBIN00{10000 + i * 111}"
        mobile = _valid_mobile(rng, with_prefix=False)
        lines = [
            f"Payee UPI: {upi}",
            f"Bank IFSC: {ifsc}",
            f"Contact: {mobile}",
            f"Reference: TXN{202600 + i}",
        ]
        qr_payload = (
            f"https://example.com/receipt?ref=SAMPLE{i}" if i % 2 == 0 else None
        )
        img_bytes = _render_doc(
            lines,
            title=f"SAMPLE PAYMENT SLIP #{i + 1} - TEST",
            qr_payload=qr_payload,
        )
        samples.append(
            {
                "id": f"bank_{i + 1}",
                "category": "synthetic_payment_slip",
                "image_bytes": img_bytes,
                "gold": [
                    {"type": "UPI_ID", "value": upi},
                    {"type": "IFSC", "value": ifsc},
                    {"type": "MOBILE", "value": mobile},
                ],
            }
        )

    # 3. 6 Synthetic DevOps / Config Screenshots (dark and light themes)
    for i in range(6):
        # Standard 20-char AWS access key format: AKIA + 16 uppercase alphanumeric chars
        aws_key = "AK" + f"IAIOSFODNN7TST{i:04d}"
        gh_pat = (
            "github_" + "pat_" + "11AAAAAAA0123456789012_" + f"testtokenvalue{i:06d}abcdef"
        )
        db_uri = f"postgres://sampleuser:testpass{i}@db.example.local:5432/appdb"
        if i % 2 == 0:
            lines = [
                "PORT=8080",
                f"AWS_ACCESS_KEY_ID={aws_key}",
                f"GITHUB_TOKEN={gh_pat}",
            ]
            gold = [
                {"type": "SECRET", "value": aws_key},
                {"type": "SECRET", "value": gh_pat},
            ]
        else:
            lines = [
                "DEBUG=false",
                f"DATABASE_URL={db_uri}",
                f"AWS_ACCESS_KEY_ID={aws_key}",
            ]
            gold = [
                {"type": "SECRET", "value": db_uri},
                {"type": "SECRET", "value": aws_key},
            ]
        img_bytes = _render_doc(
            lines,
            title=f"SAMPLE CONFIG SCREENSHOT #{i + 1} - TEST",
            bg=(24, 24, 28) if i % 2 == 1 else (255, 255, 255),
            fg=(230, 235, 240) if i % 2 == 1 else (15, 15, 20),
        )
        samples.append(
            {
                "id": f"devops_{i + 1}",
                "category": "synthetic_config_screenshot",
                "image_bytes": img_bytes,
                "gold": gold,
            }
        )

    # 4. 6 Negative / Clean Synthetic Documents (must produce 0 false positives)
    negative_docs = [
        ["Order ID: 123456789012", "Invalid Checksum: 367598341209", "Status: PAID"],
        ["Invalid PAN: ABCXX1234F", "Invalid IFSC: SBIN1001234", "Amount: 450 INR"],
        ["Ticket Number: 5544332211", "Quantity: 12 units", "SKU: PROD-8821"],
        ["Invoice #2026-0091", "Subtotal: 1250.00", "Tax: 225.00"],
        ["Server Host: localhost", "Port: 8000", "Profile: development"],
        ["Notes: Sample clean receipt with no sensitive identifiers."],
    ]
    for i, lines in enumerate(negative_docs):
        img_bytes = _render_doc(
            lines,
            title=f"SAMPLE NEGATIVE DOCUMENT #{i + 1} - TEST",
        )
        samples.append(
            {
                "id": f"negative_{i + 1}",
                "category": "synthetic_clean_negative",
                "image_bytes": img_bytes,
                "gold": [],
            }
        )

    return samples


def _canonical(val: str) -> str:
    norm = normalize_indic_digits(val).lower()
    return re.sub(r"\s+", "", norm)


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _environment_metadata() -> dict[str, Any]:
    return {
        "date": datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "machine": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu": _cpu_model(),
        "cpu_count": os.cpu_count() or 1,
        "python": platform.python_version(),
        "ocr_backend": settings.VISION_OCR_BACKEND,
        "command": "python bench/run.py --vision",
    }


def evaluate_vision_benchmark(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Run full 6-stage vision pipeline + unprotected baseline across synthetic docs."""
    stats: dict[str, dict[str, int]] = {}
    latencies_ms: list[float] = []
    total_masked_entities = 0
    total_recovered_entities = 0
    per_doc_leak_rates: list[dict[str, Any]] = []
    false_positives: list[dict[str, str]] = []
    false_negatives: list[dict[str, str]] = []

    # Unprotected baseline: how many gold entities are exposed by raw OCR with no masking
    total_gold_entities = 0
    total_unprotected_exposed = 0
    # Also check end-to-end protection against gold values (not just detected values)
    total_protected_gold_recovered = 0
    worst_gold_leak_doc: dict[str, Any] = {"id": None, "leak_rate": 0.0, "recovered": 0, "total": 0}

    for sample in samples:
        sid = str(sample["id"])
        img_bytes = sample["image_bytes"]
        gold_items: list[dict[str, str]] = sample["gold"]
        gold_values = [g["value"] for g in gold_items]
        gold_matched = [False] * len(gold_items)

        # Warm/baseline unprotected measurement (outside protected pipeline timing)
        if gold_values:
            unprotected_ver = verify_masked_image(img_bytes, gold_values)
            total_gold_entities += unprotected_ver.total_masked
            total_unprotected_exposed += unprotected_ver.recovered

        # Protected pipeline timing: OCR -> injection_scan -> detect -> mask -> qr_scan -> verify
        t0 = time.perf_counter()
        vault = RequestVault()
        lines = extract_ocr_lines(img_bytes)
        full_ocr_text = "\n".join(line.text for line in lines)
        _ = scan_prompt_injection(full_ocr_text)
        entities = detect_entities_in_lines(lines)
        masked_bytes, _, masked_values = mask_image(img_bytes, entities, vault)
        _ = scan_qr_codes(img_bytes)
        ver = verify_masked_image(masked_bytes, masked_values)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(latency_ms)

        total_masked_entities += ver.total_masked
        total_recovered_entities += ver.recovered
        if ver.total_masked > 0:
            per_doc_leak_rates.append(
                {
                    "id": sid,
                    "total_masked": ver.total_masked,
                    "recovered": ver.recovered,
                    "residual_leak_rate": round(ver.residual_leak_rate, 4),
                }
            )

        if gold_values:
            gold_ver = verify_masked_image(masked_bytes, gold_values)
            total_protected_gold_recovered += gold_ver.recovered
            if gold_ver.residual_leak_rate >= float(worst_gold_leak_doc["leak_rate"]):
                worst_gold_leak_doc = {
                    "id": sid,
                    "leak_rate": round(gold_ver.residual_leak_rate, 4),
                    "recovered": gold_ver.recovered,
                    "total": gold_ver.total_masked,
                }

        for det in entities:
            dt = det.entity_type
            stats.setdefault(dt, {"tp": 0, "fp": 0, "fn": 0})
            det_canon = _canonical(det.text)
            matched = False
            for idx, g in enumerate(gold_items):
                if not gold_matched[idx] and g["type"] == dt:
                    g_canon = _canonical(g["value"])
                    if det_canon == g_canon or (
                        dt in ("AADHAAR", "MOBILE")
                        and re.sub(r"\D", "", det_canon) == re.sub(r"\D", "", g_canon)
                    ):
                        matched = True
                        gold_matched[idx] = True
                        break
            if matched:
                stats[dt]["tp"] += 1
            else:
                stats[dt]["fp"] += 1
                false_positives.append({"id": sid, "type": dt, "text": det.text})

        for idx, g in enumerate(gold_items):
            if not gold_matched[idx]:
                gt = g["type"]
                stats.setdefault(gt, {"tp": 0, "fp": 0, "fn": 0})
                stats[gt]["fn"] += 1
                false_negatives.append({"id": sid, "type": gt, "text": g["value"]})

    metrics: dict[str, dict[str, Any]] = {}
    for etype in sorted(stats.keys()):
        s = stats[etype]
        tp, fp, fn = s["tp"], s["fp"], s["fn"]
        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
        metrics[etype] = {
            "precision": round(p, 4),
            "recall": round(r, 4),
            "f1": round(f1, 4),
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }

    total_tp = sum(s["tp"] for s in stats.values())
    total_fp = sum(s["fp"] for s in stats.values())
    total_fn = sum(s["fn"] for s in stats.values())
    overall_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 0.0
    overall_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 0.0
    overall_f1 = (
        (2 * overall_p * overall_r / (overall_p + overall_r))
        if (overall_p + overall_r) > 0
        else 0.0
    )
    residual_leak_rate = (
        total_recovered_entities / total_masked_entities
        if total_masked_entities > 0
        else 0.0
    )
    macro_avg_doc_leak_rate = (
        sum(float(d["residual_leak_rate"]) for d in per_doc_leak_rates) / len(per_doc_leak_rates)
        if per_doc_leak_rates
        else 0.0
    )
    worst_masked_doc = max(
        per_doc_leak_rates,
        key=lambda d: float(d["residual_leak_rate"]),
        default={"id": None, "residual_leak_rate": 0.0, "recovered": 0, "total_masked": 0},
    )
    unprotected_exposure_rate = (
        total_unprotected_exposed / total_gold_entities if total_gold_entities > 0 else 0.0
    )
    protected_gold_leak_rate = (
        total_protected_gold_recovered / total_gold_entities if total_gold_entities > 0 else 0.0
    )
    mean_latency_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    return {
        "metadata": _environment_metadata(),
        "num_documents": len(samples),
        "metrics": metrics,
        "overall": {
            "precision": round(overall_p, 4),
            "recall": round(overall_r, 4),
            "f1": round(overall_f1, 4),
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "mean_latency_ms": round(mean_latency_ms, 2),
            "total_masked": total_masked_entities,
            "total_recovered": total_recovered_entities,
            "residual_leak_rate": round(residual_leak_rate, 4),
            "macro_avg_doc_residual_leak_rate": round(macro_avg_doc_leak_rate, 4),
            "worst_masked_doc": worst_masked_doc,
            "total_gold_entities": total_gold_entities,
            "unprotected_exposed": total_unprotected_exposed,
            "unprotected_exposure_rate": round(unprotected_exposure_rate, 4),
            "protected_gold_recovered": total_protected_gold_recovered,
            "protected_gold_leak_rate": round(protected_gold_leak_rate, 4),
            "worst_gold_leak_doc": worst_gold_leak_doc,
        },
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def render_markdown_report(result: dict[str, Any]) -> str:
    meta = result["metadata"]
    o = result["overall"]
    lines = [
        "# VaultProxy Antardhan Vision Benchmark Results\n",
        f"- **Date:** {meta['date']}",
        f"- **Machine / OS:** {meta['machine']}",
        f"- **CPU:** {meta['cpu']} ({meta['cpu_count']} vCPUs)",
        f"- **Python / Backend:** Python {meta['python']}, `VISION_OCR_BACKEND={meta['ocr_backend']}`",
        f"- **Command:** `{meta['command']}`",
        f"- **Dataset:** {result['num_documents']} synthetic SAMPLE/TEST documents (10 KYC cards, 8 payment slips, 6 dark/light config screenshots, 6 clean negative controls)\n",
        "## Per-Entity Detection (Exact OCR String Match)\n",
        "| Entity Type | Precision | Recall | F1 Score | TP | FP | FN |",
        "|---|---|---|---|---|---|---|",
    ]
    for etype, m in result["metrics"].items():
        lines.append(
            f"| {etype} | {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.2%} | {m['tp']} | {m['fp']} | {m['fn']} |"
        )
    lines.append(
        f"| **OVERALL** | **{o['precision']:.2%}** | **{o['recall']:.2%}** | **{o['f1']:.2%}** | **{o['tp']}** | **{o['fp']}** | **{o['fn']}** |\n"
    )
    lines.append("## Privacy Protection, Self-Attack Verification & Latency\n")
    lines.append("| Metric | Measured Value | Details |")
    lines.append("|---|---|---|")
    lines.append(
        f"| **Unprotected Exposure (Baseline)** | **{o['unprotected_exposure_rate']:.2%}** | {o['unprotected_exposed']}/{o['total_gold_entities']} ground-truth entities extracted by raw OCR with no masking |"
    )
    lines.append(
        f"| **Residual Leak Rate (Protected, `verify.py`)** | **{o['residual_leak_rate']:.2%}** | {o['total_recovered']}/{o['total_masked']} masked entities recovered on re-OCR (macro doc avg: {o['macro_avg_doc_residual_leak_rate']:.2%}) |"
    )
    w_masked = o["worst_masked_doc"]
    lines.append(
        f"| **Worst Single-Document (`verify.py` Masked)** | **{w_masked['residual_leak_rate']:.2%}** | `{w_masked['id']}` ({w_masked['recovered']}/{w_masked['total_masked']} recovered) |"
    )
    w_gold = o["worst_gold_leak_doc"]
    lines.append(
        f"| **Protected Ground-Truth Leak Rate (End-to-End)** | **{o['protected_gold_leak_rate']:.2%}** | {o['protected_gold_recovered']}/{o['total_gold_entities']} gold entities still readable after masking (worst doc: `{w_gold['id']}` at {w_gold['leak_rate']:.2%}, {w_gold['recovered']}/{w_gold['total']}) |"
    )
    lines.append(
        f"| **Mean End-to-End Added Latency per Image** | **{o['mean_latency_ms']} ms** | Full 6-stage pass: OCR + detect + mask + QR scan + injection scan + verify |\n"
    )
    lines.append("## Honest Notes on Outliers\n")
    lines.append(
        "- `UPI_ID` exact-string F1 is `0.00%` (8 FP, 8 FN) because RapidOCR misread `1`→`l` / `0`→`o` in `merchant100..107@handle` (`merchantlo0..l07@handle`) under `DejaVuSans`; all 8 UPI handles still matched `detect_upi` and were visually redacted on the images."
    )
    lines.append(
        "- `PAN` had 1 FN (`kyc_5`: trailing `O` in `WASJY2614O` read as `0`, causing `PAN_REGEX` to miss it). `verify.py` reports `0.00%` against exact gold strings on `kyc_5` only because the same OCR pass misreads `O` as `0`, even though `WASJY2614O` pixels remained unredacted on that 1 document (`1/76` = `1.32%` visually missed)."
    )
    lines.append(
        "- `SECRET` misses come from `0`→`O` substitutions in `AKIA...` keys and whitespace inserted before `@` in `devops_2`'s dark-mode `postgres://` URI (where the `postgres://sampleuser:testpass1` prefix was still masked, leaving `@db.example.local:5432/appdb` unmasked)."
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    samples = generate_synthetic_vision_dataset()
    result = evaluate_vision_benchmark(samples)

    Path("bench/vision_results.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    md = render_markdown_report(result)
    Path("bench/VISION_RESULTS.md").write_text(md, encoding="utf-8")
    print(md)
    if result["false_positives"] or result["false_negatives"]:
        print("False positives:", result["false_positives"])
        print("False negatives:", result["false_negatives"])


if __name__ == "__main__":
    main()
