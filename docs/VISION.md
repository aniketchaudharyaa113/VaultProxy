# Antardhan Vision Masking (`vaultproxy/vision`)

**Antardhan** (Hindi/Sanskrit for *"disappearance"*) extends VaultProxy's local-first privacy proxy from text payloads to inline images (`image_url` base64 data URIs) in OpenAI-compatible chat completion requests. Sensitive identifiers vanish inside the image—replaced by opaque boxes and typed vault tokens such as `[PAN_1]` or `[AADHAAR_1]`—before any image leaves the host.

> **Default OFF (`VISION_ENABLED=False`).** When disabled, VaultProxy behaves identically to prior releases: `NON_TEXT_POLICY=block` still rejects image inputs with HTTP 400.

---

## 1. Pipeline Overview

When `VISION_ENABLED=True` and an incoming request contains an `image_url` content part, VaultProxy executes six local stages before forwarding the payload upstream:

1. **Decode & Size Check (`pipeline.py`)**: Validates inline `data:image/<fmt>;base64,...` data URIs against `VISION_MAX_IMAGE_BYTES` (default 5 MB) and rejects remote `http://`/`https://` URLs with HTTP 400 (never fetches remote images or forwards uninspected URLs).
2. **Local OCR (`ocr.py`)**: Normalizes EXIF orientation and alpha transparency, upscales small images so inter-word spacing is preserved, and extracts `(text, (x1, y1, x2, y2), confidence)` segments with character-level boxes when available.
3. **Rule Entity Detection (`detect.py`)**: Reuses VaultProxy's existing `run_rule_detectors` and `merge_spans` logic (Aadhaar with Verhoeff checksum, PAN, Indian mobile, email, IFSC, UPI ID, and secrets) and maps detected character spans onto pixel bounding boxes.
4. **Visual Redaction & Shared Vault (`mask.py`)**: Draws solid opaque rectangles over detected entity pixels and renders `RequestVault` tokens (`[PAN_1]`, `[AADHAAR_1]`, etc.) inside each box. Image tokens share the same per-request `RequestVault` as text tokens, so existing `restore.py` logic restores them automatically in JSON and SSE streaming replies.
5. **QR & Prompt-Injection Scans (`qr_scan.py`, `injection_scan.py`)**:
   - Decodes QR codes (using `pyzbar`, with OpenCV `QRCodeDetector` fallback when `libzbar` is absent), classifies payload types (`url`, `upi`, `uri`, `wifi`, `vcard`, `text`), and flags heuristically suspicious URLs in `X-Vault-Report`.
   - Scans OCR-extracted text against editable regex patterns in `vaultproxy/vision/constants.py` (`PROMPT_INJECTION_PATTERNS`) for prompt-injection phrases.
6. **Self-Attack Verification (`verify.py`)**: When `VISION_SELF_VERIFY=True`, runs OCR a second time on the masked PNG bytes and checks whether any original masked values from the vault can still be extracted. Computes `residual_leak_rate = recovered / total_masked`.

---

## 2. OCR Engine Choice

VaultProxy defaults to **`VISION_OCR_BACKEND=rapidocr`** (`rapidocr-onnxruntime` using bundled PP-OCRv4 ONNX CPU models):

- **Why not Tesseract by default?** Tesseract requires a separate OS binary (`tesseract-ocr`) and language packs (`tessdata`), which are often absent on minimal developer workstations and containers.
- **Why not EasyOCR by default?** EasyOCR requires PyTorch and CUDA/runtime libraries (~3–4 GB install footprint).
- **Why RapidOCR by default?** It installs via standard Python wheels (~40 MB runtime footprint), works offline with bundled ONNX models, runs on CPU, and provides character-level bounding boxes (`return_word_box=True`) for tight sub-line masking.

Optional backends `"tesseract"`, `"easyocr"`, and `"auto"` (prefers Tesseract if installed, otherwise RapidOCR, otherwise EasyOCR) are supported via `VISION_OCR_BACKEND`.

---

## 3. Fail-Closed Behavior & Error Handling

- **OCR / Detector / Verifier Failure**: VaultProxy never forwards an unmasked image on failure.
  - When `STRICT_MODE=True` or `NON_TEXT_POLICY=block` (default in `VAULT_PROFILE=production`), any OCR, detector, or verifier failure returns **HTTP 503** (`VaultProxy fail-closed`) and forwards nothing upstream.
  - When `STRICT_MODE=False` and `NON_TEXT_POLICY=allow`, the failed image part is replaced by a text notice (`"[Image omitted: vision inspection failed]"`) and `degraded=true` is set in `X-Vault-Report`.
- **Prompt Injection**:
  - When `STRICT_MODE=False`, detected patterns are flagged in `X-Vault-Report["vision"]["injection_flags"]` without silently stripping text from the image.
  - When `STRICT_MODE=True`, any detected prompt-injection phrase fails closed with **HTTP 503**.
- **Residual Leak Check**:
  - When `STRICT_MODE=True` and `residual_leak_rate > 0.0`, the request fails closed with **HTTP 503**.
  - When `STRICT_MODE=False`, the computed `residual_leak_rate` is reported in `X-Vault-Report["vision"]["residual_leak_rate"]`.

---

## 4. What It Explicitly Does NOT Do (Limitations)

- **OCR Accuracy Limits**: Low resolution, blur, skewed perspectives, decorative fonts, handwriting, and visually similar glyphs (`0`/`O`, `1`/`l`/`I`) can cause OCR errors or missed rule matches. Antardhan reduces accidental exposure; it is **not an assurance** of detecting every sensitive string inside an image.
- **No Unstructured Visual PII or Face Redaction**: Only structured identifiers matched by VaultProxy's deterministic rule detectors are masked inside images. Faces, handwritten signatures, stamps, and unstructured names/addresses inside images are not redacted.
- **Heuristic-Only QR Checking**: `qr_scan.py` performs basic v1 URL checks (non-`http(s)` schemes such as `javascript:`/`file:`, excessive encoding or `===` padding, redirect parameters, and nested schemes) and reports payload types for human review. This is a heuristic flag, **not a threat-intelligence verdict or security assurance**.
- **Heuristic-Only Prompt Injection Scanning**: `injection_scan.py` is regex pattern-matching over `PROMPT_INJECTION_PATTERNS` in `vaultproxy/vision/constants.py`, **not an ML classifier**. Paraphrased, multi-language, or obfuscated instructions may evade pattern matching.
- **No Remote Image Fetching**: Remote `http://`/`https://` `image_url` links are rejected with HTTP 400 when `VISION_ENABLED=True` to avoid SSRF and uninspected image forwarding.

---

## 5. Configuration Reference

| Name | Default | Meaning |
| :--- | :--- | :--- |
| `VISION_ENABLED` | `False` | Enable Antardhan vision masking on incoming `image_url` parts |
| `VISION_OCR_BACKEND` | `rapidocr` | OCR backend (`rapidocr`, `tesseract`, `easyocr`, or `auto`) |
| `VISION_SELF_VERIFY` | `True` | Re-run OCR on masked images to compute `residual_leak_rate` |
| `VISION_QR_SCAN` | `True` | Decode QR codes and report payload types / suspicious URL flags |
| `VISION_MAX_IMAGE_BYTES` | `5242880` | Maximum decoded image size in bytes (5 MB) |

### `X-Vault-Report` Header Extension

When `VISION_ENABLED=True` and one or more images are processed, `X-Vault-Report` includes a `vision` object alongside existing fields (`masked`, `degraded`, `gemma_used`, `slm_chunks`):

```json
{
  "masked": {"PAN": 1, "AADHAAR": 1},
  "degraded": false,
  "gemma_used": false,
  "slm_chunks": 1,
  "vision": {
    "images_processed": 1,
    "masked_entities": {"PAN": 1, "AADHAAR": 1},
    "residual_leak_rate": 0.0,
    "qr_flags": [],
    "injection_flags": []
  }
}
```

Raw QR payloads and raw OCR text are never included in `X-Vault-Report` or logs.

---

## 6. CLI Dry Run & Synthetic Image Benchmark

### Local CLI Dry Run

```bash
vaultproxy check --image path/to/sample_doc.png
vaultproxy check --image path/to/sample_doc.png --json --fail-on-secrets
```

### Synthetic Vision Benchmark

```bash
python -m bench.vision_run
# or:
python bench/run.py --vision
```

Generates 30 synthetic `SAMPLE` / `TEST` documents (synthetic ID cards, payment slips with synthetic QR codes, dark/light config screenshots, and clean negative controls — zero real documents) and writes local gitignored snapshots to `bench/vision_results.json` and `bench/VISION_RESULTS.md`.

Example measured run on 30 synthetic documents (RapidOCR + Rules + Self-Verify, regenerated with `python bench/run.py --vision`):
- **Exact-String Precision / Recall / F1**: **82.67%** / **81.58%** / **82.12%** (62 TP, 13 FP, 14 FN)
- **Per-Entity F1**: `AADHAAR` 100.00%, `EMAIL` 100.00%, `IFSC` 100.00%, `MOBILE` 100.00%, `PAN` 94.74% (1 OCR `O`→`0` miss), `SECRET` 58.33%, `UPI_ID` 0.00% exact-string (all 8 UPI IDs were detected and masked, but `DejaVuSans` `1`→`l` / `0`→`o` OCR substitutions changed the recognized string)
- **Known OCR Failure Modes**: Visually similar glyphs (`0`/`O`, `1`/`l`/`I`) and dark-mode whitespace insertion before `@` account for all misses on the synthetic set (`kyc_5` PAN trailing `O`→`0`, `AKIA...` `0`→`O`, `UPI_ID` `1`→`l` / `0`→`o`). Because `verify.py` uses the same OCR engine on the masked image, a value misread identically on both passes will not increment `residual_leak_rate` — treat `0.00%` as "not recovered by RapidOCR", not proof of zero visual exposure.
- **Unprotected Exposure (Baseline)**: **82.89%** (`63/76` ground-truth entities readable by raw OCR with no masking)
- **Residual Leak Rate**: **0.00%** (`0/75` masked entities recovered on re-OCR; `1/76` gold PAN missed visually on `kyc_5` due to `O`→`0` OCR read)
- **Mean End-to-End Added Latency**: **1631.73 ms** per image (OCR + detect + mask + QR scan + injection scan + verify)
