# VaultProxy

> **Pre-release (`0.3.5`).** Not independently security-reviewed. Test with fake data first. Not legal advice; using it does not make a deployment compliant. **Not yet published on PyPI or npm** (install from GitHub). **There is no browser or editor extension.**

## Project Overview

- **Problem:** Developer prompts, tool-call arguments, retrieved documents, and screenshots frequently contain API keys, payment cards, and government IDs that leave the host when sent to cloud LLM providers.
- **Who it is for:** Developers and engineering teams integrating OpenAI-compatible, Anthropic Messages, OpenAI Responses, or Azure OpenAI APIs who want local-first redaction before outbound traffic leaves their machine.
- **What it does:** Runs a local HTTP proxy (plus a Python library and CLI) that masks supported identifiers and secrets with typed `[TYPE_N]` placeholders, inspects all request content parts via an allowlist, and restores original values in JSON and SSE streaming responses.

## Technical Explanation

```mermaid
sequenceDiagram
    participant App as Client App / SDK
    participant VP as VaultProxy (local)
    participant LLM as Upstream LLM Provider

    App->>VP: Request + VAULT_AUTH_TOKEN
    Note over VP: 1. Allowlist Content Inspector<br/>text, images, PDFs, tool_result, audio, unknown
    Note over VP: 2. Detectors & Antardhan Vision<br/>Unicode norm, 11 locale packs, QR/barcode, optional SLM
    Note over VP: 3. Ephemeral RequestVault<br/>stores [PAN_1] to original mapping
    VP->>LLM: Masked payload ([TYPE_N] only)
    LLM-->>VP: JSON or SSE stream with [TYPE_N]
    Note over VP: 4. Stream / JSON Restorer
    VP-->>App: Restored response + X-Vault-Report
```

- **Shared allowlist content inspector (`vaultproxy/content_inspector.py`):** Runs on `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and `/openai/deployments/{deployment}/chat/completions`. Recursively inspects `messages`, `input`, `system`, and `tool_result`. Text/plain files are decoded and masked; images and PDFs go through Antardhan Vision when `VISION_ENABLED=true`; audio, binary files, non-inline references, and unknown part `type` values are blocked under `NON_TEXT_POLICY=block` (production default, HTTP `400`) or `STRICT_MODE=true` (HTTP `503`), or omitted with `degraded=true` and `X-Vault-Warning` in non-strict `allow` mode.
- **Text detectors (`vaultproxy/detectors/`):** Normalize Unicode for detection only (zero-width/invisible `Cf` chars, full-width ASCII, NBSP, Unicode digits, guarded Cyrillic/Greek homoglyphs) with an offset map back to original characters. Locale packs are selected via `VAULT_LOCALES` (default `in,global`; `all` enables `in`, `global`, `us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`). Checksums validate Aadhaar (Verhoeff), GSTIN (mod-36), cards (Luhn), and IBAN (mod-97); ambiguous IDs require context cues. Optional Gemma SLM (`GEMMA_BACKEND=ollama|gemini`) extracts unstructured names/addresses when enabled.
- **Tool traffic & response restore:** JSON-decodes `tool_calls[].function.arguments`, `role: "tool"` content, and `function_call_output.output` before masking so escaped Unicode cannot bypass detection. Tool schemas (`tools[].function.parameters`) are preserved. `vaultproxy/restore.py` restores `[TYPE_N]` tokens split across SSE chunks on all routes.

| Entity Type | Matching Rule Summary |
| :--- | :--- |
| `AADHAAR` | 12-digit Indian Aadhaar (spaces/NBSP/hyphens/dots/newlines), Verhoeff-validated |
| `PAN` | 10-character Indian PAN (case-insensitive, spaced/hyphenated), 4th-char entity code |
| `GSTIN` | 15-character Indian GSTIN, valid state code, mod-36 check character |
| `CARD` | 13-19 digit Luhn-validated payment card (format match only) |
| `EPIC` / `PASSPORT` | Indian Voter ID (operational prefixes filtered) and Passport (context cue on ambiguous prefixes) |
| `MOBILE` / `IFSC` / `UPI_ID` | Indian mobile (with `+91`/`91`/`0`/dots), 11-char IFSC, common Indian PSP UPI handles |
| `EMAIL` | Standard `local@domain.tld` pattern |
| `SECRET` | AWS `AKIA`, GitHub `ghp_` and `github_pat_`, and `JWT` strings (plus other formats in `vaultproxy/detectors/secrets.py`) |
| `DENYLIST` | Exact literal strings configured via `VAULT_DENYLIST_EXACT` |

Details: [Developer Docs](docs/developers/README.md) · [Configuration Guide](docs/CONFIG.md) · [Threat Model](docs/THREAT_MODEL.md) · [Compatibility Guide](docs/COMPATIBILITY.md) · [Vision Guide](docs/VISION.md).

## Antardhan Vision (Images & PDFs)

Opt-in local inspection layer (`VISION_ENABLED=true`, default `false`). Run these commands in a **terminal shell** (bash/zsh/PowerShell), **not** inside the Python REPL (`>>>`).

> **Python version & Arch Linux note:** `rapidocr-onnxruntime>=1.3.0` (through `1.4.4`) requires **Python 3.10–3.12** (`Requires-Python >=3.6,<3.13`) and has no compatible release for Python 3.13 or 3.14 (installing `[vision]` or `[dev]` on Python 3.14 fails with `No matching distribution found for rapidocr-onnxruntime>=1.3.0`). On Arch Linux (and other PEP 668 distros), system-wide `pip` is blocked (`error: externally-managed-environment`), so install inside a Python 3.12 virtual environment:

```bash
# In your shell (creates an isolated Python 3.12 virtual environment):
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
# Without uv, use Python 3.12 directly:
# python3.12 -m venv .venv && source .venv/bin/activate && pip install "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
```

System packages needed for optional backends: `libzbar0` (QR decoding via `pyzbar`; OpenCV fallback runs when missing), `tesseract-ocr` (only if `VISION_OCR_BACKEND=tesseract`), and `poppler-utils` (only if `pypdfium2` is absent).

Verified capabilities (covered by `tests/vision/`):
- **Local OCR** (`rapidocr` default, optional `tesseract`/`easyocr`/`auto`) with 90/180/270-degree rotation retry, multilingual override (`VISION_OCR_LANGS`), and OCR-only label/char-box gap splitting for joined labels such as `PANABCPB1234F`.
- **Typed redaction boxes:** opaque black boxes labeled `[TYPE_N]` mapped into the shared `RequestVault` so response restoration works unchanged; optional label-based Name/Address/DOB redaction (`VISION_LABEL_REDACTION=true`, including two-column bare-label pairing such as `Student's Name` / `Guardian's Name`, bilingual stacked next-line labels such as `/Name`, `Father'sName`, and `Date of Birth`, and abbreviated multi-line addresses like `Perm. Add.` / `Pres. Add.`) and signature stroke redaction (`VISION_REDACT_SIGNATURES=true`, anchored on signature text labels, enabled in both core `pipeline.py` and `/demo/vision-run`).
- **QR codes & 1D/PDF417 barcodes:** decodes QR codes and barcodes (`CODE128`, `CODE39`, `EAN13`, `EAN8`, `UPCA`, `UPCE`, `I25`, `CODABAR`, `PDF417`) with multi-pass `pyzbar` (raw fast path plus `1x`/`2x` Otsu, CLAHE, and adaptive thresholding, with polygon/`2x` fallback for degenerate scanline rects) and OpenCV `QRCodeDetector` / `QRCodeDetectorAruco` fallback. If QR payload decoding fails, candidate quads (including OpenCV 3-corner detections) are verified with either perspective-warped 3-corner finder-pattern matching (`_has_three_finder_patterns`) or ultra-dense Secure QR isotropic 2D transition density (`_is_dense_qr_quad`), flagging real QRs as `suspicious=True` (`undecoded_qr`) while rejecting textured non-QR photos and solid redaction boxes. Checks URL/redirect/nested/prompt-injection/sensitive-data heuristics without logging raw payloads, blacks out QR/barcode boxes (`VISION_REDACT_QR=true`), and enforces `VISION_QR_POLICY` (`redact`, `block_suspicious`, or `block`).
- **Prompt-injection heuristics:** editable regex list in `vaultproxy/vision/constants.py` (pattern matching, not an ML classifier); `STRICT_MODE=true` blocks flagged images with HTTP `503`.
- **Re-OCR self-check (detected items only):** re-OCRs masked images and re-scans QR codes (`VISION_SELF_VERIFY=true`) to compute `residual_leak_rate` in `X-Vault-Report` for items that were detected and redacted.
- **PDFs:** extracts text layers (`pypdf`) and renders pages (`pypdfium2`/poppler) both to scan text-layer pages for QR codes/barcodes (enforcing `VISION_QR_POLICY` / `STRICT_MODE`) and to OCR scanned pages. On real proxy API routes, text-layer PDFs run rule detectors + optional Gemma SLM (label-based `NAME`/`DOB`/`ADDRESS` text-layer redaction is currently enabled only in `/demo/vision-run`). In `/demo/vision-run`, text-layer pages also render redacted PNG previews synced with `RequestVault` labels/entities and assemble a downloadable flattened image-only PDF (no original text layer, embedded XObjects, or metadata).
- **Opt-in face redaction:** `VISION_REDACT_FACES` defaults to `false` because headless OpenCV 5 omits Haar cascade XML; if enabled without `VAULT_FACE_CASCADE_PATH`, strict mode fails closed with HTTP `503` and non-strict mode reports `degraded=true`.

## How to Use It

### Proxy (OpenAI-compatible)

Run in a terminal shell (not the Python REPL). Core text-only VaultProxy supports Python 3.10+; use a virtual environment (Arch Linux blocks system-wide `pip` with `externally-managed-environment`). For `[vision]` or `[dev]`, pass `--python 3.12` as shown above.

```bash
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
vaultproxy init
# Edit .env: set UPSTREAM_BASE_URL (e.g. https://api.openai.com/v1) and UPSTREAM_API_KEY
vaultproxy doctor
vaultproxy run --host 127.0.0.1 --port 8000
```

Point your SDK at `http://127.0.0.1:8000/v1` and pass the `VAULT_AUTH_TOKEN` from `.env` as the client API key:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="<VAULT_AUTH_TOKEN>")
resp = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Sample PAN ABCPB1234F"}],
)
print(resp.choices[0].message.content)
```

### Docker

```bash
docker build -t vaultproxy:latest .
docker run --rm vaultproxy:latest check "Sample PAN ABCPB1234F"
# Start VaultProxy + bundled mock upstream for the Workbench UI:
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 \
  docker compose --profile demo up --build -d
```

### Python Library

```python
from vaultproxy import mask, restore, mask_image

masked, vault = mask("PAN ABCPB1234F, email alice@example.com")
print(masked)                  # PAN [PAN_1], email [EMAIL_1]
print(restore(masked, vault))  # original text

# With [vision] extra installed:
masked_png, img_vault, result = mask_image(open("sample.png", "rb").read())
```

### CLI (`check`, `scan`) & Pre-Commit Hook

```bash
vaultproxy check "PAN ABCPB1234F" --fail-on-secrets
vaultproxy check --fail-on-secrets --file a.txt b.txt
vaultproxy check --image demo/vision_samples/01_sample_bank_statement.png --json
vaultproxy scan . --fail-on-secrets
```

Add to `.pre-commit-config.yaml` (both `vaultproxy-scan` and `vaultproxy-check` inspect every staged file passed by `pre-commit`):

```yaml
repos:
  - repo: https://github.com/aniketchaudharyaa113/VaultProxy
    rev: main
    hooks:
      - id: vaultproxy-scan
      - id: vaultproxy-check
```

## Demonstration

The Workbench UI assets and 3 synthetic `SAMPLE` PNGs are packaged in the wheel (`share/vaultproxy/demo/`). Run locally with the bundled mock upstream:

```bash
# Terminal 1 (from a repo clone)
python3 -m uvicorn demo.mock_upstream:app --port 8001

# Terminal 2
UPSTREAM_BASE_URL="http://127.0.0.1:8001" DEMO_MODE=true VISION_ENABLED=true \
  GEMMA_BACKEND=off vaultproxy run --port 8000
```

Open `http://127.0.0.1:8000/demo` (or `/demo/vision`). `DEMO_MODE=true` is refused when `VAULT_PROFILE=production`. *(If `VAULT_AUTH_TOKEN` is set, the interface prompts you for it on data requests.)*

### How to Use the Demo Interface as a Check

Start the two terminals above, open `http://127.0.0.1:8000/demo`, and follow these checks in the browser (use fake/sample data first):

1. **Check images & PDFs (`Antardhan Vision` tab — default view):**
   - Click one of the 3 bundled synthetic `SAMPLE` buttons (`Bank Statement`, `Aadhaar Card`, `QR + Injection`) **or** drag-and-drop / upload / paste (`Ctrl+V`) an image (`PNG`/`JPEG`/`WebP`/`BMP`) or PDF (up to 5 MB, 20 pages max).
   - Keep **VaultProxy Active**, **Vision Masking**, **Self-Attack Re-OCR**, and **QR Detect & Restrict** checked, then click **Scan & Mask Image**.
   - Inspect the 3 columns to verify protection:
     - **1. Local Input & Detections:** original file, list of masked `[TYPE_N]` entities, and extracted OCR lines / processed PDF pages (stays on your machine).
     - **2. What Cloud Saw:** redacted PNG preview (or per-page redacted PNGs with collapsible masked text layer for PDFs) plus the tokenized raw upstream reply. Use **Download PNG** or **Download Redacted PDF** (flattened image-only PDF with no original text layer, embedded objects, or metadata) to inspect or share the cleaned copy.
     - **3. Restored Output & Audit:** restored reply, **Self-Attack Re-OCR Check (detected items only)**, **QR Code Restrict** status, **Prompt-Injection Scan**, per-stage latency tiles, and **Inspect X-Vault-Report JSON Receipt**.
   - To verify **blocking**: switch **QR Policy** between `Redact [QR_N]`, `Block Suspicious`, and `Block All QR`, or turn on **Strict Fail-Closed (503)** and re-run on `QR + Injection` — VaultProxy returns HTTP `503` instead of forwarding.
   - To compare **unprotected vs protected**: uncheck **VaultProxy Active** and re-run to see the raw image/text leak directly to the mock upstream.
2. **Check text prompts (`Live Text Proxy` tab):** pick a preset or paste fake PAN/Aadhaar/mobile/email/API keys, run the request, and verify column **2. What Cloud Saw** contains only `[TYPE_N]` tokens while **3. Restored Client Reply** restores your original text alongside the `X-Vault-Report` receipt.
3. **Other check tabs in the sidebar:**
   - **Cloud Leak Compare:** side-by-side **Proxy OFF** (raw PII leaked) vs **Proxy ON** (tokenized) run.
   - **Gemma SLM Layer:** compare rule-only vs hybrid SLM detection (when Ollama/Gemini is configured).
   - **Fail-Closed Safety:** simulate an SLM timeout to check degraded fallback vs HTTP `503` strict blocking.
   - **SSE Stream Trace:** step through how `[TYPE_N]` tokens split across streaming chunks are buffered and restored.
   - **Benchmark Suite:** view the repository's synthetic benchmark JSON outputs live.

### Verify It Actually Masks (Outside `/demo`)

With the two terminals above running, send a real OpenAI-compatible request with fake data and confirm both what came back and what reached the upstream:

```bash
# 1. Send a real proxy request and inspect X-Vault-Report (restored reply comes back to you)
curl -sS -i http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"My PAN is ABCPB1234F and email is alice@example.com"}],"stream":false}'

# 2. Confirm the upstream only received [PAN_1] and [EMAIL_1] (or read Terminal 1 stdout)
curl -sS http://127.0.0.1:8000/demo/last
```

Observed output: `X-Vault-Report: {"masked": {"EMAIL": 1, "PAN": 1}, "degraded": false, "gemma_used": false, "slm_chunks": 1}`, client receives the restored text, and `/demo/last` shows `"My PAN is [PAN_1] and email is [EMAIL_1]"`. *(If `VAULT_AUTH_TOKEN` is set, pass `-H "Authorization: Bearer <token>"` to both commands.)*

### Ready-to-Run Client Demo Scripts (`examples/`)

Use the bundled sample apps against the same running proxy (all use synthetic fake data and print `X-Vault-Report`):

```bash
bash examples/curl.sh               # Non-streaming + SSE streaming restore
node examples/node_fetch.mjs        # Node.js 18+ native fetch
python examples/python_openai_sdk.py  # Requires: pip install openai
```

See also [examples/python_langchain.py](examples/python_langchain.py), [examples/docker_one_command.sh](examples/docker_one_command.sh), and `tests/test_leak_scenarios.py` (6-scenario judge leak table) for additional checks.

Before/after outputs produced directly by `process_image_bytes` on bundled synthetic `SAMPLE` fixtures (fake data only):

![Antardhan Vision bank statement redaction before and after](docs/images/demo-bank-statement-redaction.png)

![Antardhan Vision QR and prompt injection redaction before and after](docs/images/demo-qr-injection-redaction.png)

## Tests and Results

> All numbers below come from **small synthetic datasets with mocked providers**, not real-world traffic or live vendor APIs.

### Judge Leak Scenarios (`PYTHONPATH=. python tests/test_leak_scenarios.py`)

| Scenario | Status | Upstream Leak | Log Leak | Client Reply | Details |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `prompt` | **PASS** | NONE | NONE | Restored | `masked={'SECRET': 1, 'EMAIL': 1, 'MOBILE': 1, 'AADHAAR': 1, 'PAN': 1}` |
| `retrieved_document` | **PASS** | NONE | NONE | Restored | `masked={'PAN': 1, 'EMAIL': 1, 'CARD': 1, 'GSTIN': 1}` |
| `tool_result` | **PASS** | NONE | NONE | Restored | `masked={'PAN': 1, 'MOBILE': 1, 'EMAIL': 1}` |
| `pdf` | **PASS** | NONE | NONE | Restored | `masked={'MOBILE': 1, 'EMAIL': 1, 'PAN': 1}` |
| `history_repeat` | **PASS** | NONE | NONE | Restored | `masked={'AADHAAR': 1, 'PAN': 1, 'MOBILE': 1, 'EMAIL': 1}` |
| `normal_request` | **PASS** | None (no PII) | None (no PII) | Unchanged | `masked={}` |

Summary: **6/6 PASS** (`STRICT_MODE=true`, `NON_TEXT_POLICY=block`, `GEMMA_BACKEND=off`, fake data only).

- **Route x content-type x mode leak matrix** ([`docs/LEAK_MATRIX.md`](docs/LEAK_MATRIX.md)): **96/96 PASS** across `chat`, `responses`, `messages`, and `azure` x 8 content types (`text`, `image`, `pdf`, `text_file`, `binary_file`, `audio`, `tool_result`, `unknown_type`) x `default`/`strict`/`production` with `VISION_ENABLED=true` (base64 decoded and forwarded images OCR'd).
- **Chat channel x entity leak matrix** ([`docs/LEAK_MATRIX.md`](docs/LEAK_MATRIX.md)): **124 PASS, 0 MISS, 2 N/A** on synthetic data (covers images on `chat` only).
- **Text rules benchmarks** (`bench/run.py`, synthetic datasets): Generated (`N=40`) 100.00% F1 (`0.17 ms`); Held-Out v1 (`N=5`, too small to generalize) 100.00% F1 (`0.08 ms`); Challenging v2 (`N=40`) 100.00% F1 (`0.07 ms`); Extended v3 (`N=26`) 100.00% F1 (`0.05 ms`).
- **Worldwide packs** ([`bench/WORLDWIDE_RESULTS.md`](bench/WORLDWIDE_RESULTS.md)): 52 synthetic positives, 44 hard negatives.
- **Vision benchmarks**: upright synthetic `SAMPLE` docs ([`bench/VISION_RESULTS.md`](bench/VISION_RESULTS.md), `N=30`) and degraded images ([`bench/VISION_DEGRADED_RESULTS.md`](bench/VISION_DEGRADED_RESULTS.md), `N=30`).

## Reproduce

Run in a terminal shell (requires Python 3.12 for `[dev]`/`[vision]`; Python 3.13/3.14 are unsupported by `rapidocr-onnxruntime>=1.3.0`):

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
uv venv --python 3.12 .venv && source .venv/bin/activate
uv pip install -e ".[dev]"
ruff check .
mypy vaultproxy
pytest
bash scripts/smoke.sh
bash scripts/verify_production.sh
python bench/run.py
PYTHONPATH=. python tests/test_content_inspector_matrix.py
PYTHONPATH=. python tests/test_leak_matrix.py
PYTHONPATH=. python tests/test_leak_scenarios.py
```

## Known Limitations

- **Protected boundary is the model provider:** VaultProxy masks outbound requests going *to* the upstream LLM provider. Original values are restored into replies and tool-call arguments on the client side, so downstream tools and client applications receive real unmasked data.
- **Model-generated private data is not checked:** response restoration only substitutes `[TYPE_N]` tokens recorded in the request's `RequestVault`; new sensitive values generated by the model itself pass straight through to the client (verified on `/v1/chat/completions` with a mocked upstream reply containing a fresh fake PAN).
- **Client `Authorization` header dropped when `UPSTREAM_API_KEY` is empty:** bring-your-own-key pass-through is not enabled; `clean_headers` and the generic LLM route omit the caller's `Authorization` header unless `UPSTREAM_API_KEY` is configured on the proxy.
- **Regex and OCR detection can miss data:** blur, low contrast, skew, small text, or misreads (`1`/`l`, `0`/`O`), as well as non-prefixed keys outside `.env`/config assignments, unlisted UPI handles, and narrative context clues, can leave sensitive values unmasked.
- **ID card photos are not fully redacted.** Unlabelled names, unlabelled handwritten signatures, faces (off by default), standalone printed card IDs without checksum/label rules (such as issue/expiry dates or institution roll/card codes), and very small or low-resolution QR codes/barcodes that fail both decoding and 3-corner finder verification can remain visible.
- **Images off by default:** `VISION_ENABLED` defaults to `false`; in non-strict development `allow` mode, legacy `image_url` parts pass through with only `X-Vault-Warning` (`NON_TEXT_POLICY=block` / production blocks them).
- **Face redaction off by default:** `VISION_REDACT_FACES=false` because headless OpenCV 5 omits Haar cascade XML (`VAULT_FACE_CASCADE_PATH` required to enable).
- **Not published on PyPI or npm:** packaging recipes under `packaging/` are experimental/unpublished templates (see [docs/PACKAGING.md](docs/PACKAGING.md)).
- **New routes not tested live:** `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI routes are tested with mocked upstreams, not live vendor APIs. Presidio and Gemma SLM inference are not exercised in CI.
- **Plain HTTP transport:** binds `127.0.0.1`; terminate TLS at a reverse proxy before exposing on a network.

## 6. Configuration Reference

<details>
<summary>All environment settings and defaults (validated against <code>vaultproxy/config.py</code> by <code>tests/test_docs_vs_code.py</code>)</summary>

| Name | Default | Meaning |
| :--- | :--- | :--- |
| `UPSTREAM_BASE_URL` | `http://localhost:8001` | Upstream OpenAI-compatible API base URL |
| `UPSTREAM_API_KEY` | `""` | Upstream API key header forwarded by the proxy |
| `VAULT_PROFILE` | `development` | Operating profile (`development` or `production`) |
| `VAULT_AUTH_TOKEN` | `""` | Client bearer auth token (required in production, >= 24 chars) |
| `GEMMA_BACKEND` | `off` | SLM detection backend (`off`, `ollama`, or `gemini`) |
| `STRICT_MODE` | `False` | Fail-closed mode (HTTP 503 on inspection/SLM failures) |
| `DEMO_MODE` | `False` | Enables `/demo/*` Workbench endpoints (refused in production) |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama service base URL |
| `GEMMA_MODEL` | `gemma4:e2b` | Model identifier used for SLM detection |
| `GEMMA_AUTODISCOVER` | `False` | Auto-discover first available Ollama model if configured model is missing |
| `GEMINI_API_KEY` | `""` | Google Gemini API key when `GEMMA_BACKEND=gemini` |
| `GEMMA_TIMEOUT_SECONDS` | `8.0` | Timeout in seconds for an individual SLM call |
| `GEMMA_QUEUE_TIMEOUT_SECONDS` | `2.0` | Max queue wait time in seconds for an SLM slot |
| `GEMMA_CONCURRENCY_LIMIT` | `4` | Maximum concurrent SLM inference requests |
| `GEMMA_CIRCUIT_BREAKER_FAILURES` | `3` | Consecutive SLM failures before opening circuit breaker |
| `GEMMA_CIRCUIT_BREAKER_COOLDOWN_SECONDS` | `30.0` | Circuit breaker cooldown before half-open probe |
| `GEMMA_KEEP_ALIVE` | `5m` | Ollama model keep-alive duration |
| `GEMMA_TEMPERATURE` | `0.0` | Sampling temperature for SLM entity extraction |
| `GEMMA_MAX_TOKENS` | `512` | Max token budget for SLM JSON response |
| `NON_TEXT_POLICY` | `""` | Non-text policy (`allow` or `block`; empty defaults by profile) |
| `MAX_BODY_BYTES` | `10485760` | Maximum incoming request body size in bytes (10MB) |
| `MAX_RESPONSE_BYTES` | `10485760` | Maximum non-streaming upstream response size in bytes (10MB; returns HTTP 502 if exceeded) |
| `REQUEST_TIMEOUT_SECONDS` | `60.0` | Total upstream request timeout in seconds |
| `MAX_CONCURRENT_REQUESTS` | `50` | Maximum concurrent in-flight requests before HTTP 429 |
| `VISION_ENABLED` | `False` | Enable Antardhan vision/PDF inspection |
| `VISION_OCR_BACKEND` | `rapidocr` | Local OCR backend (`rapidocr`, `tesseract`, `easyocr`, or `auto`) |
| `VISION_OCR_LANGS` | `""` | OCR language override (empty auto-selects from `VAULT_LOCALES`) |
| `VISION_SELF_VERIFY` | `True` | Re-OCR masked images and re-scan QRs for residual leaks |
| `VISION_QR_SCAN` | `True` | Decode and heuristically flag QR code payloads |
| `VISION_REDACT_QR` | `True` | Black out detected QR code regions |
| `VISION_QR_POLICY` | `redact` | QR restriction policy (`redact`, `block_suspicious`, or `block`) |
| `VISION_LABEL_REDACTION` | `True` | Redact labeled Name, Address, and DOB fields in OCR output |
| `VISION_REDACT_FACES` | `False` | Opt-in face/ID-photo redaction (`VAULT_FACE_CASCADE_PATH`; fails closed in `STRICT_MODE`) |
| `VISION_REDACT_SIGNATURES` | `True` | Redact signature strokes anchored near signature labels |
| `VISION_CONCURRENCY_LIMIT` | `2` | Maximum concurrent image/PDF inspections off the event loop |
| `VISION_MAX_IMAGE_BYTES` | `5242880` | Maximum decoded image size in bytes (5MB) |
| `VAULT_LOCALES` | `in,global` | Comma-separated detector locale packs (or `all`) |
| `PRESIDIO_ENABLED` | `False` | Enable optional Microsoft Presidio detector backend |
| `VAULT_ALLOWLIST_EXACT` | `""` | Comma-separated exact strings excluded from rule masking |
| `VAULT_DENYLIST_EXACT` | `""` | Comma-separated exact strings always masked as `DENYLIST` |

</details>

## 7. License & Security

[LICENSE](LICENSE) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)
