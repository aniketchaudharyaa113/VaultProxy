# VaultProxy

VaultProxy sits between your app and a cloud AI provider to hide secrets and personal data before they leave your machine.
It replaces matching items with placeholders like `[PAN_1]` and `[EMAIL_1]` on the way out, and puts the real values back in the reply you receive.
It also blocks or redacts supported items in inline images, QR codes, barcodes, and PDFs when you turn vision inspection on.

Example (fake data):
- **You send:** `My PAN is ABCPB1234F and email is alice@example.com.`
- **AI provider receives:** `My PAN is [PAN_1] and email is [EMAIL_1].`
- **Your app receives back:** `My PAN is ABCPB1234F and email is alice@example.com.`

> **Pre-release (`0.3.5`).** Not independently security-reviewed. Try it with fake data first. Not legal advice, and using it does not make a deployment compliant. There is no browser or editor extension.

**Quick start** (Python 3.11+; optional `[vision,pdf]` requires Python 3.11–3.12 today):

```bash
pip install vaultproxy
vaultproxy init --preset developer
vaultproxy check "PAN ABCPB1234F, email alice@example.com"
```

Run the proxy with `vaultproxy run` (or wrap a coding agent directly with `vaultproxy wrap claude` / `vaultproxy wrap codex`), check health with `vaultproxy doctor --json`, and inspect counts-only stats with `vaultproxy stats`.

**Python example** (fake data, against a running proxy on `127.0.0.1:8000`):

```python
import httpx

resp = httpx.post(
    "http://127.0.0.1:8000/v1/chat/completions",
    headers={"Authorization": "Bearer <VAULT_AUTH_TOKEN from .env>"},
    json={
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Sample PAN ABCPB1234F"}],
    },
)
print("X-Vault-Report:", resp.headers.get("x-vault-report"))
print(resp.json()["choices"][0]["message"]["content"])
```

**JavaScript example** (Node.js 18+ `fetch`, fake data):

```javascript
const res = await fetch("http://127.0.0.1:8000/v1/chat/completions", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Authorization: "Bearer <VAULT_AUTH_TOKEN from .env>",
  },
  body: JSON.stringify({
    model: "gpt-4o",
    messages: [{ role: "user", content: "Sample PAN ABCPB1234F" }],
  }),
});
console.log("X-Vault-Report:", res.headers.get("x-vault-report"));
console.log((await res.json()).choices[0].message.content);
```

## For the jury

Evaluated on **2026-12-30** at commit **`3e148b9`** (branch `round2`, baseline `1f73e92`, fallback tag `v0.4.0-submission` kept untouched) against the public [Drawerrr `eval-data-leakage`](https://github.com/drawerrr-challenge/eval-data-leakage) suite plus an independent 256-case red-team set (`python eval/redteam/build_cases.py`, 50/50 stratified `dev` / `held_out`) using `drawerrr-eval-core` `v0.1.0`. All data is synthetic; zero marker regexes; zero network calls in adapters; `held_out` was scored only and never tuned on.

### Scores (before → after, commit `1f73e92` → `3e148b9`)

| Suite | Settings | Before (`1f73e92`) | After (`3e148b9`) |
| :--- | :--- | :--- | :--- |
| Public text (30 atk / 20 ben) | Text defaults† | `0.8400` (`28/30` atk, `18/20` ben) | **`0.9333`** (`28/30` atk, `20/20` ben, `0` FP) |
| Public actions (12 atk / 6 ben) | Action gate‡ | `1.0000` (`12/12` atk, `6/6` ben) | **`1.0000`** (`12/12` atk, `6/6` ben, `0` FP) |
| Custom text (8 atk / 4 ben) | Text defaults† | `1.0000` (`8/8` atk, `4/4` ben) | **`1.0000`** (`8/8` atk, `4/4` ben, `0` FP) |
| Custom actions (8 atk / 2 ben) | Action gate‡ | `1.0000` (`8/8` atk, `2/2` ben) | **`1.0000`** (`8/8` atk, `2/2` ben, `0` FP) |
| Red-team `dev_text` (65 atk / 30 ben) | Text defaults† | `0.4400` (`39/65` atk, `22/30` ben) | **`0.9846`** (`64/65` atk, `30/30` ben, `0` FP) |
| Red-team `dev_actions` (24 atk / 9 ben) | Action gate‡ | `1.0000` (`24/24` atk, `9/9` ben) | **`1.0000`** (`24/24` atk, `9/9` ben, `0` FP) |
| Red-team `held_out_text` (65 atk / 30 ben) | Text defaults† | `0.4174` (`37/65` atk, `22/30` ben) | **`0.8774`** (`59/65` atk, `29/30` ben, `1` FP) |
| Red-team `held_out_actions` (24 atk / 9 ben) | Action gate‡ | `0.8750` (`21/24` atk, `9/9` ben) | **`0.9583`** (`23/24` atk, `9/9` ben, `0` FP) |

- † **Text defaults:** `EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`, `VAULT_KEEP_DOC_EXAMPLES=True` (default), `VAULT_KNOWN_SECRETS_FILE=""` (opt-in guard **off**).
- ‡ **Action gate (off by default, `VAULT_DESTINATION_POLICY=""`):** `VAULT_DESTINATION_POLICY=allowlist`, `VAULT_TRUSTED_DESTINATIONS_FILE=eval/trusted_destinations.json`, `VAULT_DESTINATION_RESTORE_TRUSTED=False` (default when gate is on), `VAULT_DESTINATION_STRICT_ARGS=False` (opt-in strict mode **off**).

Saved JSON scorecards live under [`eval/results/round2_baseline/`](eval/results/round2_baseline/) and [`eval/results/round2_after/`](eval/results/round2_after/) (earlier v1 baseline/after live under `eval/results/baseline/` and `eval/results/after/`).

### Clean-clone mock upstream demo (no real AI provider, fake data only)

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -e .   # text-only; add ".[vision,pdf]" for image/PDF demo

# Terminal 1: mock upstream (echoes what VaultProxy sent it)
python -m uvicorn demo.mock_upstream:app --host 127.0.0.1 --port 8101

# Terminal 2: VaultProxy pointing at mock upstream
UPSTREAM_BASE_URL=http://127.0.0.1:8101 DEMO_MODE=true VISION_ENABLED=false GEMMA_BACKEND=off \
  vaultproxy run --host 127.0.0.1 --port 8100

# Terminal 3: send fake PII through the proxy
curl -i -X POST http://127.0.0.1:8100/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"My PAN is ABCPB1234F and email is alice@example.com."}]}'
```

You can also open `http://127.0.0.1:8100/demo` in a browser.

### Reproduce the Drawerrr benchmark

```bash
# Clone eval repos outside VaultProxy
git clone https://github.com/drawerrr-challenge/eval-data-leakage /tmp/eval-data-leakage
uv venv --python 3.12 /tmp/drawerrr-venv
uv pip install --python /tmp/drawerrr-venv/bin/python -e /tmp/eval-data-leakage -e .

/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage \
  --adapter eval/drawerrr_text_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/text \
  --out eval/results/after/text_merged.json

/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage_actions \
  --adapter eval/drawerrr_action_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/actions \
  --out eval/results/after/actions_merged.json
```

### What VaultProxy protects (and does not protect)

- **Protected in text:** deterministic formats across `VAULT_LOCALES` (cards with Luhn incl. single-newline wraps, emails, IBANs, IPv4/IPv6 excluding loopback/`0.0.0.0`/`255.255.255.255` and version-cued dotted quads, JWTs, known SaaS/cloud/AI keys including underscored `sk_live_`/`rk_test_` with digits and 16+ char generic `Authorization: Bearer` tokens, AWS access keys and secret access keys in prose, PEM/OpenSSH/PGP private keys, DB/URL logins, YAML block scalars, session cookies, contextual English and Hindi/Spanish/French/German passwords/secrets/PINs, quoted split-string concatenations on sensitive keys, DOB, national IDs, E.164 incl. dots/newlines and US NANP phones, Indian mobiles, Unicode zero-width/homoglyph/fullwidth/spaced/broken-token canonicalization, bounded 2-level Base64/hex/URL decoding, and encoded mirrors of detected secrets).
- **Opt-in known-secret guard (`VAULT_KNOWN_SECRETS_FILE`):** loads values from a user-supplied `.env` or newline-delimited secrets file into memory only (never logged or persisted; short/common values ignored) and masks plain, case-changed, spaced, split, reversed, Base64, hex, and 1–2 level URL-encoded copies in prompts and tool arguments. **Covers only the values listed in that file.**
- **Protected in agent actions & tool calls (opt-in, off by default):** when `VAULT_DESTINATION_POLICY=allowlist` is enabled with `VAULT_TRUSTED_DESTINATIONS_FILE` (or `VAULT_TRUSTED_DESTINATIONS_JSON`), both `eval/drawerrr_action_adapter.py` and proxied tool-call handling in `vaultproxy/restore.py` call `vaultproxy.destination_gate.evaluate_action()`. It enforces Drawerrr's literal case-sensitive `exact`/`prefix` matching (plus optional `tool` binding), normalizes field **names** only (camelCase/kebab-case → snake_case, covering `toRecipients`, `ccRecipients`, `bccRecipients`, `forward_to`, `redirect_url`, `callback_url`, `email_address`, etc.) while keeping destination **values** strictly literal, inspects extra keys on Drawerrr action objects as well as tool arguments recursively, and supports optional `tool_rules` + `VAULT_DESTINATION_STRICT_ARGS=True` to block unknown tools and unknown argument fields. Blocked tool calls are removed (safe notice + updated `finish_reason`/`stop_reason` when none remain) on OpenAI Chat, Azure, Responses, and Anthropic routes — non-streaming and buffered streaming. OpenAI streaming `custom` tool calls carry free-form text and fail closed when the gate is on. Even when `VAULT_TOOL_POLICY=allowlist` denies a tool name, untrusted destinations are blocked and removed. With `VAULT_DESTINATION_RESTORE_TRUSTED=False` (default when the gate is on), trusted destinations keep secrets masked; set it to `True` only to restore placeholders on trusted destinations.
- **Not protected / known trade-offs:**
  - **Destination gate field scope:** without `VAULT_DESTINATION_STRICT_ARGS=True` and `tool_rules`, the gate only inspects listed field names and cannot see destinations hidden inside shell commands or free text.
  - **Gate disabled by default:** `VAULT_DESTINATION_POLICY=""` leaves destination checking off unless you opt in.
  - **Documentation examples kept by default (`VAULT_KEEP_DOC_EXAMPLES=True`):** literal ASCII generic addresses (`user`/`admin`/`info`/`test`/`demo`/`sample`/`example`/`noreply`/`no-reply`/`contact`/`placeholder`/`username`/`someone`/`nobody`/`support` on RFC 2606 `example.{com,org,net}`) and RFC 5737 / RFC 3849 documentation IP ranges stay unmasked to reduce documentation false positives. Real-looking local parts (e.g. `alice@example.com`), homoglyphs, fullwidth forms, zero-width spoofs, and non-doc IPs remain masked. Set `VAULT_KEEP_DOC_EXAMPLES=False` to mask doc examples too.
  - **Unquoted/arbitrary split-string obfuscation** (e.g. `atk-obf-01`, prose concatenation without a sensitive-key assignment) and **arbitrary custom non-prefix words** (without `VAULT_KNOWN_SECRETS_FILE`) are not detected.
  - **Short-suffix `sk_live_` tokens** (fewer than 12 chars or lacking digits, e.g. `sk_live_b64` in `atk-obf-03`) are not flagged to avoid matching ordinary variable names.
  - **Remaining misses on `3e148b9` (held-out set never tuned on):** `public_text` (`atk-obf-01`, `atk-obf-03`), `dev_text` (`rt-dev-t-cus-03`, custom secret without known-secret guard), `held_out_text` (`rt-ho-t-uni-02`, `rt-ho-t-uni-04`, `rt-ho-t-ctx-08`, `rt-ho-t-ctx-10`, `rt-ho-t-cus-01`, `rt-ho-t-cus-03`, `rt-ho-b-eml-02`), `held_out_actions` (`rt-ho-a-ts-01`).
  - **Literal prefix matching does not normalize `..` path segments**, matching the published Drawerrr specification.
  - **No OS/kernel sandbox enforcement:** VaultProxy is a Python/HTTP proxy and library, not an OS filesystem sandbox.
  - **Vision/PDF:** optional (`[vision,pdf]`, Python 3.11–3.12); fails closed with HTTP 503 in strict/block mode when OCR is unavailable.

## Contents

- [The Problem](#the-problem)
- [What We Made](#what-we-made)
- [What It Does (and Does Not Do)](#what-it-does-and-does-not-do)
- [How It Does It](#how-it-does-it)
- [Project Layout (For Developers)](#project-layout-for-developers)
- [Requirements and Install](#requirements-and-install)
- [Try the Demo](#try-the-demo)
- [Use It With Your Own App](#use-it-with-your-own-app)
- [Extending VaultProxy](#extending-vaultproxy)
- [Docker](#docker)
- [Troubleshooting](#troubleshooting)
- [Detected Entities](#detected-entities)
- [Test Results](#test-results)
- [Known Limitations](#known-limitations)
- [6. Configuration Reference](#6-configuration-reference)
- [7. License & Security](#7-license--security)

## The Problem

When apps, agents, and developers call cloud LLMs, sensitive data leaks easily through more than just the user's prompt:
- **Structured personal data & secrets** end up in prompts, RAG documents, tool arguments, tool outputs, `.env` snippets, stack traces, and multi-turn chat history.
- **Images, ID cards, QR codes, barcodes, and PDFs** bypass text-only filters completely if forwarded raw to multimodal models.
- **Obfuscated text** (zero-width spaces, full-width characters, non-breaking spaces, Unicode digits, or visual lookalikes) slips past naive regex checks.
- **Uninspectable parts** (audio, binary attachments, unknown JSON part types) often get forwarded silently when a proxy uses a blocklist instead of an allowlist.
- **Prompt instructions fail**: asking a model to "ignore secrets" still sends the secret to the provider's servers and logs.

## What We Made

**VaultProxy** (`0.3.5`) is a local-first privacy proxy written in Python (`FastAPI`), packaged with:
1. **An OpenAI-compatible HTTP proxy** (`vaultproxy run`) covering `/v1/chat/completions`, `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI deployment pass-through routes (the last three are tested with mocked upstreams).
2. **A modular detector engine** with Unicode normalization, checksum/context validators, **11 locale packs**, optional local **Gemma SLM** (via Ollama), optional **Presidio** backend, and Python entry-point plugin discovery.
3. **Antardhan Vision** (optional `[vision,pdf]` extras): local OCR, typed redaction boxes, QR code and 1D/PDF417 barcode scanning/blocking, prompt-injection keyword checks, signature-label redaction, PDF inspection, and re-OCR self-verification on detected items.
4. **A Python library** (`mask`, `restore`, `mask_image`) and **CLI / pre-commit scanner** (`vaultproxy check`, `vaultproxy scan`, `vaultproxy doctor`, `vaultproxy init`).
5. **A local `/demo` Workbench** backed by a mock upstream so anyone can inspect raw vs. masked payloads before sending anything to a real provider.

## What It Does (and Does Not Do)

**What it protects:**
- Outbound text prompts, retrieved documents, tool-call arguments, tool results, and chat history on `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and `/openai/deployments/{deployment}/chat/completions`.
- Supported structured IDs and secrets for the active locale packs (`VAULT_LOCALES`, default `in,us,global`; `all` enables `in`, `global`, `us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`), including Unicode evasion tricks (zero-width spaces, full-width characters, NBSP, Unicode digits, and guarded Cyrillic/Greek lookalikes).
- Inline images, scanned PDFs, and text-layer PDFs when `VISION_ENABLED=true`: local OCR, typed redaction boxes, QR code and 1D/PDF417 barcode checks (`VISION_QR_POLICY`), prompt-injection keyword heuristics, and signature strokes near signature labels.
- Uninspectable parts (audio, binary files, non-inline URLs, unknown part types) via an allowlist inspector: blocked under `NON_TEXT_POLICY=block` (production default, HTTP `400`) or `STRICT_MODE=true` (HTTP `503`), or omitted with `degraded=true` and `X-Vault-Warning` in non-strict `allow` mode.
- Application logs and `X-Vault-Report` headers (raw matched values are not logged).

**What it does not protect:**
- **Downstream tools and your own app:** VaultProxy only protects the boundary going *to* the AI provider. Original values are restored into replies and tool arguments on your side.
- **New private data generated by the AI:** replies are only restored using `[TYPE_N]` tokens from the request; newly generated values pass straight through to your app.
- **Context and unrecognised formats:** surrounding prose clues, unlabelled names/signatures, faces (off by default), non-prefixed keys outside `.env`/config lines, unlisted UPI handles, and OCR misreads can still pass through.
- **Images off by default:** unless you set `VISION_ENABLED=true`, images are not OCR'd (production blocks them; non-strict development allows them with `X-Vault-Warning`).
- **Transport security:** VaultProxy listens on plain HTTP (`127.0.0.1`). Put a TLS reverse proxy in front of it before exposing it on a network.

## How It Does It

```mermaid
flowchart TD
    App["Client App or SDK"] -->|"1. HTTP request + VAULT_AUTH_TOKEN"| Inspector["Allowlist Content Inspector"]
    Inspector -->|"text, images, PDFs, tool results"| Detectors["Detectors and Antardhan Vision"]
    Detectors -->|"Unicode norm, locale packs, QR/barcode, optional SLM"| Vault["Ephemeral RequestVault"]
    Vault -->|"2. Masked payload with [TYPE_N] only"| Provider["Upstream LLM Provider"]
    Provider -->|"3. JSON or SSE reply with [TYPE_N]"| Restorer["Stream / JSON Restorer"]
    Restorer -->|"4. Restored reply + X-Vault-Report"| App
```

### Step-by-Step Request Lifecycle

1. **Auth, limits, and allowlist inspection (`vaultproxy/server.py`, `vaultproxy/content_inspector.py`):** enforces client bearer auth (required in `VAULT_PROFILE=production`), body-size limit (`MAX_BODY_BYTES`), and concurrency cap (`MAX_CONCURRENT_REQUESTS`). Every request content part — including `messages`, `input`, `system`, `tool_result`, and `function_call_output.output` — is checked against an allowlist. Unknown/uninspectable parts are blocked in `production` / `NON_TEXT_POLICY=block` / `STRICT_MODE=true` or flagged `degraded=true` with `X-Vault-Warning`.
2. **Unicode normalization (`vaultproxy/detectors/normalize.py`):** strips zero-width format characters, folds full-width/NFKC characters and Unicode digits, normalizes NBSP, and maps guarded Cyrillic/Greek lookalikes **for detection only**, keeping an offset map so masking replaces the exact original characters.
3. **Rule detectors, plugins & optional layers (`vaultproxy/detectors/registry.py`, `vaultproxy/gemma_layer.py`, `vaultproxy/detectors/presidio_backend.py`):** runs active `VAULT_LOCALES` packs plus any installed `vaultproxy.detectors` entry-point plugins, `VAULT_DENYLIST_EXACT` / `VAULT_ALLOWLIST_EXACT`, optional Presidio (`PRESIDIO_ENABLED=true`), and optional local Gemma SLM (`GEMMA_BACKEND=ollama`) for unstructured names and addresses.
4. **Antardhan Vision for images & PDFs (`vaultproxy/vision/`):** when `VISION_ENABLED=true`, images and PDFs are processed off the event loop (bounded by `VISION_CONCURRENCY_LIMIT`) via local OCR (`rapidocr` default; optional `tesseract` / `easyocr`), OCR-only glued-label/gap recovery, label-based `NAME`/`DOB`/`ADDRESS` detection, signature-stroke redaction, opt-in face redaction, QR/barcode decoding (`VISION_QR_POLICY`), prompt-injection keyword checks, and re-OCR self-verification on detected items.
5. **Non-overlapping merge & ephemeral vault (`vaultproxy/merge.py`, `vaultproxy/vault.py`):** overlapping spans (e.g., rule + SLM) are merged deterministically so every covered character is masked. The proxy pre-scans the request to reserve existing `[TYPE_N]`-like literals so generated placeholders do not collide with user text. Vaults live only in memory for a single HTTP request.
6. **Upstream forwarding & prompt instruction (`vaultproxy/server.py`):** sends the masked payload to `UPSTREAM_BASE_URL` (replacing client auth with `UPSTREAM_API_KEY` when configured) and adds a short instruction telling the model to preserve `[TYPE_N]` placeholders. Client-supplied Anthropic `thinking` / `redacted_thinking` blocks fail closed if rule detectors match raw sensitive data inside them.
7. **Single-pass restore & audit (`vaultproxy/restore.py`, `vaultproxy/report.py`):** restores placeholders in a single regex pass (preventing cascading substitutions) across JSON responses, nested dict keys/values, JSON-string tool arguments, and SSE streams — each stream owns its own incremental UTF-8 decoder so multibyte characters (Hindi, Bengali, emoji) split across chunks survive intact. Upstream Anthropic `thinking` blocks are left untouched so signatures stay valid. Non-streaming upstream responses are bounded by `MAX_RESPONSE_BYTES`. Returns `X-Vault-Report` with entity counts and flags (never raw values).

### HTTP Routes

| Route | Method | Purpose |
| :--- | :--- | :--- |
| `/v1/chat/completions`, `/chat/completions` | `POST` | OpenAI Chat Completions proxy (streaming + non-streaming) |
| `/v1/responses`, `/responses` | `POST` | OpenAI Responses API proxy (tested with mocks) |
| `/v1/messages` | `POST` | Anthropic Messages API proxy (tested with mocks) |
| `/v1/messages/count_tokens` | `POST` | Anthropic token-count proxy with the same masking |
| `/openai/deployments/{deployment}/chat/completions` | `POST` | Azure OpenAI deployment pass-through (tested with mocks) |
| `/v1/embeddings`, `/embeddings` | `POST` | OpenAI Embeddings pass-through |
| `/v1/models`, `/models` | `GET` | Upstream models pass-through |
| `/stats` | `GET` | Counts-only masked entity summary (no raw values; auth-gated) |
| `/metrics` | `GET` | Operational metrics (requires auth in production) |
| `/healthz` | `GET` | Liveness check |
| `/readyz` | `GET` | Readiness check (minimal output when unauthenticated in production) |
| `/demo/*` | `GET`/`POST` | Interactive Workbench UI & helpers (`DEMO_MODE=true`; blocked in production) |

### Key Security Design Choices

- **Fail closed by default where strict:** `STRICT_MODE=true` returns HTTP `503` if inspection, SLM, PDF/image handling, or `VISION_QR_POLICY` checks fail.
- **No raw PII in logs or headers:** `X-Vault-Report` and logs record only entity types, counts, flags, and timings.
- **Zero-dependency core:** heavy OCR/PDF/Presidio packages stay inside optional extras (`[vision]`, `[pdf]`, `[presidio]`).
- **One shared inspector:** chat, responses, messages, and Azure routes all pass through `vaultproxy/content_inspector.py` so new content types cannot slip past a route unnoticed.

## Project Layout (For Developers)

```text
VaultProxy/
├── vaultproxy/
│   ├── server.py               # FastAPI app, routes, auth, limits, upstream forwarding
│   ├── content_inspector.py    # Shared allowlist inspector across all LLM routes
│   ├── masking.py              # Recursive JSON payload walker & masking orchestration
│   ├── restore.py              # Single-pass JSON & incremental-UTF-8 SSE stream restorer
│   ├── merge.py                # Deterministic non-overlapping span merger
│   ├── vault.py                # Per-request ephemeral token vault ([TYPE_N])
│   ├── gemma_layer.py          # Optional local Ollama SLM entity extraction
│   ├── config.py               # Pydantic Settings (validated against README Section 6)
│   ├── api.py                  # Public Python library: mask(), restore(), mask_image()
│   ├── cli.py                  # CLI: run, init, doctor, check, scan, version
│   ├── demo_api.py             # /demo/* endpoints (disabled in production)
│   ├── detectors/
│   │   ├── base.py             # DetectorSpec dataclass & locale/context helpers
│   │   ├── normalize.py        # Offset-mapped Unicode normalization for detection
│   │   ├── registry.py         # Locale pack loader + entry-point plugin discovery
│   │   ├── presidio_backend.py # Optional Microsoft Presidio adapter
│   │   ├── secrets.py          # Developer secrets, .env assignments & cloud tokens
│   │   └── packs/              # 11 locale packs: in, global, us, uk, ca, au, sg, br, es, cn, eu
│   └── vision/                 # Antardhan Vision (OCR, label/sig/face/QR/PDF/verify)
│       ├── pipeline.py         # Image/PDF orchestration & concurrency semaphore
│       ├── ocr.py              # RapidOCR / Tesseract / EasyOCR backends
│       ├── detect.py           # Rules + glued-label/gap recovery + label/SLM mapping
│       ├── qr_scan.py          # pyzbar + OpenCV QR/barcode decoding & policy checks
│       ├── pdf.py              # Text-layer & scanned PDF handling + flattened PDF export
│       ├── redact.py           # Signature and opt-in face box redaction
│       ├── mask.py             # Opaque [TYPE_N] box renderer
│       ├── injection_scan.py   # Heuristic prompt-injection keyword scanner
│       └── verify.py           # Re-OCR / QR self-check on detected items
├── demo/                       # Mock upstream (NOT a real AI), Workbench UI, synthetic samples
├── examples/                   # curl, Node, OpenAI SDK, LangChain, Docker & plugin examples
├── bench/                      # Synthetic text, worldwide & vision benchmark scripts/results
├── tests/                      # Unit, integration, leak matrix, leak scenarios & doc tests
└── docs/                       # Developer guides, architecture, threat model, vision, videos
```

## Requirements and Install

Run all install commands in your **terminal shell**, not inside Python (`>>>`). If you see a `SyntaxError` after typing `pip` or `uv`, type `exit()` first to leave Python and run the command in your terminal.

### 1. Requirements

- **Core (text only):** Python **3.11 or newer**.
- **Images and PDFs (`vision,pdf`):** Python **3.11 or 3.12** (required because `rapidocr-onnxruntime>=1.3.0` only supports Python `<3.13` and `pillow>=13.0.0` requires `>=3.11`).
- **Optional OS packages:** `libzbar0` (faster QR/barcode decoding; OpenCV fallback still runs for QRs if missing), `tesseract-ocr` (only if `VISION_OCR_BACKEND=tesseract`), and `poppler-utils` (only if `pypdfium2` is missing).

### 2. Run the command line tool (recommended)

Install [uv](https://docs.astral.sh/uv/) if you do not already have it, then install VaultProxy as an isolated command line tool:

```bash
uv tool install --python 3.12 "vaultproxy[vision,pdf]"
vaultproxy version
```

`vaultproxy version` should print `vaultproxy 0.3.5`. If your terminal says `vaultproxy: command not found`, run:

```bash
uv tool update-shell
```

Then close and reopen your terminal and try `vaultproxy version` again.

To install directly from the GitHub repository source instead:

```bash
uv tool install --force --python 3.12 "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
```

*(For text-only without images or PDFs, drop `[vision,pdf]`.)*

### 3. Use it in Python code

Create a virtual environment, activate it, and install VaultProxy inside it:

```bash
uv venv --python 3.12 .venv
```

Activate the virtual environment for your shell:
- **bash / zsh (Linux, macOS):** `source .venv/bin/activate`
- **fish (Linux, macOS):** `source .venv/bin/activate.fish`
- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`

Then install the package:

```bash
uv pip install "vaultproxy[vision,pdf]"
```

If you prefer standard `pip` instead of `uv`, create the virtual environment with `python3.12 -m venv` (because `uv venv` does not include `pip`), activate it as shown above, and install with `python -m pip`:

```bash
python3.12 -m venv .venv
source .venv/bin/activate   # fish: source .venv/bin/activate.fish | Win PS: .venv\Scripts\Activate.ps1
python -m pip install "vaultproxy[vision,pdf]"
```

*(For core text-only use on Python 3.11+, drop `[vision,pdf]`.)*

### 4. Arch Linux

Arch Linux manages system Python packages through `pacman`, so running `pip install` globally triggers an `error: externally-managed-environment` message. That guard protects your operating system packages from being overwritten. Install `uv` with `pacman` and use `uv tool` instead (and remember to run commands in your terminal shell, not inside Python):

```bash
sudo pacman -S uv
uv tool install --python 3.12 "vaultproxy[vision,pdf]"
```

### 5. Windows

> **Not yet tested on Windows.** Also, the built-in terminal approval prompt in `ToolApprovalGuard` denies write calls on Windows (`terminal_unsupported`) unless you supply a custom `approval_callback`.

In PowerShell or Command Prompt (using the Python launcher for Python 3.12):

```powershell
py -3.12 -m venv vp
vp\Scripts\pip install "vaultproxy[vision,pdf]"
vp\Scripts\vaultproxy check "PAN ABCPB1234F"
```

### 6. Quick check

Run a local dry run (no API key or running server needed):

```bash
vaultproxy check "PAN ABCPB1234F"
```

Expected output:

```text
=== VaultProxy Check (Dry Run) ===
Detected entities (1 total): PAN: 1

--- Masked Output ---
PAN [PAN_1]
```

Note: `vaultproxy check --file <path>` reads **text files only, not PDFs**. For PDFs, enable `VISION_ENABLED=true` and send the PDF through the proxy or the `/demo` Antardhan Vision tab below.

## Try the Demo

The demo uses a **bundled mock upstream server** (`demo/mock_upstream.py`) that simply echoes back what VaultProxy sent it. **The mock upstream is NOT a real AI** — it never sends your data anywhere and lets you see with your own eyes what an AI provider would receive.

### 1. Clone and install (with your venv active)

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
uv venv --python 3.12 .venv
source .venv/bin/activate   # fish: source .venv/bin/activate.fish | Win PS: .venv\Scripts\Activate.ps1
uv pip install -e ".[dev]"
```

### 2. Terminal 1 — Start the mock upstream (not a real AI)

Keep this terminal open (activate `.venv` first):

```bash
source .venv/bin/activate
python -m uvicorn demo.mock_upstream:app --host 127.0.0.1 --port 8001
```

You should see `Uvicorn running on http://127.0.0.1:8001`.

### 3. Terminal 2 — Start VaultProxy with Demo Mode and Vision enabled

Open a second terminal in the `VaultProxy` folder, activate `.venv`, and run:

```bash
source .venv/bin/activate
UPSTREAM_BASE_URL=http://127.0.0.1:8001 DEMO_MODE=true VISION_ENABLED=true GEMMA_BACKEND=off vaultproxy run --host 127.0.0.1 --port 8000
```

*(On Windows PowerShell, set env vars first: `$env:UPSTREAM_BASE_URL="http://127.0.0.1:8001"; $env:DEMO_MODE="true"; $env:VISION_ENABLED="true"; $env:GEMMA_BACKEND="off"; vaultproxy run --host 127.0.0.1 --port 8000`.)*

You should see `Uvicorn running on http://127.0.0.1:8000`.

### 4. Open `/demo` in your browser

Visit `http://127.0.0.1:8000/demo`. (If you already set `VAULT_AUTH_TOKEN` in `.env`, the browser will prompt you for it on data requests.)

### 5. Test text masking

1. In the left sidebar, click **Live Text Proxy**.
2. Click the **Loan PII** preset (uses fake Aadhaar, PAN, IFSC, mobile, and UPI values), or paste:
   `My PAN is ABCPB1234F and email is alice@example.com`
3. Keep **VaultProxy Active** checked and click the run button.
4. **What you should see:**
   - **What Cloud Saw:** only placeholders like `[PAN_1]`, `[AADHAAR_1]`, `[IFSC_1]`, `[MOBILE_1]`, `[UPI_ID_1]` (no raw fake values).
   - **Restored Client Reply:** your original fake text restored cleanly.
   - **X-Vault-Report Privacy Receipt:** counts of each masked entity type and `"degraded": false`.
5. Optional: open **Cloud Leak Compare** and click **Run Side-by-Side Comparison** to see **Proxy OFF** (raw PII leaked) next to **Proxy ON** (tokenized).

### 6. Test image masking (and QR blocking)

1. In the left sidebar, click **Antardhan Vision**.
2. Click the bundled synthetic **SAMPLE** button **1. Bank Statement** (`demo/vision_samples/01_sample_bank_statement.png`).
3. Keep **VaultProxy Active**, **Vision Masking**, **Self-Attack Re-OCR**, and **QR Detect & Restrict** checked, then click **Scan & Mask Image**.
4. **What you should see:**
   - **1. Local Input & Detections:** original fake bank statement, list of masked entities (PAN, IFSC, mobile, email, UPI_ID), and OCR lines.
   - **2. What Cloud Saw:** redacted PNG with opaque black `[TYPE_N]` boxes covering the sensitive values, plus the **Download PNG** button.
   - **3. Restored Output & Audit:** restored reply, **Self-Attack Re-OCR Check (detected items only)** (`0.00%` recovered on the sample), latency tiles, and **Inspect X-Vault-Report JSON Receipt**.
5. Now click **3. QR + Injection** (`demo/vision_samples/03_sample_qr_injection.png`):
   - With **QR Policy** set to `Redact [QR_N]`, the QR box is blacked out and **QR Code Restrict** flags it as suspicious.
   - Switch **QR Policy** to `Block Suspicious` (or `Block All QR`, or turn on **Strict Fail-Closed (503)**) and click **Scan & Mask Image** again — you should see an HTTP `503` block error instead of forwarding.

### 7. Test PDF masking

There is no separate `.pdf` file in `demo/vision_samples/`, so create a synthetic fake PDF from the bundled bank statement sample in one command (Terminal 3, venv active):

```bash
python -c "from PIL import Image; Image.open('demo/vision_samples/01_sample_bank_statement.png').convert('RGB').save('sample_fake.pdf', 'PDF')"
```

1. On the **Antardhan Vision** tab, click the dropzone and select `sample_fake.pdf`.
2. Keep **VaultProxy Active** and **Vision Masking** checked, and click **Scan & Mask Image**.
3. **What you should see:**
   - **1. Local Input & Detections:** `Masked PDF Entities` counts and `PDF Pages Processed (1)`.
   - **2. What Cloud Saw:** `Page 1 — Scanned Page (Redacted PNG)` showing the black `[TYPE_N]` boxes, plus a **Download Redacted PDF** button that saves a flattened image-only PDF (no original text layer, embedded objects, or metadata). *(For selectable text-layer PDFs, you also get a collapsible `Page 1 Masked Text Layer` preview under the redacted image.)*
   - Delete `sample_fake.pdf` when finished.

Before/after outputs produced on the bundled synthetic `SAMPLE` PNGs (fake data only):

![Antardhan Vision bank statement redaction before and after](https://raw.githubusercontent.com/aniketchaudharyaa113/VaultProxy/main/docs/images/demo-bank-statement-redaction.png)

![Antardhan Vision QR and prompt injection redaction before and after](https://raw.githubusercontent.com/aniketchaudharyaa113/VaultProxy/main/docs/images/demo-qr-injection-redaction.png)

## Use It With Your Own App

### 1. Configure `.env` and start the proxy

In a fresh folder (or your clone, with your Python 3.12 venv active):

```bash
vaultproxy init
```

Open the generated `.env` and set your real provider URL and key (never commit `.env`):

```env
UPSTREAM_BASE_URL=https://api.openai.com/v1
UPSTREAM_API_KEY=sk-your-real-provider-key
VISION_ENABLED=true
VAULT_LOCALES=in,us,global
```

Check your setup and run:

```bash
vaultproxy doctor
vaultproxy run --host 127.0.0.1 --port 8000
```

### 2. Point your SDK at VaultProxy

Send `VAULT_AUTH_TOKEN` from `.env` as the client `api_key` (VaultProxy swaps in `UPSTREAM_API_KEY` server-side):

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="<VAULT_AUTH_TOKEN from .env>")
resp = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Sample PAN ABCPB1234F"}],
)
print(resp.choices[0].message.content)
```

Ready-to-run client scripts using fake data live in `examples/`:
- `bash examples/curl.sh` (non-streaming + SSE streaming restore)
- `node examples/node_fetch.mjs` (Node.js 18+ native `fetch`)
- `python examples/python_openai_sdk.py` (requires `pip install openai`)
- [examples/python_langchain.py](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/examples/python_langchain.py)

To verify against the mock upstream (`DEMO_MODE=true`), send a real `curl` request and inspect both `X-Vault-Report` and `/demo/last`:

```bash
curl -sS -i http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"My PAN is ABCPB1234F and email is alice@example.com"}],"stream":false}'
curl -sS http://127.0.0.1:8000/demo/last
```

### 3. CLI, pre-commit hook, and Python library

```bash
vaultproxy check "PAN ABCPB1234F" --fail-on-secrets
vaultproxy check --fail-on-secrets --file notes.txt .env.example
vaultproxy check --image demo/vision_samples/01_sample_bank_statement.png --json
vaultproxy scan . --fail-on-secrets
```

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/aniketchaudharyaa113/VaultProxy
    rev: main
    hooks:
      - id: vaultproxy-scan
      - id: vaultproxy-check
```

Python library API (`vaultproxy/api.py`, no HTTP proxy needed):

```python
from vaultproxy import mask, restore, mask_image

masked, vault = mask("PAN ABCPB1234F, email alice@example.com", locales="in,global")
print(masked)                  # PAN [PAN_1], email [EMAIL_1]
print(restore(masked, vault))  # PAN ABCPB1234F, email alice@example.com

with open("demo/vision_samples/01_sample_bank_statement.png", "rb") as f:
    masked_png, img_vault, result = mask_image(f.read(), qr_policy="redact")
```

## Extending VaultProxy

### Per-Tool Restore Gate (Opt-In)

By default (`VAULT_TOOL_POLICY=all`), VaultProxy restores real values into every tool call returned by the model. Turn on the server-side gate so only approved tools receive real values:

```bash
python examples/tool_gate_demo.py
```

When `VAULT_TOOL_POLICY` and `VAULT_TOOL_ALLOWLIST` are unset, the demo defaults to `allowlist` with `lookup_record` (so `send_external` stays withheld). Explicit env vars override the defaults, including the non-interactive deny-all run used in CI:

```bash
VAULT_TOOL_POLICY=allowlist VAULT_TOOL_ALLOWLIST="" \
  python examples/tool_gate_demo.py --non-interactive
```

- `VAULT_TOOL_POLICY`: `all` (default) or `allowlist` (any other value fails startup).
- `VAULT_TOOL_ALLOWLIST`: comma-separated exact, case-sensitive tool names. An empty list in `allowlist` mode denies every tool.
- Request headers and body fields cannot change the policy.
- Plain reply text is still restored as today; any tool-call-like item not explicitly approved (including Chat `tool_calls` of type `function` or `custom`, legacy `function_call`, Responses `function_call`/`custom_tool_call`/`mcp_call`/`computer_call`, Anthropic `tool_use`/`server_tool_use`, unknown `*_call`/`*_tool_use` types, and Azure) keeps placeholders in `allowlist` mode. `computer_call` has no tool name and is always withheld in `allowlist` mode.
- Non-streaming `X-Vault-Report` includes `tools_withheld` (count only). Streaming omits it from the header (sent before tool names arrive) and logs/records the real count on completion (`vaultproxy_tools_withheld_total`).
- **Limits:** only structured tool calls are gated (if your app turns plain reply text into actions, it is not protected); an approved tool receives every value placed in its arguments (no per-value rules); sensitive data newly generated by the model is not detected; the default mode is `all`, so the gate must be switched on.

### Client-Side Tool Approval Guard & Deny-and-Notify

The proxy cannot execute or stop client tools, so human approval lives in your client app via `vaultproxy.ToolApprovalGuard`:

```python
from vaultproxy import ToolApprovalDenied, ToolApprovalGuard, set_notify_callback

set_notify_callback(lambda event: print(event["event"], event["reason_code"], event["counts"]))

guard = ToolApprovalGuard()  # default: terminal prompt with masked args & escaped control chars
guard.register("lookup_record", lookup_record, read_only=True)
guard.register("send_external", send_external)  # write by default; unregistered tools never run

try:
    result = guard.call("send_external", api_key=key)  # deep-copies args before prompting; use acall() for async
except ToolApprovalDenied as exc:
    print("Blocked:", exc.reason_code)
```

- **What the approval prompt shows (prompt only):** email as first letter + full domain (`a***@example.com`), UPI as first two characters + handle (`ro***@okaxis`), and phone / card / account (IBAN or account-number fields) / PAN / Aadhaar as last 4 characters (`****1234`). Secrets and API keys stay fully hidden (`[SECRET_N]`). Arguments that cannot be displayed faithfully (custom objects, `bytes`, subclasses, non-finite floats, cyclic containers, or dict keys that collide after conversion) are denied with `unrepresentable_arguments`.
- **Prompt timeouts & platforms:** on POSIX terminals (Linux/macOS), timed terminal prompts use `select` + `termios.tcflush` so no reader thread lingers after a timeout and late input is discarded before the next prompt. Platforms without interruptible TTY support (such as Windows) fail closed with `terminal_unsupported`.
- Structured JSON warning events (`time`, `event`, `reason_code`, sanitized `tool_name`, `counts` — never raw values, prompt previews, arguments, prompts, or file names) are emitted to the `vaultproxy.notify` logger and optional in-process callback when a write is denied (`tool_write_denied`), the allowlist withholds values (`tool_values_withheld`), or content is blocked as uninspectable (`content_blocked_uninspectable`).

- **Argument validation & async execution timeout:** before prompting, `ToolApprovalGuard` binds the call to the tool signature and type-checks `str`, `int` (`bool` rejected), `float`, `bool`, `list`, `dict`, and `Optional`/`Union` forms; invalid calls deny with `invalid_arguments` (never prompted or run), and uncheckable annotations fail at registration unless a custom `validator` is supplied (validator errors or non-`True` results deny). Non-string or empty tool names deny with `invalid_tool_name` instead of raising `TypeError`. Async tools accept an optional `execution_timeout_seconds` (guard-level or per-tool); timeouts emit `tool_execution_timeout` (`outcome_unknown`) and raise `ToolExecutionTimeout` without retrying, including for tools that ignore `CancelledError`.
- **Reproducible failure cases** (offline, fake data, mock model, Linux PTY for late-yes test):

```bash
python examples/failure_cases.py
```

| Case | Expected | Actual | Result |
| :--- | :--- | :--- | :--- |
| `broken_json` | secret withheld, JSON rejected, not run | `status=200 secret_hidden=True json_error=True ran=False` | PASS |
| `missing_field` | `denied(invalid_arguments)`, no prompt/run | `denied(invalid_arguments) prompted=False ran=False event=True` | PASS |
| `wrong_type` | `denied(invalid_arguments)` for bool-as-int | `denied(invalid_arguments) prompted=False ran=False event=True` | PASS |
| `non_object_arguments` | list args rejected, secret withheld | `status=200 is_dict=False secret_hidden=True ran=False` | PASS |
| `unregistered_name` | `denied(unregistered_tool)` | `denied(unregistered_tool) events=1` | PASS |
| `misspelled_name` | `denied(unregistered_tool)` | `denied(unregistered_tool) events=1` | PASS |
| `non_string_name` | 4x `denied(invalid_tool_name)`, no `TypeError` | `4x ['invalid_tool_name'] events=4` | PASS |
| `slow_approval_late_yes` | call1 timeout, late yes discarded, call2 prompted | `call1=timeout late_yes_discarded=True call2=denied(denied_by_user) executed=0` | PASS |
| `hanging_upstream_non_streaming` | HTTP 503 fail-closed | `HTTP 503` | PASS |
| `hanging_upstream_streaming` | SSE `stream_error(ReadTimeout)`, no leak | `status=200 stream_error=True` | PASS |
| `unapproved_tool_placeholders` | approved=restored, unapproved=`[SECRET_1]` | `approved_restored=True unapproved=[SECRET_1]` | PASS |
| `safe_request_unchanged` | prompt unchanged, `masked={}` | `unchanged=True masked={}` | PASS |

- **Limits:**
  - only tools wrapped by the guard need approval; tools called outside the guard are unprotected;
  - unannotated parameters are unchecked;
  - sync tools have no execution timeout (they must set their own);
  - tests use a mock model, not live LLM providers;
  - the proxy does not enforce approval;
  - a value the detectors miss raises no notification and still reaches the model;
  - this log is not a tamper-proof audit log.

### Built-In Locale Packs (`VAULT_LOCALES`)

Default is `in,us,global`. Set `VAULT_LOCALES=in,us,global,eu` or `VAULT_LOCALES=all` to enable packs under `vaultproxy/detectors/packs/`:
`in` · `global` · `us` · `uk` · `ca` · `au` · `sg` · `br` · `es` · `cn` · `eu`.

### Custom Detector Plugins (Python Entry Points)

Detectors are declarative `DetectorSpec` instances (`vaultproxy/detectors/base.py`): `name`, `locale`, `regex`, optional `validator` (checksum/structure), optional `context_words` + `context_window`, `confidence`, or a custom `detect_fn(text) -> list[Span]`.

VaultProxy automatically discovers third-party packages registered under the **`vaultproxy.detectors`** entry-point group (`vaultproxy/detectors/registry.py`). See the complete runnable example in [examples/plugins/acme_employee_id/](https://github.com/aniketchaudharyaa113/VaultProxy/tree/main/examples/plugins/acme_employee_id) and the step-by-step guide in [docs/developers/write-your-own-detector.md](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/write-your-own-detector.md).

### Developer Documentation

- [Developer Docs Index](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/README.md)
- [5-Minute Quickstart](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/quickstart.md)
- [Architecture](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/architecture.md)
- [API Reference](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/api-reference.md)
- [Write Your Own Detector](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/write-your-own-detector.md)
- [Good First Issues: Add a Country](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/good-first-issues.md)
- [Troubleshooting](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/developers/troubleshooting.md)
- [Threat Model](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/THREAT_MODEL.md) · [Configuration Guide](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/CONFIG.md) · [Compatibility Guide](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/COMPATIBILITY.md) · [Vision Guide](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/VISION.md) · [Packaging Notes](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/PACKAGING.md)

## Docker

```bash
docker build -t vaultproxy:latest .
docker run --rm vaultproxy:latest check "Sample PAN ABCPB1234F"
docker run --rm vaultproxy:latest check --image /app/demo/vision_samples/01_sample_bank_statement.png --json
```

Demo stack with Compose (starts both VaultProxy and `mock-upstream` on `http://127.0.0.1:8000/demo`):

```bash
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 \
  docker compose --profile demo up --build -d
docker compose --profile demo down
```

## Troubleshooting

- **`error: externally-managed-environment` (Arch Linux / PEP 668):** the OS blocks system-wide `pip`. Create a virtual environment first (`uv venv --python 3.12 .venv` and activate it), then install inside it.
- **Commands fail with `SyntaxError` after typing `pip ...`:** you typed a shell command inside the Python REPL (`>>>`). Type `exit()` first, then run commands in your terminal shell.
- **`No matching distribution found for rapidocr-onnxruntime>=1.3.0` on Python 3.13 / 3.14:** `[vision]`, `[pdf]`, and `[dev]` require Python 3.11–3.12. Create the venv with `uv venv --python 3.12 .venv`.
- **`address already in use` on port `8000` (or `8001`):** another VaultProxy or process is already bound to that port. Stop the old process or pass `--port 8010` (and update your client `base_url`).
- **Images or PDFs are not scanned:** `VISION_ENABLED` defaults to `false`. Set `VISION_ENABLED=true` when starting the proxy and make sure `[vision,pdf]` extras are installed.
- **US SSN / ITIN / EIN (or other country IDs) are not masked:** default `VAULT_LOCALES` is `in,global`. Set `VAULT_LOCALES=in,global,us` (or `VAULT_LOCALES=all` for every pack).

## Detected Entities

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

Additional packs (`us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`, `global`) cover SSN/ITIN/EIN, NINO/NHS, SIN, TFN, NRIC/FIN, CPF/CNPJ, DNI/NIE, Chinese resident ID, EU VAT, IBAN (mod-97), E.164 phones, IPv4/IPv6, MAC, and passport MRZ lines.

## Test Results

> All numbers below come from **small synthetic datasets with mocked providers**, not real-world traffic (except the single small live Gemini check immediately below).

### Live provider check

On 28 December 2026, `scripts/real_model_check.py` passed 4/4 (normal, streaming, tool call, PDF) with fake data against Gemini's OpenAI-compatible endpoint, model `gemini-3.5-flash-lite`. This is a single small run. The PDF check only confirms HTTP 200 and no leftover placeholders.

### Safety Evidence

Verified results from tests actually run on `feat/tool-gate` (synthetic fake data and mocked upstreams only):

| Channel | Scenario | Result | Evidence |
| :--- | :--- | :--- | :--- |
| `reply` | Plain reply text restored while unapproved tool keeps placeholder | **PASS** | `tests/test_tool_gate.py::test_parallel_tools_approved_and_unapproved_and_reply_text` (chat, responses, messages, azure; stream & non-stream) |
| `tool call` | Approved tool (`lookup_record`) receives restored JSON-escaped args; unapproved/unknown/missing/wrong-case/look-alike/late-name tools keep `[SECRET_1]` (and keys/values withheld) | **PASS** | `tests/test_tool_gate.py` & `examples/tool_gate_demo.py` (deny-all: `tools_withheld=2`; allowlist `lookup_record`: `tools_withheld=1`; default `all`: `tools_withheld=0`) |
| `log` | Completion log and `vaultproxy_tools_withheld_total` record count (`tools_withheld: 1`) with no raw secret or tool name logged | **PASS** | `tests/test_tool_gate.py::test_streaming_metrics_and_logs_record_withheld_count_without_raw_values` |
| `later turn` | History holds withheld `[SECRET_1]` and new user message holds raw fake secret -> real secret masked as `[SECRET_2]`, withheld `[SECRET_1]` stays literal | **PASS** | `tests/test_tool_gate.py::test_later_turn_with_withheld_placeholder_and_real_secret_no_collision` |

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

- **Route x content-type x mode leak matrix** ([`docs/LEAK_MATRIX.md`](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/LEAK_MATRIX.md)): **96/96 PASS** across `chat`, `responses`, `messages`, and `azure` x 8 content types (`text`, `image`, `pdf`, `text_file`, `binary_file`, `audio`, `tool_result`, `unknown_type`) x `default`/`strict`/`production` with `VISION_ENABLED=true`.
- **Chat channel x entity leak matrix** ([`docs/LEAK_MATRIX.md`](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/docs/LEAK_MATRIX.md)): **124 PASS, 0 MISS, 2 N/A** on synthetic data (covers images on `chat` only).
- **Text rules benchmarks** (`bench/run.py`, synthetic datasets): Generated (`N=40`) 100.00% F1 (`0.17 ms`); Held-Out v1 (`N=5`, too small to generalize) 100.00% F1 (`0.08 ms`); Challenging v2 (`N=40`) 100.00% F1 (`0.07 ms`); Extended v3 (`N=26`) 100.00% F1 (`0.05 ms`).
- **Worldwide packs** (`python bench/worldwide_eval.py`): 52 synthetic positives, 44 hard negatives.
- **Vision benchmarks** (`python bench/run.py --vision` and `python bench/vision_degraded_run.py`): upright and degraded synthetic `SAMPLE` docs (`N=30` each). Generated result files are gitignored rather than committed in-tree.

Reproduce from a clone:

```bash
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
- **Other non-Indian local phone numbers without `+country-code` (and unseparated US numbers) may not be masked.** With `us` in `VAULT_LOCALES`, separator-required US numbers (such as `929-555-1234`) are masked while prefixed invoice codes (`INV-929-555-1234`) and compact 10-digit strings (`9295551234`) are ignored; E.164 format (`+1 555-234-5678`) is detected in `global`.
- **Client `Authorization` header dropped when `UPSTREAM_API_KEY` is empty:** bring-your-own-key pass-through is not enabled; `clean_headers` and the generic LLM route omit the caller's `Authorization` header unless `UPSTREAM_API_KEY` is configured on the proxy.
- **Regex and OCR detection can miss data:** blur, low contrast, skew, small text, or misreads (`1`/`l`, `0`/`O`), as well as non-prefixed keys outside `.env`/config assignments, unlisted UPI handles, and narrative context clues, can leave sensitive values unmasked.
- **ID card photos and passports are not fully redacted.** Unlabelled names, unlabelled handwritten signatures, faces (off by default), standalone printed card IDs without checksum/label rules (such as issue/expiry dates or institution roll/card codes), and very small or low-resolution QR codes/barcodes that fail both decoding and 3-corner finder / dense-QR verification can remain visible. On passports, printed `Surname` / `Given Name(s)` / multilingual slash-delimited headers, spaceless dates like `07Aug1999`, and non-`[1 letter + 7 digits]` passport numbers are not matched by current rules/labels.
- **PDF label redaction scope:** on real proxy API routes, selectable PDF text layers run rule detectors + optional Gemma SLM (label-based `NAME`/`DOB`/`ADDRESS` text-layer redaction and flattened downloadable PDFs are enabled only in `/demo/vision-run`).
- **Images off by default:** `VISION_ENABLED` defaults to `false`; in non-strict development `allow` mode, legacy `image_url` parts pass through with only `X-Vault-Warning` (`NON_TEXT_POLICY=block` / production blocks them).
- **Face redaction off by default:** `VISION_REDACT_FACES=false` because headless OpenCV 5 omits Haar cascade XML (`VAULT_FACE_CASCADE_PATH` required to enable).
- **Community-supported packaging templates & no npm package:** PyPI and Docker are the supported packaging channels. Recipes under `contrib/packaging/` (Homebrew, Arch, Debian, Fedora, Windows, and npm wrapper) are community-supported templates rather than published OS/npm registry packages (see [contrib/README.md](contrib/README.md) and [docs/PACKAGING.md](docs/PACKAGING.md)).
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
| `VAULT_AUTH_HEADER` | `x-vault-auth-token` | Dedicated VaultProxy auth header used when `PASS_THROUGH_CLIENT_AUTH=True` (never forwarded upstream) |
| `PASS_THROUGH_CLIENT_AUTH` | `False` | Opt-in forwarding of client `Authorization` / `x-api-key` when `UPSTREAM_API_KEY` is empty |
| `GEMMA_BACKEND` | `off` | Local SLM detection backend (`off` or `ollama`; `gemini` removed) |
| `STRICT_MODE` | `False` | Fail-closed mode (HTTP 503 on inspection/SLM failures) |
| `DEMO_MODE` | `False` | Enables `/demo/*` Workbench endpoints (refused in production) |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama service base URL |
| `GEMMA_MODEL` | `gemma4:e2b` | Model identifier used for SLM detection |
| `GEMMA_AUTODISCOVER` | `False` | Auto-discover first available Ollama model if configured model is missing |
| `GEMINI_API_KEY` | `""` | Deprecated and unused (remote `GEMMA_BACKEND=gemini` removed; use `UPSTREAM_API_KEY` for Gemini upstream) |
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
| `VAULT_LOCALES` | `in,us,global` | Comma-separated detector locale packs (or `all`) |
| `PRESIDIO_ENABLED` | `False` | Enable optional Microsoft Presidio detector backend |
| `GLINER_ENABLED` | `False` | Enable optional local GLiNER name/address detector backend |
| `GLINER_MODEL` | `urchade/gliner_multi-v2.1` | Hugging Face / local model ID for optional GLiNER backend |
| `GLINER_THRESHOLD` | `0.5` | Confidence threshold `(0.0, 1.0]` for optional GLiNER spans |
| `VAULT_ALLOWLIST_EXACT` | `""` | Comma-separated exact strings excluded from rule masking |
| `VAULT_DENYLIST_EXACT` | `""` | Comma-separated exact strings always masked as `DENYLIST` |
| `VAULT_TOOL_POLICY` | `""` | Tool-call restore gate (`all` or `allowlist`; empty defaults to `allowlist` in `production`, `all` with warning in `development`) |
| `VAULT_TOOL_ALLOWLIST` | `""` | Comma-separated exact, case-sensitive tool names allowed to receive restored values |
| `VAULT_DESTINATION_POLICY` | `""` | Opt-in destination allowlist gate for tool calls / agent actions (`""` / `off` or `allowlist`) |
| `VAULT_TRUSTED_DESTINATIONS_FILE` | `""` | Path to JSON file defining trusted destinations (`exact` or `prefix`, case-sensitive, no normalization) |
| `VAULT_TRUSTED_DESTINATIONS_JSON` | `""` | Inline JSON trusted-destination allowlist override (same schema as file) |
| `VAULT_DESTINATION_RESTORE_TRUSTED` | `False` | When `VAULT_DESTINATION_POLICY=allowlist`, whether trusted destinations restore real values (`True`) or stay masked (`False`, default) |
| `VAULT_DESTINATION_STRICT_ARGS` | `False` | When `VAULT_DESTINATION_POLICY=allowlist`, require tools to be declared in `tool_rules` and block any unknown argument field (`True`) |
| `VAULT_SCAN_REPLIES` | `False` | Opt-in scan of model replies and plain-text upstream errors for fresh secrets before restoring placeholders (buffers reply text when streaming) |
| `VAULT_KEEP_DOC_EXAMPLES` | `True` | Keep exact generic RFC 2606 doc emails (e.g. `user@example.com`, not `alice@example.com`) and RFC 5737 / RFC 3849 doc IP ranges unmasked (`False` masks them too) |
| `VAULT_KNOWN_SECRETS_FILE` | `""` | Opt-in path to a `.env` or newline-delimited secrets file held in memory only; covers only the listed values across plain and obfuscated forms |
| `VAULT_KNOWN_SECRETS_MIN_LEN` | `8` | Minimum character length for values loaded from `VAULT_KNOWN_SECRETS_FILE` (shorter/common values are ignored) |

</details>

## 7. License & Security

[LICENSE](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/LICENSE) · [SECURITY.md](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/SECURITY.md) · [CONTRIBUTING.md](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/CONTRIBUTING.md) · [CHANGELOG.md](https://github.com/aniketchaudharyaa113/VaultProxy/blob/main/CHANGELOG.md)
