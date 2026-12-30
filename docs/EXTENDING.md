# Architecture, Usage, and Extending VaultProxy

Detailed reference moved out of `README.md` so the top-level README stays concise. See also [`developers/README.md`](developers/README.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), [`CONFIG.md`](CONFIG.md), [`COMPATIBILITY.md`](COMPATIBILITY.md), [`VISION.md`](VISION.md), and [`PACKAGING.md`](PACKAGING.md).

## 1. How It Works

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

1. **Auth, limits, and allowlist inspection (`vaultproxy/server.py`, `vaultproxy/content_inspector.py`):** enforces client auth (required in `VAULT_PROFILE=production`), body-size limit (`MAX_BODY_BYTES`), and concurrency cap (`MAX_CONCURRENT_REQUESTS`). Every request content part — including `messages`, `input`, `system`, `tool_result`, and `function_call_output.output` — is checked against an allowlist. Unknown/uninspectable parts are blocked in `production` / `NON_TEXT_POLICY=block` / `STRICT_MODE=true` or flagged `degraded=true` with `X-Vault-Warning`.
2. **Unicode normalization & decoding (`vaultproxy/detectors/normalize.py`, `vaultproxy/detectors/canonicalize.py`):** strips zero-width format characters, folds full-width/NFKC characters and Unicode digits, normalizes NBSP, maps guarded Cyrillic/Greek lookalikes **for detection only** (offset-mapped back to original text), and decodes bounded 2-level Base64/hex/URL forms.
3. **Rule detectors, plugins & optional layers (`vaultproxy/detectors/registry.py`, `vaultproxy/gemma_layer.py`, `vaultproxy/detectors/presidio_backend.py`, `vaultproxy/detectors/gliner_backend.py`):** runs active `VAULT_LOCALES` packs plus installed `vaultproxy.detectors` entry-point plugins, `VAULT_DENYLIST_EXACT` / `VAULT_ALLOWLIST_EXACT`, optional `VAULT_KNOWN_SECRETS_FILE`, optional Presidio (`PRESIDIO_ENABLED=true`), optional GLiNER (`GLINER_ENABLED=true`), and optional local Gemma SLM (`GEMMA_BACKEND=ollama`).
4. **Antardhan Vision for images & PDFs (`vaultproxy/vision/`):** when `VISION_ENABLED=true`, images and PDFs are processed off the event loop (bounded by `VISION_CONCURRENCY_LIMIT`) via local OCR (`rapidocr` default; optional `tesseract` / `easyocr`), label-based `NAME`/`DOB`/`ADDRESS` detection, signature-stroke redaction, opt-in face redaction, QR/barcode decoding (`VISION_QR_POLICY`), prompt-injection keyword checks, and re-OCR self-verification on detected items.
5. **Non-overlapping merge & ephemeral vault (`vaultproxy/merge.py`, `vaultproxy/vault.py`):** overlapping spans are merged deterministically. The proxy pre-scans the request to reserve existing `[TYPE_N]`-like literals so generated placeholders do not collide with user text. Vaults live only in memory for a single HTTP request.
6. **Upstream forwarding (`vaultproxy/server.py`):** forwards query strings (e.g., `?beta=true`), sends the masked payload to `UPSTREAM_BASE_URL` (swapping client auth for `UPSTREAM_API_KEY`, or forwarding client auth only when `PASS_THROUGH_CLIENT_AUTH=true` and `UPSTREAM_API_KEY` is empty), and adds a short instruction telling the model to preserve `[TYPE_N]` placeholders.
7. **Destination gate, opt-in reply scan & single-pass restore (`vaultproxy/destination_gate.py`, `vaultproxy/restore.py`, `vaultproxy/report.py`):** when `VAULT_DESTINATION_POLICY=allowlist`, every destination-bearing field in tool calls is checked against the allowlist (and optional `tool_rules` + `VAULT_DESTINATION_STRICT_ARGS`). Blocked calls are removed before reaching the client (buffered on SSE streams). When `VAULT_SCAN_REPLIES=true`, model replies and plain-text upstream errors are scanned for fresh secrets *before* placeholder restoration (without re-masking the user's own restored values). Restoration runs in a single regex pass with per-stream incremental UTF-8 decoding. Non-streaming responses are bounded by `MAX_RESPONSE_BYTES`. Returns `X-Vault-Report` with entity counts and flags (never raw values).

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

## 2. Project Layout

```text
VaultProxy/
├── vaultproxy/
│   ├── server.py               # FastAPI app, routes, auth, limits, upstream forwarding
│   ├── content_inspector.py    # Shared allowlist inspector across all LLM routes
│   ├── masking.py              # Recursive JSON payload walker & masking orchestration
│   ├── destination_gate.py     # Shared allowlist / strict-arg evaluator for proxy + eval
│   ├── restore.py              # Single-pass JSON/SSE restorer, tool gate & reply scanner
│   ├── merge.py                # Deterministic non-overlapping span merger
│   ├── vault.py                # Per-request ephemeral token vault ([TYPE_N])
│   ├── gemma_layer.py          # Optional local Ollama SLM entity extraction
│   ├── config.py               # Pydantic Settings (validated against README Section 6)
│   ├── api.py                  # Public Python library: mask(), restore(), mask_image()
│   ├── cli.py / cli_init.py    # CLI: run, wrap, init (--preset), doctor, check, scan, stats
│   ├── detectors/              # Normalization, canonicalization, secrets, registry & 11 packs
│   └── vision/                 # Antardhan Vision (OCR, label/sig/face/QR/PDF/verify)
├── demo/                       # Mock upstream (NOT a real AI), Workbench UI, synthetic samples
├── eval/                       # Drawerrr adapters, custom/red-team builders, e2e leak suite
├── examples/                   # curl, Node, OpenAI SDK, LangChain, tool gate & plugin examples
├── bench/                      # Synthetic text, worldwide & vision benchmark scripts
├── scripts/                    # jury_demo.py, smoke.sh, verify_production.sh, real_model_check.py
├── tests/                      # Unit, integration, leak matrix, leak scenarios & doc tests
└── docs/                       # Developer guides, threat model, compatibility, vision, install
```

## 3. Use It With Your Own App

### Configure `.env` and start the proxy

Use a built-in preset such as `developer`, `india`, `us`, `gdpr`, or `agent-safe` (presets do not make a deployment compliant):

```bash
vaultproxy init --preset agent-safe
```

Open the generated `.env` and set your upstream URL, API key, and (for `agent-safe`) `VAULT_TRUSTED_DESTINATIONS_FILE` and `VAULT_TOOL_ALLOWLIST`. Check your setup and run:

```bash
vaultproxy doctor --json
vaultproxy run --host 127.0.0.1 --port 8000
```

You can also wrap a coding agent for a single process without modifying global env vars:

```bash
vaultproxy wrap claude
vaultproxy wrap codex
```

### Point your SDK at VaultProxy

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
- `bash examples/curl.sh`
- `node examples/node_fetch.mjs`
- `python examples/python_openai_sdk.py`
- [`examples/python_langchain.py`](../examples/python_langchain.py)

### CLI, pre-commit hook, and Python library

```bash
vaultproxy check "PAN ABCPB1234F" --fail-on-secrets
vaultproxy check --fail-on-secrets --file notes.txt .env.example
vaultproxy check --image demo/vision_samples/01_sample_bank_statement.png --json
vaultproxy scan . --fail-on-secrets
vaultproxy stats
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

## 4. Per-Tool Restore Gate & Client-Side Tool Approval Guard

### Per-Tool Restore Gate (`VAULT_TOOL_POLICY`)

In `development` (default profile), `VAULT_TOOL_POLICY` defaults to `all` with a startup warning. In `production`, it defaults to `allowlist` (empty allowlist denies every tool). Try the offline demo:

```bash
python examples/tool_gate_demo.py
VAULT_TOOL_POLICY=allowlist VAULT_TOOL_ALLOWLIST="" \
  python examples/tool_gate_demo.py --non-interactive
```

- `VAULT_TOOL_ALLOWLIST`: comma-separated exact, case-sensitive tool names.
- Request headers and body fields cannot change the policy.
- Unapproved tool calls keep placeholders in `allowlist` mode across Chat, Responses, Anthropic, and Azure routes (`tools_withheld` recorded in non-streaming `X-Vault-Report` and completion logs / `vaultproxy_tools_withheld_total`).
- **Limits:** only structured tool calls are gated; an approved tool receives every restored value placed in its arguments; combine with `VAULT_DESTINATION_POLICY=allowlist` (and `VAULT_DESTINATION_RESTORE_TRUSTED=false`) to enforce destination checks and keep secrets masked even for trusted destinations.

### Client-Side Tool Approval Guard (`ToolApprovalGuard`)

Because the proxy cannot execute or stop client tools, human approval lives in your client app via `vaultproxy.ToolApprovalGuard`:

```python
from vaultproxy import ToolApprovalDenied, ToolApprovalGuard, set_notify_callback

set_notify_callback(lambda event: print(event["event"], event["reason_code"], event["counts"]))

guard = ToolApprovalGuard()
guard.register("lookup_record", lookup_record, read_only=True)
guard.register("send_external", send_external)

try:
    result = guard.call("send_external", api_key=key)
except ToolApprovalDenied as exc:
    print("Blocked:", exc.reason_code)
```

Reproducible offline failure cases (mock model, fake data, Linux PTY for late-yes test):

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

**Limits:** only tools wrapped by the guard need approval; unannotated parameters are unchecked; sync tools have no execution timeout; tests use a mock model; the proxy does not enforce approval; this log is not a tamper-proof audit log. On Windows, the built-in terminal prompt fails closed with `terminal_unsupported`.

## 5. Locale Packs & Custom Detector Plugins

Default `VAULT_LOCALES` is `in,us,global`. Set `VAULT_LOCALES=all` to enable packs under `vaultproxy/detectors/packs/`:
`in` · `global` · `us` · `uk` · `ca` · `au` · `sg` · `br` · `es` · `cn` · `eu`.

Third-party packages register custom `DetectorSpec` detectors under the **`vaultproxy.detectors`** entry-point group (`vaultproxy/detectors/registry.py`). See [`examples/plugins/acme_employee_id/`](../examples/plugins/acme_employee_id) and [`developers/write-your-own-detector.md`](developers/write-your-own-detector.md).

## 6. Previous Test Results & Reproduction

- **Single live provider check (2026-12-28):** `scripts/real_model_check.py` passed 4/4 (normal, streaming, tool call, PDF) with fake data against Gemini's OpenAI-compatible endpoint (`gemini-3.5-flash-lite`). The PDF check only confirms HTTP 200 and no leftover placeholders. OpenAI, Anthropic, Azure, and Responses live APIs have not been tested.
- **Route × content-type × mode matrix ([`LEAK_MATRIX.md`](LEAK_MATRIX.md)):** 96/96 PASS across `chat`, `responses`, `messages`, and `azure` × 8 content types × `default`/`strict`/`production` with `VISION_ENABLED=true`.
- **Judge leak scenarios (`PYTHONPATH=. python tests/test_leak_scenarios.py`):** 6/6 PASS (`prompt`, `retrieved_document`, `tool_result`, `pdf`, `history_repeat`, `normal_request`) when `[vision,pdf]` is installed (`pdf` skips without OCR and a separate test verifies fail-closed HTTP 503).
- **Synthetic rule benchmarks (`bench/run.py`):** Generated (`N=40`), Held-Out v1 (`N=5`), Challenging v2 (`N=40`), Extended v3 (`N=26`); generated result files are gitignored.
- **Worldwide packs (`python bench/worldwide_eval.py`):** 52 synthetic positives, 44 hard negatives.

Reproduce from a clone:

```bash
ruff check .
mypy vaultproxy
pytest
bash scripts/smoke.sh
bash scripts/verify_production.sh
python eval/e2e/run_e2e_leaks.py
PYTHONPATH=. python tests/test_content_inspector_matrix.py
PYTHONPATH=. python tests/test_leak_matrix.py
PYTHONPATH=. python tests/test_leak_scenarios.py
```

## 7. Additional Notes

- **Known packaging notes:** PyPI and Docker are the supported packaging channels (current PyPI release is `0.3.5`). Recipes under `contrib/packaging/` are community-supported templates rather than published OS/npm packages (see [`contrib/README.md`](../contrib/README.md) and [`PACKAGING.md`](PACKAGING.md)).
- **Plain HTTP transport:** binds `127.0.0.1`; terminate TLS at a reverse proxy before exposing on a network.
- **Face redaction off by default:** `VISION_REDACT_FACES=false` because headless OpenCV 5 omits Haar cascade XML (`VAULT_FACE_CASCADE_PATH` required to enable).
