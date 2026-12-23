# VaultProxy

Local-first, OpenAI-compatible privacy proxy for LLM applications. Masks API keys and structured personal data before a request reaches the LLM provider, then restores the values in streaming and non-streaming responses.

- **Country locale packs:** India, US, UK, Canada, Australia, Singapore, Brazil, Spain, China and EU VAT, plus global formats (cards, email, IBAN, phones, IP addresses, passports, secrets).
- **Images and PDFs:** optional local OCR masking.
- **APIs:** OpenAI Chat Completions, plus Responses, Anthropic Messages and Azure OpenAI routes (tested with mocks).
- **Developers:** [Python library, detector plugins and guides](docs/developers/README.md).

```bash
pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
VAULT_LOCALES=all vaultproxy check "SSN 536-90-4399, PAN ABCPB1234F"
```

> **Pre-release (0.3.x). Not independently security-reviewed. Try it with non-sensitive data first. Not legal advice; using it does not make a deployment compliant.**

---

## 1. What It Does and What It Does Not Do

### What it does:
- Intercepts OpenAI-compatible chat completion requests locally and masks personal data for the active locale packs (`VAULT_LOCALES`, default `in,global`) and API secrets using rules, with checksums or context words where a format has them.
- Restores original sensitive values on response streams (SSE) and JSON responses so the client receives unmasked output while upstream receives typed token placeholders like `[PAN_1]`.
- Provides an optional secondary SLM layer (Gemma via Ollama or Gemini API) for unstructured personal names and postal addresses with concurrency control and fail-closed strict error handling.
- Provides optional **Antardhan vision masking** (`VISION_ENABLED=true`, default `False`) to locally OCR inline images, redact detected sensitive entities with typed `[TYPE_N]` boxes, scan QR codes and prompt-injection patterns heuristically, and self-verify residual leaks before forwarding upstream.

### What it does not do:
- Does not scrub background context, semantic clues, or unmasked identifying details in prompt prose (such as job titles, dates, or relationship references).
- Does not assure 100% detection inside images when **Antardhan vision masking** is enabled: OCR accuracy depends on font clarity/resolution, faces require an available OpenCV Haar cascade XML (`VAULT_FACE_CASCADE_PATH`; when missing, `STRICT_MODE=true` blocks with HTTP 503 and non-strict mode reports `degraded=true` with `vision.face_redaction="unavailable"`), and QR/prompt-injection checks are heuristic pattern-matching rather than ML classifiers or threat-intelligence feeds.
- Does not translate between vendor schemas (the `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI deployment pass-through routes are tested with mocked upstreams, not live vendor APIs).
- Does not provide TLS termination or cryptographic access isolation on its own (runs over plain HTTP on `127.0.0.1`; using it does not make an application legally compliant).

---

## 2. How It Works

```text
               +-------------------------------------------------+
               |                   VaultProxy                    |
[Client App]   |                                                 |   [Upstream LLM]
     |         |   1. Inspect JSON & scan leaves                 |         |
     |-------->|   2. Rule Detectors (Aadhaar, PAN, etc.)        |         |
     | Request |   3. Optional SLM (Gemma via Ollama)            |         |
     |         |   4. Tokenize to [PAN_1], store in RequestVault |         |
     |         |                                                 |         |
     |         |---------------- Forward Masked Payload -------->|         |
     |         |                                                 | Receive |
     |         |<--------------- Response with Tokens -----------| Tokens  |
     |         |                                                 |         |
     |<--------|   5. Restore [PAN_1] -> original value          |         |
     | Restored|   6. Add X-Vault-Report header                  |         |
     | Reply   +-------------------------------------------------+         |
```

### Real Execution Example (from `scripts/smoke.sh`)

**Client Request:**
```json
{
  "model": "gpt-4",
  "messages": [
    {
      "role": "user",
      "content": "My Aadhaar is 367598341203 and PAN is ABCPB1234F."
    }
  ],
  "stream": false
}
```

**What the Upstream Received:**
```json
{
  "model": "gpt-4",
  "messages": [
    {
      "role": "system",
      "content": "IMPORTANT: Keep all token placeholders formatted like [TYPE_N] (e.g. [PAN_1], [AADHAAR_1]) EXACTLY as they are in your response. Do not modify, translate, or remove them."
    },
    {
      "role": "user",
      "content": "My Aadhaar is [AADHAAR_1] and PAN is [PAN_1]."
    }
  ],
  "stream": false
}
```

**Restored Reply Received by Client:**
```json
{
  "id": "chatcmpl-mock123",
  "object": "chat.completion",
  "created": 1700000000,
  "model": "gpt-4",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "My Aadhaar is 367598341203 and PAN is ABCPB1234F."
      },
      "finish_reason": "stop"
    }
  ]
}
```

**`X-Vault-Report` Header Added to Response:**
```json
{"masked": {"PAN": 1, "AADHAAR": 1}, "degraded": false, "gemma_used": false, "slm_chunks": 1}
```

---

## 3. Quickstart & Developer Guide

VaultProxy can be installed across **Linux**, **macOS**, and **Windows** via your tool of choice, or run via Docker.

### 3-Step Setup

#### Step 1: Install

> **Install note (checked 23 Dec 2026):** `vaultproxy` is not yet published on PyPI, npm, Homebrew tap, or AUR. Install directly from GitHub until published.

**Option A: Universal CLI Tools (`pipx` / `uv` / `pip` from GitHub)**
```bash
# Isolated application install (Recommended)
pipx install git+https://github.com/aniketchaudharyaa113/VaultProxy
# Or with uv tool (Fastest)
uv tool install git+https://github.com/aniketchaudharyaa113/VaultProxy
# Or standard pip
pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
# Optional Antardhan vision masking extras:
pip install "vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
```

**Option B: Node.js / Web Developers (local wrapper from clone)**
The npm package is not yet published on npm (checked 23 Dec 2026). After installing the Python package above, run the bundled launcher from a clone:
```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
node VaultProxy/packaging/npm/bin/vaultproxy.js run
```

**Option C: macOS (Homebrew)**
No published Homebrew tap exists yet; a local formula template is maintained at [`packaging/homebrew/vaultproxy.rb`](packaging/homebrew/vaultproxy.rb). On macOS, install with Option A (`pipx`, `uv`, or `pip` from GitHub).

**Option D: Windows (PowerShell)**
```powershell
.\packaging\windows\install.ps1
```

**Option E: Linux Native Packaging (Arch, Debian/Ubuntu, Fedora — built locally)**
- **Arch Linux** *(not yet on AUR)*: build locally via `cd packaging/arch && makepkg -si`
- **Debian / Ubuntu**: build locally via `python packaging/build_deb.py`, then `sudo apt install -y ./dist/vaultproxy_0.3.5_all.deb`
- **Fedora / RHEL**: build locally via `python packaging/build_rpm.py`, then `sudo dnf install -y ./dist/rpmbuild/RPMS/noarch/vaultproxy-0.3.5-1*.rpm`
- See [`docs/PACKAGING.md`](docs/PACKAGING.md) for full instructions, automated builds, and background daemon services.

#### Step 2: Initialize Configuration
Run `vaultproxy init` to generate a `.env` file with a secure, 32-byte URL-safe authentication token:
```bash
vaultproxy init
```
*(Or copy the template manually: `cp .env.example .env`)*

#### Step 3: Verify and Run

**1. Dry-run detection locally (no server or upstream needed):**
```bash
vaultproxy check "My PAN is ABCPB1234F and Aadhaar is 367598341203"
# Or check a file for leaked secrets:
vaultproxy check --file .env
# Or dry-run Antardhan vision masking on a local image:
vaultproxy check --image sample_doc.png
```

**2. Check system health and diagnostics:**
```bash
vaultproxy doctor
```

**3. Start the proxy:**
```bash
# Point directly to your upstream LLM provider:
vaultproxy run --upstream https://api.openai.com/v1

# Or with Docker Compose (see "Running with Docker & Docker Compose" below):
docker compose up -d
```

### CLI Command Reference

The `vaultproxy` command-line interface provides zero-dependency developer tools:

| Command | Usage | Description |
| :--- | :--- | :--- |
| `run` | `vaultproxy run [--host 127.0.0.1] [--port 8000] [--upstream URL] [--strict] [--workers 1]` | Starts the proxy server |
| `init` | `vaultproxy init` | Generates a `.env` with a secure random token (never overwrites) |
| `doctor` | `vaultproxy doctor [--port 8000]` | Diagnostics for Python version, port, upstream, auth token, and SLM |
| `check` | `vaultproxy check "<text>" [--file <path>] [--image <path>] [--fail-on-secrets] [--json]` | Dry-run entity detection without upstream calls |
| `scan` | `vaultproxy scan [<path>] [--fail-on-secrets] [--json]` | Scans files and directories for leaked secrets and credentials |
| `version` | `vaultproxy version` | Prints package version |

### Developer & DevOps Leak Prevention (`.env`, Connection Strings, Cloud Keys)

When developers paste configuration files or stack traces into AI code assistants, credentials can leak to model providers. VaultProxy inspects incoming requests and masks:

- **`.env` and Export Assignments**: Detects key-value lines (`DATABASE_URL=...`, `DB_PASSWORD="secret"`, `export GITHUB_TOKEN=...`) and replaces secret values with tokens (`[SECRET_1]`, `[SECRET_2]`) while preserving file structure and non-sensitive options (`PORT=8000`, `NODE_ENV=production`).
- **Database Connection URIs**: Detects PostgreSQL, MySQL, MongoDB, Redis, and AMQP connection strings containing passwords or hostnames (`postgres://user:pass@host:5432/db`).
- **Cloud & SaaS Tokens**: Detects AWS access keys (`AKIA...`, `ASIA...`), GitHub tokens (`ghp_...`, `github_pat_...`), GitLab PATs, Slack incoming webhooks and tokens, Stripe keys, HuggingFace, PyPI, and NPM tokens.
- **Private Keys**: Detects PEM RSA, OpenSSH, and PGP private key blocks.
- **CI/CD & Pre-commit Audit**: Use `vaultproxy scan --fail-on-secrets` in CI/CD or `.pre-commit-hooks.yaml` to detect accidental secret leaks prior to commit.

### Testing Locally with the Interactive Workbench & Mock Upstream

> [!WARNING]
> `/demo/*` exposes masked request payloads and must never be enabled outside a local trial (`DEMO_MODE=true` is rejected when `VAULT_PROFILE=production`).

Terminal 1 — Run the bundled mock upstream server:
```bash
python3 -m uvicorn demo.mock_upstream:app --port 8001
```

Terminal 2 — Run VaultProxy with Demo Mode and Antardhan Vision enabled:
```bash
UPSTREAM_BASE_URL="http://localhost:8001" DEMO_MODE=true VISION_ENABLED=true GEMMA_BACKEND=off vaultproxy run --port 8000
```

Open the self-contained Workbench UI in your browser (served locally with zero external CDN dependencies):
- **`http://127.0.0.1:8000/demo`** (main Workbench) or **`http://127.0.0.1:8000/demo/vision`** (opens directly to Antardhan Vision)
- **Antardhan Vision tab**: upload, drag-and-drop, or paste (`Ctrl+V`) an image, or click any of the 3 bundled synthetic `SAMPLE` fixtures (`01_sample_bank_statement.png`, `02_sample_aadhaar_card.png`, `03_sample_qr_injection.png`) to inspect side-by-side raw vs masked PNG output, OCR bounding boxes, residual leak rate, QR URL heuristic flags, injection phrase flags, what the upstream received, and the restored reply.
- **Additional Workbench tabs**: **Live Text Proxy**, **Cloud Leak Compare**, **Gemma SLM Layer**, **Fail-Closed Safety**, **SSE Stream Trace**, and **Benchmark Suite** (reading live snapshots from `bench/`).

Or test directly from Terminal 3 with `curl`:
```bash
curl -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4",
    "messages": [{"role": "user", "content": "My PAN is ABCPB1234F and Aadhaar is 367598341203"}]
  }'
```

Verify what the upstream received by checking `/demo/last`:
```bash
curl http://127.0.0.1:8000/demo/last
```
The upstream receives tokens like `[PAN_1]` and `[AADHAAR_1]`, while the client response contains the restored values `ABCPB1234F` and `367598341203`.

### Running with Docker & Docker Compose

`Dockerfile` uses a multi-stage `python:3.10-slim` build running as non-root user `vaultproxy` (UID `10001`), with `GET /healthz` healthchecks and bundled `demo/` and `bench/` assets.

**1. Build the container image:**
```bash
# Default image (includes Antardhan Vision: RapidOCR, Pillow, libzbar0, DejaVu fonts, Tesseract):
docker build -t vaultproxy:latest .

# Optional lean text-only image (skips vision/OCR packages and OS media libs):
docker build --build-arg INSTALL_VISION=false -t vaultproxy:text .
```

**2. Run CLI checks or start the full Demo + Antardhan Vision stack with Compose:**
```bash
# Dry-run Antardhan Vision locally inside Docker (no network calls):
docker run --rm vaultproxy:latest check --image /app/demo/vision_samples/01_sample_bank_statement.png --json

# Start VaultProxy + bundled mock-upstream for the Workbench UI (http://127.0.0.1:8000/demo/vision):
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 docker compose --profile demo up --build -d

# Stop the Compose stack:
docker compose --profile demo down
```

**3. Production / Upstream Compose usage (`VISION_ENABLED=false`, `DEMO_MODE=false` by default):**
```bash
# Forward to an external OpenAI-compatible upstream with client bearer auth required:
VAULT_PROFILE=production \
VAULT_AUTH_TOKEN="$(openssl rand -hex 24)" \
UPSTREAM_BASE_URL=https://api.openai.com/v1 \
UPSTREAM_API_KEY="$OPENAI_API_KEY" \
VISION_ENABLED=true \
docker compose up -d

# Optional: include the bundled Ollama service for hybrid Gemma SLM detection:
GEMMA_BACKEND=ollama GEMMA_MODEL=gemma4:e2b docker compose --profile slm up -d
```

---

## 4. Connecting Your App

Because VaultProxy speaks the standard OpenAI HTTP protocol, any client that supports a custom `base_url` can connect in minutes. Start the proxy first, then run one of the ready-to-use examples in [`examples/`](examples/) (all use synthetic / fake data and print `X-Vault-Report`):

1. **Start a local mock upstream and VaultProxy**:
   ```bash
   # Terminal 1
   python3 -m uvicorn demo.mock_upstream:app --port 8001

   # Terminal 2
   UPSTREAM_BASE_URL="http://127.0.0.1:8001" vaultproxy run --port 8000
   ```
2. **Run a copy-paste client example** (Terminal 3):
   - **Python (OpenAI SDK, streaming + `X-Vault-Report`)**: [`examples/python_openai_sdk.py`](examples/python_openai_sdk.py)
     ```bash
     python examples/python_openai_sdk.py
     ```
   - **Node.js 18+ (native `fetch`)**: [`examples/node_fetch.mjs`](examples/node_fetch.mjs)
     ```bash
     node examples/node_fetch.mjs
     ```
   - **cURL (non-streaming + SSE streaming)**: [`examples/curl.sh`](examples/curl.sh)
     ```bash
     bash examples/curl.sh
     ```
3. **Or print a minimal snippet directly from the CLI**:
   ```bash
   vaultproxy run --print-sdk-snippet python   # or: node | curl
   ```

*Set `VAULT_AUTH_TOKEN` when auth is enabled (required in `VAULT_PROFILE=production`). For Java/Spring AI, Ruby, Go, LangChain, and honest notes on Azure OpenAI / native Anthropic gateway patterns, see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).*

---

## 5. UPSTREAM_BASE_URL Routing

VaultProxy standardizes routing across common base URL shapes verified in check B3:

| Base URL Form | Example Value | Upstream Path Routed To | Support Status |
| :--- | :--- | :--- | :--- |
| Bare host | `http://127.0.0.1:8001` | `http://127.0.0.1:8001/v1/chat/completions` | Supported |
| With `/v1` suffix | `http://127.0.0.1:8001/v1` | `http://127.0.0.1:8001/v1/chat/completions` | Supported |
| Custom prefix | `http://127.0.0.1:8001/rootapi` | `http://127.0.0.1:8001/rootapi/chat/completions` | Supported |
| Azure OpenAI | `https://{resource}.openai.azure.com` | `/openai/deployments/{deployment}/chat/completions` (`api-key` header, query preserved) | Supported *(tested with mocks)* |
| Anthropic native | `https://api.anthropic.com` | `/v1/messages` (`x-api-key`, `anthropic-version` headers, `system` injection) | Supported *(tested with mocks)* |
| OpenAI Responses | `https://api.openai.com/v1` | `/v1/responses` (SSE + JSON restore, `instructions` injection) | Supported *(tested with mocks)* |

---

## 6. Configuration Reference

Generated from `vaultproxy.config.Settings`:

### Essentials

| Name | Default | Meaning |
| :--- | :--- | :--- |
| `UPSTREAM_BASE_URL` | `http://localhost:8001` | Upstream OpenAI-compatible API base URL |
| `UPSTREAM_API_KEY` | `""` | Upstream bearer API key forwarded in Authorization header |
| `VAULT_PROFILE` | `development` | Operating profile (`development` or `production`) |
| `VAULT_AUTH_TOKEN` | `""` | Proxy bearer auth token required from clients in production |
| `GEMMA_BACKEND` | `off` | SLM detection backend (`off`, `ollama`, or `gemini`) |
| `STRICT_MODE` | `False` | Fail-closed mode (returns 503 on SLM errors instead of degraded rule fallback) |
| `DEMO_MODE` | `False` | Enables demo helper endpoints and console (`/demo/*`) |

### Advanced

| Name | Default | Meaning |
| :--- | :--- | :--- |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama service base URL |
| `GEMMA_MODEL` | `gemma4:e2b` | Model identifier used for SLM detection |
| `GEMMA_AUTODISCOVER` | `False` | Automatically discover and use the first available Ollama model if configured model is missing |
| `GEMINI_API_KEY` | `""` | Google Gemini API key when GEMMA_BACKEND=gemini |
| `GEMMA_TIMEOUT_SECONDS` | `8.0` | Timeout in seconds for an individual SLM inference call |
| `GEMMA_QUEUE_TIMEOUT_SECONDS` | `2.0` | Max time in seconds to wait in queue for an SLM concurrency slot |
| `GEMMA_CONCURRENCY_LIMIT` | `4` | Maximum concurrent SLM inference requests |
| `GEMMA_CIRCUIT_BREAKER_FAILURES` | `3` | Consecutive SLM failures before opening circuit breaker |
| `GEMMA_CIRCUIT_BREAKER_COOLDOWN_SECONDS` | `30.0` | Cooldown period in seconds before attempting SLM half-open probe |
| `GEMMA_KEEP_ALIVE` | `5m` | Ollama model keep-alive duration in memory |
| `GEMMA_TEMPERATURE` | `0.0` | Sampling temperature for SLM entity extraction |
| `GEMMA_MAX_TOKENS` | `512` | Max token budget for SLM entity extraction JSON response |
| `NON_TEXT_POLICY` | `""` | Non-text content policy (`allow` or `block`; empty string defaults by profile) |
| `MAX_BODY_BYTES` | `10485760` | Maximum incoming request body size in bytes (10MB) |
| `REQUEST_TIMEOUT_SECONDS` | `60.0` | Total upstream request timeout in seconds |
| `MAX_CONCURRENT_REQUESTS` | `50` | Maximum concurrent in-flight requests before HTTP 429 |
| `VISION_ENABLED` | `False` | Enable Antardhan vision masking on image inputs |
| `VISION_OCR_BACKEND` | `rapidocr` | Local OCR backend (`rapidocr`, `tesseract`, `easyocr`, or `auto`) |
| `VISION_OCR_LANGS` | `""` | Optional OCR language override (empty auto-selects from `VAULT_LOCALES`) |
| `VISION_SELF_VERIFY` | `True` | Re-run OCR on masked images to measure residual leak rate |
| `VISION_QR_SCAN` | `True` | Decode and heuristically flag QR code payloads inside images |
| `VISION_REDACT_QR` | `True` | Black out detected QR code regions on images |
| `VISION_QR_POLICY` | `redact` | QR restriction policy (`redact`, `block_suspicious`, or `block`; `STRICT_MODE=true` also blocks suspicious QR codes) |
| `VISION_LABEL_REDACTION` | `True` | Redact labeled Name, Address, and DOB fields in OCR output |
| `VISION_REDACT_FACES` | `True` | Redact detected faces/ID-photo boxes when Haar cascade XML is available |
| `VISION_REDACT_SIGNATURES` | `True` | Redact signature ink strokes anchored near signature labels |
| `VISION_CONCURRENCY_LIMIT` | `2` | Maximum concurrent image/PDF inspection tasks offloaded off the event loop |
| `VISION_MAX_IMAGE_BYTES` | `5242880` | Maximum decoded image size in bytes (5MB) |
| `VAULT_LOCALES` | `in,global` | Comma-separated detector locale packs (e.g. `in,global`, `us,eu`, or `all`) |
| `PRESIDIO_ENABLED` | `False` | Enable optional Microsoft Presidio detector backend (requires `[presidio]` extra) |
| `VAULT_ALLOWLIST_EXACT` | `""` | Comma-separated exact strings excluded from rule masking |
| `VAULT_DENYLIST_EXACT` | `""` | Comma-separated exact strings always masked as `DENYLIST` |

---

## 7. Authentication and Production Profile

### What is Enforced
- In `VAULT_PROFILE=production`: Clients must supply `Authorization: Bearer <token>` matching `VAULT_AUTH_TOKEN`. Missing or invalid tokens receive HTTP 401 Unauthorized.
- In `VAULT_PROFILE=development`: If `VAULT_AUTH_TOKEN` is configured, bearer authentication is enforced; if empty, unauthenticated requests are allowed.

### What Production Refuses to Start Without
- Refuses to start if `VAULT_AUTH_TOKEN` is missing or fewer than 24 characters (`VAULT_AUTH_TOKEN is required in production profile and must be at least 24 characters long.`).
- Refuses to start if `DEMO_MODE=true` (`DEMO_MODE=true is refused when VAULT_PROFILE=production.`).

### What Each Route Requires

| Route | Method | Production Profile Requirement | Development Profile Requirement |
| :--- | :--- | :--- | :--- |
| `/v1/chat/completions` | POST | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/v1/responses` | POST | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/v1/messages` | POST | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/openai/deployments/{deployment}/chat/completions` | POST | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/v1/models` | GET | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/metrics` | GET | Bearer token required | Token required if `VAULT_AUTH_TOKEN` set |
| `/readyz` | GET | Unauthenticated returns minimal `{"status": "ready"}`; authenticated returns full readiness diagnostics | Returns full readiness diagnostics |
| `/demo/*` | ANY | Blocked (returns 404 Not Found) | Permitted if `DEMO_MODE=true` |

---

## 8. What It Detects

Choose packs with `VAULT_LOCALES` (default `in,global`; `all` enables every pack). US, UK and other country IDs are not detected by default.

| Pack | Entities |
| :--- | :--- |
| `global` | Payment cards, email, secrets, IBAN, E.164 phones, IPv4, IPv6, MAC, passport MRZ, passport numbers with context |
| `in` | Aadhaar, PAN, GSTIN, Voter ID, passport, mobile, UPI ID, IFSC |
| `us` | SSN, ITIN, EIN |
| `uk` | National Insurance number, NHS number |
| `ca` | SIN |
| `au` | TFN |
| `sg` | NRIC / FIN |
| `br` | CPF, CNPJ |
| `es` | DNI, NIE |
| `cn` | Resident ID |
| `eu` | VAT numbers |

To add your own, see [Write your own detector](docs/developers/write-your-own-detector.md).

### Python Library

```python
from vaultproxy import mask, restore

masked, vault = mask("My PAN is ABCPB1234F and email is alice@example.com")
print(masked)                  # My PAN is [PAN_1] and email is [EMAIL_1]
print(restore(masked, vault))  # the original text
```

### Deterministic Rule Detectors

| Entity Type | Exact Matching Rule & Verification Logic |
| :--- | :--- |
| `AADHAAR` | 12-digit Indian Aadhaar number with optional consistent spaces, NBSP, hyphens, or dots, verified with the Verhoeff checksum algorithm. |
| `PAN` | 10-character Permanent Account Number (compact, spaced, or hyphenated, case-insensitive). Fourth character validated for taxpayer entity type (`P`, `C`, `H`, `F`, `A`, `T`, `B`, `L`, `J`, `G`). |
| `GSTIN` | 15-character Indian GSTIN with valid state/UT code (`01`–`38`, `97`, `99`), embedded PAN layout, literal `Z` in position 14, and mod-36 check character verification. |
| `CARD` | Luhn-validated 13–19 digit payment card numbers across major BIN/IIN prefixes (Visa, Mastercard, Amex, RuPay, Discover, Diners Club, JCB). Format detection only — not PCI tokenization or network validation. |
| `EPIC` | Indian Voter ID (3 uppercase letters + 7 digits) filtered to exclude common operational prefixes (`ORD`, `INV`, `TXN`, etc.) and repeated digits. |
| `PASSPORT` | Indian Passport (`[A-PR-WY][1-9]\d{5}[1-9]`). Ambiguous prefixes (`V`, `R`, `S`, `T`) require a nearby passport context cue (`passport`, `pp no`, etc.). |
| `MOBILE` | 10-digit Indian mobile number with optional prefix (`+91` or `0`); rejects hyphenated alphanumeric serial segments (`PROD-9988776655-REV2`). |
| `EMAIL` | A simple email pattern (`local-part@domain.tld`). |
| `IFSC` | 11-character Indian Financial System Code. |
| `UPI_ID` | Virtual Payment Address (`username@handle`) validated against common Indian PSP handles (e.g. `okaxis`, `oksbi`, `okhdfcbank`, `okicici`, `ybl`, `paytm`, `ibl`, `axl`, `apl`, `upi`, `sbi`, etc.) with negative lookahead to avoid matching email domains. Arbitrary unlisted handles are not detected. |
| `SECRET` | AWS access key IDs (`AKIA...`), GitHub personal access tokens (`ghp_...`), GitHub fine-grained PATs (`github_pat_...`), JSON Web Tokens (`JWT` / `eyJ...`), plus `sk-svcacct-`, `whsec_`, `xapp-`, and `dop_v1_` token formats. |
| `DENYLIST` | Optional exact literal strings configured via `VAULT_DENYLIST_EXACT`. |

```text
Detector Pattern Details:
AADHAAR:  \b[2-9]\d{3}[-\s]?\d{4}[-\s]?\d{4}\b (Verhoeff checksum validated)
PAN:      \b[A-Z]{5}[0-9]{4}[A-Z]{1}\b (4th character: P, C, H, F, A, T, B, L, J, G)
MOBILE:   \b(?:(?:\+91|0)[-.\s]*)?[6-9]\d{9}\b
EMAIL:    \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b
IFSC:     \b[A-Z]{4}0[A-Z0-9]{6}\b
UPI_ID:   \b[a-zA-Z0-9._-]+@(okaxis|oksbi|okhdfcbank|okicici|ybl|paytm|ibl|axl)\b
SECRET:   AKIA access keys, ghp_ tokens, github_pat_ tokens, and JWT strings
```

### Known Misses (from `python scripts/vp_review_check.py . --detectors`)

```text
Detector probes (informational):
CAUGHT PAN lower              ['PAN']
CAUGHT PAN spaced             ['PAN']
CAUGHT Aadhaar spaced         ['AADHAAR']
CAUGHT Aadhaar dotted         ['AADHAAR', 'MAC']
CAUGHT Aadhaar newline        ['AADHAAR']
CAUGHT Aadhaar Arabic-Indic   ['AADHAAR']
CAUGHT Aadhaar full-width     ['AADHAAR']
CAUGHT Mobile 91              ['MOBILE']
CAUGHT Mobile dots            ['MOBILE']
CAUGHT UPI @apl               ['UPI_ID']
CAUGHT UPI @ptsbi             ['UPI_ID']
CAUGHT sk- key                ['SECRET']
CAUGHT Google key             ['SECRET']
CAUGHT Slack                  ['SECRET']
CAUGHT Stripe                 ['SECRET']
MISSED Private key            []
CAUGHT DB URL                 ['EMAIL', 'SECRET']
CAUGHT Card                   ['CARD']
CAUGHT GSTIN                  ['GSTIN']
```

Additional known misses and limits:
- `Aadhaar dotted` also produces a lower-priority `MAC` candidate (`0.95`); `merge_spans` keeps `AADHAAR` (`1.0`).
- Unicode combining marks (e.g., `A\u0301BCPB1234F`) and confusable scripts outside the explicit Cyrillic/Greek visual lookalike table (e.g., Armenian or Cherokee homoglyphs).
- A zero-width character placed strictly *between* a word and an identifier (`my\u200bABCPB1234F`) removes the word boundary after stripping format characters.
- Raw `\uXXXX` escape sequences inside non-JSON plain-text prose (only `tool_calls[].function.arguments`, JSON `role: "tool"` `content`, and `function_call_output.output` are JSON-decoded before scanning).
- The `Private key` probe sends only the `-----BEGIN RSA PRIVATE KEY-----` header without a closing `-----END ...-----` line.
- Non-prefixed API keys (e.g., Mistral, Cohere, bare Azure OpenAI keys) are only caught inside sensitive `.env`/config assignments.
- The worldwide detector evaluation (`bench/WORLDWIDE_RESULTS.md`, 52 positives + 44 hard negatives) and degraded-image vision benchmark (`bench/VISION_DEGRADED_RESULTS.md`, 30 synthetic `SAMPLE` images) are small synthetic sets, not real-world traffic distributions.
- `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI deployment routes are tested with mocked upstreams, not live vendor endpoints.
- Presidio (`PRESIDIO_ENABLED=true`) is tested with a mocked `AnalyzerEngine` and missing-package strict fail-closed path; the live `presidio-analyzer` library is not installed in CI.

See [`docs/LEAK_MATRIX.md`](docs/LEAK_MATRIX.md) for the channel-by-entity leak matrix results (124 PASS, 0 MISS, 2 N/A on synthetic data).

### The SLM Layer
- **Status & Requirement**: Optional, requires a local Ollama instance with a model pulled (e.g. `gemma4:e2b`) or a Google Gemini API key. Defaults to `off`.
- **Input Limit**: 4 chunks of 6,000 characters with 300 characters of overlap (about 23,100 unique characters).
- **Beyond Limit**: In `STRICT_MODE=true`, requests exceeding 4 chunks fail-closed with HTTP 503. In non-strict mode (`STRICT_MODE=false`), the request marks `degraded=true` in `X-Vault-Report` and processes rules-only for the excess text.
- **Behavior on Failure**:
  - `STRICT_MODE=true`: Fails closed with HTTP 503 if the backend is unreachable, times out, or trips the circuit breaker.
  - `STRICT_MODE=false`: Falls back to rule-only detection with empty SLM spans, returning `degraded=true` and `gemma_used=false`.
- **Prompt Injection Vulnerability**: Prompt injection in user text can trick the SLM model into omitting entity spans or hallucinating, reducing its recall. Deterministic regex rules run independently and are not affected by prompt injection.
- **Measured Latency**:
  - Command: `python scripts/load_check.py --requests 200 --levels 1 5 10 20`
  - Date: October 13, 2026
  - Hardware: AMD Ryzen 7 7435HS (16 vCPUs, x86_64, Linux 6.18)
  - Rules-only proxy:
    ```text
    Running load check against http://127.0.0.1:8000/v1/chat/completions
    Requests per level: 200
    Concurrency  | Total  | 200   | 429   | 503   | p50 (ms)  | p95 (ms) 
    ----------------------------------------------------------------------
    1            | 200    | 200   | 0     | 0     | 4.87      | 6.77     
    5            | 200    | 200   | 0     | 0     | 14.90     | 19.69    
    10           | 200    | 200   | 0     | 0     | 30.49     | 40.68    
    20           | 200    | 200   | 0     | 0     | 62.05     | 126.25   
    ```
  - Local SLM: Not yet measured with a real model.

---

## 9. Security Model and Limits

### What is Protected
- Outgoing prompt values that match active regex rules or SLM entity spans are replaced with typed token strings before leaving the host.
- Upstream responses are scanned to restore tokens back to original values in memory before reaching the client application.
- Request vaults are ephemeral and scoped to individual HTTP request lifecycles.
- Client headers are restricted to an allowlist (`content-type`, `accept`, `user-agent`, `openai-organization`, `openai-project`).

### What is Not Protected
- Context remains in text: If prompt wording gives away identity or role without matching an entity detector (e.g. "the CEO of Acme Corp founded in 2020"), that context reaches the upstream model.
- Missed detections: Unrecognized formats, unlisted UPI handles, IDs from inactive locale packs, and the cases under Known Misses pass through unmasked.
- SLM can be fooled: Adversarial prompt text can suppress entity extraction in the SLM layer.
- Type conversion of numbers: Masked integer leaves become typed token strings (e.g. `"[MOBILE_1]"`). If an upstream function calling tool expects a numeric type, it receives a string.
- Non-text content: Multimodal/binary parts (images, audio) are blocked in production profile (`NON_TEXT_POLICY=block`) by default; enable `VISION_ENABLED=true` (with the `vision` extra) to inspect and mask inline base64 images and PDFs. PDFs also need the `pdf` extra or `poppler-utils`. `input_audio` and other uninspectable files remain blocked.
- Plain HTTP transport: VaultProxy binds to `127.0.0.1:8000` over plain HTTP. Deployments exposing network interfaces require a reverse proxy with TLS (such as Caddy or Nginx).
- Vector embeddings: Embeddings computed over masked token strings differ from embeddings of original values and are not comparable across sessions.
- In-memory limits: Resource limits (`MAX_CONCURRENT_REQUESTS`) are enforced per Python process; running multiple worker processes with uvicorn shares no state.

### Antardhan Vision Masking (optional)

When `VISION_ENABLED=true` (default `False`; requires `pip install "vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"`), VaultProxy intercepts inline `data:image/...;base64,...` `image_url` parts before forwarding upstream:
1. Extracts text and bounding boxes locally with RapidOCR (`VISION_OCR_BACKEND=rapidocr`, or optional `tesseract`/`easyocr`/`auto`).
2. Reuses VaultProxy's rule detectors (`run_rule_detectors`) to locate Aadhaar, PAN, mobile, email, IFSC, UPI ID, and secret spans, draws opaque boxes with `[TYPE_N]` labels over those regions, and merges tokens into the shared `RequestVault` so text response restoration works unchanged.
3. Decodes QR codes (`qr_scan.py`) to report payload types and heuristic suspicious-URL flags, and checks OCR text against editable regex patterns in `vaultproxy/vision/constants.py` (`injection_scan.py`) — this is heuristic pattern-matching, not a classifier.
4. Re-runs OCR on the masked PNG (`verify.py`) to compute a live `residual_leak_rate` and appends a `vision` summary block to `X-Vault-Report`.

See [docs/VISION.md](docs/VISION.md) for architecture details, fail-closed handling under `STRICT_MODE`, and limitations.

---

## 10. Known Issues in This Release

- The following limits remain in release 0.3.5 and are documented honestly:
  - `/readyz` checks SLM reachability when `GEMMA_BACKEND` is `ollama` or `gemini`, though network flaps between cached probes (10s window) may lag briefly.
  - `CARD` detection is Luhn + prefix format matching only; it does not perform PCI tokenization or issuer/network validation.
  - Detector coverage gaps remain for arbitrary unlisted custom UPI handles, older non-standard EPIC formats, and non-prefixed secret formats.
  - `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI deployment routes are tested with mocked upstreams rather than live vendor APIs.
  - Untested live LLM providers and client libraries beyond OpenAI-compatible mock upstreams and curl.

---

## 11. Verification & Benchmarks

### How to Run Checks
```bash
# 1. Run unit and integration test suite
pytest -q

# 2. Run end-to-end smoke test
bash scripts/smoke.sh

# 3. Run automated production security check
bash scripts/verify_production.sh

# 4. Run regression checks (B1 to B15)
python scripts/vp_review_check.py .
```

### What Each Check Proves
- `pytest`: Tests core logic, token parsing, streaming restore, and configuration validation.
- `scripts/smoke.sh`: Proves the end-to-end proxy loop with mock upstream: validates prompt masking, header injection, and client response restoration.
- `scripts/verify_production.sh`: Proves production security constraints: token enforcement, body size limits, demo route blocking, and unauthenticated readiness hygiene.
- `scripts/vp_review_check.py`: Independent regression checks for B1–B12, B14, and B15.

### Benchmark Results (Rules Only)

Evaluated with `bench/run.py`:

- **Generated Test Dataset (N=40)**:
  - Precision: 100.00% (126 TP, 0 FP)
  - Recall: 100.00% (126 TP, 0 FN)
  - F1 Score: 100.00%
- **Held-Out Dataset v1 (N=5)**:
  - Precision: 100.00% (9 TP, 0 FP)
  - Recall: 100.00% (9 TP, 0 FN)
  - F1 Score: 100.00%
  - *Note: N=5 is too small to be considered a statistically significant evaluation result.*
- **Held-Out Challenging Dataset v2 (N=40)**:
  - Precision: 97.37% (37 TP, 1 FP on mobile number format)
  - Recall: 100.00% (37 TP, 0 FN)
  - F1 Score: 98.67%
  - *Note: Written using the same tooling as the detectors; not an independently constructed test set.*

- **Synthetic Image Vision Benchmark (`N=30` synthetic `SAMPLE` docs via `python bench/run.py --vision`)**:
  - Exact-String Precision: 82.67% (62 TP, 13 FP)
  - Exact-String Recall: 81.58% (62 TP, 14 FN)
  - F1 Score: 82.12% (100% on Aadhaar/Email/IFSC/Mobile; `1`→`l` and `0`→`O` OCR substitutions affected exact-string scoring on `UPI_ID` and `SECRET` even when boxes were masked)
  - Unprotected Exposure Baseline: 82.89% (`63/76` entities exposed by raw OCR with no masking)
  - Residual Leak Rate: 0.00% (`0/75` masked entities recovered on re-OCR)
  - Mean End-to-End Added Latency: 1631.73 ms per image (OCR + detect + mask + QR + injection + verify)

---

## 12. Roadmap

- **Packaging**: publish to PyPI and npm, and provide prebuilt container images.
- **Live verification**: test against real vendor APIs, Presidio and a local Gemma model.
- **Vision**: face detection that works without a separately supplied cascade file.
- **Evaluation**: larger, independently written test sets for each locale pack.

---

## 13. Documentation Links

- [Developer Documentation](docs/developers/README.md)
- [Configuration Guide](docs/CONFIG.md)
- [Leak Matrix Results](docs/LEAK_MATRIX.md)
- [Worldwide Detector Evaluation](bench/WORLDWIDE_RESULTS.md)
- [Degraded-Image Vision Benchmark](bench/VISION_DEGRADED_RESULTS.md)
- [Antardhan Vision Masking Guide](docs/VISION.md)
- [Multi-Language Compatibility Guide (Node, Spring Boot, Ruby, Go, Python)](docs/COMPATIBILITY.md)
- [Linux Packaging Guide (Arch, Debian, Fedora)](docs/PACKAGING.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [License](LICENSE)
- [Project Documentation](docs/)
