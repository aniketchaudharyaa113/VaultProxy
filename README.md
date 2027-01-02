# VaultProxy

**Keep API keys, passwords, cards and IDs out of cloud AI prompts. Masking happens on your machine, before anything leaves it.**

[![CI](https://github.com/aniketchaudharyaa113/VaultProxy/actions/workflows/ci.yml/badge.svg)](https://github.com/aniketchaudharyaa113/VaultProxy/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/vaultproxy)](https://pypi.org/project/vaultproxy/)
[![License](https://img.shields.io/github/license/aniketchaudharyaa113/VaultProxy)](LICENSE)

```text
You send:             My PAN is ABCPB1234F and email is alice@example.com
The AI provider sees: My PAN is [PAN_1] and email is [EMAIL_1]
You get back:         the original values, restored on your side
```

> Pre-1.0 and not independently security-reviewed. It **reduces** leaks and does not catch everything. See [what is not protected](#what-is-protected-and-what-is-not).

[Jury demo](#for-judges-2-minute-proof) · [How it works](#how-it-works) · [Install](#install) · [Use it](#use-it) · [Add to your project](#add-it-to-your-project) · [Limits](#what-is-protected-and-what-is-not) · [Results](#test-results)

## For judges: 2-minute proof

Fake data, a **mock upstream** instead of a real AI, no API key.

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
python3.12 -m venv .venv
source .venv/bin/activate    # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
python scripts/jury_demo.py
```

It prints what the app sent, what the upstream received and what the app got back, then shows an untrusted tool call being blocked. Leak suite across 68 channels (also run in CI): `python eval/e2e/run_e2e_leaks.py`

## The problem

Prompts, tool results and agent history often carry secrets and personal data. Once sent to a cloud model they are outside your control. An agent can also put them into a tool call that goes to the wrong place.

## How it works

```mermaid
flowchart LR
    A[Your app or coding agent] -->|request with secrets| B
    subgraph local [Your machine]
        B[VaultProxy: inspect and mask] --> V[(Per-request vault, in memory)]
        R[Restore placeholders, optional reply scan and destination gate]
        V --> R
    end
    B -->|placeholders only| C[Cloud AI provider]
    C -->|reply or tool call| R
    R -->|restored reply or blocked call| A
```

Values that the detectors do not recognise pass through unchanged.

## Install

```bash
pip install vaultproxy                  # text, code, tool calls (Python 3.11+)
pip install "vaultproxy[vision,pdf]"    # adds images, QR codes, PDFs (Python 3.11-3.12)
```

> `0.4.1` is unreleased; PyPI currently has `0.4.0`, which lacks the `vaultproxy wrap codex` fix. To use `vaultproxy wrap codex`, install from GitHub (`pip install git+https://github.com/aniketchaudharyaa113/VaultProxy.git`).

## Use it

### Check text, offline

```bash
vaultproxy check "My PAN is ABCPB1234F and email is alice@example.com"
vaultproxy check --file notes.txt
vaultproxy check --image statement.png   # needs [vision,pdf]
```

### Scan a folder before you push

```bash
vaultproxy scan . --fail-on-secrets      # exit code 1 when something is found
```

### Wrap Claude Code or Codex

```bash
vaultproxy wrap claude
vaultproxy wrap codex
```

- **Claude Code:** tested with a stand-in client, not yet with a real Claude Code session.
- **Codex:** passes `-c openai_base_url=<proxy>` and `--disable enable_request_compression` (and refuses non-`openai` `model_provider` configs or conflicting flags so traffic does not bypass the proxy). Tested with real `codex-cli 0.177.4` against a local mock upstream using a fake `CODEX_API_KEY` and a simulated `auth_mode: "chatgpt"` `auth.json` (not yet tested with a live ChatGPT login or live OpenAI API).

### Run it as a proxy

```bash
vaultproxy init --preset developer       # writes .env with a random VAULT_AUTH_TOKEN
# edit .env: set UPSTREAM_BASE_URL and UPSTREAM_API_KEY (your provider key)
vaultproxy doctor
vaultproxy run --port 8000
```

Presets: `developer`, `india`, `us`, `gdpr`, `agent-safe`. A preset does not make anyone compliant.

## Paste Safe: use with any AI chat

Hide secrets before you paste into ChatGPT, Claude or any other chat. It runs only on your computer.

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[vision,pdf]"    # "pip install -e ." is enough for text only
python examples/paste_safe.py     # open http://127.0.0.1:8765
```

Paste text or upload a text file, image or PDF, then copy the safe result into your chat. Paste the reply back to restore text values.

It does **not** catch names or addresses and can miss other things. Images and scanned PDFs come out as images: check them by eye. PDFs with selectable text come out as masked text, and pictures inside them are left out.

## Add it to your project

Point your SDK at the proxy. The `api_key` here is your local `VAULT_AUTH_TOKEN`; the provider key stays in `.env`.

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="<VAULT_AUTH_TOKEN>")
reply = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Sample PAN ABCPB1234F"}],
)
print(reply.choices[0].message.content)
```

Or use the library, with no server:

```python
from vaultproxy import mask, restore

masked, vault = mask("PAN ABCPB1234F, email alice@example.com")
answer = call_your_model(masked)          # your own function
print(restore(answer, vault))
```

More in [`examples/`](examples/): JavaScript, cURL, LangChain, tool gate, plugins.

### Stop agents sending data to the wrong place

The destination gate is **off by default**. `vaultproxy init --preset agent-safe` turns it on with strict arguments and reply scanning. Set `VAULT_TRUSTED_DESTINATIONS_FILE` and `VAULT_TOOL_ALLOWLIST` before running.

## Browser demo

```bash
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 \
  docker compose --profile demo up --build -d
```

Open `http://127.0.0.1:8000/demo`. Without Docker, see [`docs/INSTALL.md`](docs/INSTALL.md).

![Redacted QR code and prompt injection sample](docs/images/demo-qr-injection-redaction.png)

## What is protected and what is not

| Protection | Proof | Limits |
| :--- | :--- | :--- |
| Outbound masking on OpenAI Chat, Azure, Responses and Anthropic routes, streaming or not | `eval/e2e/run_e2e_leaks.py` | Mock upstreams; only values the detectors recognise |
| Tool results and earlier turns | same suite | Binary content is not blocked by default |
| No raw values in VaultProxy logs | same suite | Client and provider logs are outside its control |
| Blocking untrusted tool destinations | `tests/test_destination_gate_proxy.py` | Off by default; cannot see inside shell commands or free text |
| Secrets first seen in a model reply | `tests/test_final_agent_safe_and_reply_scan.py` | Off by default; does not scan tool arguments |
| Your own listed secrets | `tests/test_known_secrets.py` | Off by default; covers only the listed values |
| Images, QR codes, PDFs | `docs/LEAK_MATRIX.md` | Off by default; OCR can misread |

**Not covered:** names and addresses by default, many non-Latin secret labels, some split or encoded secrets, faces by default, TLS, OS sandboxing, and data after it is restored on your side. Live testing is limited to one small Gemini run.

## Test results

Measured 2026-12-30. Score = attacks blocked x normal text kept.

| Suite | Text | Tool actions |
| :--- | :--- | :--- |
| Public Drawerrr cases | 0.9333 (28/30, 20/20) | 1.0000 (12/12, 6/6) |
| Unseen held-out set | 0.8273 (127/149, 66/68) | 0.9459 (35/37, 12/12) |

These use all 11 country packs, and the action score needs the destination gate on. Full settings, every miss and reproduction steps: [`docs/EVALUATION.md`](docs/EVALUATION.md).

## Project layout

```text
vaultproxy/
  server.py            HTTP routes
  content_inspector.py what gets inspected in each request
  masking.py vault.py  placeholders and the per-request vault
  restore.py           restore, reply scan, tool-call checks
  destination_gate.py  tool destination allowlist
  detectors/           rules and country packs
  vision/              images, QR codes, PDFs
  cli*.py wrap.py      command line
eval/                  benchmark adapters, leak suite, results
tests/  examples/  demo/  docs/  scripts/
```

## Command reference

| Command | Purpose |
| :--- | :--- |
| `vaultproxy run` | Start the proxy |
| `vaultproxy init` | Write a starter `.env` |
| `vaultproxy check` / `scan` | Check text, files or folders |
| `vaultproxy wrap` | Start the proxy around a coding agent |
| `vaultproxy doctor` / `stats` | Diagnose setup, show masked counts |

## Detected Entities

| Entity Type | Matching Rule Summary |
| :--- | :--- |
| `AADHAAR` | 12-digit Indian Aadhaar (spaces/NBSP/hyphens/dots/newlines), Verhoeff-validated |
| `PAN` | 10-character Indian PAN (case-insensitive, spaced/hyphenated), 4th-char entity code |
| `GSTIN` | 15-character Indian GSTIN, valid state code, mod-36 check character |
| `CARD` | 13-19 digit Luhn-validated payment card (format match only) |
| `EPIC` / `PASSPORT` | Indian Voter ID (operational prefixes filtered) and Passport (context cue on ambiguous prefixes) |
| `MOBILE` / `IFSC` / `UPI_ID` | Indian mobile (with `+91`/`91`/`0`/dots), 11-char IFSC, common Indian PSP UPI handles |
| `EMAIL` | Standard `local@domain.tld` pattern (generic RFC 2606 role addresses kept when `VAULT_KEEP_DOC_EXAMPLES=true`) |
| `SECRET` | AWS `AKIA`, GitHub `ghp_` and `github_pat_`, and `JWT` strings (plus other formats in `vaultproxy/detectors/secrets.py`) |
| `DENYLIST` | Exact literal strings configured via `VAULT_DENYLIST_EXACT` |

Additional detection coverage across the codebase:
- **11 locale packs (`vaultproxy/detectors/packs/`):** default `VAULT_LOCALES` is `in,us,global` (`all` enables every pack):
  - `in`: `AADHAAR`, `PAN`, `GSTIN`, `EPIC`, `PASSPORT`, `MOBILE`, `UPI_ID`, `IFSC`
  - `global`: `CARD`, `EMAIL`, `SECRET`, `IBAN` (mod-97), `PHONE_E164`, `IPV4`, `IPV6`, `MAC`, `PASSPORT_MRZ`, `CRYPTO_WALLET`, `CRYPTO_PRIVATE_KEY`, `DOB`, `PASSPORT`
  - `us`: `US_SSN`, `US_ITIN`, `US_EIN` (plus compact variants), `US_PHONE`
  - `uk`: `UK_NINO`, `UK_NHS` · `ca`: `CA_SIN` · `au`: `AU_TFN` · `sg`: `SG_NRIC` · `br`: `BR_CPF`, `BR_CNPJ` · `es`: `ES_DNI`, `ES_NIE` · `cn`: `CN_RESIDENT_ID` · `eu`: `EU_VAT`
- **Additional detectors & layers (`vaultproxy/detectors/`):**
  - `secrets.py` covers cloud/SaaS/AI keys (incl. Google OAuth, Discord, Telegram, Shopify, Databricks, Supabase, Notion, Replicate, Linear, Cloudflare, Vercel, Groq, xAI, Twilio, SendGrid, Hugging Face, npm, PyPI, GitLab, Azure connection strings), PEM/OpenSSH/PGP private keys, DB/URL logins, `.env`/YAML block values, JSON/JS assignments, cookies, CLI flags (`curl`, `mysql`/`mysqldump`/`mariadb`, `redis-cli`, `sshpass`), XML secret tags, split-string concatenations, contextual English/Hindi/Spanish/French/German/Portuguese/Italian secrets, and PIN/OTP.
  - `crypto.py` detects Bitcoin (Base58Check/Bech32/Bech32m/WIF), Ethereum `0x` addresses/keys, and context-gated hex/Solana keys.
  - `normalize.py` and `encoded.py` apply offset-mapped Unicode/zero-width/homoglyph/spaced/broken-token canonicalization and bounded 2-level Base64/hex/URL decoding.
  - `known_secrets.py` implements the opt-in in-memory guard (`VAULT_KNOWN_SECRETS_FILE`), covering only listed values.
  - Custom plugins load via the `vaultproxy.detectors` entry-point group; optional NER backends include `ollama` (`GEMMA_BACKEND=ollama`), `[presidio]`, and `[gliner]`.

## Documentation

[Install](docs/INSTALL.md) · [Configuration](docs/CONFIG.md) · [Extending](docs/EXTENDING.md) · [Compatibility](docs/COMPATIBILITY.md) · [Vision](docs/VISION.md) · [Threat model](docs/THREAT_MODEL.md) · [Developer guides](docs/developers/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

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
| `VAULT_ALLOWED_HOSTS` | `""` | Comma-separated extra allowed `Host`/`Origin` values for Docker/team deployments (loopback always allowed; `*` disables check) |
| `VAULT_ALLOW_UNAUTH_BIND` | `False` | Explicit override allowing non-loopback bind without `VAULT_AUTH_TOKEN` when `UPSTREAM_API_KEY` is set |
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

[LICENSE](LICENSE) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)
