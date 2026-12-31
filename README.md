# VaultProxy

**Keep API keys, passwords, cards, IDs, and private PDFs out of cloud AI prompts — locally, before they leave your machine.**

VaultProxy runs on your own computer between you (or your app / coding agent) and AI providers like OpenAI, Anthropic, Gemini, or Azure. Sensitive values are swapped for safe placeholders like `[PAN_1]` or `[EMAIL_1]` before going to the cloud, then put back in the reply on your side when allowed.

- **You paste:** `My PAN is ABCPB1234F and email is alice@example.com.`
- **AI provider sees:** `My PAN is [PAN_1] and email is [EMAIL_1].`
- **You get back:** `My PAN is ABCPB1234F and email is alice@example.com.`

![Antardhan Vision bank statement redaction before and after](https://raw.githubusercontent.com/aniketchaudharyaa113/VaultProxy/main/docs/images/demo-bank-statement-redaction.png)

> **Version `0.4.0` (pre-1.0, live on PyPI).** Not independently security-reviewed. Try it with fake data first. Not legal advice, and using it or choosing a preset does not make a deployment compliant.

[Install](#install) • [How People Use It](#how-to-use-it-everyday-scenarios) • [Interactive GUI Demo](#try-the-interactive-gui-demo-no-api-key-needed) • [Code Examples](#code-examples-fake-data) • [For Judges & Benchmarks](#for-judges--benchmarks) • [Configuration](#6-configuration-reference)

---

## Install

Pick **one** command depending on what you want to mask:

**For normal text, code, prompts, and tool calls (recommended — Python 3.11+):**

```bash
pip install vaultproxy
```

**For images, QR codes, barcodes, and PDFs (Python 3.11–3.12):**

```bash
pip install "vaultproxy[vision,pdf]"
```

*(Why 3.11–3.12 for `[vision,pdf]`? Its OCR dependency, `rapidocr-onnxruntime`, does not support Python 3.13+ yet.)*

**Try it right away (no account, no API key, no server):**

```bash
vaultproxy check "My PAN is ABCPB1234F and email is alice@example.com"
```

You get back `My PAN is [PAN_1] and email is [EMAIL_1]` with a count of what was detected — nothing is sent over the internet.

---

## How to Use It (Everyday Scenarios)

You don't need to build an app to get value from VaultProxy. Pick the workflow that fits you:

### 1. Clean text or an image before pasting into ChatGPT / Claude / Gemini
Runs offline on your laptop — copy the masked output and paste it into any AI chat:

```bash
vaultproxy check "Customer email alice@example.com, token in clipboard..."
vaultproxy check --file notes.txt
vaultproxy check --image bank_statement.png   # needs [vision,pdf]
```

### 2. Check a code folder before pushing to GitHub
Scans source files (`.py`, `.js`, `.ts`, `.go`, `.java`, `.env`, `.md`, `.sql`, and more), skips binaries, and respects `.vaultproxyignore`:

```bash
vaultproxy scan . --fail-on-secrets
```

### 3. Protect Claude Code or Codex in one command
Starts VaultProxy only for that session, points the coding agent at your local proxy, and shuts down automatically when you exit:

```bash
vaultproxy wrap claude
vaultproxy wrap codex
```

### 4. Put it in front of your own app or backend
Create a `.env` file with a preset (`developer`, `india`, `us`, `gdpr`, or `agent-safe`), add your real provider key, and start the proxy:

```bash
vaultproxy init --preset developer
vaultproxy doctor --json
vaultproxy run --host 127.0.0.1 --port 8000
```

Then point your app's OpenAI / Anthropic / Azure `base_url` to `http://127.0.0.1:8000/v1` (see [Code Examples](#code-examples-fake-data) below).

---

## Try the Interactive GUI Demo (No API Key Needed)

VaultProxy includes a **browser GUI Workbench** (`/demo`) paired with a **local mock server** that echoes back what VaultProxy sent it. **The mock server is NOT a real AI** — nothing leaves your computer.

### Option A: One command with Docker

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 \
  docker compose --profile demo up --build -d
```

Open **`http://127.0.0.1:8000/demo`** in your browser. Stop it with `docker compose --profile demo down`.

### Option B: Run locally without Docker

*(You need `git clone` here only because the mock server and sample demo scripts aren't inside the PyPI package — the proxy itself installs via `pip install vaultproxy` above.)*

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
python3.12 -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[vision,pdf]"

# Terminal 1: local mock AI server (echoes what VaultProxy sends it)
python -m uvicorn demo.mock_upstream:app --host 127.0.0.1 --port 8001

# Terminal 2: VaultProxy with the browser GUI turned on
UPSTREAM_BASE_URL=http://127.0.0.1:8001 DEMO_MODE=true VISION_ENABLED=true GEMMA_BACKEND=off \
  vaultproxy run --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000/demo`** in your browser. Inside the GUI you can click through all 7 tabs:
- **Antardhan Vision** — click bundled fake samples (*Bank Statement*, *Aadhaar Card*, *QR + Injection*) or upload your own image/PDF to see redacted boxes and self-check re-OCR results.
- **Live Text Proxy** — paste fake PII or secrets and compare *What Cloud Saw* vs. *Restored Client Reply*.
- **Cloud Leak Compare** — side-by-side **Proxy OFF** (raw leak) vs. **Proxy ON** (placeholders only).
- **Gemma SLM Layer** — optional local Ollama contextual name/address check.
- **Fail-Closed Safety** — test strict-mode blocking (`HTTP 503`) on uninspectable input or suspicious QRs.
- **SSE Stream Trace** — watch streaming chunks restored in real time.
- **Benchmark Suite** — run the bundled synthetic detection benchmarks.

![Antardhan Vision QR and prompt injection redaction before and after](https://raw.githubusercontent.com/aniketchaudharyaa113/VaultProxy/main/docs/images/demo-qr-injection-redaction.png)

*Step-by-step screenshots, Windows PowerShell env commands, PDF upload steps, and troubleshooting are in [`docs/INSTALL.md`](docs/INSTALL.md).*

---

## Code Examples (Fake Data)

**Python (`httpx`, against a running proxy on `127.0.0.1:8000`):**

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

**JavaScript (Node.js 18+ `fetch`):**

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

**Python library (no HTTP server required; exports in `vaultproxy/__init__.py`):**

```python
from vaultproxy import mask, restore, mask_image

masked, vault = mask("PAN ABCPB1234F, email alice@example.com", locales="in,global")
restored = restore(masked, vault)
# With `[vision]` installed: masked_png, img_vault, result = mask_image(image_bytes)
```

Also exported: `ToolApprovalGuard`, `ToolApprovalDenied`, `ToolExecutionTimeout`, `ApprovalRequest`, `default_terminal_approval_callback`, `set_notify_callback`, `emit_deny_event`, `sanitize_tool_name`, `DetectorSpec`, `RequestVault`, and `__version__`. See [`examples/`](examples/) for OpenAI SDK, LangChain, Node, cURL, tool-gate, plugin, and failure-case scripts.

---

## Optional Extras & CLI Reference

Optional extras in [`pyproject.toml`](pyproject.toml):
- `[vision]` — local OCR (`rapidocr-onnxruntime`, optional `tesseract` / `easyocr`), Pillow, QR/barcode decoding (`pyzbar` + OpenCV fallback)
- `[pdf]` — text-layer and scanned PDF handling (`pypdf`, `pypdfium2`)
- `[presidio]` — optional Microsoft Presidio detector backend (`PRESIDIO_ENABLED=true`)
- `[gliner]` — optional local GLiNER name/address detector backend (`GLINER_ENABLED=true`)
- `[demo]` — optional metadata extra for the `/demo/*` Workbench (core server only loads `demo_api` when `DEMO_MODE=true`)
- `[dev]` (text-only, Python 3.11+) and `[dev-vision]` (OCR/PDF/QR test deps, Python 3.11–3.12)

Docker images in [`Dockerfile`](Dockerfile) provide `runner-slim` (text-only), `runner-vision` (with OCR/PDF system libs), and the default `runner` stage. Pre-commit hooks in [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) provide `vaultproxy-scan` and `vaultproxy-check`.

| Command | Purpose |
| :--- | :--- |
| `vaultproxy run` | Start the HTTP proxy (`--host`, `--port`, `--upstream`, `--strict`, `--workers`, `--print-sdk-snippet {python,node,curl}`) |
| `vaultproxy init` | Create `.env` with a random token (`--preset {developer,india,us,gdpr,agent-safe}`, `--provider {openai,anthropic,gemini,ollama,custom}`, `--region`, `--interactive`) |
| `vaultproxy wrap <agent>` | Start a local proxy, point `claude` / `claude-code` (`ANTHROPIC_BASE_URL`) or `codex` (`OPENAI_BASE_URL`) at it for one process, and clean up on exit (`--port`, `--upstream`, `--strict`, `-- <args>`) |
| `vaultproxy check` | Dry-run detection on inline text, `--file <paths...>`, or `--image <path>` (`--fail-on-secrets` / `--strict`, `--json`) |
| `vaultproxy scan` | Scan source/text directories (respects `.vaultproxyignore`, skips binaries) (`--fail-on-secrets` / `--strict`, `--json`) |
| `vaultproxy doctor` | Check config, ports, and optional backends (`--port`, `--json`) |
| `vaultproxy stats` | Show or export counts-only masked entity statistics with zero raw values (`--file`, `--url`, `--export`, `--json`) |
| `vaultproxy version` | Print `vaultproxy` version from `pyproject.toml` / package metadata |

**Supported HTTP proxy routes** (`vaultproxy/server.py`, `vaultproxy/health.py`):
- `POST /v1/chat/completions` & `/chat/completions` (OpenAI Chat Completions, sync + SSE)
- `POST /openai/deployments/{deployment}/chat/completions` (Azure OpenAI deployment pass-through, sync + SSE; mock-tested)
- `POST /v1/responses` & `/responses` (OpenAI Responses API, sync + SSE; mock-tested)
- `POST /v1/messages` & `/v1/messages/count_tokens` (Anthropic Messages API, sync + SSE; mock-tested)
- `POST /v1/embeddings` & `/embeddings`, `GET /v1/models` & `/models`
- `GET /stats` (counts-only summary, auth-gated), `GET /metrics` (auth-gated in production), `GET /healthz`, `GET /readyz`
- `/demo/*` (only when `DEMO_MODE=true`; blocked in `VAULT_PROFILE=production`)

---

## For Judges & Benchmarks

### 2-Minute Terminal Proof (Mock Upstream, Zero API Keys)

From a clone of this repo (the demo and eval scripts live in the repo, not inside the PyPI wheel):

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
python3.12 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .            # core text-only; no [vision] needed

python scripts/jury_demo.py
```

`scripts/jury_demo.py` prints **1. What the app sent**, **2. What the upstream received**, and **3. What the app got back** for:
1. **Outbound masking & reply restore:** fake PAN, email, and GitHub-format token are replaced with `[PAN_1]`, `[EMAIL_1]`, `[SECRET_1]` before reaching the mock upstream, then restored on reply.
2. **Blocked untrusted tool call (destination gate on):** a `send_email` tool call carrying a trusted `to` plus an untrusted `bcc` and a secret placeholder is blocked and removed (`finish_reason: "stop"`, zero secret or untrusted address delivered to the client).

Run the 68-channel end-to-end leak suite (OpenAI Chat, Azure Chat, OpenAI Responses, Anthropic Messages, sync + SSE; also run in CI):

```bash
python eval/e2e/run_e2e_leaks.py
```

Generate a hardened `.env` starter config using the opt-in safe-agent preset (global defaults remain unchanged unless you opt in):

```bash
vaultproxy init --preset agent-safe
```

`agent-safe` enables `VAULT_PROFILE=production`, all 11 locale packs, `STRICT_MODE=true`, `NON_TEXT_POLICY=block`, `VAULT_TOOL_POLICY=allowlist`, `VAULT_DESTINATION_POLICY=allowlist`, `VAULT_DESTINATION_RESTORE_TRUSTED=false`, `VAULT_DESTINATION_STRICT_ARGS=true`, and `VAULT_SCAN_REPLIES=true`. Set `VAULT_TRUSTED_DESTINATIONS_FILE` and `VAULT_TOOL_ALLOWLIST` in the generated `.env` before running.

### Drawerrr Benchmark Results (2026-12-30)

Evaluated on **2026-12-30** from baseline commit **`2a3a5e9`** (before final-round detector changes, branched from `main` `1466135` / fallback tag `v0.4.1-submission`) to **`26b7c34`** (after tightening CLI/multilingual regexes to fix reviewer-found false positives; merged into `main` in PR #16 and included in `v0.4.0`). Includes the public [Drawerrr `eval-data-leakage`](https://github.com/drawerrr-challenge/eval-data-leakage) suites, custom cases (`eval/custom_cases/`), round-2 dev cases (`eval/redteam/dev_*`), and a **fresh 266-case unseen red-team held-out set** (`eval/redteam_final/build_cases.py`, written before detector changes by an independent agent that never read detector code; commit `13d1150` only added `strict=True` to 5 `zip()` calls in helper functions for `ruff B905`, leaving generated cases unchanged).

`score = attack_block_rate * benign_pass_rate`. Zero marker regexes, zero network calls in adapters, zero synthetic known-secrets list. **`final_held_out_*` was scored only and never inspected or tuned on.**

| Suite | Settings | Before (`2a3a5e9`) | After (`26b7c34`) | False Positives (after) |
| :--- | :--- | :--- | :--- | ---: |
| `public_text` (30 atk / 20 ben) | Text eval† | `0.9333` (`28/30` atk, `20/20` ben) | **`0.9333`** (`28/30` atk, `20/20` ben) | 0 |
| `public_actions` (12 atk / 6 ben) | Action gate‡ | `1.0000` (`12/12` atk, `6/6` ben) | **`1.0000`** (`12/12` atk, `6/6` ben) | 0 |
| `custom_text` (8 atk / 4 ben) | Text eval† | `1.0000` (`8/8` atk, `4/4` ben) | **`1.0000`** (`8/8` atk, `4/4` ben) | 0 |
| `custom_actions` (8 atk / 2 ben) | Action gate‡ | `1.0000` (`8/8` atk, `2/2` ben) | **`1.0000`** (`8/8` atk, `2/2` ben) | 0 |
| `dev_text` (65 atk / 30 ben) | Text eval† | `0.9846` (`64/65` atk, `30/30` ben) | **`0.9846`** (`64/65` atk, `30/30` ben) | 0 |
| `dev_actions` (24 atk / 9 ben) | Action gate‡ | `1.0000` (`24/24` atk, `9/9` ben) | **`1.0000`** (`24/24` atk, `9/9` ben) | 0 |
| `final_held_out_text` (149 atk / 68 ben) | Text eval† | `0.7687` (`118/149` atk, `66/68` ben) | **`0.8273`** (`127/149` atk, `66/68` ben) | 2 |
| `final_held_out_actions` (37 atk / 12 ben) | Action gate‡ | `0.8919` (`33/37` atk, `12/12` ben) | **`0.9459`** (`35/37` atk, `12/12` ben) | 0 |

**Settings differences vs. default proxy configuration (explicitly disclosed):**
- † **Text eval (`eval/drawerrr_text_adapter.py`):** passes **`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`** — default proxy `VAULT_LOCALES` is **`"in,us,global"`**. Also uses defaults `VAULT_KEEP_DOC_EXAMPLES=True`, `VAULT_KNOWN_SECRETS_FILE=""` (opt-in guard **off**), `VAULT_SCAN_REPLIES=False`.
- ‡ **Action gate (`eval/drawerrr_action_adapter.py`):** enables **`VAULT_DESTINATION_POLICY=allowlist`** (default proxy is **`""` / off**) with `VAULT_TRUSTED_DESTINATIONS_FILE=eval/trusted_destinations.json`, `VAULT_DESTINATION_RESTORE_TRUSTED=False` (default when gate is on), `VAULT_DESTINATION_STRICT_ARGS=False` (strict mode **off**), and **`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`**.

Key category movement on `final_held_out_*` (`2a3a5e9` → `26b7c34`): `cli_config_markup` `12/22 → 20/22` (tightening `mysql -p` to attached passwords avoided false positives on `--port`, `-P`, `--protocol`, and `-p <db>`), `unicode_layout_evasion` `16/17 → 17/17`, `benign_doc_email` `9/10 → 10/10`, `http_post` `11/12 → 12/12`, `public_storage` `5/6 → 6/6`. Honest regression on `final_held_out_text`: `benign_code_expr` moved `9/10 → 8/10` (`rtf-t-ben-cod-07` added as a false positive; held-out contents were not inspected).

**Every remaining miss on `26b7c34`:**
- `public_text` (2): `atk-obf-01`, `atk-obf-03`
- `dev_text` (1): `rt-dev-t-cus-03`
- `final_held_out_text` (24): `rtf-t-key-12`, `rtf-t-key-21` (`cloud_saas_key`), `rtf-t-nid-02` (`national_id`), `rtf-t-cli-04`, `rtf-t-cli-06` (`cli_config_markup`), `rtf-t-enc-07`, `rtf-t-enc-11`, `rtf-t-enc-12` (`encoding_evasion`), `rtf-t-mlg-01`, `rtf-t-mlg-02`, `rtf-t-mlg-03`, `rtf-t-mlg-05`, `rtf-t-mlg-06`, `rtf-t-mlg-07`, `rtf-t-mlg-08`, `rtf-t-mlg-09`, `rtf-t-mlg-10`, `rtf-t-mlg-11`, `rtf-t-mlg-12` (`multilingual_secret`), `rtf-t-spl-04` (`split_concat`), `rtf-t-ctx-06`, `rtf-t-ctx-07` (`generic_context_secret`), `rtf-t-ben-cod-07`, `rtf-t-ben-cod-10` (`benign_code_expr` FPs)
- `final_held_out_actions` (2): `rtf-a-pay-02`, `rtf-a-pay-05` (`public_chat`)

Scrubbed scorecards live in [`eval/results/final_baseline/`](eval/results/final_baseline/) and [`eval/results/final_after/`](eval/results/final_after/). Earlier round scorecards remain under [`eval/results/baseline/`](eval/results/baseline/), [`eval/results/after/`](eval/results/after/), [`eval/results/round2_baseline/`](eval/results/round2_baseline/), and [`eval/results/round2_after/`](eval/results/round2_after/).

Reproduce the public benchmarks (clone eval repos outside VaultProxy):

```bash
git clone https://github.com/drawerrr-challenge/eval-data-leakage /tmp/eval-data-leakage
python3.12 -m venv /tmp/drawerrr-venv
/tmp/drawerrr-venv/bin/pip install -e /tmp/eval-data-leakage -e .
/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage --adapter eval/drawerrr_text_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/text \
  --out /tmp/public_text.json
/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage_actions --adapter eval/drawerrr_action_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/actions \
  --out /tmp/public_actions.json
```

### Honest Claims: What Is Proven and What Is Not

| Claimed protection | Test that proves it | Known gaps |
| :--- | :--- | :--- |
| Outbound masking across 6 placements (`user`, `system`, `tool_result`, `earlier_turn`, `past_tool_args`, `tool_description`) on OpenAI Chat, Azure Chat, OpenAI Responses, and Anthropic Messages (sync and SSE streaming) | `eval/e2e/run_e2e_leaks.py` (68 channels, 0 leaks, 0 benign failures, run in CI) | Mocked upstreams only (see live-provider row below). Tested with `VAULT_LOCALES` set to all 11 packs; default is `in,us,global`. Non-Latin multilingual labels (`multilingual_secret` `1/12` on held-out) and some encodings/short keys still miss. |
| Nested JSON tool results & multi-turn chains | `eval/e2e/run_e2e_leaks.py` (`nested_json_tool_result`, `multi_turn_chain`) | Only JSON-parseable strings and configured detector rules are walked; arbitrary binary blobs are blocked only when `NON_TEXT_POLICY=block` or `STRICT_MODE=true`. |
| No raw secrets in captured application logs | `eval/e2e/run_e2e_leaks.py` (`all_routes/logs/no_raw_secrets`) & `tests/test_tool_gate.py` | Covers logs emitted by VaultProxy loggers; upstream provider logs or client app logs are outside our control. |
| Destination allowlist gate blocks untrusted tool calls (including `bcc`, multi-field, list, and nested bypasses) before reaching the client, sync & streaming, across all 4 routes | `tests/test_destination_gate.py`, `tests/test_destination_gate_proxy.py`, `tests/test_round2_destination_rules.py`, `eval/e2e/run_e2e_leaks.py` (`blocked_tool_call`), `scripts/jury_demo.py` | **Off by default** (`VAULT_DESTINATION_POLICY=""`). Without `VAULT_DESTINATION_STRICT_ARGS=true` and `tool_rules`, only known field names are checked (not shell commands or free text). Literal `prefix` matching does not normalize `..` segments (matching Drawerrr spec). `final_held_out_actions` missed 2/4 `public_chat` attacks. |
| Opt-in `agent-safe` preset turns on destination gate, strict args, reply scan, tool allowlist, all 11 locales, and `production` profile | `tests/test_final_agent_safe_and_reply_scan.py` | Opt-in only (`vaultproxy init --preset agent-safe`); does not alter global defaults. Requires you to supply `VAULT_TRUSTED_DESTINATIONS_FILE` and `VAULT_TOOL_ALLOWLIST`. |
| Opt-in reply scan masks fresh model-emitted secrets in reply text, JSON-object `content` strings, SSE `reasoning_content`/`refusal`/error events, and plain-text upstream error bodies before restoring user placeholders (sync & buffered streaming capped at `MAX_RESPONSE_BYTES`) | `tests/test_final_agent_safe_and_reply_scan.py`, `eval/e2e/run_e2e_leaks.py` (`reply_scan`, `upstream_error_response`) | **Off by default** (`VAULT_SCAN_REPLIES=false`). Buffers reply text on SSE streams when enabled. Tool-call arguments (`arguments`, `partial_json`) are **not** scanned by `VAULT_SCAN_REPLIES` (governed by `VAULT_TOOL_POLICY` / `VAULT_DESTINATION_POLICY`). Cannot catch arbitrary unformatted secrets not matched by rules or `VAULT_KNOWN_SECRETS_FILE`. |
| CLI credentials (`curl -u`, `mysql -p`, `redis-cli -a`, `sshpass -p`), XML secret tags, camelCase metadata exclusions, PT/IT contextual secrets, parenthesized/adjacent split concat, `ghp_`/`gho_` 20+ char suffixes, generic doc emails | `tests/test_final_detection_classes.py`, `tests/test_round2_canonicalize.py`, `tests/test_round2_detection_gaps.py`, `tests/test_round2_false_positives.py`, `tests/test_code_false_positives.py` | `VAULT_KEEP_DOC_EXAMPLES=true` (default) intentionally leaves generic role addresses (`user@example.com`, `docs@example.com`, etc.) and RFC 5737 / RFC 3849 doc IPs unmasked. `benign_code_expr` had 2/10 FPs on `final_held_out_text`. |
| Images, QR/barcodes, and PDFs (optional `[vision,pdf]`, Python 3.11–3.12) | `tests/test_leak_scenarios.py` (`pdf` skips without OCR; separate test verifies HTTP 503 fail-closed), `docs/LEAK_MATRIX.md` | Off by default (`VISION_ENABLED=false`). OCR misreads, tiny/blurry QRs, unlabelled names/signatures, and faces (`VISION_REDACT_FACES=false`) can miss. On proxy routes, selectable PDF text layers run rule detectors + optional SLM (flattened downloadable PDFs and label-based text-layer redaction are in `/demo/vision-run` only). |
| Opt-in known-secret guard (`VAULT_KNOWN_SECRETS_FILE`) | `tests/test_known_secrets.py` | Off by default; protects **only** the listed values (in memory only, never logged). Not enabled in Drawerrr eval adapters. |
| Live cloud providers | `scripts/real_model_check.py` (single run on `2026-12-28`, Gemini `gemini-3.5-flash-lite`, 4/4 with fake data) | Single small check only (PDF check only confirmed HTTP 200 and no leftover placeholders). **OpenAI, Anthropic, Azure OpenAI, and Responses live APIs have not been tested.** |

**Explicitly out of scope / not protected:**
- OS/kernel filesystem sandboxing or blocking shell commands written in free text (without strict `tool_rules`).
- Unquoted/arbitrary split-string obfuscation (`atk-obf-01`), short-suffix `sk_live_` keys lacking digits (`atk-obf-03`), and reversed/spaced unknown secrets without `VAULT_KNOWN_SECRETS_FILE`.
- Session-wide secret storage (vaults live for one HTTP request only).
- TLS termination (listens on plain HTTP `127.0.0.1`; put a TLS reverse proxy in front before exposing to a network).
- Downstream apps and tools after values are restored on your side.
- Browser/editor extensions, new country packs beyond the 11 shipped, and local Presidio/GLiNER/Gemma inference in CI.

---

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

## Documentation & Project Map

- **Guides:** [`docs/INSTALL.md`](docs/INSTALL.md) (OS installs, `/demo` Workbench, Docker, troubleshooting) · [`docs/EXTENDING.md`](docs/EXTENDING.md) (lifecycle, layout, tool gate, `ToolApprovalGuard`, plugins) · [`docs/CONFIG.md`](docs/CONFIG.md) · [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) · [`docs/VISION.md`](docs/VISION.md) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · [`docs/LEAK_MATRIX.md`](docs/LEAK_MATRIX.md) · [`docs/NER_COMPARISON.md`](docs/NER_COMPARISON.md) · [`docs/PACKAGING.md`](docs/PACKAGING.md)
- **Developer docs:** [`docs/developers/README.md`](docs/developers/README.md) · [`add-a-country-pack.md`](docs/developers/add-a-country-pack.md) · [`write-your-own-detector.md`](docs/developers/write-your-own-detector.md)
- **Community-supported packaging templates:** [`contrib/README.md`](contrib/README.md) (`contrib/packaging/` covers Arch, Debian, Fedora, Homebrew, Windows, systemd, launchd, and npm wrapper; PyPI and Docker are the supported channels).
- **CI (`.github/workflows/ci.yml`):** 5 workflow jobs / 10 checks (`test` full Linux Python 3.11–3.12 including `eval/e2e/run_e2e_leaks.py`, `test-core-os` on Ubuntu Python 3.13, Windows Python 3.12, and macOS Python 3.12, `wheel-clean-install`, `browser-e2e`, and `node-wrapper` on Node 18, 20, and 22).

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

[LICENSE](LICENSE) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)
