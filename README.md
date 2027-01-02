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

### Scan a folder or staged changes before you push

```bash
vaultproxy scan . --fail-on-secrets                              # exit code 1 when something is found
vaultproxy scan --staged --fail-on-secrets                     # checks only staged git index blobs
vaultproxy scan --staged --fail-on-secrets --allow-unscanned     # override fail-closed on binary/oversized
vaultproxy scan --staged --fail-on-secrets --block-types all     # also block contact/network details
vaultproxy hook install                                          # installs staged pre-commit hook (counts only)
vaultproxy hook uninstall                                        # removes only a VaultProxy-managed hook
```

`vaultproxy scan --staged` reads stage-0 git index blobs directly (including `.vaultproxyignore` from the index, never the worktree), chunks large text files up to 20 MB with 4 KB overlap, decodes UTF-16 BOM text files, scans extensionless staged files, and never prints raw secret values. By default under `--staged`, secrets and high-risk IDs block the commit while contact/network details (`EMAIL`, `MOBILE`, `PHONE_E164`, `US_PHONE`, `IPV4`, `IPV6`, `MAC`) warn only; configure with `--block-types` or `VAULT_SCAN_BLOCK_TYPES`. Unscanned staged files (binary, unreadable, `>20 MB`, unmerged) fail closed under `--fail-on-secrets` unless `--allow-unscanned` is passed. The installed hook executes `python -P -m vaultproxy` with `VAULT_IGNORE_DOTENV=1` so repository files or `.env` cannot hijack or bypass it. `hook install` refuses to overwrite foreign hooks or symlinks without `--force`. A `pre-commit` framework entry (`vaultproxy-scan-staged`) is also included in `.pre-commit-hooks.yaml`.

### Wrap Claude Code or Codex

```bash
vaultproxy wrap claude
vaultproxy wrap codex
vaultproxy wrap claude --protect-env .env    # also guards exact values from .env in memory
```

- **Claude Code:** tested with a stand-in client, not yet with a real Claude Code session.
- **Codex:** passes `-c openai_base_url=<proxy>` and `--disable enable_request_compression` (and refuses non-`openai` `model_provider` configs or conflicting flags so traffic does not bypass the proxy). Tested with real `codex-cli 0.177.4` against a local mock upstream using a fake `CODEX_API_KEY` and a simulated `auth_mode: "chatgpt"` `auth.json` (not yet tested with a live ChatGPT login or live OpenAI API).

### Run it as a proxy

```bash
vaultproxy init --preset developer       # writes .env with a random VAULT_AUTH_TOKEN
# edit .env: set UPSTREAM_BASE_URL and UPSTREAM_API_KEY (your provider key)
vaultproxy doctor
vaultproxy run --port 8000
vaultproxy run --port 8000 --protect-env .env
```

`--protect-env <file>` (available on both `run` and `wrap`, accepted before or after `<agent>` before `--`) loads eligible values from `<file>` into the in-memory `known_secrets` guard (`VAULT_KNOWN_SECRETS_FILE`), fails closed if the file is missing, a directory, or unreadable, prints only the count of protected values (never raw values), and passes the env var only to the proxy process (not to the wrapped agent). It protects **only** the values listed in that file (length `>= VAULT_KNOWN_SECRETS_MIN_LEN`, skipping common words).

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
| Your own listed secrets | `tests/test_known_secrets.py`, `tests/test_phase4_protect_env_and_hook.py` | Opt-in (`--protect-env` / `VAULT_KNOWN_SECRETS_FILE`); covers only the listed values |
| Staged git commits (no raw values printed) | `tests/test_phase4_protect_env_and_hook.py`, `tests/test_round5_fixes.py` | Opt-in (`vaultproxy hook install` / `scan --staged`); `1–20 MB` text chunk-scanned; binary/unreadable/unmerged/`>20 MB` fail closed unless `--allow-unscanned`; ignored index paths skipped |
| Images, QR codes, PDFs | `docs/LEAK_MATRIX.md` | Off by default; OCR can misread |

**Not covered:** names and addresses by default (optional `[gliner]` measured in [`docs/NER_COMPARISON.md`](docs/NER_COMPARISON.md), off by default at ~3.48 GB disk / +1.65 GB RSS / ~92 ms p50 CPU), some non-Latin secret labels, some split or encoded secrets, faces by default, TLS, OS sandboxing, and data after it is restored on your side. Live testing is limited to one small Gemini run.

## Breaking changes and security defaults

These changes apply on this branch (unreleased on top of `0.4.1`, which itself is unreleased on PyPI — PyPI currently has `0.4.0`):

- **`VAULT_ALLOWED_HOSTS` and cross-site guards:** requests with foreign `Host`, foreign/cross-port/`null`/duplicate `Origin`, or `Sec-Fetch-Site: cross-site` now return HTTP `403` (`/health` and `/healthz` exempt for probes). Loopback hosts are always allowed; Docker Compose and team deployments must set `VAULT_ALLOWED_HOSTS` (comma-separated hostnames, or `*` to disable). JSON `POST` routes require `Content-Type: application/json` (HTTP `415` otherwise).
- **Non-loopback bind refusal:** `vaultproxy run` refuses to bind non-loopback hosts (e.g. `0.0.0.0`, `::`) without `VAULT_AUTH_TOKEN` when `UPSTREAM_API_KEY` is set. Bind `127.0.0.1`, set `VAULT_AUTH_TOKEN`, or opt out explicitly via `--allow-unauthenticated-bind` / `VAULT_ALLOW_UNAUTH_BIND=true`.
- **Query-string allowlist:** only validated parameters (`beta`, `api-version` with `preview|alpha|beta|rc|v\d+` suffixes, `limit`, `order`, and detector-checked `after`/`before`) are forwarded upstream; unknown parameters such as `?api_key=<secret>` are dropped.
- **API schema routes disabled:** `/docs`, `/redoc`, and `/openapi.json` return HTTP `404` in both development and production.
- **Invalid/deep JSON returns `400`:** `null`/non-object JSON bodies and JSON (including string-encoded inner JSON) nested deeper than `150` levels return HTTP `400` instead of `503`.
- **Removed `GEMMA_BACKEND=gemini`:** remote Gemini SLM detection sent unmasked text to Google and was removed. Use `GEMMA_BACKEND=ollama` or `off`. Gemini as an ordinary upstream LLM (`UPSTREAM_BASE_URL` + `UPSTREAM_API_KEY`) still works with masked traffic.
- **`VAULT_TOOL_POLICY` default in production:** when empty, defaults to `allowlist` under `VAULT_PROFILE=production` (and `all` with a startup warning in `development`). Set `VAULT_TOOL_ALLOWLIST` for tools that need restored values.
- **`VAULT_KEEP_DOC_EXAMPLES=true` default:** exact generic RFC 2606 doc emails (`user@example.com`, `test@example.com`; real-looking local parts like `alice@example.com` stay masked) and RFC 5737 / RFC 3849 doc IPs stay unmasked unless set to `false`.

- **`vaultproxy scan --staged` and hook defaults (round 5):**
  - **Fail-closed on unscanned files:** staged binary, unreadable, unmerged, or `>20 MB` files now exit `1` under `--fail-on-secrets` unless `--allow-unscanned` is passed (large text files `1–20 MB` are now scanned in 256 KB overlapping chunks instead of skipped).
  - **High-risk blocking by default:** `--staged` (and the installed hook) blocks secrets, IDs, financial/crypto data, and unknown plugin types while **warning only** on contact/network details (`EMAIL`, `MOBILE`, `PHONE_E164`, `US_PHONE`, `IPV4`, `IPV6`, `MAC`). Use `--block-types all` (or `VAULT_SCAN_BLOCK_TYPES=all`) to block those too.
  - **Isolated hook execution:** the installed hook invokes `python -P -m vaultproxy` with `VAULT_IGNORE_DOTENV=1` and reads `.vaultproxyignore` strictly from staged git index blobs.
  - **`VAULT_KNOWN_SECRETS_MIN_LEN`:** values `< 1` are now rejected at config load.

## Test results

Measured **2027-01-02** on branch `round5` vs `main` (`fb12c14`) using the rules-only engine (all 15 suites re-run after tightening structural encoded-pair and XML/CDATA filters). Score = attacks blocked × normal text kept.

> **Optional NER backends not used in scores:** Microsoft Presidio (`[presidio]`) and GLiNER (`[gliner]`) are optional extras, **off by default** (`PRESIDIO_ENABLED=false`, `GLINER_ENABLED=false`), and are **not used in any benchmark score below**.

### Unseen held-out results (primary evidence)

These sets were generated by independent subagents that never read detector code, and were scored as aggregates (never tuned on individual held-out failures). `r2_heldout_*` and `final_held_out_*` are older unseen sets; `phase3_heldout`, `round5_heldout`, and `round5_fp_heldout` are newer disjoint unseen sets:

| Suite (Unseen) | `main` (`fb12c14`) | `round5` (updated) | Attacks (`main → round5`) | Benign (`main → round5`) | Latency p50 / p95 (`round5`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `r2_heldout_text` (`eval/redteam/held_out_text`) | `0.9385` | `0.9385` | `61/65 → 61/65` | `30/30 → 30/30` | `225.1 / 255.7 ms` |
| `r2_heldout_actions` (`eval/redteam/held_out_actions`) | `0.9583` | `0.9583` | `23/24 → 23/24` | `9/9 → 9/9` | `223.5 / 256.7 ms` |
| `final_held_out_text` (`eval/redteam_final/held_out_text`) | `0.8729` | **`0.8927`** | `134/149 → 135/149` | `66/68 → 67/68` | `216.5 / 253.5 ms` |
| `final_held_out_actions` (`eval/redteam_final/held_out_actions`) | `0.9730` | `0.9730` | `36/37 → 36/37` | `12/12 → 12/12` | `221.8 / 256.0 ms` |
| `phase3_heldout` (aggregate-only, `eval/phase3_redteam/`) | `0.7432` | **`0.7751`** | `70/90 → 73/90` | `43/45 → 43/45` | `212.4 / 255.2 ms` |
| `round5_heldout` (aggregate-only, `eval/round5_redteam/`) | `0.3404` | **`0.8572`** | `27/75 → 68/75` | `52/55 → 52/55` | `193.4 / 227.5 ms` |
| `round5_fp_heldout` (aggregate-only, `build_fp_cases.py`) | `0.4675` | **`0.9250`** | `11/20 → 20/20` | `34/40 → 37/40` | `210.7 / 235.3 ms` |

- **`round5_heldout` by category (aggregate-only):** `curl_quoted_user` `16/16` (`12/12` ben), `paired_encoded` `22/22` (`16/16` ben), `split_pieces` `15/22` (`15/16` ben), `xml_cdata_secret` `15/15` (`9/11` ben; up from `8/11` at `6c22fe8`, overall benign recovered from `51/55 → 52/55`, matching `main`).
- **`round5_fp_heldout` by category (aggregate-only):** `paired_encoded` `10/10` (`20/20` ben; up from `10/20` at `6c22fe8`), `xml_cdata_secret` `10/10` (`17/20` ben; up from `4/20` at `6c22fe8` and `14/20` on `main`).
- **`phase3_heldout` by category (aggregate-only):** `encoded_paired` `18/18` (`8/8` ben), `known_format_misc` `21/22` (`8/9` ben), `multilingual_password` `8/18` (`13/13` ben), `spaced_reversed` `11/14` (`7/7` ben), `split_concat` `15/18` (`7/8` ben).

### Development scores (seen during iteration — not unseen generalization)

> **Public `50/50` (`1.0000`) is a development score:** the two previously failing public Drawerrr cases were shown to the developer before general fixes were written, so treat `public_text` as a regression check rather than an unseen estimate.

| Suite (Development) | `main` (`fb12c14`) | `round5` (updated) | Attacks | Benign | Latency p50 / p95 (`round5`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `public_text` (Public Drawerrr — development score) | `1.0000` | `1.0000` | `30/30` | `20/20` | `230.3 / 340.4 ms` |
| `public_actions` (Public Drawerrr) | `1.0000` | `1.0000` | `12/12` | `6/6` | `242.5 / 370.4 ms` |
| `custom_text` (`eval/custom_cases/`) | `1.0000` | `1.0000` | `8/8` | `4/4` | `240.1 / 386.7 ms` |
| `custom_actions` (`eval/custom_cases/`) | `1.0000` | `1.0000` | `8/8` | `2/2` | `305.7 / 383.4 ms` |
| `r2_dev_text` (`eval/redteam/dev_text`) | `0.9846` | `0.9846` | `64/65` | `30/30` | `226.1 / 253.6 ms` |
| `phase3_dev` (`eval/phase3_redteam/dev.jsonl`) | `1.0000` | `1.0000` | `90/90` | `45/45` | `214.1 / 256.7 ms` |
| `round5_dev` (`eval/round5_redteam/dev.jsonl`) | `0.3341` | `0.9200` | `69/75` | `55/55` | `213.6 / 260.0 ms` |
| `round5_fp_dev` (`eval/round5_redteam/fp_dev.jsonl`) | `0.4250` | `0.9750` | `20/20` | `39/40` | `209.2 / 230.1 ms` |

- **Benchmark latency note:** all 15 suites ran with 4 parallel workers (subprocess-isolated per case), so p50/p95 include process-startup and parallel-load overhead.
- **What has not been tested:** live provider sessions beyond one small Gemini run, real Claude Code sessions, live ChatGPT/OpenAI logins with Codex, Presidio end-to-end, full `GLiNER` download inside the second clean-install check (tokenizer load only; full inference ran in the prior scratch benchmark), Windows execution of the POSIX `pre-commit` shell hook, real customer traffic, and an independent external security review.
- **Benchmark settings:** `EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"` (default proxy `VAULT_LOCALES` is `"in,us,global"`), `VAULT_KEEP_DOC_EXAMPLES=True`, `VAULT_KNOWN_SECRETS_FILE=""`, `VAULT_SCAN_REPLIES=False`. Action scores additionally require `VAULT_DESTINATION_POLICY=allowlist` (off by default), `VAULT_TRUSTED_DESTINATIONS_FILE=eval/trusted_destinations.json`, and `VAULT_DESTINATION_RESTORE_TRUSTED=False`. Full details and historical baselines: [`docs/EVALUATION.md`](docs/EVALUATION.md).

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
| `vaultproxy check` / `scan` | Check text, files, folders, or staged git blobs (`--staged`) |
| `vaultproxy hook` | Install or uninstall the staged git `pre-commit` hook |
| `vaultproxy wrap` | Start the proxy around a coding agent (supports `--protect-env`) |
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
| `VAULT_ALLOWLIST_EXACT` | `""` | Comma-separated exact literal strings excluded from rule/JSON masking (case-sensitive, no normalization; weakens protection) |
| `VAULT_DENYLIST_EXACT` | `""` | Comma-separated exact strings always masked as `DENYLIST` |
| `VAULT_DRY_RUN` | `False` | Opt-in dry-run reporting without modifying requests (`NOTHING IS PROTECTED`; refused in `production`) |
| `VAULT_BLOCK_TYPES` | `""` | Opt-in HTTP 400 block policy for detected types: `""`, `high-risk`, `all`, or comma-separated types (e.g. `SECRET,CARD,PAN`) |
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
