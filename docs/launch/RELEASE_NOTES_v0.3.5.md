# VaultProxy v0.3.5 (Draft Release Notes — Pre-release)

> **Status:** Draft only — not published or tagged yet. Not independently security-reviewed. Not legal advice, and using VaultProxy does not make a deployment compliant.

## Highlights

- **Local-first privacy proxy** for OpenAI Chat Completions (`/v1/chat/completions`), plus pass-through routes for `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI deployment chat completions (the last three are tested with mocked upstreams, not live vendor APIs).
- **Route-scoped client auth:** when `VAULT_AUTH_TOKEN` is set, `/v1/messages` accepts `x-api-key` or `Authorization: Bearer`, and the Azure route accepts `api-key` or `Authorization: Bearer`, using constant-time comparison (`hmac.compare_digest`). Neither client header is forwarded upstream or logged.
- **Unicode-evasion normalization** (`vaultproxy/detectors/normalize.py`) with offset maps back to original characters (zero-width characters, full-width text, NBSP, Unicode digits, guarded lookalikes).
- **11 locale packs** (`VAULT_LOCALES`, default `in,global`; `all` enables `in`, `global`, `us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`), secret/API-key detection, and Python entry-point plugin discovery (`vaultproxy.detectors`).
- **Antardhan Vision (optional `[vision,pdf]`):** local OCR, typed redaction boxes, QR/barcode checks (`VISION_QR_POLICY`), signature-stroke redaction, opt-in face redaction, PDF handling, and re-OCR self-check on detected items.
- **Opt-in per-tool restore gate & client-side guard:**
  - `VAULT_TOOL_POLICY=allowlist` with `VAULT_TOOL_ALLOWLIST` keeps placeholders in unapproved tool-call items (fail-closed across `custom`, `computer_call`, `mcp_call`, `server_tool_use`, and unknown tool-call-like types).
  - `vaultproxy.ToolApprovalGuard`: per-call write approval, destination previews in the prompt only (secrets stay `[SECRET_N]`), unrepresentable-argument denial, POSIX PTY timeout cleanup (`select` + `termios.tcflush`), signature/type validation (`bool` rejected for `int`, custom `validator` support), non-string tool name denial (`invalid_tool_name`), and async-only `execution_timeout_seconds` (`ToolExecutionTimeout`, `outcome unknown`, never retried).
  - In-process deny-and-notify structured events (`vaultproxy.notify` warning log + optional callback; no raw values, previews, prompts, or filenames).
- **Reproducibility scripts:** `examples/tool_gate_demo.py`, `examples/failure_cases.py`, and `scripts/real_model_check.py` (reads keys from env, fake data only).
- **Security dependencies:** `requires-python = ">=3.11"`, `pillow>=13.0.0`, `filelock` updated to `4.3.0`, and explicit `formats=` allowlist on untrusted `Image.open(...)` calls.

## Install (until published on PyPI)

VaultProxy is **not published on PyPI or npm yet**. Install from GitHub on Python 3.11–3.12 (for `[vision,pdf]`):

```bash
pip install "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
vaultproxy init
vaultproxy check "PAN ABCPB1234F, email alice@example.com"
```

## Verification Summary (Synthetic Data & Mocked Upstreams)

- CI matrix (Python 3.11 & 3.12; Node.js 18, 20, 22 CLI wrapper): Ruff, strict Mypy, full Pytest suite, packaging tests, smoke tests, production hardening checks, benchmarks, `examples/tool_gate_demo.py --non-interactive` (deny-all), and `examples/failure_cases.py` (**12/12 PASS**).
- `docs/LEAK_MATRIX.md`: 96/96 route × content-type × mode cells PASS and 124/124 chat channel × entity cells PASS (2 N/A) on synthetic data.
- `tests/test_leak_scenarios.py`: 6/6 PASS on synthetic data.
- Text and vision benchmarks (`bench/`) are small synthetic sets, not real-world traffic.

## Known Limitations

- **Pre-release software:** not independently security-reviewed; test with fake data first.
- **Protected boundary is the model provider:** original values are restored into replies and tool arguments on your side, so downstream tools receive real data.
- **Model-generated private data is not checked:** only `[TYPE_N]` tokens from the request vault are restored.
- **Detection gaps:** regex and OCR can miss items (unlabelled names, unlabelled signatures, blur/skew/small text, faces off by default, unlisted UPI handles, non-prefixed keys outside `.env`/config lines, semantic context clues).
- **New routes & live checks:** `/v1/responses`, `/v1/messages`, and Azure OpenAI routes are tested with mocked upstreams, not live vendor APIs. `scripts/real_model_check.py` has not been run with a real API key by the maintainer.
- **Guard boundaries:** tools called outside `ToolApprovalGuard` are unprotected; unannotated parameters are unchecked; sync tools have no execution timeout inside the guard; async tools that ignore cancellation may keep running after `outcome unknown`; `vaultproxy.notify` logs are not tamper-proof.
- **Images off by default:** set `VISION_ENABLED=true` to inspect images/PDFs.
- **Plain HTTP transport:** binds `127.0.0.1`; terminate TLS at a reverse proxy before exposing on a network.
- **Unpatched transitive moderate alert:** Pillow `#102` (`ImageMath`, unused in VaultProxy) had no patched release when checked.
