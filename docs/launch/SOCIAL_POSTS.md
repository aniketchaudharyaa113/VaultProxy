# Draft Launch Posts (Do Not Post Until Released)

> All drafts below claim only what tests and synthetic checks show, state clear limits, and avoid unreleased PyPI install commands.

---

## Hacker News — Show HN

**Title:** Show HN: VaultProxy – local-first privacy proxy that masks PII/secrets before LLM calls

I built VaultProxy (`0.3.5`, pre-release, MIT) to keep structured personal data and API keys out of cloud LLM prompts, tool payloads, images, and PDFs without rewriting app code.

It runs locally in front of `/v1/chat/completions` (plus pass-through `/v1/responses`, Anthropic `/v1/messages`, and Azure OpenAI routes — those three are tested with mocked upstreams, not live vendor APIs). Outbound matches become placeholders like `[PAN_1]` and `[EMAIL_1]` using 11 opt-in locale packs (`VAULT_LOCALES`, default `in,global`), Unicode normalization with offset maps, optional local OCR/QR/PDF inspection (`VISION_ENABLED=true`), and an optional opt-in tool restore gate (`VAULT_TOOL_POLICY=allowlist`) plus a client-side `ToolApprovalGuard` for per-call write confirmation and argument validation.

Install from GitHub (not on PyPI yet):
`https://github.com/aniketchaudharyaa113/VaultProxy`

What tests actually cover: 846+ pytest tests on Python 3.11 and 3.12, synthetic leak matrices, and `examples/failure_cases.py` (12/12 pass on fake data with a mock model).

Honest limits: pre-release and not independently security-reviewed; only protects the boundary going *to* the model provider (values are restored on your side); model-generated PII isn't scanned; regex and OCR miss things; images are off by default; unannotated tool parameters aren't type-checked; sync tools have no guard execution timeout. Try it with fake data first — feedback and bug reports on real edge cases welcome.

---

## Reddit (`r/Python` / `r/LocalLLaMA`)

**Title:** VaultProxy v0.3.5 (pre-release): local-first FastAPI proxy that masks PII/keys before LLM calls and restores them on return

I'm sharing VaultProxy (`0.3.5`, MIT, Python 3.11–3.12 for vision extras), a local-first proxy that sits between your app and an LLM provider:
- Replaces secrets and structured IDs (11 locale packs including India, global, US, UK, EU, etc.) with typed `[TYPE_N]` placeholders before requests leave your machine, then restores them in JSON and SSE responses.
- Optional Antardhan Vision (`[vision,pdf]`) for local OCR, QR/barcode blocking, and PDF redaction.
- Optional `VAULT_TOOL_POLICY=allowlist` restore gate and client-side `ToolApprovalGuard` (per-call confirmation, signature/type validation rejecting `bool` for `int`, non-string tool names denied cleanly, async-only execution timeouts reported as "outcome unknown").
- Offline repro scripts: `examples/tool_gate_demo.py` and `examples/failure_cases.py` (12/12 pass on fake data and a mock model).

Repo (not published on PyPI/npm yet — install from GitHub): `https://github.com/aniketchaudharyaa113/VaultProxy`

Limitations to know up front: pre-release (not independently audited); protects outbound requests to the provider only (restored values still reach your tools unless gated); regex/OCR miss things (unlabelled names, blur, unlisted handles); `/v1/responses`, `/v1/messages`, and Azure routes are tested with mocks, not live vendor APIs; newly generated model PII isn't checked; runs plain HTTP on `127.0.0.1`.

---

## X / Short Post

Built VaultProxy (`0.3.5`, pre-release, MIT): a local-first proxy that masks secrets & personal data before LLM calls and restores them in JSON/SSE replies — with optional OCR/QR/PDF masking, a per-tool restore allowlist, and a client-side `ToolApprovalGuard`.

Install from GitHub (not on PyPI yet): https://github.com/aniketchaudharyaa113/VaultProxy

Tested with synthetic data & mock upstreams (`examples/failure_cases.py`: 12/12 pass). Limits: not audited, regex/OCR can miss items, images off by default, live vendor checks pending. Try with fake data first!

---

## LinkedIn

I've been preparing VaultProxy (`0.3.5`, pre-release, MIT) for developers who want a local-first boundary between their apps and cloud LLM providers.

Instead of relying on prompt instructions not to leak credentials or personal data, VaultProxy intercepts outbound requests locally, replaces detected items with typed placeholders like `[PAN_1]` and `[EMAIL_1]`, and restores them in JSON and SSE streaming replies. It also includes:
- 11 locale packs (`in,global` default) and Unicode normalization with offset maps
- Optional local OCR, QR/barcode checks, and PDF inspection (`VISION_ENABLED=true`)
- Opt-in `VAULT_TOOL_POLICY=allowlist` restore gating and client-side `ToolApprovalGuard` (per-call write approval, type validation, async execution timeouts with "outcome unknown")
- Reproducible offline checks (`examples/failure_cases.py`, `examples/tool_gate_demo.py`)

Repo (not yet on PyPI or npm — install from GitHub): https://github.com/aniketchaudharyaa113/VaultProxy

Being transparent on limits: it is pre-release and not independently security-reviewed; regex and OCR can miss data; the `/v1/responses`, `/v1/messages`, and Azure routes are tested with mocked upstreams rather than live vendor APIs; and it protects outbound requests to the model provider (not newly generated model output or unwrapped tool calls). Feedback from testing with fake data is very welcome.
