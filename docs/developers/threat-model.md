# Threat Model

## What VaultProxy Protects Against
- Accidental leakage of supported structured identifiers and API secrets across prompts, retrieved documents, JSON `tool_calls[].function.arguments`, JSON `role: "tool"` content, `function_call_output.output`, nested `tool_result` blocks, multi-turn history, inline text/PDF files, and inline images across `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and Azure OpenAI deployment routes.
- Uninspectable content parts (audio, binary files, non-inline references, and unknown content part `type` values) via one shared allowlist content inspector (`vaultproxy/content_inspector.py`): blocked under `STRICT_MODE=true` or `NON_TEXT_POLICY=block` (default in production), otherwise omitted with `degraded=true` and `X-Vault-Warning`.
- QR code payload risks (heuristic URL/redirect/nested/prompt-injection/sensitive-data checks) and configurable restriction policy (`VISION_QR_POLICY`: `redact`, `block_suspicious`, or `block`).
- Common Unicode obfuscation (zero-width/invisible `Cf` chars, full-width ASCII, NBSP/Unicode spaces, Unicode `Nd` digits, guarded Cyrillic/Greek homoglyphs).
- Raw sensitive values appearing in application logs or `X-Vault-Report`.
- Silent pass-through on inspection failures in `STRICT_MODE=true` (fails closed with HTTP 503).

## Out of Scope / Residual Risks
- **Semantic or contextual identity clues** (e.g., job titles, unique life events, organization relationships) are not scrubbed by regex detectors.
- **Unlisted formats** (custom internal IDs, unlisted UPI handles, non-prefixed secrets such as Mistral/Cohere/Azure OpenAI raw keys without env assignment).
- **OCR errors can cause missed data**: degraded, rotated, blurred, low-light, small-text, or unusually styled images can be misread or miss characters (e.g. `1`/`l`, `0`/`O`, dropped separators), allowing sensitive data to pass through unmasked (see [bench/VISION_DEGRADED_RESULTS.md](../../bench/VISION_DEGRADED_RESULTS.md)). OCR-only label/gap splitting mitigates common joined labels (such as `PANABCPB1234F`) without widening plain-text regexes, but does not catch every OCR misread.
- **Face detection is opt-in**: minimal OpenCV 5 headless wheels omit `haarcascade_frontalface_default.xml`, so `VISION_REDACT_FACES` defaults to `false`. Enabling `VISION_REDACT_FACES=true` without a cascade file (`VAULT_FACE_CASCADE_PATH`) fails closed with HTTP 503 in `STRICT_MODE=true` and reports `degraded=true` with `vision.face_redaction="unavailable"` in non-strict mode.
- **Prompt injection against SLM**: adversarial prompt text can suppress SLM entity extraction; deterministic rules run independently.
- **Transport security**: VaultProxy binds plain HTTP on `127.0.0.1`; terminate TLS at a reverse proxy (Caddy/Nginx) before exposing over a network.
