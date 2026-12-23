# Threat Model

## What VaultProxy Protects Against
- Accidental leakage of supported structured identifiers and API secrets across prompts, retrieved documents, JSON `tool_calls[].function.arguments`, JSON `role: "tool"` content, multi-turn history, images, and PDFs before leaving the host.
- Common Unicode obfuscation (zero-width/invisible `Cf` chars, full-width ASCII, NBSP/Unicode spaces, Unicode `Nd` digits, guarded Cyrillic/Greek homoglyphs).
- Raw sensitive values appearing in application logs or `X-Vault-Report`.
- Silent pass-through on inspection failures in `STRICT_MODE=true` (fails closed with HTTP 503).

## Out of Scope / Residual Risks
- **Semantic or contextual identity clues** (e.g., job titles, unique life events, organization relationships) are not scrubbed by regex detectors.
- **Unlisted formats** (custom internal IDs, unlisted UPI handles, non-prefixed secrets such as Mistral/Cohere/Azure OpenAI raw keys without env assignment).
- **OCR limitations**: degraded, rotated, blurred, low-light, or small-text images can cause missed detections (see [bench/VISION_DEGRADED_RESULTS.md](../../bench/VISION_DEGRADED_RESULTS.md)).
- **Face detection dependency**: minimal OpenCV 5 headless wheels omit `haarcascade_frontalface_default.xml`; set `VAULT_FACE_CASCADE_PATH` to enable Haar frontal-face/ID-photo redaction.
- **Prompt injection against SLM**: adversarial prompt text can suppress SLM entity extraction; deterministic rules run independently.
- **Transport security**: VaultProxy binds plain HTTP on `127.0.0.1`; terminate TLS at a reverse proxy (Caddy/Nginx) before exposing over a network.
