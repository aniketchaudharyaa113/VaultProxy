# VaultProxy Threat Model

## 1. Overview
VaultProxy is a local privacy proxy designed to reduce the risk of accidental PII and secret exposure to cloud LLM providers by performing local detection, tokenization, and response restoration.

## 2. Protected Assets & Security Controls
### What IS Protected
- **Structured PII & Worldwide Locale Packs**: Active packs selected by `VAULT_LOCALES` (default `in,us,global`; `all` enables `in`, `global`, `us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`), including Aadhaar (Verhoeff), PAN, GSTIN, cards (Luhn), IBAN (mod-97), emails, E.164 phones, IPs, MAC, passport/MRZ, and supported secrets (`AKIA`, `ghp_`, `github_pat_`, JWT, etc.).
- **All LLM Routes & Tool Traffic**: Prompts, retrieved documents, JSON `tool_calls[].function.arguments`, JSON `role: "tool"` content, `function_call_output.output`, nested `tool_result` blocks, multi-turn history, inline text/PDF files, and inline images across `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and Azure OpenAI deployment routes.
- **Uninspectable Content Allowlist**: One shared inspector (`vaultproxy/content_inspector.py`) blocks audio, binary files, non-inline references, and unknown content part `type` values under `STRICT_MODE=true` or `NON_TEXT_POLICY=block` (default in production), or omits them with `degraded=true` and `X-Vault-Warning` in non-strict `allow` mode.
- **Unicode Obfuscation**: Normalization for detection only (with offset map back to original characters) covers zero-width/invisible `Cf` chars, full-width ASCII, NBSP/Unicode spaces, Unicode `Nd` digits, and guarded Cyrillic/Greek homoglyphs.
- **QR Code Inspection & Restriction**: Heuristic URL/redirect/nested/prompt-injection/sensitive-data flagging and `VISION_QR_POLICY` (`redact`, `block_suspicious`, or `block`), keeping raw QR payloads out of logs and `X-Vault-Report`.
- **Unstructured Names & Addresses**: Optional local SLM (Gemma via local Ollama) layer; defaults to `off`. Remote SLM backends are not supported.
- **Log Hygiene & Restoration**: Raw sensitive values are omitted from application logs and `X-Vault-Report`; SSE stream and JSON responses restore `[TYPE_N]` tokens back to the client.

---

## 3. Limitations & Out of Scope Risk
### What IS NOT Protected
1. **Context & Semantic Clues ("Context Stays")**:
   - VaultProxy replaces sensitive entities with tokens (e.g. `[PAN_1]`), but surrounding context, domain terminology, and narrative structure remain in the prompt sent upstream.
2. **Missed Detections & OCR Errors**:
   - Obfuscated, misspelled, or novel PII formats not matching deterministic rules or SLM patterns will not be masked (including custom internal IDs, unlisted UPI handles, and non-prefixed API keys outside sensitive `.env`/config assignments).
   - **OCR errors can cause missed data**: blurred, low-contrast, rotated, small-text, or misread characters (e.g. `1`/`l`, `0`/`O`, dropped separators) inside images/scanned PDFs can slip past detectors (see [bench/VISION_DEGRADED_RESULTS.md](../bench/VISION_DEGRADED_RESULTS.md)). OCR-only label/gap splitting mitigates common joined labels (such as `PANABCPB1234F`) without widening plain-text regexes, but does not catch every OCR misread.
   - **Images off by default**: when `VISION_ENABLED=false` (default), legacy `image_url` parts in non-strict development `allow` mode pass through with an `X-Vault-Warning` header (`NON_TEXT_POLICY=block` / production blocks them).
   - **Face detection is opt-in**: minimal OpenCV 5 headless wheels omit `haarcascade_frontalface_default.xml`, so `VISION_REDACT_FACES` defaults to `false`. Enabling `VISION_REDACT_FACES=true` without `VAULT_FACE_CASCADE_PATH` fails closed with HTTP 503 in `STRICT_MODE=true` and reports `degraded=true` with `vision.face_redaction="unavailable"` in non-strict mode.
3. **Prompt Injection**:
   - VaultProxy does not block prompt injection in text prompts. Adversarial prompt text can also suppress SLM entity extraction; deterministic rules run independently. Vision prompt-injection checks are heuristic regex patterns, not ML classifiers.
4. **Compromised Host**:
   - VaultProxy relies on the local system's security boundaries. If the host machine running VaultProxy is compromised, the in-memory token vault can be inspected.
5. **Provider-Side Logging of Masked Text**:
   - The upstream cloud LLM provider still receives and logs the masked prompt containing token placeholders and unmasked background text.
6. **Proxy Outage on Strict Fail-Closed**:
   - In `STRICT_MODE=true`, any SLM layer failure, queue timeout, or unhandled exception halts request execution and returns HTTP 503, intentionally choosing availability loss over privacy risk.

---

## 4. Network & Transport Security Boundary
- **Plain HTTP Protocol**: VaultProxy speaks plain HTTP and does not terminate TLS natively.
- **Deployment Requirement**: VaultProxy MUST run on `127.0.0.1` or behind a TLS-terminating reverse proxy (e.g., Nginx, Caddy, HAProxy).
- **Clear-Text Token Exposure**: If deployed without a TLS-terminating reverse proxy on non-loopback network interfaces, client authentication tokens (`VAULT_AUTH_TOKEN`) and request payloads travel in clear text over the network.
- **Large Input Constraints**: Prompts exceeding the local SLM input capacity limit (24,000 characters) are refused with HTTP 503 in strict mode (`STRICT_MODE=true`) or processed using rules-only deterministic masking in non-strict mode (`STRICT_MODE=false`).

