# Architecture

```mermaid
flowchart LR
    C["Client App"] --> S["FastAPI server.py"]
    S --> V["vision/pipeline.py (async offloaded, semaphore)"]
    V --> M["masking.py (deep JSON walk + tool JSON)"]
    M --> N["detectors/normalize.py (offset-mapped)"]
    N --> R["detectors/registry.py (locale packs + entry points + Presidio)"]
    M --> G["gemma_layer.py (optional SLM)"]
    R --> MG["merge.py"]
    G --> MG
    MG --> VT["RequestVault (ephemeral per-request)"]
    VT --> U["Upstream Provider (masked payload)"]
    U --> RS["restore.py (SSE + JSON restore)"]
    RS --> C
```

## Core Modules
- `vaultproxy/detectors/normalize.py`: Detection-only Unicode normalization (invisible `Cf` removal, per-char NFKC, Unicode `Nd` digits, guarded Cyrillic/Greek homoglyphs) with `orig_starts`/`orig_ends` offset mapping back to exact original substrings.
- `vaultproxy/detectors/base.py`: `DetectorSpec` plugin contract (`name`, `locale`, `regex`, `validator`, `context_words`, `confidence`).
- `vaultproxy/detectors/packs/`: Verified locale packs (`in`, `global`, `us`, `uk`, `ca`, `au`, `sg`, `br`, `es`, `cn`, `eu`).
- `vaultproxy/detectors/registry.py`: Combines active built-in packs (`VAULT_LOCALES`), Python entry-point plugins (`vaultproxy.detectors`), optional Presidio backend, and exact allowlist/denylist.
- `vaultproxy/masking.py`: Deep-walks request JSON, JSON-decodes `tool_calls[].function.arguments` and JSON `role: "tool"` `content`, merges rule + SLM spans, injects placeholder instructions only when tokens exist.
- `vaultproxy/vision/`: OCR (`rapidocr`, `tesseract`, `easyocr`), label-based Name/Address/DOB detection, SLM-over-OCR mapping, QR/signature/face redaction, PDF text+scanned fallback, self-verification, async offloading with `VISION_CONCURRENCY_LIMIT`.
- `vaultproxy/restore.py`: Buffers split `[TYPE_N]` placeholders across streaming SSE chunks and restores them cleanly (including JSON-escaped tool arguments).
- `vaultproxy/server.py`: OpenAI-compatible (`/v1/chat/completions`, `/v1/embeddings`, `/v1/models`, `/v1/responses`), Anthropic `/v1/messages`, and Azure OpenAI deployment routes.
