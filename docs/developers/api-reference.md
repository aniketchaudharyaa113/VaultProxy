# API Reference

## Python Library API

### `vaultproxy.mask(text, *, vault=None, locales=None) -> tuple[str, RequestVault]`
Masks sensitive entities in `text` using active rule detectors (no heavy vision/SLM imports). Returns `(masked_text, vault)`.

### `vaultproxy.restore(text, vault) -> str`
Restores `[TYPE_N]` tokens in `text` using `vault`.

### `vaultproxy.mask_image(image_bytes, *, vault=None, ocr_backend=None, qr_scan=None, self_verify=None, label_redaction=None, redact_faces=None, redact_signatures=None, redact_qr=None, ocr_langs=None, strict_mode=False) -> tuple[bytes, RequestVault, VisionImageResult]`
Runs the Antardhan vision pipeline on raw image bytes (requires optional `vision` extra). Returns `(masked_png_bytes, vault, result)`.

## HTTP Proxy Endpoints

| Method | Path | Upstream Format | Streaming Restore |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/chat/completions` (alias `/chat/completions`) | OpenAI Chat Completions | Yes (SSE) |
| `POST` | `/v1/responses` | OpenAI Responses API *(tested with mocks)* | Yes (SSE) |
| `POST` | `/v1/messages` | Anthropic Messages API (`x-api-key`, `anthropic-version`) *(tested with mocks)* | Yes (SSE) |
| `POST` | `/openai/deployments/{deployment}/chat/completions` | Azure OpenAI (`api-key`, `api-version`) *(tested with mocks)* | Yes (SSE) |
| `POST` | `/v1/embeddings` (alias `/embeddings`) | OpenAI Embeddings | No |
| `GET` | `/v1/models` (alias `/models`) | OpenAI Models | No |
| `GET` | `/healthz`, `/readyz`, `/metrics` | Health & Prometheus metrics | No |

## `X-Vault-Report` Header
JSON containing **counts only** (never raw values):
```json
{"masked": {"PAN": 1}, "degraded": false, "gemma_used": false, "slm_chunks": 1}
```
When vision or PDF inspection runs, a `"vision"` summary object is included (`images_processed`, `masked_entities`, `residual_leak_rate`, `qr_flags`, `injection_flags`, `face_redaction`).
