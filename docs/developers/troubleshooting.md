# Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Configuration error: VAULT_AUTH_TOKEN is required in production profile` | `VAULT_PROFILE=production` with missing or `<24`-char token | Run `vaultproxy init` or set a strong `VAULT_AUTH_TOKEN` |
| `Configuration error: DEMO_MODE=true is refused` | `DEMO_MODE=true` in production | Set `DEMO_MODE=false` |
| `401 Invalid API key provided` | Missing or wrong `Authorization: Bearer <token>` header | Pass the configured `VAULT_AUTH_TOKEN` |
| `400 Non-text content (...) cannot be inspected` | `VISION_ENABLED=false` with `NON_TEXT_POLICY=block` (default in production), or remote `http://` image URL | Enable `VISION_ENABLED=true` and send inline `data:image/...;base64,...` or `data:application/pdf;base64,...` |
| `503 VaultProxy fail-closed: Vision processing failure` | OCR or PDF extractor missing or crashed | Install `pip install "vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"` and check `poppler-utils` / `vaultproxy[pdf]` |
| `503 VaultProxy fail-closed: Potential prompt injection detected` | Heuristic image injection scan fired under `STRICT_MODE=true` | Inspect `injection_flags` or disable `STRICT_MODE` for non-strict testing |
| `rapidocr` misses Indic script text | Default PP-OCRv4 model is Latin/CJK | Set `VISION_OCR_BACKEND=tesseract` (or `easyocr`) and `VISION_OCR_LANGS=eng+hin` |
| Faces not blacked out | OpenCV wheel lacks `haarcascade_frontalface_default.xml` | Supply a local cascade path via `VAULT_FACE_CASCADE_PATH` |
| `429 Too many concurrent requests` | In-flight requests hit `MAX_CONCURRENT_REQUESTS` | Raise `MAX_CONCURRENT_REQUESTS` or scale workers |
| `PYTHONPATH` error running scripts | Running script directly from repo root without `.` on `sys.path` | Prefix with `PYTHONPATH=.` |
