# VaultProxy Real-Use Gate Checklist

This checklist records **what we measured** on synthetic data before tagging a release or trying VaultProxy locally with an application. Passing these gates is **not** a security certification, legal compliance sign-off, or claim of zero residual risk.

## Gate 1 — Install, Init, Doctor, Check, Run (Mock Upstream)
- [ ] Editable install succeeds (`pip install -e ".[dev]"` or `.[dev,vision]`).
- [ ] `vaultproxy init` creates `.env` with a generated `VAULT_AUTH_TOKEN` and refuses to overwrite an existing `.env`.
- [ ] `vaultproxy doctor` exits `0` with clear pass/warn/info lines and no secrets printed.
- [ ] `vaultproxy check "Sample PAN ABCPB1234F, GSTIN 27AAPFU0939F1ZV"` masks both identifiers locally.
- [ ] Against `demo/mock_upstream.py`, `/v1/chat/completions` masks upstream payloads and restores client replies cleanly.

## Gate 2 — Production Profile Refusals
- [ ] `VAULT_PROFILE=production DEMO_MODE=true` exits non-zero with a readable configuration error (no traceback).
- [ ] `VAULT_PROFILE=production` with missing or short (`<24` chars) `VAULT_AUTH_TOKEN` exits non-zero cleanly.
- [ ] `GET /demo`, `GET /demo/last`, and `POST /demo/analyze` return `404` under `VAULT_PROFILE=production`.
- [ ] Unauthenticated `POST /v1/chat/completions`, `GET /v1/models`, and `GET /metrics` return `401` with `x-request-id`.

## Gate 3 — Streaming Restore Spot Check
- [ ] Run `bash examples/curl.sh` (or `python examples/python_openai_sdk.py`) with `stream=true` and confirm split tokens like `[PAN_1]` are restored without leaking partial bracket tokens.
- [ ] Verify `X-Vault-Report` contains counts only (never raw PII or secrets).

## Gate 4 — Optional Vision Dry-Run (`vaultproxy[vision]`)
- [ ] `vaultproxy check --image demo/vision_samples/01_sample_bank_statement.png --json` completes locally and reports `masked_entities` and `residual_leak_rate`.
- [ ] Under `STRICT_MODE=true`, `demo/vision_samples/03_sample_qr_injection.png` fails closed with HTTP `503`.
- [ ] Document any OCR `0`/`O` or `1`/`l` limitations next to measured metrics (see `bench/VISION_RESULTS.md`).

## Gate 5 — Soak Run (Synthetic Data Only)
Run a time-bounded synthetic soak against the local mock stack:

```bash
bash scripts/soak.sh http://127.0.0.1:8000/v1/chat/completions 10 15 /tmp/vp_soak.json
```

Record measured summary (no PII):

| Field | Measured Value |
| :--- | :--- |
| Date / Host / CPU | `<YYYY-MM-DD / OS / CPU>` |
| Concurrency / Duration | `<N workers / T s>` |
| Total Requests / RPS | `<total / rps>` |
| HTTP 200 / 429 / 503 / Other | `<c200 / c429 / c503 / c_other>` |
| p50 / p95 Latency (ms) | `<p50 / p95>` |
| Notes / Anomalies | `<none or summary>` |

## Gate 6 — Static Checks & Tests
- [ ] `pytest tests/ -q -o addopts=` green (vision tests skip cleanly if extras are absent).
- [ ] `ruff check .` clean.
- [ ] `mypy vaultproxy/` clean.
