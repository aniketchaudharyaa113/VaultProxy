# Rule-Only Latency Profile (2026-12-23)

## Environment
- **OS / Kernel**: Linux 7.3.8-1-cachyos (`x86_64`)
- **CPU**: AMD Ryzen 7 7435HS (16 vCPUs)
- **Python**: 3.12.14 (`.venv/bin/python`)
- **Mode**: `GEMMA_BACKEND=off` (rules-only; no external network or SLM calls)

## Benchmark Setup
Synthetic 10-message OpenAI chat payload with repeated system and user messages containing PAN, GSTIN, Aadhaar, Visa (Luhn test vector), mobile, and email (`n=200` iterations of `MaskingEngine.mask_payload`).

| Revision | Median (ms) | p95 (ms) | Mean (ms) |
| :--- | ---: | ---: | ---: |
| Before per-request cache (`e39f69e`) | 0.987 | 1.769 | 1.107 |
| After 256-entry per-request cache (`eb05eb8`) | 0.196 | 0.281 | 0.205 |

The cache lives only inside a single `mask_payload()` call, is capped at 256 unique strings, and is explicitly cleared before returning so zero request text persists across calls.

## `/readyz` SLM Probe Semantics
When `GEMMA_BACKEND` is `ollama` or `gemini`, `check_slm_readiness()` caches probe results for at most **10 seconds** (bypassed immediately if the circuit breaker is `OPEN`). SLM concurrency limits (`GEMMA_CONCURRENCY_LIMIT`) and queue timeouts (`GEMMA_QUEUE_TIMEOUT_SECONDS`) remain enforced on every request.
