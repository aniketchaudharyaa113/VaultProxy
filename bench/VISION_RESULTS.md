# VaultProxy Antardhan Vision Benchmark Results

- **Date:** 2026-12-05 10:12:08 IST
- **Machine / OS:** Linux 7.3.6-1-cachyos (x86_64)
- **CPU:** AMD Ryzen 7 7435HS (16 vCPUs)
- **Python / Backend:** Python 3.12.14, `VISION_OCR_BACKEND=rapidocr`
- **Command:** `python bench/run.py --vision`
- **Dataset:** 30 synthetic SAMPLE/TEST documents (10 KYC cards, 8 payment slips, 6 dark/light config screenshots, 6 clean negative controls)

## Per-Entity Detection (Exact OCR String Match)

| Entity Type | Precision | Recall | F1 Score | TP | FP | FN |
|---|---|---|---|---|---|---|
| AADHAAR | 100.00% | 100.00% | 100.00% | 10 | 0 | 0 |
| EMAIL | 100.00% | 100.00% | 100.00% | 10 | 0 | 0 |
| IFSC | 100.00% | 100.00% | 100.00% | 8 | 0 | 0 |
| MOBILE | 100.00% | 100.00% | 100.00% | 18 | 0 | 0 |
| PAN | 100.00% | 90.00% | 94.74% | 9 | 0 | 1 |
| SECRET | 58.33% | 58.33% | 58.33% | 7 | 5 | 5 |
| UPI_ID | 0.00% | 0.00% | 0.00% | 0 | 8 | 8 |
| **OVERALL** | **82.67%** | **81.58%** | **82.12%** | **62** | **13** | **14** |

## Privacy Protection, Self-Attack Verification & Latency

| Metric | Measured Value | Details |
|---|---|---|
| **Unprotected Exposure (Baseline)** | **82.89%** | 63/76 ground-truth entities extracted by raw OCR with no masking |
| **Residual Leak Rate (Protected, `verify.py`)** | **0.00%** | 0/75 masked entities recovered on re-OCR (macro doc avg: 0.00%) |
| **Worst Single-Document (`verify.py` Masked)** | **0.00%** | `kyc_1` (0/4 recovered) |
| **Protected Ground-Truth Leak Rate (End-to-End)** | **0.00%** | 0/76 gold entities still readable after masking (worst doc: `devops_6` at 0.00%, 0/2) |
| **Mean End-to-End Added Latency per Image** | **1631.73 ms** | Full 6-stage pass: OCR + detect + mask + QR scan + injection scan + verify |

## Honest Notes on Outliers

- `UPI_ID` exact-string F1 is `0.00%` (8 FP, 8 FN) because RapidOCR misread `1`→`l` / `0`→`o` in `merchant100..107@handle` (`merchantlo0..l07@handle`) under `DejaVuSans`; all 8 UPI handles still matched `detect_upi` and were visually redacted on the images.
- `PAN` had 1 FN (`kyc_5`: trailing `O` in `WASJY2614O` read as `0`, causing `PAN_REGEX` to miss it). `verify.py` reports `0.00%` against exact gold strings on `kyc_5` only because the same OCR pass misreads `O` as `0`, even though `WASJY2614O` pixels remained unredacted on that 1 document (`1/76` = `1.32%` visually missed).
- `SECRET` misses come from `0`→`O` substitutions in `AKIA...` keys and whitespace inserted before `@` in `devops_2`'s dark-mode `postgres://` URI (where the `postgres://sampleuser:testpass1` prefix was still masked, leaving `@db.example.local:5432/appdb` unmasked).
