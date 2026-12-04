# VaultProxy Antardhan Vision Benchmark Results

**Documents Evaluated:** 30 synthetic SAMPLE/TEST documents (RapidOCR + Rules + Self-Verify)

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

**Mean Latency per Image (OCR + Detect + Mask + Verify):** 1848.46 ms

**Residual Leak Rate:** 0.00% (0/75 masked entities recovered on re-OCR)
