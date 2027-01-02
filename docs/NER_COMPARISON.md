# Local Name & Address Detection Comparison

VaultProxy keeps deterministic regex/checksum rules in the core install and offers local contextual NER strictly as **opt-in optional extras** (never installed by default, never sending text to a remote API).

> **Benchmark status:** **GLiNER (`urchade/gliner_multi-v2.1`) was locally benchmarked** on CPU in an isolated scratch venv on **2027-01-02** (numbers below). Neither `presidio-analyzer` nor Ollama Gemma is installed in the default CI/test environment, so their footprint and latency figures remain published upstream estimates and have **not** been locally benchmarked in this repository.

| Option | Extra | License | Footprint (model + runtime) | Typical CPU Latency | Languages | Strengths / Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GLiNER** (`urchade/gliner_multi-v2.1`) | `.[gliner]` | Apache 2.0 (v2.1+; note early v0/v1 models used CC-BY-NC-4.0 — do not use legacy checkpoints) | **Measured:** ~3.48 GB disk (`1,272 MB` CPU venv + `2,210 MB` HF model cache); **`+1,651.7 MB` RSS** (`15.7 → 1,667.4 MB`); **`7.59 s`** cold offline load | **Measured:** `91.5 ms` p50, `94.5 ms` mean, `106.5 ms` p95, `108.8 ms` max (30 short texts, CPU after warmup) | Multilingual (tested EN/HI/ES/FR/DE/AR/JP below) | Strong zero-shot extraction across scripts; requires local model cache downloaded before offline use and `protobuf` (included in `.[gliner]`) for `mdeberta-v3-base` `SentencePieceExtractor`. |
| **Microsoft Presidio** (`presidio-analyzer` + spaCy) | `.[presidio]` | MIT | Estimate: ~200 MB regex-only; ~300–500 MB with `en_core_web_sm`; 1.5 GB+ with transformer backbone | Estimate: ~3 ms regex-only; ~80–250 ms with spaCy NER | Primarily English + select European languages out of the box | Mature MIT framework; accuracy drops outside English without custom recognizers or multilingual spaCy/Stanza models. |
| **Local Ollama Gemma** (`GEMMA_BACKEND=ollama`) | External daemon | Gemma Terms / Apache-compatible runtime | Estimate: ~2–5 GB model | Estimate: ~300 ms–3 s/chunk on CPU (faster on GPU) | Multilingual (model-dependent) | Flexible prompt-based extraction; requires running a separate local Ollama service. |

### Measured GLiNER Results (2027-01-02, Synthetic Fake Data)

Run with `torch 2.16.0+cpu`, `urchade/gliner_multi-v2.1`, `labels=["person", "address", "location"]`, `threshold=0.5`, 18 positive sentences (36 target name/address entities) + 12 tech/code/prose negative sentences:

- **Entity recall:** `35/36` (`97.2%`); full-case hit `17/18`
- **Approx entity precision:** `0.614` (`22` extra spans on positives, mainly split address components such as `42 MG Road`, `Bengaluru`, and `560001` returned separately instead of one span)
- **Negative false positives:** `1/12` (`8.3%`) — `"root"` in `"repository root."` flagged as `location` (`0.585`; dropping `"location"` still flagged `"root"` as `address` at `0.546`)
- **By language (`hit/expected`):** EN `16/16` (`8/8` cases), HI `4/4` (`2/2`), ES `4/4` (`2/2`), FR `4/4` (`2/2`), DE `4/4` (`2/2`), AR `2/2` (`1/1`), JP `1/2` (`0/1` — missed Japanese person name `田中健太`, caught address `東京都渋谷区神南1-2-3` at `0.913`)
- **Packaging note:** installing `gliner` alone previously crashed in `GLiNER.from_pretrained("urchade/gliner_multi-v2.1")` with missing `protobuf` (`SentencePieceExtractor`, falling back to missing `tiktoken`). `protobuf>=4.25.0` is now included in the `[gliner]` extra.
- **Sample size caveat:** this small synthetic probe (30 short sentences) is illustrative only, not representative of production accuracy. `GLINER_ENABLED` remains **`False`** by default.

## Choice for VaultProxy

Both `[presidio]` and `[gliner]` are supported as optional extras alongside local `ollama`:
- Use **`[gliner]`** (`GLINER_ENABLED=true`, default model `urchade/gliner_multi-v2.1`) when you want a single-process, Apache-2.0, multilingual name and address detector without operating a separate Ollama server.
- Use **`[presidio]`** (`PRESIDIO_ENABLED=true`) when your organization standardizes on MIT-licensed Microsoft Presidio recognizers.
- In **`STRICT_MODE=true`**, if an enabled backend is missing or raises any error during analysis, VaultProxy **fails closed** with HTTP `503` and forwards nothing upstream.
- **Caveat:** No NER model detects every name or address. Pair optional NER with deterministic rules, review logs/counts without raw text, and test on your own representative non-production data.
