# Local Name & Address Detection Comparison

VaultProxy keeps deterministic regex/checksum rules in the core install and offers local contextual NER strictly as **opt-in optional extras** (never installed by default, never sending text to a remote API).

> **Note:** Neither `gliner` nor `presidio-analyzer` is installed in the default CI/test environment. Latency and memory figures below reflect published upstream characteristics and have **not** been locally benchmarked in this repository.

| Option | Extra | License | Footprint (model + runtime) | Typical CPU Latency | Languages | Strengths / Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GLiNER** (`urchade/gliner_multi-v2.1`) | `.[gliner]` | Apache 2.0 (v2.1+; note early v0/v1 models used CC-BY-NC-4.0 — do not use legacy checkpoints) | ~400 MB–1 GB disk/RAM (mDeBERTa encoder; smaller variants ~100–300 MB) | ~100–250 ms/short text on CPU (ONNX/INT8 faster) | Multilingual (dozens of languages in one model) | Strong zero-shot span extraction for unstructured names and addresses across scripts; requires local model cache (`huggingface_hub`) downloaded before offline use. |
| **Microsoft Presidio** (`presidio-analyzer` + spaCy) | `.[presidio]` | MIT | ~200 MB regex-only; ~300–500 MB with `en_core_web_sm`; 1.5 GB+ with transformer backbone | ~3 ms regex-only; ~80–250 ms with spaCy NER | Primarily English + select European languages out of the box | Mature MIT framework; accuracy drops outside English without custom recognizers or multilingual spaCy/Stanza models. |
| **Local Ollama Gemma** (`GEMMA_BACKEND=ollama`) | External daemon | Gemma Terms / Apache-compatible runtime | ~2–5 GB model | ~300 ms–3 s/chunk on CPU (faster on GPU) | Multilingual (model-dependent) | Flexible prompt-based extraction; requires running a separate local Ollama service. |

## Choice for VaultProxy

Both `[presidio]` and `[gliner]` are supported as optional extras alongside local `ollama`:
- Use **`[gliner]`** (`GLINER_ENABLED=true`, default model `urchade/gliner_multi-v2.1`) when you want a single-process, Apache-2.0, multilingual name and address detector without operating a separate Ollama server.
- Use **`[presidio]`** (`PRESIDIO_ENABLED=true`) when your organization standardizes on MIT-licensed Microsoft Presidio recognizers.
- In **`STRICT_MODE=true`**, if an enabled backend is missing or raises any error during analysis, VaultProxy **fails closed** with HTTP `503` and forwards nothing upstream.
- **Caveat:** No NER model detects every name or address. Pair optional NER with deterministic rules, review logs/counts without raw text, and test on your own representative non-production data.
