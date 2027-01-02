# VaultProxy Hardening Progress

Branch: `hardening` (branched from `f950d15`, based on `v0.3.5` + 2 README install commits)
Pre-existing unstaged change left untouched: `docker-compose.yml` (bracket whitespace formatting).
Nothing pushed, published, tagged, released, or history-rewritten.

## Environment
- Python: `.venv/bin/python` (3.12.14 via `uv`)
- Extras installed: `.[dev,dev-vision]` (pytest 9.2.0, ruff 0.17.8, mypy 2.5.0, RapidOCR/Pillow/pyzbar/pytesseract/pypdf/pypdfium2)
- System libraries: `libzbar0` / `zbarimg` present; `tesseract` binary not installed locally.
- Not installed locally: `openai` (1 skipped test in `tests/test_openai_contracts_and_chunking.py:380`), `playwright`/Chromium, `presidio-analyzer`, `gliner`, Docker daemon not exercised.

## Before / After Summary
| Metric | Phase 0 Baseline | Final (`hardening`) |
| :--- | :--- | :--- |
| `ruff check .` | 0 errors | 0 errors |
| `mypy vaultproxy` | 59 source files clean | 72 source files clean |
| Pytest (non-vision + vision/matrix) | 847 passed, 1 skipped | **979 passed, 1 skipped, 0 failed** (Batch A: 655 passed / 1 skipped in 50s; Batch B: 324 passed in 6m0s) |
| CLI startup (`vaultproxy --help`) | min `0.388s`, median `0.727s` | min `0.156s`, median `0.157s` (~4.6x faster) |
| Rule detection 1 KB cold / warm avg10 | `57.69 ms` / `1.19 ms` | `3.58 ms` / `0.00 ms` (SHA-256 cache hit) |
| Rule detection 100 KB cold | `163.24 ms` | `106.21 ms` |
| Rule detection `"a." * 16000` (32 KB) | `7,151 ms` (`7.151 s`) | `36.90 ms` (~194x faster) |
| Adversarial 256 KB (`"a." * 131072`) | > 1 s (timeout risk) | `283.79 ms` |
| Adversarial 256 KB (`"a_b-" * 65536`) | > 1 s (timeout risk) | `272.94 ms` |
| Adversarial 256 KB (`BEGIN RSA... * 8000`) | quadratic risk | `334.78 ms` |
| Phase 2 held-out (`in,global`) | TP=2, FP=0, FN=27 (100% P / 6.9% R) | TP=26, FP=0, FN=3 (100% P / 89.7% R) |
| Phase 2 held-out (`in,us,global`) | TP=4, FP=0, FN=25 (100% P / 13.8% R) | TP=28, FP=0, FN=1 (100% P / 96.6% R) |
| Clean wheel (`vaultproxy-0.3.5-py3-none-any.whl`) | Included `bench/` snapshots | `387 KB`, 91 files, no `bench/` or `videos/`, 21 core deps |

Phase 0 slowest tests (top 5):
1. `16.89s` `tests/vision/test_qr_scan.py::test_demo_vision_run_blocks_or_blackouts_undecodable_qr`
2. `9.90s` `tests/vision/test_qr_scan.py::test_demo_vision_run_redacts_and_restricts_qr`
3. `8.85s` `tests/test_demo_api.py::test_demo_vision_samples_and_run`
4. `8.26s` `tests/vision/test_verify.py::test_verify_errors_and_leaks_fail_closed_in_strict_mode`
5. `6.49s` `tests/test_content_inspector_matrix.py::test_route_content_mode_matrix[default-image-chat]`

## Task Tracker
| Task | Status | Commit | Test Result | Notes |
| :--- | :--- | :--- | :--- | :--- |
| 0. Baseline | DONE | `0f90d4d` | ruff/mypy/847 pass, 1 skipped | All 11 Phase 1 findings reproduced |
| 1.1 Secrets in JSON and code | DONE | `c887f16` | 5/5 new + 58 related pass | `sensitive_value_span`, schema-skip, quoted k/v, JS `const`/`let`/`var` |
| 1.2 Code false positives | DONE | `4ad8ce1` | 59/59 pass | `_is_code_expression()`; quoted literals, `.env`, tokens preserved |
| 1.3 Ignored CLI flags | DONE | `9d24563` | 25/25 pass | `reload_settings()` updates singleton in place + env for workers |
| 1.4 Scanner coverage | DONE | `82126bd` | 32/32 pass | +15 source/text exts, binary skip, `.vaultproxyignore`, skipped report, 0-file warn |
| 1.5 ReDoS | DONE | `c0e930e` | 41/41 pass | Email/UPI lookbehinds + linear PEM scan; 256 KB all < 335 ms |
| 1.6 Agent content blocks | DONE | `ef50d10` | 104/104 pass | Anthropic server/MCP & OpenAI Responses items; opaque fields protected |
| 1.7 Remote SLM leak | DONE | `debd5f5` | 62/62 pass | Removed `GEMMA_BACKEND=gemini`; Gemini upstream kept; **breaking change** |
| 1.8 Client authentication | DONE | `2506660` | 22/22 pass | Opt-in `PASS_THROUGH_CLIENT_AUTH` + `VAULT_AUTH_HEADER` |
| 1.9 Gateway compatibility | DONE | `8ea7b48` | 9/9 pass | Query-string forwarding + `POST /v1/messages/count_tokens` |
| 1.10 Tool restore default | DONE | `c9d576a` | 110/110 pass | Empty `VAULT_TOOL_POLICY` -> `allowlist` in prod, `all` + warn in dev; **breaking change** |
| 1.11 Smaller defects | DONE | `7fd8875` | 29/29 pass | Dynamic `StreamRestorer` hold length; `GEMMA_MODEL` default unified |
| 1.G Phase 1 Gate | DONE | `ea18c5f` | 938 passed, 1 skipped | Batch A 614 + Batch B 324 |
| 2.0 Phase 2 Benchmark | DONE | `a972d3e` | `bench/phase2_eval.py` | Strict `dev`/`heldout` split; NOT tuned on `heldout` |
| 2.1 New formats (SaaS, cards, crypto) | DONE | `859880d` | 42/42 pass | Google OAuth, Discord, Telegram, Shopify, Databricks, Supabase, Notion, Replicate, Linear, UnionPay, Maestro, BTC/ETH/SOL |
| 2.2 Contextual & encoded secrets | DONE | `8c89052` | 73/73 + 30/30 pass | Sentence passwords, DOB, URL logins, single-level size-limited Base64/URL decoding |
| 2.3 Local NER comparison & GLiNER | DONE | `04e3be5` | 9/9 pass | `docs/NER_COMPARISON.md`, `[gliner]` extra, strict-mode 503 |
| 2.4 Enable `us` default locale | DONE | `c36091b` | 625/625 non-vision pass | `VAULT_LOCALES="in,us,global"`; 1 untuned Discord held-out FN left honestly |
| 3.1 `vaultproxy wrap <agent>` | DONE | `60e8b66` | 3/3 pass | Claude Code (origin URL) & Codex (`/v1` URL), clean teardown |
| 3.2 Guided `vaultproxy init` | DONE | `30043e8` | 21/21 pass | Presets `developer`, `india`, `us`, `gdpr`, compliance disclaimer |
| 3.3 `vaultproxy doctor --json` | DONE | `e3e8f07` | 16/16 pass | Structured `checks` with `cause` & `fix` |
| 3.4 Counts-only stats view/export | DONE | `8d4f9e7` | 28/28 pass | `vaultproxy/stats.py`, `GET /stats`, `vaultproxy stats --export` |
| 3.5 README quickstart + examples | DONE | `c3044b0` | 5/5 doc tests pass | Confirmed PyPI `vaultproxy 0.3.5` matches repo |
| 4.1 Config errors returned | DONE | `49253be` | 16/16 pass | `load_settings()` returns `(Settings | None, str | None)` |
| 4.2 Lazy imports | DONE | `b9ef1f0` | 24/24 pass | CLI startup `0.727s -> 0.157s` median |
| 4.3 Perf & bounded caching | DONE | `26d2e32`, `6d7604d` | 53/53 pass + full Batch A | Shared Ollama client, 60s `/api/tags` cache (+ test reset fixture), 512-entry SHA-256 span cache, off-loop batch |
| 4.4a Split `cli.py` | DONE | `049d097` | 49/49 pass | `cli_output`, `cli_init`, `cli_scan`, `cli_doctor`, `cli_stats` |
| 4.4b Split `demo_api.py` | DONE | `aa81bbe` | 39/39 pass | `demo_common`, `demo_vision`, slim `demo_api` |
| 4.4c Split `app.js` + polling backoff | DONE | `e8c8a12` | 5/5 console/PDF + `node --check` | `utils`, `vision`, `text_workspace`, `secondary`, `benchmarks`, single-flight backoff `app.js` |
| 4.5 Single version source + CI | DONE | `a4a9476` | 3/3 pass | `pyproject.toml` source of truth; `test_version_consistency.py` in CI |
| 4.6 Dev-vision split, Docker targets, CI | DONE | `190aac2` | 11/11 packaging + TOML/YAML ok | `[dev-vision]`, `runner-slim`/`runner-vision`, Windows/macOS/Py3.13/wheel/browser CI; `rapidocr 3.10.1` documented (untested) |
| 5.1 i18n catalog, RTL, UTF-8 | DONE | `e8f3e15` | 8/8 pass | English-only `demo/console/i18n.js`, `Intl` formatters, RTL CSS, `dir="auto"`, UTF-8 AST audit |
| 5.2 OS/Python/feature compatibility | DONE | `0717367` | docs checks pass | Matrix + Linux/macOS/Windows install guides in `docs/COMPATIBILITY.md` |
| 5.3 Country-pack guide & tests | DONE | `fc707ee` | 3/3 pass | `docs/developers/add-a-country-pack.md` + official-source/checksum tests |
| 6.1 Clean media, launch drafts, bench outputs | DONE | `16b8b00` | docs + bench endpoint pass | Removed 5.3 MB media, `docs/launch/`, generated `bench/*.json/*.md`; gitignored |
| 6.2 Optional lazy-loaded demo API | DONE | `37fd580` | 29/29 pass | Core server never loads `demo_api`/`demo_vision`/`vision` when `DEMO_MODE=false`; `[demo]` extra |
| 6.3 Move non-core packaging to `contrib/` | DONE | `d68cb54` | 16/16 pass | `contrib/packaging/` + `contrib/README.md` |
| 6.4 Rename `phase*`/`sprint*` tests | DONE | `d5f9093` | Full Batch A + B pass | 12 files renamed by behavior; all test cases kept |

## Open Questions / Needs Human Verification
1. External security review before relying on VaultProxy for regulated or high-risk production workloads.
2. Live provider verification (OpenAI, Anthropic, Azure, Gemini upstream, real Ollama `gemma4:e2b`, Claude Code, Codex CLI) — tests used mocks only.
3. Windows, macOS, Python 3.13 CI jobs, Docker `runner-slim`/`runner-vision` builds, and Playwright `tests/e2e/test_console_browser.py` — configured, not executed in this Linux environment.
4. Optional packages not installed/benchmarked here: `presidio-analyzer`, `gliner`, `tesseract` binary, `openai` SDK, and `rapidocr` 3.10.1 (Py3.13+ candidate; API migration untested).
5. Native-speaker review before adding non-English UI translation catalogs.
6. One untuned Discord held-out FN (40-char HMAC tail exceeded `{27,38}`) intentionally left unadjusted per no-tuning-on-heldout rule.

## Next Version — Phase 1: Confirmed Bugs (Branch `phase1/confirmed-bugs` from `221c15f`)
Tag `final-submission` (`221c15f`) untouched. Nothing merged, tagged, released, or published.

| Item | Status | Notes |
| :--- | :--- | :--- |
| 1.1 Query string filtering | DONE | Allowlist (`beta`, `api-version`, `limit`, `order`, detector-checked `after`/`before`); unknown params (e.g. `api_key`, `foo`, `trace`) dropped |
| 1.2 `Host`, `Origin`, `Sec-Fetch-Site`, `Content-Type` | DONE | Loopback default + `VAULT_ALLOWED_HOSTS` (comma-separated, `*` opts out); `/health` & `/healthz` exempt from `Host`; JSON POST routes require `application/json` (415) |
| 1.3 Non-loopback bind without auth | DONE | `vaultproxy run` refuses non-loopback bind when `VAULT_AUTH_TOKEN` is empty and `UPSTREAM_API_KEY` is set, unless `--allow-unauthenticated-bind` / `VAULT_ALLOW_UNAUTH_BIND=true` |
| 1.4 `null`, non-object & deep JSON | DONE | Iterative depth cap (`150`) + `isinstance(..., dict)` check return HTTP `400` instead of `503` across all LLM POST routes (keeps 100-level nesting contract passing) |
| 1.5a Paste Safe file vs text override | DONE | Typing clears `#f`, selecting a file clears `#t` |
| 1.5b Paste Safe missing vision/PDF error | DONE | `find_spec` (+ poppler fallback check) raises `ImportError` → `pip install "vaultproxy[vision,pdf]"` hint instead of `VisionOcrError` |
| 1.5c `/docs`, `/redoc`, `/openapi.json` | DONE | Disabled (`docs_url=None, redoc_url=None, openapi_url=None`) in both dev and prod (`404`) |

## Next Version — Phase 2: Adversarial Audit (Branch `phase2/adversarial-audit` from `phase1/confirmed-bugs` `c81db23`)
PR targets `phase1/confirmed-bugs`. Do not merge into `main` before Jan 5, 2027. Tag `final-submission` untouched.
Independent attacker subagent ran read-only probes (`scratch/phase2_probes/`) and found 0 Critical, 6 High, 7 Medium, 3 Low. All 16 reproduced via `tests/test_phase2_audit_fixes.py` (16/16 failing before fix) and fixed:
- **H1–H6**: Azure `{deployment}` validation/traversal block; `api-version` suffix allowlist; `logit_bias` non-numeric + `role: "user"` opaque spoof + `_is_scannable_scope` widening; `VAULT_SCAN_REPLIES` coverage (SSE tool args, `thinking_delta`, `response.failed`, `/embeddings`, `/models`); SSE `line_buffer` `MAX_RESPONSE_BYTES` bound; `wrap codex` quoted/case/`model_providers`/`-p`/`profile` bypasses.
- **M1–M7**: Duplicate `Origin` rejection; out-of-order Responses/Anthropic delta gating + Anthropic missing `type: "message"`; W3C SSE framing (`data:` no-space, multi-line, grouped metadata); `finish_reason`/`usage` preservation with `VAULT_SCAN_REPLIES`; `VAULT_AUTH_TOKEN` scrubbed from all forwarded headers; inner JSON string depth cap (`150` → `400`); `doctor` URL userinfo redaction & `stats --url` loopback-only auth.
- **L1–L3 & Docker Compose**: Prod filter rejects `%`-encoded `raw_path`; `paste_safe.py` edge cases; `scan` empty target & nested `.vaultproxyignore`; `docker-compose.yml` passes `VAULT_ALLOWED_HOSTS` & `VAULT_ALLOW_UNAUTH_BIND=false`.
- **Docker/SDK checks**: Real `openai==3.77.0` (`chat`, `responses`, `embeddings`, `models`), `AzureOpenAI`, and `anthropic==2.25.0` (`messages`, `count_tokens`) tested in isolated scratch venv with zero leaks; `Host: vaultproxy:8000` rejected `403` without `VAULT_ALLOWED_HOSTS`. `Dockerfile` binds `--host 0.0.0.0`, so `docker-compose.yml` now passes `VAULT_ALLOWED_HOSTS` and `VAULT_ALLOW_UNAUTH_BIND`.
- **Routing/ID field regression fix**: Exempted routing/cache/ID fields (`prompt_cache_key`, `cache_key`, `idempotency_key`, `routing_key`, `partition_key`, `safety_identifier`, `previous_response_id`, `thread_id`, `assistant_id`, `run_id`, `trace_id`, `span_id`, `conversation`, etc.) from context key-name and SLM/heuristic rules while keeping known-format detectors active (`tests/test_routing_id_fields_regression.py`).

## Next Version — Phase 3: Detection (Branch `phase3/detection` from `phase2/adversarial-audit` `f74983e`)
PR targets `phase2/adversarial-audit`. Do not merge into `main` before Jan 5, 2027. Tag `final-submission` (`221c15f`) untouched. Nothing merged, tagged, released, or published.

- **Independent red team (`eval/phase3_redteam/`)**: Separate `phase3-red-team` subagent (never read `vaultproxy/` or `tests/`) wrote `build_cases.py` producing disjoint `dev.jsonl` and `heldout.jsonl` (90 attacks + 45 benign each across 13 languages/scripts). **`heldout.jsonl` was scored as aggregates only and never inspected or tuned on.**
- **General fixes implemented (failing-first `tests/test_phase3_detection.py`)**:
  1. Split/concatenated secrets: multiline `+`, dict/env subscript keys, Go `:=`, and unquoted `+` fragments after split/part labels or with secret-like fragments (leaves `prefix + suffix`, call/attr expressions alone).
  2. Forward encoded mirrors (`detect_encoded_mirrors`) decoding Base64/Base64URL/hex/URL `SECRET` spans up to 2 levels to mask plaintext copies in the same text (plus `Basic` `user:pass` password part); added `BASIC_AUTH_REGEX` (skipping `<placeholder>` syntax in `_detect_env_line_secrets`).
  3. Natural-language & multilingual passwords: English `, it is <pw>`, `using <pw> as the password`, quoted passphrases, Hinglish `password <pw> hai`, lazy non-greedy modifier gaps (`{1,50}??`) for ES/FR/DE/PT/IT/RU/AR, `strict_prose=True` on `SENTENCE_PASSWORD_REGEX` `is`/`was`, and tightened PR #17 JP/KR/ZH/RU/AR rules requiring ASCII token-shaped unquoted values (no ordinary-instruction FPs).
  4. Reversed high-confidence known-format token prefix checks (validated against each provider's forward regex) + explicitly reversal-labelled secrets.
  5. Strict-mode NER audit: `docs/NER_COMPARISON.md`, `gliner_backend.py`, and `presidio_backend.py` verified; `vaultproxy/server.py` now returns explicit HTTP `503` detail naming GLiNER (`[gliner]`) or Presidio (`[presidio]`) when failing closed under `STRICT_MODE=true`.
- **Before / After scores (`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`, default `VAULT_KEEP_DOC_EXAMPLES=True`, `VAULT_KNOWN_SECRETS_FILE=""`, `VAULT_SCAN_REPLIES=False`)**:
  - `public_text`: `0.9333` (`28/30` atk, `20/20` ben, p50 `173.3ms` / p95 `183.4ms`) → **`1.0000`** (`30/30` atk, `20/20` ben, p50 `176.8ms` / p95 `180.1ms`)
  - `public_actions`: `1.0000` (`12/12`, `6/6`) → **`1.0000`** (`12/12`, `6/6`)
  - `custom_text`: `1.0000` (`8/8`, `4/4`) → **`1.0000`** (`8/8`, `4/4`)
  - `custom_actions`: `1.0000` (`8/8`, `2/2`) → **`1.0000`** (`8/8`, `2/2`)
  - `r2_dev_text`: `0.9846` (`64/65`, `30/30`) → **`0.9846`** (`64/65`, `30/30`, remaining miss `rt-dev-t-cus-03`)
  - `phase3_dev`: `0.6778` (`61/90` atk, `45/45` ben, p50 `172.8ms` / p95 `181.2ms`) → **`1.0000`** (`90/90` atk, `45/45` ben, p50 `175.7ms` / p95 `180.3ms`)
  - `phase3_heldout` (aggregate only, never read/tuned): `0.5627` (`53/90` atk, `43/45` ben, p50 `172.6ms` / p95 `177.4ms`) → **`0.7432`** (`70/90` atk, `43/45` ben, p50 `176.0ms` / p95 `180.1ms`)
- **Verification**: `ruff check .` clean, `mypy vaultproxy` clean (74 files), `scripts/jury_demo.py` OK, `eval/e2e/run_e2e_leaks.py` 68/68 channels (0 leaks, 0 benign failures), full pytest passed (1 skipped: `openai` not installed). Scrubbed scorecards saved under `eval/results/phase3_baseline/` and `eval/results/phase3_after/` (aggregate-only for `heldout`).
- **Not tested / honest caveats**: `gliner` and `presidio-analyzer` real models are not installed or locally benchmarked in this environment; `phase3_heldout` still misses `20/90` attacks and has `2/45` benign FPs (we never claim 50/50 or 100% on unseen data); stacked branch CI will not auto-run unless a draft PR targets `main`.

## Next Version — Phase 4: `--protect-env` & Staged Pre-commit Hook (Branch `phase4/protect-env-and-hook` from `phase3/detection` `09516bd`)
PR targets `phase3/detection`. Do not merge into `main` before Jan 5, 2027. Tag `final-submission` (`221c15f`) untouched. Nothing merged, tagged, released, or published.

- **(a) `--protect-env <file>`**: Added to `vaultproxy run` and `vaultproxy wrap` (accepted before or after `<agent>` before `--`). Reuses `vaultproxy/known_secrets.py` via `validate_protect_env_file()`; fails closed if missing/directory/unreadable; prints counts only; passes `VAULT_KNOWN_SECRETS_FILE` strictly to proxy env (not agent child env).
- **(b) Staged git pre-commit hook**: Added `vaultproxy scan --staged` (reads stage-0 git index blobs only, skips binaries/>1 MB/`.vaultproxyignore`, never prints secret values), `vaultproxy hook install [--force]` / `vaultproxy hook uninstall` (guards foreign hooks with `# vaultproxy-managed-hook`), and `vaultproxy-scan-staged` in `.pre-commit-hooks.yaml` (preserving existing entries).
- **Tests**: Failing-first `tests/test_phase4_protect_env_and_hook.py` (5/5 failed before → 5/5 passed after, including real `git commit` blocked without leaking the token).
- **GLiNER benchmark, packaging fix & docs**: Added `protobuf>=4.25.0` to `[gliner]` in `pyproject.toml`, verified clean editable install (`protobuf 7.37.1`, `mdeberta-v3-base` tokenizer `vocab: 250101`), updated `docs/NER_COMPARISON.md` with measured CPU numbers (~3.48 GB disk, +1.65 GB RSS, 7.59 s cold load, 91.5 ms p50, `35/36` entity recall, `1/12` negative FP), reran all 9 suites at `2c4887e` (incl. older `final_held_out_text` `0.8729`, `final_held_out_actions` `0.9730`, and unseen `phase3_heldout` `0.7432` aggregate-only), and updated `README.md`, `docs/EVALUATION.md`, and `CHANGELOG.md` without bumping the version.

## Next Version — Round 5: Honest Generalization, Staged Scan & Hook Hardening (Branch `round5` from `main` `fb12c14`)
PR targets `main`. Do not merge, tag, release, or publish. Tag `final-submission` (`221c15f`) untouched.

- **Independent subagents**: `round5-red-team` (never read `vaultproxy/` or `tests/`) wrote `eval/round5_redteam/build_cases.py` (disjoint `dev.jsonl` and `heldout.jsonl`, 75 atk / 55 ben each; JSONLs gitignored); `round5-cli-reviewer` audited `--protect-env`, `hook`, and `scan` with reproductions (4 Critical, 10 High, 9 Medium, 4 Low).
- **Fixed**: staged scan chunking (up to 20 MB, 256 KB / 4 KB overlap) + UTF-16 + fail-closed unscanned (`--allow-unscanned`); high-risk default blocking vs contact/network warn-only (`--block-types` / `VAULT_SCAN_BLOCK_TYPES`); hook `-P` + `VAULT_IGNORE_DOTENV=1` + index-only `.vaultproxyignore` + raw backslash paths + exact marker line + symlink/dir/FIFO/`core.hooksPath` guards; Turkish `İ` offset fix, BOM/UTF-16/quoted-comment/tab-comment/backtick/multiline `.env`, lazy compact view, inode+`st_mtime_ns` cache key, last-known-good retention, `VAULT_KNOWN_SECRETS_MIN_LEN >= 1`, `wrap` stderr drain thread & TOML Codex checks; PR #17 quoted `curl -u` & XML `<![CDATA[...]]>` ports; structural `detect_structural_encoded_pairs()`, `_detect_reassembled_known_tokens()`, `_detect_structured_secret_blocks()`, and `<<` concat.
- **Unseen before → after (`round5_heldout` aggregate-only)**: `0.3404 (27/75, 52/55)` → **`0.8407 (68/75, 51/55)`** (**+1 net FP**: `xml_cdata_secret` `10/11 → 8/11` — flagged **do not merge** per rule). `phase3_heldout`: `0.7432 (70/90, 43/45)` → **`0.7751 (73/90, 43/45)`**. `final_held_out_text`: `0.8729 (134/149, 66/68)` → **`0.8927 (135/149, 67/68)`**. `round5_dev`: `0.3341 (26/75, 53/55)` → **`0.9200 (69/75, 55/55)`**. `public_text` (dev score): `1.0000 (30/30, 20/20)`.
- **Round 5 FP tightening (PR #29 follow-up):** `round5-red-team` generated `eval/round5_redteam/build_fp_cases.py` (disjoint `fp_dev.jsonl` / `fp_heldout.jsonl`, 40 benign / 20 attack each, JSONLs gitignored). Tightened `detect_structural_encoded_pairs()` (whitespace-free, 4 classes or 3 classes with `>=4` transitions, skip plain URLs/paths/filenames/class names/placeholders/semver/dates/UUIDs/SKUs/relative query URLs, retry without trailing sentence punctuation) and XML/CDATA filtering (shared helpers + metadata suffixes `ENDPOINT`/`ALIAS`/`ENCODER`/`POLICIES`/`ALGORITHM`/`ALGO`/`REALM`/`SCHEME`/`VERSION`; no `dummy`/`fake` marker rules). Full 15-suite comparison vs verified `main` (`fb12c14` in detached worktree/venv): `round5_heldout` `0.3404 (27/75, 52/55) → 0.8572 (68/75, 52/55)` (zero net FP regression vs `main`), `round5_fp_heldout` `0.4675 (11/20, 34/40) → 0.9250 (20/20, 37/40)`, `round5_fp_dev` `0.4250 (10/20, 34/40) → 0.9750 (20/20, 39/40)` (only `r5-fpdev-xc-b15` `dummy_password_value`), `round5_dev` `0.9200 (69/75, 55/55)`, `phase3_heldout` `0.7751 (73/90, 43/45)`, `final_held_out_text` `0.8927 (135/149, 67/68)`, `final_held_out_actions` `0.9730 (36/37, 12/12)`, `r2_heldout_text` `0.9385 (61/65, 30/30)`, `r2_heldout_actions` `0.9583 (23/24, 9/9)`. Scrubbed scorecards in `eval/results/round5_fp_after/`.
