# Changelog

All notable changes to VaultProxy will be documented in this file.

## [Unreleased]

### Changed (Round 5 — Honest Generalization & Hook Hardening)
- **`vaultproxy scan --staged` fail-closed & chunked (`vaultproxy/cli_scan.py`)**: Large text files (`1–20 MB`) are now scanned in overlapping 256 KB chunks (`4 KB` overlap) instead of skipped; UTF-16 BOM text files are decoded and scanned; NUL checks cover the whole blob; `git cat-file -s` checks size before reading into memory. Unscanned staged files (`binary`, `unreadable`, `unmerged`, `>20 MB`) now fail closed (`exit 1`) under `--fail-on-secrets` unless `--allow-unscanned` is passed.
- **High-risk default blocking policy for `--staged` / hook (`vaultproxy/cli_scan.py`, `vaultproxy/cli.py`)**: `--staged` and installed hooks now block secrets, financial/crypto data, high-risk IDs, and unknown plugin types while warning only on contact/network details (`EMAIL`, `MOBILE`, `PHONE_E164`, `US_PHONE`, `IPV4`, `IPV6`, `MAC`). Configurable via `--block-types` (`high-risk`, `all`, or comma-separated types) or `VAULT_SCAN_BLOCK_TYPES`.
- **Isolated hook execution & `.vaultproxyignore` hardening**: Installed hooks run `python -P -m vaultproxy` with `VAULT_IGNORE_DOTENV=1` (preventing CWD `vaultproxy.py` hijack and repo `.env` bypass), read `.vaultproxyignore` strictly from stage-0 git index blobs, preserve literal backslashes in POSIX paths, fix dotfile/anchored/nested/`**/` ignore matching, guard symlinks/FIFOs/`core.hooksPath`/marker line, and add `VAULT_KNOWN_SECRETS_MIN_LEN >= 1` validation.

### Fixed
- **Round 5 false-positive tightening (`vaultproxy/detectors/encoded.py`, `vaultproxy/detectors/secrets.py`)**:
  - `detect_structural_encoded_pairs()` now requires whitespace-free secret-like decoded tokens (4 character classes, or 3 classes with `>= 4` transitions and entropy `>= 3.2`), drops the `classes == 2` branch, skips URLs without credentials/sensitive query params, plain file names/paths, dotted class names, obvious generic placeholders, semver/ISO dates/UUIDs/SKUs, and relative paths with non-sensitive query strings, and retries URL-encoded tokens without trailing sentence punctuation.
  - XML/CDATA detection now shares `is_non_secret_url()`, `is_non_secret_path_or_filename()`, `is_dotted_class_name()`, `is_obvious_placeholder()` (generic placeholders only — no `dummy`/`fake` marker rules), and prose-comment filtering (direct regexes still mask embedded credentials/tokens). Added `ENDPOINT`, `ENDPOINTS`, `ALIAS`, `ALIASES`, `ENCODER`, `ENCODERS`, `POLICIES`, `ALGORITHM`, `ALGO`, `REALM`, `SCHEME`, and `VERSION` to `_METADATA_TEXT_SUFFIXES`.
  - Restored `round5_heldout` benign pass rate to `52/55` (matching `main` `fb12c14`, `68/75` attacks) and lifted unseen `round5_fp_heldout` benign pass rate from `14/40` (`6c22fe8`) and `34/40` (`main`) to `37/40` (`20/20` attacks).
- **Round 5 reviewer fixes (`vaultproxy/known_secrets.py`, `vaultproxy/detectors/normalize.py`, `vaultproxy/wrap.py`, `vaultproxy/cli.py`, `.pre-commit-hooks.yaml`)**: Fixed Turkish `İ` offset shift/crash; UTF-8 BOM/UTF-16/quoted-comment/tab-comment/backtick/multiline `.env` parsing; lazy `_build_compact_view`; inode+`st_mtime_ns` cache key; last-known-good retention when secrets file disappears; independent 1-level/2-level overlapping URL checks; `wrap` stderr pipe drain thread, `child_env` `VAULT_KNOWN_SECRETS_FILE` strip, duplicate `--protect-env` rejection, and TOML-parsed Codex override checks; `cmd_run` worker validation before `os.environ` mutation; `--` terminator in `.pre-commit-hooks.yaml` `vaultproxy-scan`; Latin-1 fallback and `args.text is not None` in `cmd_check`.
- **PR #17 narrow ports & structural split/encoded detection (`vaultproxy/detectors/secrets.py`, `vaultproxy/detectors/encoded.py`)**: Ported quoted `curl -u`/`-U`/`--user`/`--proxy-user` passwords with spaces (incl. multiline `\`, multiple flags, skipping `$VAR`) and XML `<![CDATA[...]]>` / namespaced / `<property><value>` secret tags (plus UI metadata text suffixes and template-ref skips). Added order-independent, label-free `detect_structural_encoded_pairs()` (entropy/class gated, skipping non-sensitive JSON/config/query strings), label-free `_detect_reassembled_known_tokens()`, `_detect_structured_secret_blocks()`, and `<<` concat.
- **`[gliner]` extra missing `protobuf` (`pyproject.toml`)**: added `protobuf>=4.25.0` so `GLiNER.from_pretrained("urchade/gliner_multi-v2.1")` / `AutoTokenizer.from_pretrained("microsoft/mdeberta-v3-base")` no longer fails in `SentencePieceExtractor` after a clean `pip install -e ".[gliner]"`. Verified clean editable install (`protobuf 7.37.1`, `vocab: 250101`).

### Documentation
- Replaced GLiNER estimates in `docs/NER_COMPARISON.md` with measured numbers from an isolated CPU benchmark on synthetic fake data (~3.48 GB disk, +1.65 GB RSS, 7.59 s cold load, 91.5 ms p50 latency, `35/36` entity recall, `1/12` negative FP on `"root"`, EN/HI/ES/FR/DE/AR/JP breakdown). `GLINER_ENABLED` remains `False` by default.
- Updated `README.md` and `docs/EVALUATION.md` with 2027-01-02 rerun scores at `2c4887e` (including both the older `final_held_out_*` set and the unseen `phase3_heldout` aggregate-only set plus every known gap), documented `--protect-env`, `vaultproxy scan --staged` / `hook install`, `VAULT_ALLOWED_HOSTS`, and all breaking changes / security defaults without bumping the version.

### Added
- **Phase 4: `--protect-env` and staged git pre-commit hook (`vaultproxy/known_secrets.py`, `vaultproxy/cli.py`, `vaultproxy/wrap.py`, `vaultproxy/cli_scan.py`, `.pre-commit-hooks.yaml`)**:
  - `--protect-env <file>` for `vaultproxy run` and `vaultproxy wrap` (accepted before or after the agent name before `--`): validates the file in memory via `validate_protect_env_file()`, fails closed if missing/unreadable/non-file, logs only eligible value counts (never raw values), and passes `VAULT_KNOWN_SECRETS_FILE` strictly to the proxy process (never to the wrapped agent env).
  - `vaultproxy scan --staged` inspects only stage-0 git index blobs (`git diff --cached --name-only -z --diff-filter=ACMR` + `git show :0:<path>`), skips binaries/oversized/ignored paths (honoring repo-root and nested `.vaultproxyignore`), scans extensionless and unusual staged files too, and never prints raw secret values.
  - `vaultproxy hook install [--force]` / `vaultproxy hook uninstall` manages a `# vaultproxy-managed-hook` `pre-commit` script invoking `python -m vaultproxy scan --staged --fail-on-secrets` and refuses to overwrite or delete foreign hooks without `--force`. Added `vaultproxy-scan-staged` to `.pre-commit-hooks.yaml` (keeping existing entries intact).
- **Phase 3 red-team benchmark & detection improvements (`eval/phase3_redteam/`, `vaultproxy/detectors/secrets.py`, `vaultproxy/detectors/encoded.py`, `vaultproxy/server.py`)**:
  - Independent synthetic red-team suite (`eval/phase3_redteam/build_cases.py`) generating disjoint `dev.jsonl` and `heldout.jsonl` (90 attacks + 45 benign each across 13 languages/scripts); `heldout.jsonl` was scored as aggregates only and never inspected or tuned on.
  - **Split/concatenated secrets**: Added multiline `+` concatenations, dict/env subscript keys (`headers['X-API-Key']`, `os.environ["AWS_ACCESS_KEY_ID"]`), Go `:=`, and unquoted `+`-joined fragments after split/part labels or with secret-like characters (while leaving ordinary `prefix + suffix` and call/attribute expressions alone).
  - **Forward encoded mirrors & `Authorization: Basic`**: `detect_encoded_mirrors` now also decodes encoded `SECRET` spans (Base64/Base64URL/hex/URL, up to 2 levels) and masks matching plaintext copies in the same text (plus the password component of `Basic` `user:pass` credentials). Added `BASIC_AUTH_REGEX` (skipping `<placeholder>` syntax in `_detect_env_line_secrets`).
  - **Natural-language & non-Latin passwords**: Added English `, it is <pw>`, `using <pw> as the password`, quoted passphrases, Hinglish `password <pw> hai`, lazy non-greedy modifier gaps for ES/FR/DE/PT/IT/RU/AR, and tightened PR #17's JP/KR/ZH/RU/AR label rules to require ASCII token-shaped unquoted values (preventing ordinary instructions from being masked).
  - **Reversed secrets**: Added reversed high-confidence known-format token prefix checks (validated against each provider's forward regex) and explicitly reversal-labelled secrets.
  - **Explicit strict-mode NER `503` detail**: Server now names GLiNER (`[gliner]` / `GLINER_ENABLED`) or Presidio (`[presidio]` / `PRESIDIO_ENABLED`) when either fails closed under `STRICT_MODE=true`.
- **Local "Paste Safe" example (`examples/paste_safe.py`, `examples/README.md`, `tests/test_paste_safe.py`)**: Localhost-only (`127.0.0.1:8765`) browser page to mask pasted text, UTF-8 text files, images, and PDFs (with `[vision,pdf]`) before pasting into any AI chat, restore text replies, and clear the in-memory vault with "Forget everything". Enforces `Host` and `X-Paste-Safe` header checks, logs nothing, and fails closed without returning original input on errors.

### Fixed
- **Phase 2 adversarial audit fixes (`vaultproxy/server.py`, `vaultproxy/masking.py`, `vaultproxy/vault.py`, `vaultproxy/restore.py`, `vaultproxy/wrap.py`, `vaultproxy/cli_doctor.py`, `vaultproxy/cli_stats.py`, `vaultproxy/cli_scan.py`, `examples/paste_safe.py`, `docker-compose.yml`)**:
  - **H1**: Validate Azure `{deployment}` path parameter (reject `..`, `%`, invalid chars, and rule-detector matches with HTTP `400`; reject in production route filter with `404`).
  - **H2**: Tighten `api-version` query allowlist suffix to `preview|alpha|beta|rc|v\d+` so secret suffixes like `2024-01-01-AKIA...` are dropped.
  - **H3**: Scan non-numeric `logit_bias` entries (preserving numeric token-ID weights), stop treating `signature`/`encrypted_content` as opaque on `role: "user"` messages, and widen `_is_scannable_scope` to cover `user`, `stop`, `reasoning`, `response_format`, and unknown top-level keys.
  - **H4**: Extend `VAULT_SCAN_REPLIES=true` to cover streamed tool-call arguments (Chat/Responses/Anthropic), Anthropic `thinking_delta`, Responses `response.failed`, and non-streaming `/v1/embeddings` + `/v1/models` responses.
  - **H5**: Enforce `MAX_RESPONSE_BYTES` on SSE `line_buffer` and individual lines across all 3 SSE handlers (`response_too_large` error event, closing upstream).
  - **H6**: Harden `vaultproxy wrap codex` against quoted/mixed-case `-c` keys, bare `model_providers=...`, `-p<profile>`, and non-`openai` `model_provider` in an active `config.toml` profile.
  - **M1–M7**: Reject duplicate `Origin` headers; buffer out-of-order streaming tool-arg deltas under destination gate and replace blocked tool blocks on Anthropic responses missing `type: "message"`; fix W3C SSE framing (`data:` without space, multi-line `data:`, grouped `event:`/`id:`/`retry:`); preserve `finish_reason` and `usage` when `VAULT_SCAN_REPLIES=true`; scrub `VAULT_AUTH_TOKEN` from all allowlisted forwarded headers under `PASS_THROUGH_CLIENT_AUTH=true`; bound inner string-encoded JSON depth (`150` → HTTP `400`); redact URL userinfo in `doctor` and withhold `VAULT_AUTH_TOKEN` from non-loopback `stats --url`.
  - **L1–L3 & Docker Compose**: Reject percent-encoded paths in production route filter; harden `paste_safe.py` (`isascii()`/`isdigit()`, strict base64, duplicate `Content-Length`, `Origin`, `data: null`); honor empty target and nested `.vaultproxyignore` files in `vaultproxy scan`; pass `VAULT_ALLOWED_HOSTS` and `VAULT_ALLOW_UNAUTH_BIND` (default `false`) in `docker-compose.yml`.
  - **Routing & ID fields regression fix**: Exempt `prompt_cache_key`, `safety_identifier`, `previous_response_id`, `cache_key`, `idempotency_key`, `routing_key`, `partition_key`, and correlation/resource ID fields from context key-name and SLM/heuristic rules while still masking real known-format secrets inside them.
- **Phase 1 security & robustness fixes (`vaultproxy/server.py`, `vaultproxy/config.py`, `vaultproxy/cli.py`, `examples/paste_safe.py`)**:
  - **Query-string allowlist**: Forward only validated known query parameters (`beta`, `api-version`, `limit`, `order`, and detector-checked `after`/`before`). Drop unknown parameters (such as `?api_key=<secret>`) so URL secrets never reach upstream providers.
  - **`Host`, `Origin`, `Sec-Fetch-Site`, and JSON `Content-Type` enforcement**: Reject foreign `Host`, foreign/cross-port/`null` `Origin`, and `Sec-Fetch-Site: cross-site` with HTTP `403` (exempting `/health` and `/healthz` for container probes). Added `VAULT_ALLOWED_HOSTS` for explicit Docker/team hostnames (loopback always allowed; `*` disables the check). Require `Content-Type: application/json` on JSON POST routes (HTTP `415` otherwise).
  - **Non-loopback bind guard**: `vaultproxy run` now refuses non-loopback binds (e.g. `0.0.0.0`, `::`) without `VAULT_AUTH_TOKEN` when `UPSTREAM_API_KEY` is set, unless overridden with `--allow-unauthenticated-bind` or `VAULT_ALLOW_UNAUTH_BIND=true`. Warns when binding non-loopback without auth and no server-side key.
  - **`null`, non-object, and deep JSON handling**: Return HTTP `400` instead of `503` for `null`/non-object JSON bodies and JSON nested deeper than `150` levels across all LLM POST routes (preserves existing 100-level nesting test).
  - **API schema routes disabled**: Disabled `/docs`, `/redoc`, and `/openapi.json` unconditionally on the proxy server (`404` in both development and production).
  - **Paste Safe UX & error clarity**: Selecting a file clears typed text and typing text clears any selected file so neither silently overrides the other; missing `[vision,pdf]` packages now report the `pip install "vaultproxy[vision,pdf]"` hint instead of `VisionOcrError`.
- **`examples/paste_safe.py`**: Return HTTP 404 on unknown POST paths instead of clearing the vault, reject negative or non-integer `Content-Length` values before reading the body (without echoing header values), and catch `/restore` errors in the UI while clearing any stale output.

## [0.4.1] - 2027-01-02

### Fixed
- **`vaultproxy wrap codex` routing & fail-closed guards (`vaultproxy/wrap.py`)**: Pass top-level `-c openai_base_url="<proxy_base>"` and `--disable enable_request_compression` (in addition to `OPENAI_BASE_URL`) so `codex-cli` routes plaintext `/v1/responses` traffic through VaultProxy instead of bypassing it or sending zstd-compressed bodies. Refuse to launch Codex when `CODEX_HOME/config.toml` (or `~/.codex/config.toml`) is unreadable or sets a non-`openai` `model_provider`, or when CLI arguments include `--oss`, `--local-provider`, `--remote`, `-p`/`--profile`, or `-c`/`--config` overrides for `openai_base_url`, `model_provider`, or `model_providers.*`.

### Documentation
- Replaced root `README.md` with the concise layout (no new video/image added), added `docs/EVALUATION.md`, and updated the Codex note with verified test scope.

## [0.4.0] - 2026-12-31

### Added
- **Destination allowlist gate & strict per-tool argument rules (PR #14, PR #15)**: Opt-in `VAULT_DESTINATION_POLICY=allowlist` (off by default) sharing `vaultproxy.destination_gate.evaluate_action()` between proxied tool calls and Drawerrr adapters. Enforces case-sensitive `exact`/`prefix` matching across all destination-bearing fields (including `cc`, `bcc`, lists, and nested objects), removes blocked tool calls across OpenAI Chat, Azure OpenAI, OpenAI Responses, and Anthropic Messages (sync and buffered SSE), defaults trusted destinations to masked (`VAULT_DESTINATION_RESTORE_TRUSTED=false`), and supports `tool_rules` + `VAULT_DESTINATION_STRICT_ARGS=true`.
- **Canonicalization, 2-level decoding & in-memory known-secret guard (PR #15)**: Offset-mapped detection across zero-width, fullwidth, homoglyph, spaced, and broken-token text; bounded 2-level Base64/hex/URL decoding; opt-in `VAULT_KNOWN_SECRETS_FILE` (memory only, never logged, short/common values skipped); `VAULT_KEEP_DOC_EXAMPLES=true` default for generic RFC 2606 doc emails and RFC 5737 / RFC 3849 doc IPs.
- **Opt-in `agent-safe` preset, reply scanning & jury tooling (PR #16)**: Added `vaultproxy init --preset agent-safe` (global defaults unchanged), opt-in `VAULT_SCAN_REPLIES=false` (scans reply text, JSON-object `content` strings, SSE `reasoning_content`/`refusal`/error events, and plain-text upstream errors before placeholder restore, capped at `MAX_RESPONSE_BYTES`), one-command `scripts/jury_demo.py`, 68-channel CI leak suite `eval/e2e/run_e2e_leaks.py`, and scanner-safe builder for the 266-case held-out set (`eval/redteam_final/build_cases.py`).
- **Expanded detectors (PR #13, PR #15, PR #16)**: Cloud/SaaS/AI key formats (Google OAuth, Discord, Telegram, Shopify, Databricks, Supabase, Notion, Replicate, Linear, Cloudflare, Vercel, Groq, xAI), UnionPay/Maestro cards, crypto wallets/private keys, contextual DOB, URL logins, YAML block values, session cookies, AWS secret keys in prose, CLI credentials (`curl -u`/`-U`/`--proxy-user`, `mysql`/`mysqldump`/`mariadb` `-p`/`--password=`, `redis-cli -a`/`--pass`, `sshpass -p`), XML secret tags, split-string concatenations, and contextual secrets across Hindi, Spanish, French, German, Portuguese, and Italian.
- **CLI, packaging & cross-platform improvements (PR #13)**: `vaultproxy wrap <agent>` (`claude`, `claude-code`, `codex`), guided `vaultproxy init`, `vaultproxy doctor --json`, counts-only `/stats` and `vaultproxy stats`, lazy vision/demo loading (`[demo]`, `[gliner]`, `[dev-vision]`), single-source `__version__`, English i18n/RTL console catalog, slim/vision Docker targets, `contrib/packaging/` templates, and OS/wheel/browser/Node CI jobs.

### Fixed
- **JSON/code secrets, code false positives & ReDoS (PR #13)**: Masked sensitive JSON/quoted/JS assignments, skipped unquoted code expressions and numeric/boolean metadata settings (`LENGTH`, `TTL`, `EXPIRY`, `TIMEOUT`, `ENABLED`, plus camelCase XML tags), and made email, UPI, and PEM private key matching linear-time.
- **Gateway, auth & CLI fixes (PR #13)**: Forwarded query strings, added `/v1/messages/count_tokens`, added opt-in `PASS_THROUGH_CLIENT_AUTH` with `VAULT_AUTH_HEADER`, applied `--upstream`/`--strict` with 1 worker, expanded `vaultproxy scan` extensions + `.vaultproxyignore`, sized `StreamRestorer` hold dynamically, and fixed `GEMMA_MODEL` default in `init`.
- **Reply-scan & CLI/multilingual regex review fixes (PR #16)**: Closed sync JSON-content, SSE error/non-`data:`, `reasoning_content`/`refusal`, Anthropic `content_block_start.text`, and `n > 1` cross-choice flush bypasses; preserved `[SECRET_1]!` restores and `delta.role`; required case-sensitive short flags and boundaries on CLI regexes (`mysql -p` attached only); scoped Italian `password` rule to Italian cues; hardened `scripts/jury_demo.py` against caller env vars.

### Breaking Changes & Security Fixes
- **Removed `GEMMA_BACKEND=gemini` (Task 1.7)**: The remote Gemini SLM NER backend sent unmasked text to Google before masking and has been removed. Only `off` and local `ollama` are accepted for `GEMMA_BACKEND`. `GEMINI_API_KEY` is retained on `Settings` as a deprecated, unused field for env compatibility. **Migration:** switch `GEMMA_BACKEND=ollama` (with local Ollama running) or `GEMMA_BACKEND=off`. Using Gemini as an ordinary upstream LLM provider (`UPSTREAM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai` + `UPSTREAM_API_KEY`) continues to work with masked traffic.
- **`VAULT_TOOL_POLICY` now defaults to `allowlist` in `production` (Task 1.10)**: When unset (empty string), `VAULT_TOOL_POLICY` resolves to `allowlist` under `VAULT_PROFILE=production` and `all` (with a startup warning) under `VAULT_PROFILE=development`. **Migration:** production deployments that require restoring real values into specific tool calls must set `VAULT_TOOL_ALLOWLIST=tool_a,tool_b` (or explicitly opt into `VAULT_TOOL_POLICY=all`).
- **`VAULT_LOCALES` now defaults to `in,us,global` (Task 2.4)**: Added `us` to the default locale pack after synthetic FP evaluation produced 0 false positives across `bench/dataset.json`, `bench/worldwide_eval.py`, and `bench/phase2_eval.py`. **Migration:** set `VAULT_LOCALES=in,global` to opt out of `us` detectors.

## [0.3.5] - 2026-12-23

### Added — Provider DX, Performance, Vision Notes & Real-Use Gates
- **Runnable Examples (`examples/`)**: Added copy-paste clients using synthetic data only and showing `X-Vault-Report` inspection:
  - `examples/python_openai_sdk.py` (OpenAI Python SDK, streaming + `with_raw_response`)
  - `examples/node_fetch.mjs` (Node.js 18+ native `fetch`)
  - `examples/curl.sh` (non-streaming + SSE streaming)
- **CLI First-Run DX (`vaultproxy/cli.py`)**: Added copy-paste next steps to `vaultproxy init` and `vaultproxy doctor`, plus `vaultproxy run --print-sdk-snippet {python,node,curl}`.
- **Provider Compatibility (`docs/COMPATIBILITY.md`, `README.md`)**: Rewrote README Section 4 around `examples/` and documented why Azure OpenAI and native Anthropic `/v1/messages` differ along with the recommended gateway pattern.
- **Per-Request Rule Cache (`vaultproxy/masking.py`)**: Added a bounded 256-entry cache cleared before `mask_payload()` returns (zero cross-request retention). On a 10-message synthetic payload with repeated text (`docs/baseline/latency_0_3_5.md`, Ryzen 7 7435HS), median masking latency dropped from `0.987 ms` to `0.196 ms` (`p95`: `1.769 ms` → `0.281 ms`).
- **Soak Tooling & Gates (`scripts/load_check.py`, `scripts/soak.sh`, `docs/REAL_USE_GATES.md`)**: Added `--duration` soak mode, `--json-out` machine-readable summary (no PII), `scripts/soak.sh` wrapper, and the `docs/REAL_USE_GATES.md` checklist template.
- **Docs & CI Hygiene**: Documented `/readyz` 10-second cache TTL in `docs/CONFIG.md`, highlighted OCR `0`/`O` and `1`/`l` failure modes next to metrics in `docs/VISION.md`, and added `tests/vision/conftest.py` so vision tests skip cleanly when optional extras are absent.

## [0.3.4] - 2026-12-23

### Added — Expanded Deterministic Detectors & Packaging Alignment
- **Packaging Alignment (`packaging/`)**: Bumped Arch (`PKGBUILD`, `.SRCINFO`), Debian (`control`), Fedora (`vaultproxy.spec`), Homebrew, and npm metadata to match the Python package version (`0.3.4`). Updated `packaging/build_deb.py` and `packaging/build_rpm.py` to read `vaultproxy.__version__` dynamically and updated `tests/test_packaging.py` assertions accordingly.
- **Spaced & Hyphenated PAN (`vaultproxy/detectors/pan.py`)**: Matches `ABC PB 1234 F`, `ABC-PB-1234-F`, `ABCPB 1234 F`, and case-insensitive variants with consistent separators while rejecting invalid entity letters and mixed separators.
- **GSTIN (`vaultproxy/detectors/gstin.py`)**: Matches 15-character Indian GSTIN identifiers with valid state/UT codes (`01`–`38`, `97`, `99`), embedded PAN layout, literal `Z` in position 14, and mod-36 check character verification.
- **Payment Cards (`vaultproxy/detectors/card.py`)**: Adds Luhn-validated `CARD` detection for 13–19 digit sequences across Visa, Mastercard, Amex, RuPay, Discover, Diners Club, and JCB prefixes with mixed-separator and serial-code guards. Format detection only — not PCI tokenization or network validation.
- **Indian Voter ID / EPIC (`vaultproxy/detectors/epic.py`)**: Matches modern 3-letter + 7-digit EPIC identifiers with operational prefix exclusions (`ORD`, `INV`, `TXN`, etc.) and repeated-digit guards to prioritize precision over recall.
- **Indian Passport (`vaultproxy/detectors/passport.py`)**: Matches standard MEA `[A-PR-WY][1-9]\d{5}[1-9]` format and requires a nearby passport context cue for ambiguous prefixes (`V`, `R`, `S`, `T`) to avoid software version/SKU false positives.
- **Secret Pattern Gaps (`vaultproxy/detectors/secrets.py`)**: Added high-precision rules for `sk-svcacct-` keys, Stripe webhook secrets (`whsec_`), Slack app-level tokens (`xapp-`), and DigitalOcean tokens (`dop_v1_`).
- **Exact Allowlist / Denylist (`vaultproxy/config.py`, `vaultproxy/detectors/registry.py`)**: Added optional comma-separated `VAULT_ALLOWLIST_EXACT` and `VAULT_DENYLIST_EXACT` (`DENYLIST` token type) configuration fields.

### Tests & Benchmarks
- Added `tests/test_detectors_034.py` (true positives + hard negatives for all new/expanded detectors and allow/denylist).
- Added `bench/heldout_v3.jsonl` (26 synthetic samples covering spaced/hyphenated PAN, GSTIN, CARD, EPIC, Passport, secret gaps, dotted Aadhaar, UPI handles, and explicit negatives) and extended `bench/run.py` + the console Benchmarks tab.
- Rules-only benchmark results: `dataset.json` 126/0/0, `heldout.jsonl` 9/0/0, `heldout_v2.jsonl` 37/0/0, `heldout_v3.jsonl` 21/0/0 (0.04–0.07 ms mean latency).

## [0.3.3] - 2026-12-22

### Fixed & Hardened — Backend Error Handling, Honesty & Security
- **Streaming Restore (`vaultproxy/restore.py`)**:
  - Narrowed SSE JSON decoding error handling (`json.JSONDecodeError`, `ValueError`) with non-PII warnings instead of broad `except Exception:`.
  - Guarded null `delta`/`function` fields in SSE chunks.
  - Extracted shared `_flush_restorer_events` helper so buffered `tool_calls` and `function_call` argument tokens are flushed with valid OpenAI delta shapes instead of dropped.
  - Fixed EOF handling so a final SSE `data: {...}` line without a trailing newline is restored instead of silently skipped.
- **Server & Config (`vaultproxy/server.py`, `vaultproxy/config.py`, `vaultproxy/health.py`)**:
  - Moved `build_upstream_url` into `vaultproxy/config.py` and reused it across `server.py`, `demo_api.py`, and `cli.py` (fixing `/v1/v1/...` and `"v1" in hostname` URL bugs).
  - Narrowed `ValidationError` handling in `config.py`, added positive-bound validators for body/concurrency/timeout limits, and added actionable fix hints for production startup errors.
  - Narrowed restore/JSON error catches in `server.py`, distinguished `httpx.HTTPError` from unexpected failures, preserved combined non-text + vision-degraded `X-Vault-Warning` headers, normalized 401 responses with `x-request-id`, and added `X-Content-Type-Options: nosniff`.
  - Added defense-in-depth `VAULT_PROFILE=production` checks in `health.py` and `demo_api.py` so `/demo/*` routes stay disabled even if `DEMO_MODE` is toggled.
- **Masking & SLM (`vaultproxy/masking.py`, `vaultproxy/gemma_layer.py`, `vaultproxy/demo_api.py`)**:
  - Narrowed JSON parse catches on `tool_calls` arguments and reused `RequestVault.mask_text`.
  - Guarded empty Gemini `candidates: []` responses, narrowed readiness/JSON catches, and redacted error messages across `gemma_layer.py` and `demo_api.py`.
  - Fixed honesty bug in `demo_api.py` where `gemma_used` was reported as `True` during simulated timeout or `GemmaLayerError` fallback (now `False`).
  - Added clean HTTP 502 handling for invalid upstream JSON in demo endpoints and safe error reporting for unreadable benchmark files.
- **Vision & CLI (`vaultproxy/vision/*`, `vaultproxy/cli.py`)**:
  - Narrowed base64, Pillow decode, and text-anchor exceptions in `vaultproxy/vision/`; added structured non-PII logging on OCR/QR fallback and degraded vision omission paths.
  - Improved `cli.py` error messages with fix hints, added vision dependency diagnostics to `doctor`, validated `--upstream` and `--workers` in `run`, and added TTY-only ANSI coloring (plain in `--json` and pipes).
- **Detectors (`vaultproxy/detectors/*`)**:
  - Removed dead overwritten Aadhaar regex and added dotted and NBSP separator support with consistent-separator matching (Verhoeff-checked).
  - Fixed mobile false positive on hyphenated alphanumeric serial numbers (`PROD-9988776655-REV2`), raising `bench/heldout_v2.jsonl` overall precision from `97.37%` to `100.00%` (F1 `100.00%`).
  - Added case-insensitive PAN matching and expanded common Indian UPI handles with negative lookahead to avoid matching email domains such as `@sbi.co.in`.

### Changed — Demo Console UI/UX & Accessibility (`demo/console/`)
- Refined CSS design tokens, dark-mode muted text contrast, button press/hover micro-interactions, status-dot pulse (respecting `prefers-reduced-motion`), and `tabular-nums` alignment for latencies and tables.
- Added skeleton loading states (`aria-busy="true"` + `inert`) with screen-reader status regions for Vision, Live Text Proxy, and Benchmark views.
- Added progressive `popover="manual"` toast notifications with fixed fallback, keyboard-focusable dismiss, and focus return.
- Replaced silent `catch (_)` handlers with a shared `fetchJson` helper, recoverable inline error banners across all 7 tabs, and a retryable `/demo/status` outage banner.
- Added `aria-current="page"` navigation semantics, arrow-key/Home/End nav rail shortcuts, collapsible mobile navigation with `Escape` dismissal, copy-reply button on Live Text Proxy, and `Ctrl/Cmd+Enter` submit shortcuts.
- Kept console 100% dependency-free and zero-CDN; aligned package version, `__version__`, console version pill, and `?v=0.3.3` asset query strings.

### Tests
- Added `tests/test_hardening_regressions.py` covering SSE tool-call flush/EOF handling, URL builder and limit validators, empty Gemini candidates, production demo-route guards, `gemma_used` honesty, `nosniff`/`x-request-id`, detector fixes, CLI validation, and vision base64 errors.
- Configured `asyncio_default_fixture_loop_scope = "function"` in `pyproject.toml`.

## [0.3.0] - 2026-12-04

### Added — Antardhan Vision Masking (Optional, Default OFF)
- **Vision Package (`vaultproxy/vision/`)**: Added optional image redaction pipeline extending VaultProxy's local masking and restoration to inline `data:image/...;base64,...` `image_url` parts:
  - `ocr.py`: Local OCR wrapper defaulting to `rapidocr-onnxruntime` (with optional `tesseract`, `easyocr`, and `auto` backends), EXIF/alpha normalization, and character-box localization.
  - `detect.py`: Reuses VaultProxy's deterministic rule detectors (`run_rule_detectors`, `merge_spans`) over OCR text segments without duplicating detection logic.
  - `mask.py`: Draws opaque redaction boxes with `RequestVault` token labels (`[PAN_1]`, `[AADHAAR_1]`, etc.) merged into the shared per-request vault so existing JSON and SSE response restoration works unchanged.
  - `qr_scan.py`: Decodes QR codes (`pyzbar` with OpenCV `QRCodeDetector` fallback), reports payload types in `X-Vault-Report` without raw PII, and heuristically flags non-http(s) schemes, excessive encoding / `===` padding, redirect parameters, and nested URLs.
  - `injection_scan.py`: Heuristic pattern-matching scanner over editable rules in `vaultproxy/vision/constants.py` (`PROMPT_INJECTION_PATTERNS`); flags matches in `X-Vault-Report` in normal mode and fails closed with HTTP 503 when `STRICT_MODE=true`.
  - `verify.py`: Second-pass OCR self-verification on masked images reporting `residual_leak_rate = recovered / total_masked`.
- **Configuration & Fail-Closed Routing**: Added `VISION_ENABLED` (default `False`), `VISION_OCR_BACKEND` (`rapidocr`), `VISION_SELF_VERIFY` (`True`), `VISION_QR_SCAN` (`True`), and `VISION_MAX_IMAGE_BYTES` (`5242880`). With `VISION_ENABLED=False`, behavior is unchanged; when enabled, errors in OCR, detection, or verification never forward unmasked images.
- **Telemetry, CLI, Benchmark, & Docs**:
  - Extended `X-Vault-Report` with a `vision` object when images are processed (`images_processed`, `masked_entities`, `residual_leak_rate`, `qr_flags`, `injection_flags`).
  - Added `vaultproxy check --image <path>` CLI dry run parity.
  - Added 30-document synthetic image benchmark (`bench/vision_run.py` / `python bench/run.py --vision`) and documentation in `docs/VISION.md`.

### Known Limitations (Vision)
- OCR accuracy depends on font clarity and image resolution (`0`/`O` and `1`/`l` confusion can affect exact-string detection); QR and prompt-injection scans are heuristic pattern checks, not threat-intel feeds or ML classifiers.

## [0.2.1] - 2026-10-13

### Fixed & Hardened (Phase 1a & 1b Blockers)
- **B1 (Gzip Compression)**: Client correctly receives and decodes gzip-compressed upstream responses with sensitive tokens restored.
- **B2 (Stream Lifecycle & Client Isolation)**: Completed SSE streams no longer close the shared proxy HTTP client, ensuring concurrent in-flight streams are uninterrupted.
- **B3 (Base URL Routing)**: Upstream routing supports bare host (`http://host:port`), `/v1` suffix, and custom prefixes.
- **B4 (Stream Concurrency Accounting)**: Concurrency slot held across the full lifecycle of SSE response streaming before release, enforcing `MAX_CONCURRENT_REQUESTS`.
- **B5 (Dev Token Enforcement)**: Bearer authentication enforced in development profile whenever `VAULT_AUTH_TOKEN` is configured.
- **B6 (Non-Text Part Filtering)**: Distinguishes metadata/property keys named `'file'` from true binary parts, eliminating false-positive 400 rejections in production.
- **B7 (Error Format & Request ID)**: Client errors return standard OpenAI-compatible error objects with an `x-request-id` HTTP header.
- **B8 (Conditional System Instruction)**: Placeholder preservation instruction (`Keep all token placeholders...`) is injected only when vault contains masked tokens; merged into existing system messages without changing message count.
- **B9 (Integer Leaves & Dictionary Keys)**: Full-match PII scanning extended to integer values and dictionary keys inside messages and tool calls; top-level request parameters and `logit_bias` preserved.
- **B10 (Greedy Priority Span Merging)**: Overlapping entity spans merged using greedy interval priority scheduling without dropping valid non-overlapping spans.
- **B11 (Request Memory Hygiene)**: Retained request payload inspection disabled in production profile (`DEMO_MODE=false`).
- **B12 (Secret Scrubbing)**: Gemini API key removed from all logged URLs and debug logging.
- **B14 (Honesty Fix)**: Removed `_heuristic_gemma_fallback` and all hardcoded person names. Default `GEMMA_BACKEND` set to `"off"`.
- **B15 (Startup Error Diagnostic)**: Production misconfigurations print a clean readable error to stderr and exit without tracebacks.

### Corrections
- Removed `_heuristic_gemma_fallback` and hardcoded person names (`Rajesh Sharma`, `Vikram`, `Ramesh Kumar`, `Aarav`, `Priya Patel`, `Aniket Chaudhary`).
- Removed `"auto"` backend option. `GEMMA_BACKEND` accepts only `off`, `ollama`, or `gemini`, defaulting to `"off"`.
- Configured unknown backend values to print a readable configuration error listing allowed values without Python tracebacks.
- Startup log now explicitly announces `"Protection: rules only"` or `"Protection: rules + <model>"`.
- Tests updated because they froze old heuristic/auto behaviour:
  - `tests/test_phase5_security.py::test_heuristic_fallback_disabled_in_production`
  - `tests/test_gemma_characterization.py::test_gemma_fallback_path_honest_behaviour`
  - `tests/test_merge_and_layer_correctness.py`

### Known Issues
- `/readyz` endpoint can report `"ready"` when the configured SLM backend is offline (B13, scheduled for next release).
- Detector coverage gaps: lowercase PAN, spaced PAN, dotted Aadhaar, unlisted UPI handles, and non-prefixed secret formats.
- Azure OpenAI and native Anthropic `/v1/messages` endpoints are unsupported.
- Untested third-party LLM providers and client libraries beyond OpenAI Python and curl.

## [0.2.0] - 2026-10-10

### Added & Improved
- **Universal Deep Masking**: Deep payload inspection is applied across all nested JSON prompt elements (messages, tool calls, tool schemas, system prompts, metadata) with strict structural key allowlisting (`metadata.id`, `metadata.type`, tool schema names, argument keys).
- **Production Profile & Security Enforcement**: Added `VAULT_PROFILE=production` mode. Refuses to start without a strong `VAULT_AUTH_TOKEN` (minimum 24 characters) or if `DEMO_MODE=true`. Disables the interactive demo console route.
- **Bearer Token Authentication**: Enforced Bearer token authentication on `/v1/chat/completions`, `/v1/models`, and `/metrics` in production. Unauthenticated `/readyz` returns minimal status `{"status": "ready"}`.
- **Safe Built-in Resource Limits**:
  - `MAX_BODY_BYTES` (default 10MB) enforced while reading request body streams (supports chunked transfer encoding without Content-Length).
  - `REQUEST_TIMEOUT_SECONDS` (30s) connect/read/write timeout for upstream client calls.
  - `MAX_CONCURRENT_REQUESTS` (100) concurrency semaphore for incoming HTTP requests.
  - `GEMMA_CONCURRENCY_LIMIT` (4 slots) and `GEMMA_QUEUE_TIMEOUT_SECONDS` (2.0s) for local SLM calls.
- **Strict Mode & Fail-Closed Guarantee**: In `STRICT_MODE=true`, unexpected masking errors, Gemma queue timeouts, circuit breaker open states, or Gemma failures fail-closed immediately with HTTP 503 and forward nothing upstream. In `STRICT_MODE=false`, degrades to rule-only masking and sets `x-vault-report: {"degraded": true, ...}` header.
- **Log Privacy & Header Hygiene**: Structured JSON logging contains zero PII, secrets, or raw prompt values even at DEBUG log level. Upstream request headers are strictly allowlisted; `Cookie`, `X-User-Email`, `X-Forwarded-For`, and response `Set-Cookie` are dropped.
- **Metrics & Observability**: `/metrics` endpoint exports Prometheus metrics (`vaultproxy_requests_total`, `vaultproxy_request_duration_seconds`, `vaultproxy_masked_entities_total`, `vaultproxy_degraded_requests_total`, `vaultproxy_circuit_breaker_state`). Metric labels contain zero request payload values.
- **Comprehensive Test Suite & Verification**: Expanded test suite to 150 passing unit/integration tests with 86% overall code coverage (100% on `vaultproxy/metrics.py` and `vaultproxy/vault.py`). Added `scripts/verify_production.sh` for automated production security verification.

### Known Limitations
- **SLM Input Size Limit**: Max 24,000 characters total across 4 overlapping chunks (6,000 chars/chunk x 300 overlap). Inputs exceeding 24,000 characters fail-closed with HTTP 503 in `STRICT_MODE`, or mark `degraded=true` in non-STRICT mode.
- **Plain HTTP Binding**: Binds to `127.0.0.1:8000` over plain HTTP. Remote deployments require a TLS-terminating reverse proxy (Nginx, Caddy).
- **Concurrency & Overload Behavior**: Measured capacity with mock SLM is 2.0 req/s (`GEMMA_CONCURRENCY_LIMIT=4` slots at 2.0s delay). Overload triggers HTTP 503 in strict mode or rule-only fallback with `degraded=true` in non-strict mode.
- **Text-Only Scope**: Operates on text fields only. Non-text parts are blocked or ignored per `NON_TEXT_POLICY`. Prompt masking alters text strings, which modifies embedding vectors if used for RAG indexing.

## [0.1.0] - 2026-10-09

### Initial Core Release
- Initial local-first OpenAI-compatible privacy proxy.
- Deterministic rule detectors for Indian PAN, Aadhaar, Mobile, Email, IFSC, UPI, Indic script, and Generic Secrets.
- Optional Gemma SLM layer integration via Ollama.
- Streaming SSE response restoration with split-token protection.
