# VaultProxy Hardening Progress

Branch: `hardening` (branched from `f950d15`, based on `v0.3.5` + 2 README install commits)
Pre-existing unstaged change left untouched: `docker-compose.yml` (bracket whitespace formatting).

## Environment
- Python: `.venv/bin/python` (3.12.14 via `uv`)
- Extras installed: `.[dev]` (includes `[vision]`, pytest 9.2.0, ruff 0.17.8, mypy 2.5.0)
- System libraries: `libzbar0` / `zbarimg` present; `tesseract` binary not installed on host.
- `openai` package not installed (1 skipped test in `tests/test_phase2_contracts.py:380`).

## Phase 0: Baseline
| Check | Status | Result |
| :--- | :--- | :--- |
| `ruff check .` | DONE | All checks passed (exit 0) |
| `mypy vaultproxy` | DONE | Success: no issues found in 59 source files |
| `pytest --durations=25 --no-cov` | DONE | 847 passed, 1 skipped, 1 warning in 416.79s (6m56s) |
| CLI startup (`vaultproxy --help`) | DONE | min 0.388s, median 0.727s (runs: 0.388, 0.727, 0.968) |
| Rule detection 1 KB | DONE | 57.69 ms cold (1.19 ms warm avg of 10) |
| Rule detection 100 KB | DONE | 163.24 ms cold (104.64 ms warm avg of 3) |
| Rule detection `"a." * 16000` (32 KB) | DONE | 7.151 s (`in:UPI_ID` 7.082 s, `global:EMAIL` 1.311 s, `global:SECRET` 0.013 s) |

Slowest tests (top 10):
1. `16.89s` `tests/vision/test_qr_scan.py::test_demo_vision_run_blocks_or_blackouts_undecodable_qr`
2. `9.90s` `tests/vision/test_qr_scan.py::test_demo_vision_run_redacts_and_restricts_qr`
3. `8.85s` `tests/test_demo_api.py::test_demo_vision_samples_and_run`
4. `8.26s` `tests/vision/test_verify.py::test_verify_errors_and_leaks_fail_closed_in_strict_mode`
5. `6.49s` `tests/test_content_inspector_matrix.py::test_route_content_mode_matrix[default-image-chat]`
6. `6.09s` `tests/vision/test_finish_fixes.py::test_rotated_images_90_180_270_ocrd_and_masked[180]`
7. `6.05s` `tests/vision/test_demo_pdf.py::test_demo_vision_run_multipage_mixed_pdf`
8. `5.89s` `tests/vision/test_finish_fixes.py::test_rotated_images_90_180_270_ocrd_and_masked[90]`
9. `5.85s` `tests/vision/test_finish_fixes.py::test_rotated_images_90_180_270_ocrd_and_masked[270]`
10. `5.81s` `tests/vision/test_demo_pdf.py::test_demo_vision_run_text_pdf_returns_redacted_visual_and_downloadable_pdf`

## Task Tracker
| Task | Status | Commit | Test Result | Open Questions / Notes |
| :--- | :--- | :--- | :--- | :--- |
| 0. Baseline | DONE | pending | ruff/mypy/847 pytest pass | Repro confirmed all 11 Phase 1 findings |
| 1.1 Secrets in JSON and code | DONE | c887f16 | 5/5 new + 58 related pass; ruff/mypy ok | Uses `sensitive_value_span`, schema-skip, quoted k/v, JS `const`/`let`/`var` |
| 1.2 Code false positives | DONE | 4ad8ce1 | 59/59 pass; ruff/mypy ok | Skips unquoted code expressions; keeps quoted literals, `.env`, known tokens |
| 1.3 Ignored CLI flags | DONE | 9d24563 | 25/25 pass; ruff/mypy ok | Added `reload_settings()` updating singleton in place + env for workers |
| 1.4 Scanner coverage | DONE | 82126bd | 32/32 pass; ruff/mypy ok | Added 15 source/text exts, binary skip, `.vaultproxyignore`, skipped report, 0-file warn |
| 1.5 ReDoS | DONE | c0e930e | 41/41 pass; ruff/mypy ok | `a.*16000`: 7.151s -> 32.57ms; 256 KB adversarial all <330ms; PEM scan made linear |
| 1.6 Agent content blocks | DONE | ef50d10 | 104/104 pass; ruff/mypy ok | Anthropic server/MCP & OpenAI Responses items supported; opaque fields protected |
| 1.7 Remote SLM leak | DONE | debd5f5 | 62/62 pass; ruff/mypy ok | Removed `GEMMA_BACKEND=gemini`; Gemini upstream works; docs/CHANGELOG updated |
| 1.8 Client authentication | DONE | 2506660 | 22/22 pass; ruff/mypy ok | Opt-in `PASS_THROUGH_CLIENT_AUTH` + dedicated `VAULT_AUTH_HEADER` |
| 1.9 Gateway compatibility | DONE | 8ea7b48 | 9/9 pass; ruff/mypy ok | Query-string forwarding on all routes + `/v1/messages/count_tokens` |
| 1.10 Tool restore default | DONE | c9d576a | 110/110 pass; ruff/mypy ok | Empty `VAULT_TOOL_POLICY` -> `allowlist` in prod, `all` + warning in dev; documented |
| 1.11 Smaller defects | DONE | 7fd8875 | 29/29 pass; ruff/mypy ok | `StreamRestorer` hold sized to longest vault token; `init` and `.env.example` use `Settings` default `GEMMA_MODEL` |
| 1.G Phase 1 Gate | DONE | 7fd8875 | 614 + 324 = 938 pass, 1 skipped, 0 failed; ruff/mypy ok | Batch A 46.77s, Batch B 353.63s |
| 2.1 New formats (SaaS, cards, crypto) | DONE | 859880d | 42/42 pass; ruff/mypy ok | Google OAuth, Discord, Telegram, Shopify, Databricks, Supabase, Notion, Replicate, Linear, UnionPay, Maestro, BTC/ETH/SOL |
| 2.2 Contextual & encoded secrets | DONE | 8c89052 | 73/73 + 30/30 pass; ruff/mypy ok | Sentence passwords, DOB, URL logins, single-level size-limited Base64/URL decoding |
| 2.3 Local NER (GLiNER vs Presidio) | DONE | 04e3be5 | 9/9 pass; ruff/mypy ok | Optional `[gliner]` extra + `docs/NER_COMPARISON.md`; strict mode returns 503 on failure |
| 2.4 Enable `us` default locale + heldout | DONE | committing | 625/625 non-vision pass (after updating DOB label test); ruff/mypy ok | Held-out (`in,us,global`): 13.8% -> 96.6% recall, 100% precision, 0 FP (1 untuned Discord FN); 0 US FPs on `dataset.json`/`worldwide_eval.py` |
| 3.1 `vaultproxy wrap <agent>` | DONE | 60e8b66 | 3/3 pass; ruff/mypy ok | Claude Code (origin URL) & Codex (`/v1` URL), clean teardown |
| 3.2 Guided `vaultproxy init` | DONE | 30043e8 | 21/21 pass; ruff/mypy ok | Presets `developer`, `india`, `us`, `gdpr`, providers, compliance disclaimer |
| 3.3 `vaultproxy doctor --json` | DONE | e3e8f07 | 16/16 pass; ruff/mypy ok | Structured `checks` with `cause` & `fix`; no secret leaks |
| 3.4 Counts-only stats view/export | DONE | 8d4f9e7 | 28/28 pass; ruff/mypy ok | `vaultproxy/stats.py`, `GET /stats`, `vaultproxy stats --export` |
| 3.5 README quickstart + examples | DONE | committing | docs tests verified below | Confirmed PyPI `vaultproxy 0.3.5` matches this repo |
| 4. Structure and speed | IN_PROGRESS | - | - | Starting Phase 4 refactors and perf optimizations |
| 3. Easy to use | PENDING | - | - | - |
| 4. Structure and speed | PENDING | - | - | - |
| 5. Worldwide | PENDING | - | - | - |
| 6. Clean up | PENDING | - | - | - |
