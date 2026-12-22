# Baseline Test & Static Analysis Status (2026-12-22)

Captured on branch `main` at commit `a4884da` using `.venv/bin/python` (Python 3.12.14).

## Commands

```bash
.venv/bin/python -m pytest tests/ -q -o addopts=
.venv/bin/ruff check .
.venv/bin/mypy vaultproxy/
```

## Results

- **Pytest**: `282 passed, 1 skipped, 1 warning in 66.47s (0:01:06)`
  - Skipped: `tests/test_phase2_contracts.py:380` (`openai` package not installed)
  - Warning (pytest-asyncio): `PytestDeprecationWarning: The configuration option "asyncio_default_fixture_loop_scope" is unset.`
  - Warning (Starlette/FastAPI): `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.`
- **Ruff (`ruff check .`)**: `All checks passed!`
- **Mypy (`mypy vaultproxy/`, strict)**: `Success: no issues found in 34 source files`

## Noted Audit Targets

- Broad `except Exception:` handlers in `vaultproxy/server.py`, `vaultproxy/restore.py`, `vaultproxy/masking.py`, `vaultproxy/gemma_layer.py`, `vaultproxy/demo_api.py`, `vaultproxy/vision/`, `vaultproxy/config.py`, and `vaultproxy/cli.py`.
- `vaultproxy/restore.py`: EOF line buffer only flushes `[DONE]` (trailing `data: {...}` without newline is dropped), and flush on `[DONE]`/EOF/error drops buffered `tool_calls`/`function_call` argument tokens.
- `vaultproxy/server.py`: `production_route_filter` allows `/metrics` (authenticated) and blocks `/demo/*` (good); verify response restoration error handling and `X-Vault-Report` / `X-Vault-Warning` accuracy.
- `vaultproxy/config.py`: production profile validation and error messaging polish.
- `vaultproxy/demo_api.py`: `demo_analyze` / `demo_run` / `demo_vision_run` silent exception swallowing and error redaction.
- `vaultproxy/detectors/`: audit Indian formats, Hinglish, spaces/hyphens, Indic digits, and false positive/negative edges.
- `demo/console/`: replace silent `catch (_)` with actionable non-PII UI feedback, add skeleton loaders, keyboard/a11y enhancements, design token contrast/polish, and helper extraction.
