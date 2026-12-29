# VaultProxy Configuration & Advanced Limits

## Overview & Profile Modes
VaultProxy operates under two primary environment profiles configured by `VAULT_PROFILE`:
- `development` (default): Lenient error modes and diagnostic endpoints enabled.
- `production`: Strict security defaults, production authentication, disabled demo endpoints, CORS disabled.

## SLM Backend Configuration
The SLM layer is controlled by `GEMMA_BACKEND`:
- `off` (default): Only deterministic rule detectors run. Zero external calls or model overhead.
- `ollama`: Uses a local Ollama instance at `OLLAMA_URL` with `GEMMA_MODEL`.
Any unsupported backend (including the removed `gemini` SLM backend, which sent unmasked text remotely) produces a clear error pointing to `ollama` or `off` without tracebacks. Gemini remains supported as an ordinary upstream provider via `UPSTREAM_BASE_URL`.

## Advanced Limits & SLM Chunking

### Maximum Input Size
- **SLM Chunk Size (`SLM_CHUNK_CHARS`)**: 6,000 characters per chunk.
- **Chunk Overlap (`SLM_OVERLAP_CHARS`)**: 300 characters between adjacent chunks.
- **Maximum SLM Chunks (`SLM_MAX_CHUNKS`)**: 4 chunks.
- **Maximum SLM Inspected Input Size**: 24,000 characters per request (4 chunks × 6,000 characters).

### Behavior Beyond Limits
When a request payload contains text exceeding the maximum input size (24,000 characters or requiring more than 4 chunks):
1. **In `STRICT_MODE=true`**:
   The proxy fails closed immediately with an HTTP **503 Service Unavailable** error (`GemmaLayerError`). Uninspected text is never forwarded upstream.
2. **In `STRICT_MODE=false`**:
   The proxy falls back to degraded mode (`degraded=true` in `X-Vault-Report`). Rule-based regex detectors continue scanning the full text, but SLM inspection is truncated after the 4th chunk.

## `/readyz` SLM Probe Cache TTL
When `GEMMA_BACKEND` is `ollama`, `/readyz` calls `check_slm_readiness()`, which caches the reachability probe result for at most **10 seconds** to avoid spamming local Ollama. If the circuit breaker transitions to `OPEN`, `/readyz` immediately reports `not_ready` (in `STRICT_MODE=true`) or `degraded` (in `STRICT_MODE=false`) without waiting for the cache TTL.

## Client Authentication Pass-Through
By default (`PASS_THROUGH_CLIENT_AUTH=false`), client `Authorization` and `x-api-key` headers are never forwarded upstream. To let each client supply its own upstream provider key (for example when wrapping local coding agents):
- Set `PASS_THROUGH_CLIENT_AUTH=true` and leave `UPSTREAM_API_KEY` empty (when `UPSTREAM_API_KEY` is set, it always takes precedence and client auth headers are ignored).
- If `VAULT_AUTH_TOKEN` is also set, send VaultProxy's own token in `VAULT_AUTH_HEADER` (default `x-vault-auth-token`), **never** in `Authorization` or `x-api-key`. That dedicated header is always stripped before forwarding upstream, and `VAULT_AUTH_HEADER` cannot be set to `authorization`, `x-api-key`, or `api-key`.

## Exact Allowlist & Denylist
- `VAULT_ALLOWLIST_EXACT` (default `""`): Comma-separated exact literal strings skipped from deterministic rule masking (useful for known public placeholders).
- `VAULT_DENYLIST_EXACT` (default `""`): Comma-separated exact literal strings always masked as `DENYLIST` tokens.

## Per-Tool Restore Gate
The server-side tool restore gate controls which tool calls can receive restored real values:
- `VAULT_TOOL_POLICY` (default `""`, which resolves by profile):
  - In `VAULT_PROFILE=production`: defaults to `allowlist` (real values are withheld from every tool not listed in `VAULT_TOOL_ALLOWLIST`).
  - In `VAULT_PROFILE=development`: defaults to `all` and logs a startup warning reminding you to switch to `allowlist`.
  - Any value other than `""`, `all`, or `allowlist` is rejected at startup.
- `VAULT_TOOL_ALLOWLIST` (default `""`): Comma-separated tool names, matched **exactly and case-sensitively**. In `allowlist` mode an empty list denies every tool.

Request headers and body fields cannot override `VAULT_TOOL_POLICY` or `VAULT_TOOL_ALLOWLIST`. In `allowlist` mode:
- Approved tools receive restored, JSON-escaped arguments (keys and values).
- Unapproved, unknown, missing, differently-cased, or look-alike tools keep placeholders in the entire tool-call item — including Chat `tool_calls` (`function`, `custom`, and unknown types), legacy `function_call`, Responses `function_call`, `custom_tool_call`, `mcp_call`, `computer_call` (no tool name, so always withheld in `allowlist` mode), Anthropic `tool_use` and `server_tool_use`, and any unknown `*_call` / `*_tool_use` item.
- Streaming responses lock a tool as unapproved if arguments arrive before the tool name, and `.done` / `response.completed` events never restore arguments withheld during deltas.
- Non-streaming `X-Vault-Report` includes `tools_withheld` (count only). Streaming `X-Vault-Report` omits `tools_withheld` because headers are sent before tool names are known; the real count is recorded in completion logs and the `vaultproxy_tools_withheld_total` Prometheus counter.

Run the offline demo (mock model, fake key, no network or file writes; defaults to `allowlist` with `lookup_record` when both env vars are unset, and explicit env vars override):

```bash
python examples/tool_gate_demo.py
VAULT_TOOL_POLICY=allowlist VAULT_TOOL_ALLOWLIST="" python examples/tool_gate_demo.py --non-interactive
```

Limits:
- Only structured tool calls are gated; if your app turns plain reply text into actions, it is not protected.
- An approved tool receives every value placed in its arguments (no per-value rules).
- Sensitive data newly generated by the model is not detected.
- The default mode is `all`, so the gate must be switched on explicitly.

## Tool Approval Guard & Deny-and-Notify

Use `vaultproxy.ToolApprovalGuard` in the client app where tools actually execute:
- Every tool is a `write` unless registered with `read_only=True`. Unregistered tools never run.
- Arguments are deep-copied before prompting, and the exact copy is passed to the tool if approved.
- One approval covers one call (no "approve all"). Supports both sync (`call`) and async (`acall`) tools.
- Denies on any answer other than `y` / `yes`, no terminal, unsupported terminal platform, `EOFError`, timeout, callback error, non-boolean return, or unrepresentable arguments.
- **Argument validation (before prompting):** calls are bound with `inspect.signature` and checked for missing/unexpected arguments and exact types (`str`, `int` with `bool` rejected, `float`, `bool`, `list`, `dict`, and `Optional`/`Union` forms). Invalid calls deny with `invalid_arguments` (deny event emitted, never prompted, never run). Unannotated parameters are not type-checked. Unsupported annotations (such as `Any`, custom classes, `bytes`, or `set`) fail at `register()` unless a custom `validator(args, kwargs) -> bool` is supplied. A validator raising an error denies with `validator_error`, returning `False` denies with `validation_failed`, and returning any other non-`True` value denies with `invalid_validator_result`.
- **Bad tool names:** non-string or empty tool names (e.g. `list`, `dict`, number, `None`, `""`) deny with `invalid_tool_name` and emit a deny event with `tool_name: null` rather than raising `TypeError`.
- **Async execution timeout:** `ToolApprovalGuard(execution_timeout_seconds=...)` and per-tool `register(..., execution_timeout_seconds=...)` apply to async tools only. Sync tools have no thread-based execution timeout (passing per-tool `execution_timeout_seconds` for a sync tool raises `ValueError`). On timeout, the task is cancelled without awaiting indefinitely (so tools that ignore `CancelledError` do not hang the caller), a `tool_execution_timeout` event with `reason_code="outcome_unknown"` is emitted, and `ToolExecutionTimeout` is raised reporting "outcome unknown" — never retried.
- **What the default terminal prompt reveals (prompt only):**
  - `EMAIL`: first letter plus full domain (e.g. `a***@example.com`).
  - `UPI_ID`: first two characters plus handle (e.g. `ro***@okaxis`).
  - Phone (`MOBILE`, `PHONE_E164`, `US_PHONE`), card (`CARD`), account (`IBAN` and bare values under account-number keys), `PAN`, and `AADHAAR`: last 4 alphanumeric characters (e.g. `****1234`).
  - Secrets and API keys (`SECRET`, plus connection strings containing credentials) stay fully hidden as `[SECRET_N]`; all other detected entities stay fully masked as `[TYPE_N]`.
  - Control characters are escaped. Arguments that cannot be displayed faithfully (custom objects, `bytes`/`bytearray`/`memoryview`, sets, non-finite floats, primitive/container subclasses, cyclic containers, unsupported dict key types, or dict keys that collide after conversion) are denied with `unrepresentable_arguments` without calling `repr()`.
- **Timeout & platform behavior:** on POSIX terminals (Linux/macOS), timed terminal prompts read directly via `select` + `os.read` and flush stale/late input with `termios.tcflush` so no blocked reader thread remains after a timeout and the next call shows its own prompt. Platforms without interruptible TTY support (such as Windows) fail closed with `terminal_unsupported` instead of leaving a blocked `input()` thread behind.

```python
from vaultproxy import ToolApprovalDenied, ToolApprovalGuard, set_notify_callback

set_notify_callback(lambda event: print(event["event"], event["reason_code"], event["counts"]))

guard = ToolApprovalGuard()
guard.register("lookup_record", lookup_record, read_only=True)
guard.register("send_external", send_external)  # write by default

try:
    guard.call("send_external", api_key=key)
except ToolApprovalDenied as exc:
    print(exc.reason_code)
```

Deny-and-notify emits structured JSON warnings to the `vaultproxy.notify` logger and an optional in-process callback (no webhooks or outbound calls) for:
- `tool_write_denied` (write denied by `ToolApprovalGuard`),
- `tool_values_withheld` (allowlist withheld tool arguments),
- `tool_execution_timeout` (async tool exceeded `execution_timeout_seconds`; `reason_code="outcome_unknown"`), and
- `content_blocked_uninspectable` (request blocked as uninspectable or containing sensitive data in a client thinking block).

Event fields are strictly `time`, `event`, `reason_code`, sanitized `tool_name` (control chars stripped, sensitive values masked, capped at 64 chars), and `counts` — never raw values, prompt previews, arguments, prompts, or file names. Failing loggers or callbacks are swallowed and never turn a denial into an approval or a block into a pass.

Run the reproducible offline failure-case suite (fake data, mock upstream, Linux PTY for late-yes timeout):

```bash
python examples/failure_cases.py
```

| Case | Expected | Actual | Result |
| :--- | :--- | :--- | :--- |
| `broken_json` | secret withheld, JSON rejected, not run | `status=200 secret_hidden=True json_error=True ran=False` | PASS |
| `missing_field` | `denied(invalid_arguments)`, no prompt/run | `denied(invalid_arguments) prompted=False ran=False event=True` | PASS |
| `wrong_type` | `denied(invalid_arguments)` for bool-as-int | `denied(invalid_arguments) prompted=False ran=False event=True` | PASS |
| `non_object_arguments` | list args rejected, secret withheld | `status=200 is_dict=False secret_hidden=True ran=False` | PASS |
| `unregistered_name` | `denied(unregistered_tool)` | `denied(unregistered_tool) events=1` | PASS |
| `misspelled_name` | `denied(unregistered_tool)` | `denied(unregistered_tool) events=1` | PASS |
| `non_string_name` | 4x `denied(invalid_tool_name)`, no `TypeError` | `4x ['invalid_tool_name'] events=4` | PASS |
| `slow_approval_late_yes` | call1 timeout, late yes discarded, call2 prompted | `call1=timeout late_yes_discarded=True call2=denied(denied_by_user) executed=0` | PASS |
| `hanging_upstream_non_streaming` | HTTP 503 fail-closed | `HTTP 503` | PASS |
| `hanging_upstream_streaming` | SSE `stream_error(ReadTimeout)`, no leak | `status=200 stream_error=True` | PASS |
| `unapproved_tool_placeholders` | approved=restored, unapproved=`[SECRET_1]` | `approved_restored=True unapproved=[SECRET_1]` | PASS |
| `safe_request_unchanged` | prompt unchanged, `masked={}` | `unchanged=True masked={}` | PASS |

Limits:
- Only tools wrapped by the guard need approval; tools called outside the guard are unprotected.
- Unannotated parameters are unchecked.
- Sync tools have no execution timeout (they must set their own).
- Tests use a mock model, not live LLM providers.
- The proxy does not enforce approval.
- A value the detectors miss raises no notification and still reaches the model.
- This log is not a tamper-proof audit log.

## Integer Leaves & Dictionary Key Masking

Inside messages, tool-call arguments, and metadata, integer leaves and dictionary keys are inspected for sensitive identifiers (e.g. 10-digit mobile numbers or 12-digit Aadhaar numbers):
- **Whole-Match Rule**: An integer or dictionary key is only masked when a detector matches the entire value from beginning to end.
- **Type Conversion**: A masked integer leaf becomes a typed token string (e.g. `9876543210` becomes `"[MOBILE_1]"`).
- **Excluded Fields**: Booleans, floating-point numbers, top-level model request parameters (`seed`, `max_tokens`, `max_completion_tokens`, `n`, `temperature`, `top_p`, `presence_penalty`, `frequency_penalty`, `logprobs`, `top_logprobs`), and keys under `logit_bias` are never modified.
