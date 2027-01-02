# Real Integrations & Verification Table

Last updated: **2027-01-02** (branch `phase3/real-integrations`).

Only real sessions with a real model backend count as verified below. Mock-upstream runs are **not** marked supported; anything not executed against a live client/provider stays **`untested`**.

## Verification Table

| Client / SDK | Provider / Backend | Version | Date | Text | Streaming | Tool call | Wire check | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Python `openai` SDK (Chat Completions) | Local Ollama (`qwen2.5:latest`) | `openai 3.77.0` / `ollama 0.32.1` | 2027-01-02 | pass | pass | pass | `[PAN_1]`, `[EMAIL_1]`, `[SECRET_1]` only; 0 leaks | **verified (local Ollama)** |
| Python `openai` SDK (Responses API) | Local Ollama (`qwen2.5:latest`) | `openai 3.77.0` / `ollama 0.32.1` | 2027-01-02 | pass | pass | pass | `[PAN_1]`, `[EMAIL_1]`, `[SECRET_1]` only; 0 leaks | **verified (local Ollama)** |
| Python `anthropic` SDK (Messages API) | Local Ollama (`qwen2.5:latest`) | `anthropic 2.25.0` / `ollama 0.32.1` | 2027-01-02 | pass | pass | pass | `[PAN_1]`, `[EMAIL_1]`, `[SECRET_1]` only; 0 leaks | **verified (local Ollama)** |
| Python `openai` SDK | OpenAI API (`api.openai.com`) | — | — | untested | untested | untested | — | **untested** |
| Python `anthropic` SDK | Anthropic API (`api.anthropic.com`) | — | — | untested | untested | untested | — | **untested** |
| Python `openai` SDK (OpenAI-compat) | Google Gemini API | — | — | untested | untested | untested | — | **untested** |
| Python `openai` SDK | OpenRouter (`openrouter.ai`) | — | — | untested | untested | untested | — | **untested** |
| Azure OpenAI (`AzureOpenAI`) | Azure OpenAI Service | — | — | untested | untested | untested | — | **untested** |
| Claude Code (`claude`) | Anthropic API / login | `2.1.346` | 2027-01-02 | untested | untested | untested | 0 model requests (`Not logged in · Please run /login`) | **untested** (not logged in) |
| Codex CLI (`codex`) | ChatGPT login (`chatgpt.com/backend-api/codex`) | `0.177.4` | 2027-01-02 | failed (400) | WS 426 → HTTP 400 | untested | 0 `401`/`403`; immediate WS fallback; 0 leaks; 400 on dropped `client_version` query param and top-level `input_text` omission (both fixed + unit-tested locally) | **untested end-to-end** (fixes await confirmation run; `OPENAI_API_KEY` mode **untested**) |
| Cursor IDE | OpenAI-compatible override | not installed | — | untested | untested | untested | — | **untested** |
| Continue (VS Code / JetBrains) | OpenAI-compatible `apiBase` | not installed | — | untested | untested | untested | — | **untested** |

How the local Ollama rows were verified: a loopback recording forwarder sat between VaultProxy and `http://127.0.0.1:11434`, capturing the exact outgoing request bytes from VaultProxy using fake data only (`ABCPB1234F`, `alice@example.com`, and a synthetic `ghp_` token built by string concatenation). Zero raw values appeared on the wire or in VaultProxy stdout/stderr; all returned text and tool arguments restored cleanly.

### Live `vaultproxy wrap` runs (2027-01-02, isolated temp dirs, loopback recorder, zero auth headers logged)

- **Claude Code (`claude 2.1.346`):** `claude auth status` reported `loggedIn: false`; earlier run exited `1` with `Not logged in · Please run /login` and `0` model requests. Temp folder deleted. Remains **`untested`**.
- **Codex CLI (`codex-cli 0.177.4`) — first run (against `api.openai.com/v1`):** every request went through VaultProxy (`0` bypasses, `0` fake-secret leaks), hitting WS `405` retries (`5/5`) and `403`/`401` because ChatGPT OAuth sessions target `chatgpt.com/backend-api/codex`, not `api.openai.com/v1`.
- **Codex CLI (`codex-cli 0.177.4`) — second run (ChatGPT login routed to `chatgpt.com/backend-api/codex` via loopback recorder):** `0` `401`/`403` errors, `0` fake-secret leaks, and immediate fallback from Responses WebSocket (`HTTP 426` on `GET /v1/responses`) to HTTP `POST /v1/responses` without the 5× retry storm. Flag `--upstream` after `codex` was accepted properly. Two `400` responses stopped the run before completion:
  1. `GET /backend-api/codex/models` returned `400` because `_SAFE_QUERY_PATTERNS` dropped Codex's `client_version` query parameter (now allowlisted with strict version regex + detector check).
  2. `POST /backend-api/codex/responses` returned `400` (`Invalid value: 'input_text'`) because top-level Responses `input[]` omissions emitted a bare `{"type": "input_text", ...}` part instead of a `{"type": "message", "role": "user", "content": [...]}` item, and newer Codex item types (`additional_tools`, `agent_message`, `apply_patch_call`, `apply_patch_call_output`) were missing from `RESPONSES_INPUT_ITEM_TYPES` (both fixed and unit-tested locally).
- **Codex ChatGPT-login host guard:** `vaultproxy wrap codex` inspects only `auth_mode` in `$CODEX_HOME/auth.json` (never reading or printing token values), defaults ChatGPT login sessions to `https://chatgpt.com/backend-api/codex`, refuses non-`chatgpt.com` upstreams (loopback allowed only with explicit `VAULT_ALLOW_LOOPBACK_UPSTREAM=1`), and restricts `ChatGPT-Account-ID`, `originator`, and `Authorization` forwarding in `server.py` strictly to `https://chatgpt.com/backend-api/codex`. Unknown `auth_mode` fails closed with exit code `2` and guidance to set `OPENAI_API_KEY`.
- **CLI flag order:** `vaultproxy wrap` now accepts `--upstream`, `--block-types`, `--dry-run`, `--allowlist`, `--allowlist-file`, `--protect-env`, `--strict`, and `--port` either before or after `<agent>`, respects `--` (everything after `--` goes verbatim to the agent), and rejects duplicate or missing-value protection flags with exit code `2`.

## Setup by Client (from current official docs)

### `vaultproxy wrap` support

- Supported wrap targets: `claude`, `claude-code`, `codex` (process-scoped base URL; proxy stops on exit).
- Unsupported wrap targets (fail loudly with exit code `2` and never run unprotected): `cursor` (GUI-only IDE; no process-scoped base URL env var) and `continue` (configured via `~/.continue/config.yaml`).

### Claude Code

Official setup uses `ANTHROPIC_BASE_URL` (root origin only, no `/v1` suffix — Claude Code appends `/v1/messages`).

```bash
vaultproxy wrap claude
```

Or run VaultProxy separately:

```bash
vaultproxy start --provider anthropic --port 8000
export ANTHROPIC_BASE_URL=http://127.0.0.1:8000
```

Persistent option: `~/.claude/settings.json` (`"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8000"}`). Verify routing inside Claude Code with `/status` or `claude doctor`.

### Codex CLI

Official setup uses top-level `openai_base_url` in `~/.codex/config.toml` (Codex ignores project-local `.codex/config.toml` overrides for provider URLs and requires `wire_api = "responses"`). `vaultproxy wrap codex` passes `-c openai_base_url=<proxy>` and `--disable enable_request_compression` and refuses to run if `config.toml` or flags specify a conflicting provider or URL.

```bash
vaultproxy wrap codex
```

Manual user-level config (`~/.codex/config.toml`):

```toml
openai_base_url = "http://127.0.0.1:8000/v1"
```

### Cursor IDE

Cursor is a GUI app, so `vaultproxy wrap` does not support it. Per official Cursor docs:

1. Start VaultProxy: `vaultproxy start --provider openai --port 8000`.
2. Open **Settings → Cursor Settings → Models → API Keys**.
3. Enable **OpenAI API Key** (keep your own key) and turn on **Override OpenAI Base URL**.
4. Set the URL to `http://127.0.0.1:8000/v1` (end at `/v1`, not `/chat/completions`).
5. Add a custom model explicitly and send a Chat message (Cursor's built-in *Verify* button may fail on restricted model IDs).

Limitations: Cursor's **Tab autocomplete** and native Anthropic/Google key slots do **not** use the OpenAI base URL override.

### Continue (VS Code / JetBrains)

Continue configures custom endpoints via `apiBase` in `~/.continue/config.yaml` (no `vaultproxy wrap` support):

```yaml
name: Local VaultProxy
version: 1.0.0
schema: v1

models:
  - name: OpenAI via VaultProxy
    provider: openai
    model: gpt-4o-mini
    apiBase: http://127.0.0.1:8000/v1
    apiKey: ${{ secrets.OPENAI_API_KEY }}
    roles:
      - chat
      - edit
      - apply
```

Start VaultProxy first with `vaultproxy start --provider openai --port 8000` (or `--provider ollama` for local Ollama).

### Python SDKs (`openai` and `anthropic`)

```bash
vaultproxy start --provider openai --port 8000     # or: anthropic | gemini | openrouter | ollama
```

- OpenAI SDK: `OPENAI_BASE_URL=http://127.0.0.1:8000/v1` (keeps `OPENAI_API_KEY`, or `api_key="ollama"` for local Ollama).
- Anthropic SDK: `ANTHROPIC_BASE_URL=http://127.0.0.1:8000` (no `/v1`; keeps `ANTHROPIC_API_KEY`).
