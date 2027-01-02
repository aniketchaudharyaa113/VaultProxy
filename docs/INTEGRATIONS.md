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
| Codex CLI (`codex`) | OpenAI API (`api.openai.com/v1`) via ChatGPT login | `0.177.4` | 2027-01-02 | failed (401) | failed (WS 405 → HTTP 401) | untested | 3× `GET /v1/models` `403`, 17× `POST /v1/responses` `401`; 0 leaks; 0 bypasses | **incompatible with ChatGPT login against `api.openai.com/v1`** (`OPENAI_API_KEY` mode **untested**) |
| Cursor IDE | OpenAI-compatible override | not installed | — | untested | untested | untested | — | **untested** |
| Continue (VS Code / JetBrains) | OpenAI-compatible `apiBase` | not installed | — | untested | untested | untested | — | **untested** |

How the local Ollama rows were verified: a loopback recording forwarder sat between VaultProxy and `http://127.0.0.1:11434`, capturing the exact outgoing request bytes from VaultProxy using fake data only (`ABCPB1234F`, `alice@example.com`, and a synthetic `ghp_` token built by string concatenation). Zero raw values appeared on the wire or in VaultProxy stdout/stderr; all returned text and tool arguments restored cleanly.

### Live `vaultproxy wrap` runs (2027-01-02, isolated temp dirs, loopback recorder, zero auth headers logged)

- **Claude Code (`claude 2.1.346`):** invoked `vaultproxy wrap --upstream http://127.0.0.1:<rec>/v1 claude -- -p --allowedTools Read --output-format stream-json --verbose --max-turns 3 --no-session-persistence ...`. Exited `1` with `Not logged in · Please run /login`; `0` model requests reached the recorder; temp folder deleted. Remains **`untested`**.
- **Codex CLI (`codex-cli 0.177.4`):** invoked `vaultproxy wrap --upstream http://127.0.0.1:<rec>/v1 codex -- exec --skip-git-repo-check --sandbox read-only --ephemeral --json ...`. Every request went through VaultProxy (zero bypasses; `0` fake-secret leaks in any captured body), revealing two real incompatibilities:
  1. Codex first attempted Responses WebSocket (`ws://127.0.0.1:<port>/v1/responses`), received `405 Method Not Allowed` (VaultProxy handles HTTP/SSE only), and fell back to HTTP `POST /v1/responses`.
  2. Forwarding Codex's existing ChatGPT login token to `https://api.openai.com/v1` returned `403` on `GET /v1/models` and `401` on `POST /v1/responses` (ChatGPT OAuth sessions target `chatgpt.com/backend-api/codex`, not `api.openai.com/v1`). Codex with an `OPENAI_API_KEY` remains **`untested`**; forwarding to `chatgpt.com/backend-api/codex` is **`untested`**.
- **CLI flag order note:** pass VaultProxy flags (such as `--upstream`) **before** the agent name (`vaultproxy wrap --upstream <url> claude -- ...`), because `agent_args` uses `argparse.REMAINDER`.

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
