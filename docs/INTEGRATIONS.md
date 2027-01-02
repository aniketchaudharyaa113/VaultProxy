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
| Claude Code (`claude`) | Anthropic API / login | `2.1.346` installed | — | untested | untested | untested | — | **untested** (paid call requires approval) |
| Codex CLI (`codex`) | OpenAI API / ChatGPT login | `0.177.4` installed | — | untested | untested | untested | — | **untested** (paid call requires approval) |
| Cursor IDE | OpenAI-compatible override | not installed | — | untested | untested | untested | — | **untested** |
| Continue (VS Code / JetBrains) | OpenAI-compatible `apiBase` | not installed | — | untested | untested | untested | — | **untested** |

How the local Ollama rows were verified: a loopback recording forwarder sat between VaultProxy and `http://127.0.0.1:11434`, capturing the exact outgoing request bytes from VaultProxy using fake data only (`ABCPB1234F`, `alice@example.com`, and a synthetic `ghp_` token built by string concatenation). Zero raw values appeared on the wire or in VaultProxy stdout/stderr; all returned text and tool arguments restored cleanly.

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
