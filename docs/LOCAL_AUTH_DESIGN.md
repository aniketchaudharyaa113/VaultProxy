# Local Caller Authorization Design

Status: Phase 1 (`vaultproxy start` and `PASS_THROUGH_CLIENT_AUTH` loopback enforcement).

## Goal

A developer on a laptop should be protected within two minutes via `vaultproxy start --provider <name>`:

- No `.env` file to create or edit.
- The app keeps its own provider API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`; Ollama needs none).
- The only change in the app is pointing the base URL at `http://127.0.0.1:<port>/v1` (or `http://127.0.0.1:<port>` for Anthropic).

## Trust Boundaries & Controls

### 1. Remote network attackers — Loopback bind enforcement

- `vaultproxy start` binds `127.0.0.1` by default and refuses any non-loopback `--host` (`0.0.0.0`, `::`, LAN IPs, hostnames) unconditionally, with no override flag.
- `vaultproxy run` refuses any non-loopback `--host` whenever `PASS_THROUGH_CLIENT_AUTH=true`, even if `--allow-unauthenticated-bind` is passed.
- At request time, `_build_upstream_headers()` in `vaultproxy/server.py` checks both `VAULT_SERVER_BIND_HOST` and the ASGI socket address `request.scope["server"]` (not the spoofable HTTP `Host` header). If the listener is not loopback, client `Authorization`, `x-api-key`, and `api-key` headers are never forwarded upstream.
- `vaultproxy start` sets `VAULT_IGNORE_DOTENV=1` and clears `UPSTREAM_API_KEY` so an unrelated `.env` in the current folder cannot silently switch keys, enable `VAULT_ALLOWED_HOSTS`, or change the profile.

### 2. Websites, CSRF, and DNS rebinding — `Host`, `Origin`, `Sec-Fetch-Site`, `Content-Type`

- `vaultproxy start` leaves `VAULT_ALLOWED_HOSTS` empty (strict loopback only: `127.0.0.1`, `localhost`, `::1`).
- Middleware in `vaultproxy/server.py` blocks:
  - Foreign or malformed `Host` headers (`HTTP 403`; `/health` and `/healthz` exempt for probes).
  - Cross-site `Sec-Fetch-Site: cross-site` browser requests (`HTTP 403`).
  - Missing-match, cross-port, `null`, or duplicate `Origin` headers (`HTTP 403`).
  - Non-JSON `POST` bodies on LLM routes (`HTTP 415`).
- This stops a random web page in the developer's browser from calling `http://127.0.0.1:8000` or reading responses via DNS rebinding.

### 3. Other local OS users and same-machine processes — Explicit trade-off

**What loopback + Host/Origin does NOT stop:** on a shared or multi-user machine (or when untrusted software runs under another local OS user), TCP `127.0.0.1:<port>` is reachable by any local process on the host.

Because `vaultproxy start` runs without `VAULT_AUTH_TOKEN` so the app does not have to swap its API key:

- Another local process could send requests using **its own** key through your proxy (it does not gain access to *your* provider key, because `vaultproxy start` stores no `UPSTREAM_API_KEY`).
- Another local process could read unauthenticated counts-only endpoints such as `GET /stats` (no raw values are exposed).
- Another local process cannot bypass the `Host`/`Origin` check from a browser, though a native CLI client on the same machine can set `Host: 127.0.0.1:<port>`.

**Why we accept this trade-off for `vaultproxy start`:** single-developer workstations are the two-minute onboarding case. Removing the local token swap avoids forcing users to edit `.env` or copy a provider key into a second file.

**Mitigation on shared or multi-user hosts:**

1. Use `vaultproxy init` instead of `vaultproxy start`.
2. Set a strong `VAULT_AUTH_TOKEN` (`>= 24` characters) and keep `VAULT_PROFILE=production`.
3. If forwarding client keys alongside VaultProxy auth, send the VaultProxy token in `VAULT_AUTH_HEADER` (`x-vault-auth-token` by default); VaultProxy strips that header and rejects requests if `VAULT_AUTH_TOKEN` ever appears in forwarded headers.
4. Unix domain sockets with `0600` filesystem permissions are not implemented yet and would be the stronger local-user isolation mechanism in a future phase.
5. Note on tool restores: `vaultproxy start` runs in `development` profile (so `VAULT_TOOL_POLICY` defaults to `all` with a startup warning). Use `vaultproxy init --preset agent-safe` for `allowlist` tool gating and destination checks.
