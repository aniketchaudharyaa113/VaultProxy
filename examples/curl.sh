#!/usr/bin/env bash
# Minimal curl examples (non-streaming and SSE streaming) through VaultProxy.
#
# Start VaultProxy first (synthetic demo upstream example):
#   Terminal 1: python3 -m uvicorn demo.mock_upstream:app --port 8001
#   Terminal 2: UPSTREAM_BASE_URL=http://127.0.0.1:8001 vaultproxy run --port 8000
#
# Environment variables:
#   VAULTPROXY_URL   Default: http://127.0.0.1:8000
#   VAULT_AUTH_TOKEN Optional in development; required in VAULT_PROFILE=production
#   UPSTREAM_MODEL   Default: gpt-4o
#
# Uses synthetic / fake PII only.

set -euo pipefail

BASE_URL="${VAULTPROXY_URL:-http://127.0.0.1:8000}"
MODEL="${UPSTREAM_MODEL:-gpt-4o}"

AUTH_ARGS=()
if [[ -n "${VAULT_AUTH_TOKEN:-}" ]]; then
  AUTH_ARGS+=(-H "Authorization: Bearer ${VAULT_AUTH_TOKEN}")
fi

echo "=== Non-streaming request (inspect X-Vault-Report header) ==="
curl -sS -D - "${BASE_URL%/}/v1/chat/completions" \
  -H "Content-Type: application/json" \
  "${AUTH_ARGS[@]}" \
  -d "{
    \"model\": \"${MODEL}\",
    \"messages\": [{
      \"role\": \"user\",
      \"content\": \"Synthetic check: PAN ABCPB1234F, Aadhaar 3675 9834 1203, Visa 4111 1111 1111 1111.\"
    }]
  }"
echo ""
echo ""
echo "=== Streaming SSE request ==="
curl -sS --no-buffer "${BASE_URL%/}/v1/chat/completions" \
  -H "Content-Type: application/json" \
  "${AUTH_ARGS[@]}" \
  -d "{
    \"model\": \"${MODEL}\",
    \"stream\": true,
    \"messages\": [{
      \"role\": \"user\",
      \"content\": \"Synthetic stream check: PAN ABCPB1234F and UPI sample@oksbi.\"
    }]
  }"
echo ""
