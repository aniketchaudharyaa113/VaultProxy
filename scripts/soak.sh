#!/usr/bin/env bash
# Time-bounded synthetic soak runner wrapping scripts/load_check.py.
# Usage:
#   bash scripts/soak.sh [URL] [CONCURRENCY] [DURATION_SECONDS] [JSON_OUT]
#
# Uses synthetic data only and prints/writes counts + latency percentiles (no PII).

set -euo pipefail

URL="${1:-http://127.0.0.1:8000/v1/chat/completions}"
CONCURRENCY="${2:-10}"
DURATION="${3:-10}"
JSON_OUT="${4:-}"

PYTHON_BIN="python3"
if [[ -x ".venv/bin/python" ]]; then
  PYTHON_BIN=".venv/bin/python"
fi

ARGS=(
  scripts/load_check.py
  --url "${URL}"
  --levels "${CONCURRENCY}"
  --duration "${DURATION}"
)
if [[ -n "${VAULT_AUTH_TOKEN:-}" ]]; then
  ARGS+=(--token "${VAULT_AUTH_TOKEN}")
fi
if [[ -n "${JSON_OUT}" ]]; then
  ARGS+=(--json-out "${JSON_OUT}")
fi

exec "${PYTHON_BIN}" "${ARGS[@]}"
