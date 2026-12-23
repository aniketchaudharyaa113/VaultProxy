#!/usr/bin/env python3
"""Minimal OpenAI Python SDK example routed through VaultProxy.

Start VaultProxy first (synthetic demo upstream example):
  Terminal 1: python3 -m uvicorn demo.mock_upstream:app --port 8001
  Terminal 2: UPSTREAM_BASE_URL=http://127.0.0.1:8001 vaultproxy run --port 8000

Required / optional environment variables:
  VAULTPROXY_URL   Base URL of your running VaultProxy (default: http://127.0.0.1:8000/v1)
  VAULT_AUTH_TOKEN Bearer token if configured on VaultProxy (optional in development)
  UPSTREAM_MODEL   Model name expected by your upstream (default: gpt-4o)

Requires: pip install openai
Uses synthetic / fake PII only.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    try:
        from openai import OpenAI
    except ImportError:
        print(
            "Install the OpenAI SDK first: pip install openai",
            file=sys.stderr,
        )
        return 1

    base_url = os.getenv("VAULTPROXY_URL", "http://127.0.0.1:8000/v1")
    api_key = os.getenv("VAULT_AUTH_TOKEN", "local-dev-token")
    model = os.getenv("UPSTREAM_MODEL", "gpt-4o")

    client = OpenAI(base_url=base_url, api_key=api_key)

    prompt = (
        "Synthetic customer check: PAN ABCPB1234F, "
        "Aadhaar 3675 9834 1203, mobile 9876543210."
    )

    # Non-streaming request using with_raw_response so we can inspect X-Vault-Report
    raw = client.chat.completions.with_raw_response.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
    )
    print("X-Vault-Report:", raw.headers.get("x-vault-report", "(missing)"))
    if warning := raw.headers.get("x-vault-warning"):
        print("X-Vault-Warning:", warning)
    completion = raw.parse()
    print("Restored reply:", completion.choices[0].message.content)

    # Streaming SSE request (split tokens are buffered and restored transparently)
    print("\nStreaming reply: ", end="", flush=True)
    stream = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        stream=True,
    )
    for chunk in stream:
        delta = chunk.choices[0].delta.content if chunk.choices else None
        if delta:
            print(delta, end="", flush=True)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
