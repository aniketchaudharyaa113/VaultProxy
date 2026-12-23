"""Minimal LangChain ChatOpenAI example routed through VaultProxy (synthetic data only).

Requires: pip install langchain-openai
Start VaultProxy + mock upstream first:
    python3 -m uvicorn demo.mock_upstream:app --port 8001
    UPSTREAM_BASE_URL=http://127.0.0.1:8001 vaultproxy run --port 8000
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    try:
        from langchain_openai import ChatOpenAI
    except ImportError:
        print("Install langchain-openai first: pip install langchain-openai", file=sys.stderr)
        return 1

    base_url = os.getenv("VAULTPROXY_URL", "http://127.0.0.1:8000/v1")
    api_key = os.getenv("VAULT_AUTH_TOKEN", "local-dev-unused")

    llm = ChatOpenAI(
        model="gpt-4o-mini",
        base_url=base_url,
        api_key=api_key,
        streaming=False,
    )
    msg = llm.invoke(
        "Repeat this synthetic test ID: PAN ABCPB1234F, email alice.tester@example.com."
    )
    print(msg.content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
