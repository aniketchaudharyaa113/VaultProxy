"""Offline demo of VaultProxy's per-tool restore gate.

Run directly with one command (uses fake data and an in-memory mock model; no
network calls or files are touched; defaults to allowlist with lookup_record
when both env vars are unset):

    python examples/tool_gate_demo.py

Deny-all CI run (explicit env vars override the defaults):

    VAULT_TOOL_POLICY=allowlist VAULT_TOOL_ALLOWLIST="" \\
        python examples/tool_gate_demo.py --non-interactive
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

# Default to allowlist with lookup_record when both env vars are unset;
# explicit env vars always override.
if "VAULT_TOOL_POLICY" not in os.environ and "VAULT_TOOL_ALLOWLIST" not in os.environ:
    os.environ["VAULT_TOOL_POLICY"] = "allowlist"
    os.environ["VAULT_TOOL_ALLOWLIST"] = "lookup_record"

from vaultproxy.approval import ToolApprovalDenied, ToolApprovalGuard  # noqa: E402
from vaultproxy.config import settings  # noqa: E402
from vaultproxy.restore import is_tool_restore_allowed  # noqa: E402
from vaultproxy.server import app  # noqa: E402

FAKE_API_KEY = "AK" + "IAIOSFODNN7EXAMPLE"  # RFC/AWS documentation fake key


def _make_mock_upstream(captured_upstream: list[dict[str, Any]]) -> Any:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        sent = json.loads(req.content.decode("utf-8"))
        captured_upstream.append(sent)
        payload = {
            "id": "chatcmpl-demo-gate",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Processed request for [SECRET_1].",
                        "tool_calls": [
                            {
                                "id": "call_read_1",
                                "type": "function",
                                "function": {
                                    "name": "lookup_record",
                                    "arguments": json.dumps({"api_key": "[SECRET_1]"}),
                                },
                            },
                            {
                                "id": "call_write_1",
                                "type": "function",
                                "function": {
                                    "name": "send_external",
                                    "arguments": json.dumps({"api_key": "[SECRET_1]"}),
                                },
                            },
                        ],
                    },
                }
            ],
        }
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )

    return _send


def run_demo(*, non_interactive: bool = False) -> int:
    captured_upstream: list[dict[str, Any]] = []
    recorded_args: dict[str, str] = {}
    deny_events: list[dict[str, Any]] = []

    guard = ToolApprovalGuard(
        approval_callback=(lambda _req: False) if non_interactive else None,
        on_deny=deny_events.append,
    )

    def lookup_record(*, api_key: str) -> str:
        recorded_args["lookup_record"] = api_key
        return "ok"

    def send_external(*, api_key: str) -> str:
        recorded_args["send_external"] = api_key
        return "ok"

    guard.register("lookup_record", lookup_record, read_only=True)
    guard.register("send_external", send_external)  # default: write

    client = TestClient(app, base_url="http://127.0.0.1:8000")

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_make_mock_upstream(captured_upstream)),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": f"Look up account and notify partner using fake key {FAKE_API_KEY}",
                    }
                ],
                "stream": False,
            },
        )

    if resp.status_code != 200:
        print(f"ERROR: proxy returned HTTP {resp.status_code}", file=sys.stderr)
        return 1

    upstream_text = json.dumps(captured_upstream[0])
    upstream_ok = FAKE_API_KEY not in upstream_text and "[SECRET_1]" in upstream_text
    msg = resp.json()["choices"][0]["message"]
    report = json.loads(resp.headers.get("x-vault-report", "{}"))

    print(
        f"Policy: VAULT_TOOL_POLICY={settings.VAULT_TOOL_POLICY} "
        f"VAULT_TOOL_ALLOWLIST={settings.VAULT_TOOL_ALLOWLIST!r}"
    )
    print(f"Upstream leaked fake key: {'NO' if upstream_ok else 'YES'}")
    print(f"X-Vault-Report tools_withheld: {report.get('tools_withheld')}")
    print()
    print(f"{'Tool':<16} | {'Approved':<8} | {'Received':<30} | {'Client Run':<24} | Status")
    print("-" * 94)

    all_ok = upstream_ok and (msg.get("content") == f"Processed request for {FAKE_API_KEY}.")
    for tc in msg.get("tool_calls", []):
        name = tc["function"]["name"]
        args = json.loads(tc["function"]["arguments"])
        val = str(args.get("api_key", ""))
        approved = is_tool_restore_allowed(name)
        expected = FAKE_API_KEY if approved else "[SECRET_1]"
        tool_ok = val == expected
        try:
            guard.call(name, **args)
            run_label = "executed"
        except ToolApprovalDenied as exc:
            run_label = f"denied ({exc.reason_code})"
        status = "PASS" if tool_ok else "FAIL"
        all_ok = all_ok and tool_ok
        shown = "fake key (restored)" if val == FAKE_API_KEY else val
        print(f"{name:<16} | {str(approved):<8} | {shown:<30} | {run_label:<24} | {status}")

    print()
    if deny_events:
        print(
            "Deny events: "
            + ", ".join(f"{e['event']}:{e['reason_code']}" for e in deny_events)
        )
    print(f"Overall: {'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline VaultProxy per-tool restore gate demo")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Deny all client-side write tool confirmations without prompting.",
    )
    args = parser.parse_args(argv)
    return run_demo(non_interactive=args.non_interactive)


if __name__ == "__main__":
    raise SystemExit(main())
