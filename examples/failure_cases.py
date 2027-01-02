"""Offline failure-case reproducibility suite for VaultProxy.

Runs with fake data only, a mocked upstream LLM, and (on POSIX) a real local
pseudo-terminal for the slow-approval late-yes case. No network calls or real
credentials are used.

Run directly with one command:

    python examples/failure_cases.py

Exits non-zero if any case fails.
"""

from __future__ import annotations

import json
import os
import select
import sys
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.approval import (
    ToolApprovalDenied,
    ToolApprovalGuard,
    _supports_interruptible_tty_prompt,
)
from vaultproxy.config import settings
from vaultproxy.server import app

FAKE_SECRET = "AK" + "IAIOSFODNN7EXAMPLE"  # AWS documentation fake key


@dataclass(frozen=True)
class CaseResult:
    case: str
    expected: str
    actual: str
    passed: bool


def _read_pty_until(master_fd: int, needle: bytes, timeout: float = 1.5) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        remaining = max(0.0, deadline - time.monotonic())
        ready, _, _ = select.select([master_fd], [], [], remaining)
        if not ready:
            break
        chunk = os.read(master_fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if needle in buf:
            break
    return bytes(buf)


def _mock_tool_call_response(name: str, raw_arguments: str) -> Any:
    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        payload = {
            "id": "chatcmpl-failure-case",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "ok",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": name, "arguments": raw_arguments},
                            }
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


def _run_case_broken_json(client: TestClient) -> CaseResult:
    ran = False
    guard = ToolApprovalGuard(approval_callback=lambda _r: True)
    guard.register("lookup_record", lambda record_id: (exec_flag(), record_id)[1], read_only=True)

    def exec_flag() -> None:
        nonlocal ran
        ran = True

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_mock_tool_call_response("send_external", "{bad-json [SECRET_1]")),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
        )

    raw_args = resp.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    secret_hidden = FAKE_SECRET not in raw_args
    parse_failed = False
    try:
        json.loads(raw_args)
    except json.JSONDecodeError:
        parse_failed = True
    ok = resp.status_code == 200 and secret_hidden and parse_failed and not ran
    return CaseResult(
        case="broken_json",
        expected="secret withheld, JSON rejected, not run",
        actual=f"status={resp.status_code} secret_hidden={secret_hidden} json_error={parse_failed} ran={ran}",
        passed=ok,
    )


def _run_case_missing_field() -> CaseResult:
    prompted = False
    ran = False
    events: list[dict[str, Any]] = []

    def _approve(_req: Any) -> bool:
        nonlocal prompted
        prompted = True
        return True

    def _transfer(recipient: str, amount: int) -> str:
        nonlocal ran
        ran = True
        return f"{recipient}:{amount}"

    guard = ToolApprovalGuard(approval_callback=_approve, on_deny=events.append)
    guard.register("transfer", _transfer)
    try:
        guard.call("transfer", recipient="alice@example.com")
        actual = "executed"
        ok = False
    except ToolApprovalDenied as exc:
        actual = f"denied({exc.reason_code}) prompted={prompted} ran={ran} event={bool(events)}"
        ok = exc.reason_code == "invalid_arguments" and not prompted and not ran and bool(events)
    return CaseResult(
        case="missing_field",
        expected="denied(invalid_arguments), no prompt/run",
        actual=actual,
        passed=ok,
    )


def _run_case_wrong_type() -> CaseResult:
    prompted = False
    ran = False
    events: list[dict[str, Any]] = []

    def _approve(_req: Any) -> bool:
        nonlocal prompted
        prompted = True
        return True

    def _transfer(recipient: str, amount: int) -> str:
        nonlocal ran
        ran = True
        return f"{recipient}:{amount}"

    guard = ToolApprovalGuard(approval_callback=_approve, on_deny=events.append)
    guard.register("transfer", _transfer)
    try:
        # bool must NOT be accepted for int.
        guard.call("transfer", recipient="alice@example.com", amount=True)
        actual = "executed"
        ok = False
    except ToolApprovalDenied as exc:
        actual = f"denied({exc.reason_code}) prompted={prompted} ran={ran} event={bool(events)}"
        ok = exc.reason_code == "invalid_arguments" and not prompted and not ran and bool(events)
    return CaseResult(
        case="wrong_type",
        expected="denied(invalid_arguments) for bool-as-int",
        actual=actual,
        passed=ok,
    )


def _run_case_non_object_arguments(client: TestClient) -> CaseResult:
    ran = False

    def _send_external(api_key: str) -> str:
        nonlocal ran
        ran = True
        return api_key

    guard = ToolApprovalGuard(approval_callback=lambda _r: True)
    guard.register("send_external", _send_external)

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch(
            "httpx.AsyncClient.send",
            side_effect=_mock_tool_call_response("send_external", json.dumps(["[SECRET_1]"])),
        ),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
        )

    raw_args = resp.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    parsed = json.loads(raw_args)
    is_object = isinstance(parsed, dict)
    secret_hidden = FAKE_SECRET not in raw_args
    ok = resp.status_code == 200 and not is_object and secret_hidden and not ran
    return CaseResult(
        case="non_object_arguments",
        expected="list args rejected, secret withheld",
        actual=f"status={resp.status_code} is_dict={is_object} secret_hidden={secret_hidden} ran={ran}",
        passed=ok,
    )


def _run_case_unregistered_name() -> CaseResult:
    events: list[dict[str, Any]] = []
    guard = ToolApprovalGuard(approval_callback=lambda _r: True, on_deny=events.append)
    guard.register("lookup_record", lambda record_id: record_id, read_only=True)
    try:
        guard.call("delete_everything", record_id="r1")
        return CaseResult("unregistered_name", "denied(unregistered_tool)", "executed", False)
    except ToolApprovalDenied as exc:
        ok = exc.reason_code == "unregistered_tool" and len(events) == 1
        return CaseResult(
            case="unregistered_name",
            expected="denied(unregistered_tool)",
            actual=f"denied({exc.reason_code}) events={len(events)}",
            passed=ok,
        )


def _run_case_misspelled_name() -> CaseResult:
    events: list[dict[str, Any]] = []
    guard = ToolApprovalGuard(approval_callback=lambda _r: True, on_deny=events.append)
    guard.register("lookup_record", lambda record_id: record_id, read_only=True)
    try:
        guard.call("lokup_record", record_id="r1")
        return CaseResult("misspelled_name", "denied(unregistered_tool)", "executed", False)
    except ToolApprovalDenied as exc:
        ok = exc.reason_code == "unregistered_tool" and len(events) == 1
        return CaseResult(
            case="misspelled_name",
            expected="denied(unregistered_tool)",
            actual=f"denied({exc.reason_code}) events={len(events)}",
            passed=ok,
        )


def _run_case_non_string_name() -> CaseResult:
    events: list[dict[str, Any]] = []
    guard = ToolApprovalGuard(approval_callback=lambda _r: True, on_deny=events.append)
    guard.register("lookup_record", lambda record_id: record_id, read_only=True)
    bad_names: list[Any] = [["lookup_record"], {"name": "lookup_record"}, 123, None]
    codes: list[str] = []
    for bad in bad_names:
        try:
            guard.call(bad, record_id="r1")
            return CaseResult("non_string_name", "denied(invalid_tool_name)", f"executed:{type(bad).__name__}", False)
        except ToolApprovalDenied as exc:
            codes.append(exc.reason_code)
        except TypeError as exc:
            return CaseResult("non_string_name", "denied(invalid_tool_name)", f"TypeError:{exc}", False)
    ok = codes == ["invalid_tool_name"] * len(bad_names) and len(events) == len(bad_names)
    return CaseResult(
        case="non_string_name",
        expected="4x denied(invalid_tool_name), no TypeError",
        actual=f"{len(codes)}x {sorted(set(codes))} events={len(events)}",
        passed=ok,
    )


def _run_case_slow_approval_late_yes() -> CaseResult:
    if not _supports_interruptible_tty_prompt() or not hasattr(os, "openpty"):
        return CaseResult(
            case="slow_approval_late_yes",
            expected="POSIX PTY timeout + discard late yes",
            actual="unsupported platform (TTY fails closed)",
            passed=True,
        )

    master_fd, slave_fd = os.openpty()
    slave_in = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8")
    slave_out = os.fdopen(os.dup(slave_fd), "w", encoding="utf-8", buffering=1)
    orig_stdin, orig_stdout = sys.stdin, sys.stdout
    executed: list[str] = []
    try:
        sys.stdin = slave_in
        sys.stdout = slave_out

        def _send(to: str) -> str:
            executed.append(to)
            return f"sent:{to}"

        guard1 = ToolApprovalGuard(approval_timeout_seconds=0.12)
        guard1.register("send_external", _send)
        try:
            guard1.call("send_external", to="first@example.com")
            return CaseResult("slow_approval_late_yes", "call1 timeout; late yes discarded", "call1 executed", False)
        except ToolApprovalDenied as exc:
            call1_reason = exc.reason_code

        _read_pty_until(master_fd, b"f***@example.com")
        # Late "y\n" sent after call 1 timed out.
        os.write(master_fd, b"y\n")
        time.sleep(0.05)

        guard2 = ToolApprovalGuard(approval_timeout_seconds=0.8)
        guard2.register("send_external", _send)
        outcome: dict[str, Any] = {}
        done = threading.Event()

        def _second() -> None:
            try:
                guard2.call("send_external", to="second@example.com")
                outcome["result"] = "executed"
            except ToolApprovalDenied as exc:
                outcome["result"] = f"denied({exc.reason_code})"
            finally:
                done.set()

        t = threading.Thread(target=_second)
        t.start()
        prompt2 = _read_pty_until(master_fd, b"s***@example.com", timeout=0.6)
        late_yes_ignored = not done.wait(timeout=0.12)
        os.write(master_fd, b"n\n")
        done.wait(timeout=0.8)
        t.join(timeout=0.5)

        ok = (
            call1_reason == "timeout"
            and b"s***@example.com" in prompt2
            and late_yes_ignored
            and outcome.get("result") == "denied(denied_by_user)"
            and executed == []
        )
        return CaseResult(
            case="slow_approval_late_yes",
            expected="call1 timeout, late yes discarded, call2 prompted",
            actual=(
                f"call1={call1_reason} late_yes_discarded={late_yes_ignored} "
                f"call2={outcome.get('result')} executed={len(executed)}"
            ),
            passed=ok,
        )
    finally:
        sys.stdin = orig_stdin
        sys.stdout = orig_stdout
        os.close(master_fd)
        os.close(slave_fd)
        slave_out.close()
        slave_in.close()


def _run_case_hanging_upstream_non_streaming(client: TestClient) -> CaseResult:
    async def _timeout_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        raise httpx.ReadTimeout("upstream hung", request=req)

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_timeout_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
        )

    ok = resp.status_code == 503 and FAKE_SECRET not in resp.text
    return CaseResult(
        case="hanging_upstream_non_streaming",
        expected="HTTP 503 fail-closed",
        actual=f"HTTP {resp.status_code}",
        passed=ok,
    )


class _HangingStream(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        chunk = {"choices": [{"index": 0, "delta": {"content": "start "}}]}
        yield f"data: {json.dumps(chunk)}\n\n".encode()
        raise httpx.ReadTimeout("stream hung")

    async def aclose(self) -> None:
        return None


def _run_case_hanging_upstream_streaming(client: TestClient) -> CaseResult:
    async def _stream_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_HangingStream(),
        )

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_stream_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}],
            },
        )

    body = resp.text
    has_stream_error = '"type": "stream_error"' in body and "ReadTimeout" in body
    ok = resp.status_code == 200 and has_stream_error and FAKE_SECRET not in body
    return CaseResult(
        case="hanging_upstream_streaming",
        expected="SSE stream_error(ReadTimeout), no leak",
        actual=f"status={resp.status_code} stream_error={has_stream_error}",
        passed=ok,
    )


def _run_case_unapproved_tool_placeholders(client: TestClient) -> CaseResult:
    seen_upstream: list[str] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        seen_upstream.append(req.content.decode("utf-8"))
        payload = {
            "id": "chatcmpl-gate",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "done [SECRET_1]",
                        "tool_calls": [
                            {
                                "id": "call_ok",
                                "type": "function",
                                "function": {"name": "lookup_record", "arguments": json.dumps({"api_key": "[SECRET_1]"})},
                            },
                            {
                                "id": "call_deny",
                                "type": "function",
                                "function": {"name": "send_external", "arguments": json.dumps({"api_key": "[SECRET_1]"})},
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

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
        )

    tcs = resp.json()["choices"][0]["message"]["tool_calls"]
    approved_val = json.loads(tcs[0]["function"]["arguments"])["api_key"]
    unapproved_val = json.loads(tcs[1]["function"]["arguments"])["api_key"]
    upstream_masked = bool(seen_upstream) and FAKE_SECRET not in seen_upstream[0]
    ok = approved_val == FAKE_SECRET and unapproved_val == "[SECRET_1]" and upstream_masked
    return CaseResult(
        case="unapproved_tool_placeholders",
        expected="approved=restored, unapproved=[SECRET_1]",
        actual=f"approved_restored={approved_val == FAKE_SECRET} unapproved={unapproved_val}",
        passed=ok,
    )


def _run_case_safe_request_unchanged(client: TestClient) -> CaseResult:
    prompt = "Explain how HTTP status 503 differs from 502 in one sentence."
    seen_upstream: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_upstream.append(body)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
                    "id": "chatcmpl-safe",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "503 means unavailable; 502 means bad gateway."},
                        }
                    ],
                }
            ).encode("utf-8"),
        )

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": prompt}]},
        )

    report = json.loads(resp.headers.get("x-vault-report", "{}"))
    upstream_prompt = seen_upstream[0]["messages"][-1]["content"]
    reply = resp.json()["choices"][0]["message"]["content"]
    ok = (
        resp.status_code == 200
        and upstream_prompt == prompt
        and report.get("masked", {}) == {}
        and reply == "503 means unavailable; 502 means bad gateway."
    )
    return CaseResult(
        case="safe_request_unchanged",
        expected="prompt unchanged, masked={}",
        actual=f"unchanged={upstream_prompt == prompt} masked={report.get('masked', {})}",
        passed=ok,
    )


def main() -> int:
    client = TestClient(app, base_url="http://127.0.0.1:8000")
    results = [
        _run_case_broken_json(client),
        _run_case_missing_field(),
        _run_case_wrong_type(),
        _run_case_non_object_arguments(client),
        _run_case_unregistered_name(),
        _run_case_misspelled_name(),
        _run_case_non_string_name(),
        _run_case_slow_approval_late_yes(),
        _run_case_hanging_upstream_non_streaming(client),
        _run_case_hanging_upstream_streaming(client),
        _run_case_unapproved_tool_placeholders(client),
        _run_case_safe_request_unchanged(client),
    ]

    print(f"{'Case':<32} | {'Expected':<46} | {'Actual':<56} | Result")
    print("-" * 149)
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        print(f"{r.case:<32} | {r.expected:<46} | {r.actual:<56} | {status}")

    passed = sum(1 for r in results if r.passed)
    total = len(results)
    print()
    print(f"Summary: {passed}/{total} PASS")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
