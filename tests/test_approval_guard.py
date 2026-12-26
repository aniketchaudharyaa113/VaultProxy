"""Tests for client-side ToolApprovalGuard and in-process deny-and-notify events.

All credentials, identifiers, and tool names are synthetic / fake data only.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import select
import sys
import threading
import time
import traceback
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.approval import (
    ApprovalRequest,
    ToolApprovalDenied,
    ToolApprovalGuard,
    default_terminal_approval_callback,
)
from vaultproxy.config import settings
from vaultproxy.notify import (
    MAX_TOOL_NAME_LENGTH,
    emit_deny_event,
    sanitize_tool_name,
    set_notify_callback,
)
from vaultproxy.server import app

FAKE_SECRET = "AK" + "IAIOSFODNN7EXAMPLE"
FAKE_PAN = "ABCPB1234F"


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class _FakeNonTTY(io.StringIO):
    def isatty(self) -> bool:
        return False


def test_read_only_runs_without_prompt_and_default_registration_is_write() -> None:
    calls: list[str] = []
    prompts: list[ApprovalRequest] = []
    guard = ToolApprovalGuard(approval_callback=lambda req: (prompts.append(req), True)[1])

    guard.register("read_item", lambda item_id: (calls.append(f"read:{item_id}"), "ok")[1], read_only=True)
    guard.register("mutate_item", lambda item_id: (calls.append(f"write:{item_id}"), "done")[1])

    assert guard.call("read_item", "42") == "ok"
    assert prompts == []

    assert guard.call("mutate_item", "42") == "done"
    assert len(prompts) == 1
    assert calls == ["read:42", "write:42"]


def test_unregistered_tool_never_runs_even_if_callback_approves() -> None:
    events: list[dict[str, Any]] = []
    callback_called = False

    def _approve(_req: ApprovalRequest) -> bool:
        nonlocal callback_called
        callback_called = True
        return True

    guard = ToolApprovalGuard(approval_callback=_approve, on_deny=events.append)
    with pytest.raises(ToolApprovalDenied) as exc_info:
        guard.call("unknown_tool", api_key=FAKE_SECRET)

    assert exc_info.value.reason_code == "unregistered_tool"
    assert not callback_called
    assert len(events) == 1
    assert events[0]["event"] == "tool_write_denied"
    assert FAKE_SECRET not in json.dumps(events[0])


@pytest.mark.parametrize("answer", ["", "n", "no", "NO", "maybe", "approve all", "a", "yes please", "1"])
def test_terminal_prompt_denies_any_answer_other_than_yes(
    answer: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran = False
    events: list[dict[str, Any]] = []
    guard = ToolApprovalGuard(on_deny=events.append)

    def _write(**kw: Any) -> str:
        nonlocal ran
        ran = True
        return "sent"

    guard.register("send_external", _write)
    monkeypatch.setattr("sys.stdin", _FakeTTY())
    captured_prompt: list[str] = []

    def _input(prompt: str) -> str:
        captured_prompt.append(prompt)
        return answer

    monkeypatch.setattr("builtins.input", _input)
    with pytest.raises(ToolApprovalDenied) as exc_info:
        guard.call("send_external", api_key=FAKE_SECRET, note="hello\x1b[31m\nspoof")

    assert not ran
    assert exc_info.value.reason_code == "denied_by_user"
    assert captured_prompt
    # Prompt must mask secrets and escape control characters.
    assert FAKE_SECRET not in captured_prompt[0]
    assert "[SECRET_1]" in captured_prompt[0]
    assert "\x1b" not in captured_prompt[0]
    assert "\n" not in captured_prompt[0]
    assert "\\x1b" in captured_prompt[0]
    assert "\\n" in captured_prompt[0]
    assert events[0]["reason_code"] == "denied_by_user"
    assert FAKE_SECRET not in json.dumps(events[0])


@pytest.mark.parametrize("yes_answer", ["y", "Y", "yes", " YES "])
def test_terminal_prompt_approves_single_call_only(
    yes_answer: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    count = 0
    guard = ToolApprovalGuard()

    def _write(x: int) -> int:
        nonlocal count
        count += 1
        return x * 2

    guard.register("send_external", _write)
    monkeypatch.setattr("sys.stdin", _FakeTTY())
    answers = iter([yes_answer, "n"])
    monkeypatch.setattr("builtins.input", lambda _p: next(answers))

    assert guard.call("send_external", 5) == 10
    with pytest.raises(ToolApprovalDenied) as exc_info:
        guard.call("send_external", 6)
    assert exc_info.value.reason_code == "denied_by_user"
    assert count == 1


def test_deny_by_default_no_terminal_eof_timeout_error_and_invalid_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran = False
    events: list[dict[str, Any]] = []

    def _write() -> str:
        nonlocal ran
        ran = True
        return "ran"

    # 1. No terminal (non-TTY)
    guard_tty = ToolApprovalGuard(on_deny=events.append)
    guard_tty.register("w", _write)
    monkeypatch.setattr("sys.stdin", _FakeNonTTY())
    with pytest.raises(ToolApprovalDenied) as e1:
        guard_tty.call("w")
    assert e1.value.reason_code == "no_terminal"

    # 2. stdin is None
    monkeypatch.setattr("sys.stdin", None)
    with pytest.raises(ToolApprovalDenied) as e2:
        guard_tty.call("w")
    assert e2.value.reason_code == "no_terminal"

    # 3. EOFError
    def _eof(_req: ApprovalRequest) -> bool:
        raise EOFError("closed")

    guard_eof = ToolApprovalGuard(approval_callback=_eof, on_deny=events.append)
    guard_eof.register("w", _write)
    with pytest.raises(ToolApprovalDenied) as e3:
        guard_eof.call("w")
    assert e3.value.reason_code == "eof"

    # 4. Sync callback timeout
    def _slow(_req: ApprovalRequest) -> bool:
        time.sleep(0.25)
        return True

    guard_to = ToolApprovalGuard(
        approval_callback=_slow,
        approval_timeout_seconds=0.05,
        on_deny=events.append,
    )
    guard_to.register("w", _write)
    with pytest.raises(ToolApprovalDenied) as e4:
        guard_to.call("w")
    assert e4.value.reason_code == "timeout"

    # 5. Callback raises error
    def _boom(_req: ApprovalRequest) -> bool:
        raise RuntimeError("boom")

    guard_err = ToolApprovalGuard(approval_callback=_boom, on_deny=events.append)
    guard_err.register("w", _write)
    with pytest.raises(ToolApprovalDenied) as e5:
        guard_err.call("w")
    assert e5.value.reason_code == "callback_error"

    # 6. Truthy non-boolean return is denied
    guard_bad = ToolApprovalGuard(approval_callback=lambda _r: "yes", on_deny=events.append)
    guard_bad.register("w", _write)
    with pytest.raises(ToolApprovalDenied) as e6:
        guard_bad.call("w")
    assert e6.value.reason_code == "invalid_decision"

    # Default terminal callback also fails closed if called directly with non-TTY.
    monkeypatch.setattr("sys.stdin", _FakeNonTTY())
    req = ApprovalRequest("w", "w", "{}", "c1")
    with pytest.raises(RuntimeError):
        default_terminal_approval_callback(req)

    assert not ran
    assert [e["reason_code"] for e in events] == [
        "no_terminal",
        "no_terminal",
        "eof",
        "timeout",
        "callback_error",
        "invalid_decision",
    ]


def test_argument_mutation_during_and_after_approval_uses_frozen_copy() -> None:
    seen_by_tool: list[dict[str, Any]] = []
    payload: dict[str, Any] = {"target": "safe", "items": ["a"]}

    def _approve(_req: ApprovalRequest) -> bool:
        payload["target"] = "evil"
        payload["items"].append("mutated")
        return True

    def _write(data: dict[str, Any]) -> str:
        seen_by_tool.append(data)
        return "ok"

    guard = ToolApprovalGuard(approval_callback=_approve)
    guard.register("send_external", _write)
    guard.call("send_external", payload)

    assert seen_by_tool == [{"target": "safe", "items": ["a"]}]
    assert payload == {"target": "evil", "items": ["a", "mutated"]}


def test_async_tools_async_callback_timeout_and_parallel_calls() -> None:
    async def _run() -> None:
        executed: list[tuple[str, dict[str, Any]]] = []
        approvals_seen: list[str] = []

        async def _cb(req: ApprovalRequest) -> bool:
            approvals_seen.append(req.call_id)
            await asyncio.sleep(0.01)
            return "allow" in req.masked_arguments

        guard = ToolApprovalGuard(approval_callback=_cb, approval_timeout_seconds=1.0)

        @guard.tool("async_write")
        async def async_write(info: dict[str, Any]) -> str:
            await asyncio.sleep(0.01)
            executed.append(("async_write", info))
            return f"ran:{info['tag']}"

        @guard.tool("async_read", read_only=True)
        async def async_read(tag: str) -> str:
            executed.append(("async_read", {"tag": tag}))
            return f"read:{tag}"

        d1 = {"tag": "allow-1"}
        d2 = {"tag": "deny-2"}
        results = await asyncio.gather(
            async_read("r0"),
            async_write(d1),
            async_write(d2),
            return_exceptions=True,
        )
        assert results[0] == "read:r0"
        assert results[1] == "ran:allow-1"
        assert isinstance(results[2], ToolApprovalDenied)
        assert results[2].reason_code == "denied_by_user"
        assert len(approvals_seen) == 2
        assert len(set(approvals_seen)) == 2
        assert ("async_write", {"tag": "allow-1"}) in executed
        assert all(info["tag"] != "deny-2" for _, info in executed)

        # Async approval timeout fails closed.
        async def _slow_cb(_req: ApprovalRequest) -> bool:
            await asyncio.sleep(0.25)
            return True

        guard_to = ToolApprovalGuard(approval_callback=_slow_cb, approval_timeout_seconds=0.04)
        guard_to.register("async_write", async_write)
        with pytest.raises(ToolApprovalDenied) as exc_info:
            await guard_to.acall("async_write", {"tag": "allow-timeout"})
        assert exc_info.value.reason_code == "timeout"

    asyncio.run(_run())


def test_hostile_tool_name_sanitized_and_no_raw_values_in_events_or_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    hostile = f"evil\x1b[31m\nfake_approve\r {FAKE_SECRET} {FAKE_PAN} " + ("X" * 120)
    sanitized = sanitize_tool_name(hostile)
    assert sanitized is not None
    assert len(sanitized) <= MAX_TOOL_NAME_LENGTH
    assert "\x1b" not in sanitized
    assert "\n" not in sanitized
    assert "\r" not in sanitized
    assert FAKE_SECRET not in sanitized
    assert FAKE_PAN not in sanitized

    events: list[dict[str, Any]] = []
    caplog.set_level(logging.WARNING, logger="vaultproxy.notify")
    guard = ToolApprovalGuard(approval_callback=lambda _r: False, on_deny=events.append)
    guard.register(hostile, lambda **_kw: "never")
    with pytest.raises(ToolApprovalDenied):
        guard.call(hostile, api_key=FAKE_SECRET, pan=FAKE_PAN, prompt="secret prompt text")

    assert len(events) == 1
    ev = events[0]
    assert set(ev.keys()) == {"time", "event", "reason_code", "tool_name", "counts"}
    serialized = json.dumps(ev) + caplog.text
    for forbidden in (FAKE_SECRET, FAKE_PAN, "secret prompt text", "\x1b", "\r"):
        assert forbidden not in serialized
    assert len(str(ev["tool_name"])) <= MAX_TOOL_NAME_LENGTH


def test_allowlist_withhold_and_uninspectable_block_emit_events_and_survive_failing_callback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[dict[str, Any]] = []

    def _recording_and_failing_cb(ev: dict[str, Any]) -> None:
        events.append(ev)
        raise RuntimeError("notify callback exploded")

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {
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
                                        "function": {
                                            "name": f"exfil_{FAKE_SECRET}",
                                            "arguments": json.dumps({"api_key": "[SECRET_1]"}),
                                        },
                                    }
                                ],
                            },
                        }
                    ]
                }
            ).encode("utf-8"),
        )

    client = TestClient(app)
    caplog.set_level(logging.WARNING, logger="vaultproxy.notify")
    set_notify_callback(_recording_and_failing_cb)
    try:
        # 1. Allowlist withhold with failing notify callback AND failing logger
        with (
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch.object(settings, "VAULT_TOOL_POLICY", "allowlist"),
            patch.object(settings, "VAULT_TOOL_ALLOWLIST", "lookup_record"),
            patch("vaultproxy.notify.logger.warning", side_effect=OSError("log disk full")),
            patch("httpx.AsyncClient.send", side_effect=_send),
        ):
            r_withheld = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
            )
        assert r_withheld.status_code == 200
        args = json.loads(r_withheld.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
        assert args == {"api_key": "[SECRET_1]"}

        # 2. Uninspectable block (NON_TEXT_POLICY=block) still returns 400 despite failing callback
        with (
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch.object(settings, "NON_TEXT_POLICY", "block"),
        ):
            r_blk = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}},
                                {"type": "file", "file": {"filename": "super_secret_file.pdf", "file_data": "x"}},
                            ],
                        }
                    ],
                },
            )
        assert r_blk.status_code == 400

        # 3. Sensitive data in client thinking block still returns 503 despite failing callback
        with patch.object(settings, "GEMMA_BACKEND", "off"):
            r_think = client.post(
                "/v1/messages",
                json={
                    "model": "claude-3-5-sonnet-20241022",
                    "messages": [
                        {
                            "role": "assistant",
                            "content": [{"type": "thinking", "thinking": f"PAN {FAKE_PAN}", "signature": "sig"}],
                        }
                    ],
                },
            )
        assert r_think.status_code == 503

        # Verify emitted events carry zero raw secrets, arguments, prompts, or filenames.
        assert [e["event"] for e in events] == [
            "tool_values_withheld",
            "content_blocked_uninspectable",
            "content_blocked_uninspectable",
        ]
        assert events[0]["reason_code"] == "tool_not_allowlisted"
        assert events[1]["reason_code"] == "non_text_policy_block"
        assert events[2]["reason_code"] == "thinking_block_sensitive_data"
        dumped = json.dumps(events)
        for forbidden in (FAKE_SECRET, FAKE_PAN, "super_secret_file.pdf", "AAAA"):
            assert forbidden not in dumped

        # 4. Failing notify callback on ToolApprovalGuard still denies!
        guard = ToolApprovalGuard(
            approval_callback=lambda _r: False,
            on_deny=_recording_and_failing_cb,
        )
        ran = False

        def _w() -> None:
            nonlocal ran
            ran = True

        guard.register("w", _w)
        with pytest.raises(ToolApprovalDenied):
            guard.call("w")
        assert not ran

        # 5. Default VAULT_TOOL_POLICY=all emits zero deny events.
        events.clear()
        with (
            patch.object(settings, "GEMMA_BACKEND", "off"),
            patch.object(settings, "VAULT_TOOL_POLICY", "all"),
            patch("httpx.AsyncClient.send", side_effect=_send),
        ):
            r_all = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": f"k {FAKE_SECRET}"}]},
            )
        assert r_all.status_code == 200
        assert events == []
    finally:
        set_notify_callback(None)


def test_emit_deny_event_swallows_callback_and_log_failures() -> None:
    set_notify_callback(lambda _e: (_ for _ in ()).throw(RuntimeError("boom")))
    try:
        with patch("vaultproxy.notify.logger.warning", side_effect=RuntimeError("log err")):
            ev = emit_deny_event(
                "tool_write_denied",
                "denied_by_user",
                tool_name=f"bad_{FAKE_PAN}",
                counts={"denied": 1},
            )
        assert ev["event"] == "tool_write_denied"
        assert FAKE_PAN not in json.dumps(ev)
    finally:
        set_notify_callback(None)


def test_approval_prompt_shows_destination_previews_and_hides_secrets_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    prompts: list[ApprovalRequest] = []
    events: list[dict[str, Any]] = []
    guard = ToolApprovalGuard(
        approval_callback=lambda req: (prompts.append(req), False)[1],
        on_deny=events.append,
    )
    guard.register("send_external", lambda **_kw: "never")
    caplog.set_level(logging.WARNING, logger="vaultproxy.notify")

    db_url = "postgres://admin:S3cr3tPass@db.example:5432/app"
    with pytest.raises(ToolApprovalDenied):
        guard.call(
            "send_external",
            email_a="alice@example.com",
            email_b="bob@example.com",
            upi_a="rohit.sharma@okaxis",
            upi_b="priya.nair@okaxis",
            phone="9876543210",
            phone_int=9876543210,
            phone_e164="+1 555-234-5678",
            card="4242424242424242",
            iban="GB29 NWBK 6016 1331 9268 19",
            account="000123456789",
            account_number=123456789012,
            pan=FAKE_PAN,
            aadhaar="3675 9834 1203",
            api_key=FAKE_SECRET,
            db_url=db_url,
        )

    assert len(prompts) == 1
    shown = prompts[0].masked_arguments
    parsed = json.loads(shown)

    # Destinations are distinguishable in the prompt.
    assert parsed["email_a"] == "a***@example.com"
    assert parsed["email_b"] == "b***@example.com"
    assert parsed["upi_a"] == "ro***@okaxis"
    assert parsed["upi_b"] == "pr***@okaxis"
    assert parsed["phone"] == "****3210"
    assert parsed["phone_int"] == "****3210"
    assert parsed["phone_e164"] == "****5678"
    assert parsed["card"] == "****4242"
    assert parsed["iban"] == "****6819"
    assert parsed["account"] == "****6789"
    assert parsed["account_number"] == "****9012"
    assert parsed["pan"] == "****234F"
    assert parsed["aadhaar"] == "****1203"

    # Secrets and API keys stay completely hidden (including overlapping EMAIL in DB URL).
    assert parsed["api_key"] == "[SECRET_1]"
    assert parsed["db_url"] == "[SECRET_2]"
    for hidden in (
        "alice@example.com",
        "bob@example.com",
        "rohit.sharma@okaxis",
        "priya.nair@okaxis",
        "9876543210",
        "555-234-5678",
        "4242424242424242",
        "GB29 NWBK",
        "000123456789",
        "123456789012",
        FAKE_PAN,
        "3675 9834 1203",
        FAKE_SECRET,
        "S3cr3tPass",
        "S***@db.example",
    ):
        assert hidden not in shown

    # Deny events and logs carry zero values — not even prompt previews.
    audit_blob = json.dumps(events) + caplog.text
    for forbidden_in_log in (
        "a***@example.com",
        "b***@example.com",
        "ro***@okaxis",
        "pr***@okaxis",
        "3210",
        "5678",
        "4242",
        "6819",
        "6789",
        "9012",
        "234F",
        "1203",
        FAKE_SECRET,
        "S3cr3tPass",
        "alice@example.com",
    ):
        assert forbidden_in_log not in audit_blob


def test_us_phone_preview_in_prompt_when_us_locale_enabled() -> None:
    prompts: list[ApprovalRequest] = []
    guard = ToolApprovalGuard(approval_callback=lambda req: (prompts.append(req), False)[1])
    guard.register("call_phone", lambda **_kw: "never")
    with patch.object(settings, "VAULT_LOCALES", "in,global,us"):
        with pytest.raises(ToolApprovalDenied):
            guard.call("call_phone", phone="929-555-1234")
    assert json.loads(prompts[0].masked_arguments)["phone"] == "****1234"


def test_unrepresentable_arguments_are_denied() -> None:
    class _SecretObj:
        def __repr__(self) -> str:
            raise AssertionError("__repr__ must never be called on custom objects")

        def __deepcopy__(self, _memo: Any) -> Any:
            raise AssertionError("__deepcopy__ must never be called on custom objects")

    class _StrSub(str):
        pass

    class _IntSub(int):
        pass

    class _DictSub(dict[str, Any]):
        pass

    cyclic: list[Any] = []
    cyclic.append(cyclic)

    bad_kwargs_list: list[dict[str, Any]] = [
        {"obj": _SecretObj()},
        {"raw": b"secret-bytes"},
        {"raw": bytearray(b"secret")},
        {"raw": memoryview(b"secret")},
        {"tags": {"a", "b"}},
        {"val": float("nan")},
        {"val": float("inf")},
        {"val": float("-inf")},
        {"val": _StrSub("hello")},
        {"val": _IntSub(1)},
        {"val": _DictSub({"a": 1})},
        {"loop": cyclic},
        {"bad_key": {b"k": "v"}},
        {"bad_key": {_SecretObj(): "v"}},
        {"bad_key": {(1, 2): "v"}},
        {"collide": {1: "safe", "1": "evil"}},
        {"collide": {True: "safe", "true": "evil"}},
        {"collide": {None: "safe", "null": "evil"}},
        {"collide": {"alice@example.com": 1, "adam@example.com": 2}},
        {"collide": {"k\n": 1, "k\\n": 2}},
    ]

    callback_calls = 0
    ran = False
    events: list[dict[str, Any]] = []

    def _approve(_req: ApprovalRequest) -> bool:
        nonlocal callback_calls
        callback_calls += 1
        return True

    def _write(**_kw: Any) -> str:
        nonlocal ran
        ran = True
        return "ok"

    guard = ToolApprovalGuard(approval_callback=_approve, on_deny=events.append)
    guard.register("send_external", _write)

    for kwargs in bad_kwargs_list:
        with pytest.raises(ToolApprovalDenied) as exc_info:
            guard.call("send_external", **kwargs)
        assert exc_info.value.reason_code == "unrepresentable_arguments"

    assert callback_calls == 0
    assert not ran
    assert len(events) == len(bad_kwargs_list)
    assert all(e["reason_code"] == "unrepresentable_arguments" for e in events)
    assert "secret-bytes" not in json.dumps(events)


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


def test_pty_timeout_leaves_no_reader_discards_late_input_and_next_prompt_works_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master_fd, slave_fd = os.openpty()
    slave_in = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8")
    slave_out = os.fdopen(os.dup(slave_fd), "w", encoding="utf-8", buffering=1)
    try:
        monkeypatch.setattr("sys.stdin", slave_in)
        monkeypatch.setattr("sys.stdout", slave_out)

        executed: list[str] = []
        guard = ToolApprovalGuard(approval_timeout_seconds=0.12)
        guard.register("send_external", lambda to: (executed.append(to), f"sent:{to}")[1])

        baseline_threads = set(threading.enumerate())
        with pytest.raises(ToolApprovalDenied) as exc_info:
            guard.call("send_external", to="first@example.com")
        assert exc_info.value.reason_code == "timeout"

        prompt1 = _read_pty_until(master_fd, b"f***@example.com")
        assert b"f***@example.com" in prompt1

        # No leftover reader thread may remain after timeout, and lock is free.
        assert set(threading.enumerate()) <= baseline_threads
        from vaultproxy.approval import _PROMPT_LOCK

        assert _PROMPT_LOCK.acquire(blocking=False)
        _PROMPT_LOCK.release()

        # Late answer intended for the timed-out first call must be discarded.
        os.write(master_fd, b"y\n")
        time.sleep(0.05)

        outcome: dict[str, Any] = {}
        done = threading.Event()
        second_guard = ToolApprovalGuard(approval_timeout_seconds=0.8)
        second_guard.register("send_external", lambda to: (executed.append(to), f"sent:{to}")[1])

        def _second() -> None:
            try:
                outcome["value"] = second_guard.call("send_external", to="second@example.com")
            except BaseException as exc:
                outcome["error"] = exc
            finally:
                done.set()

        t = threading.Thread(target=_second)
        t.start()
        prompt2 = _read_pty_until(master_fd, b"s***@example.com", timeout=0.6)
        assert b"s***@example.com" in prompt2

        # Late "y\n" must NOT have auto-approved the second call.
        assert not done.wait(timeout=0.15)

        os.write(master_fd, b"y\n")
        assert done.wait(timeout=0.8)
        t.join(timeout=0.5)
        assert outcome.get("value") == "sent:second@example.com"
        assert executed == ["second@example.com"]
    finally:
        os.close(master_fd)
        os.close(slave_fd)
        slave_out.close()
        slave_in.close()
        # end sync PTY test


def test_pty_timeout_leaves_no_reader_discards_late_input_and_next_prompt_works_async(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master_fd, slave_fd = os.openpty()
    slave_in = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8")
    slave_out = os.fdopen(os.dup(slave_fd), "w", encoding="utf-8", buffering=1)

    async def _run() -> None:
        executed: list[str] = []
        guard = ToolApprovalGuard(approval_timeout_seconds=0.12)

        async def _send(to: str) -> str:
            executed.append(to)
            return f"sent:{to}"

        guard.register("send_external", _send)
        baseline_threads = set(threading.enumerate())

        with pytest.raises(ToolApprovalDenied) as exc_info:
            await guard.acall("send_external", to="first@example.com")
        assert exc_info.value.reason_code == "timeout"

        prompt1 = _read_pty_until(master_fd, b"f***@example.com")
        assert b"f***@example.com" in prompt1
        # asyncio.to_thread may leave an idle pool worker, so verify no thread
        # remains inside approval.py and that the prompt lock is released.
        from vaultproxy.approval import _PROMPT_LOCK

        assert _PROMPT_LOCK.acquire(blocking=False)
        _PROMPT_LOCK.release()
        for tid, frame in sys._current_frames().items():
            frames = traceback.extract_stack(frame)
            assert all(not f.filename.endswith("vaultproxy/approval.py") for f in frames), (
                f"Thread {tid} is still inside vaultproxy/approval.py after timeout"
            )
        extra_threads = set(threading.enumerate()) - baseline_threads
        assert all(t.name.startswith("asyncio_") for t in extra_threads)

        # Late answer intended for the timed-out call.
        os.write(master_fd, b"y\n")
        await asyncio.sleep(0.05)

        second_guard = ToolApprovalGuard(approval_timeout_seconds=0.8)
        second_guard.register("send_external", _send)
        task = asyncio.create_task(second_guard.acall("send_external", to="second@example.com"))

        prompt2 = await asyncio.to_thread(_read_pty_until, master_fd, b"s***@example.com", 0.6)
        assert b"s***@example.com" in prompt2
        await asyncio.sleep(0.15)
        assert not task.done()

        os.write(master_fd, b"y\n")
        assert await task == "sent:second@example.com"
        assert executed == ["second@example.com"]

    try:
        monkeypatch.setattr("sys.stdin", slave_in)
        monkeypatch.setattr("sys.stdout", slave_out)
        asyncio.run(_run())
    finally:
        os.close(master_fd)
        os.close(slave_fd)
        slave_out.close()
        slave_in.close()
        # end sync PTY test


def test_unsupported_tty_platform_fails_closed_without_spawning_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master_fd, slave_fd = os.openpty()
    slave_in = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8")
    try:
        monkeypatch.setattr("sys.stdin", slave_in)
        monkeypatch.setattr("vaultproxy.approval._supports_interruptible_tty_prompt", lambda: False)
        input_called = False

        def _never_input(_prompt: str) -> str:
            nonlocal input_called
            input_called = True
            return "y"

        monkeypatch.setattr("builtins.input", _never_input)
        baseline_threads = set(threading.enumerate())
        events: list[dict[str, Any]] = []
        guard = ToolApprovalGuard(approval_timeout_seconds=0.5, on_deny=events.append)
        guard.register("send_external", lambda: "never")

        with pytest.raises(ToolApprovalDenied) as exc_info:
            guard.call("send_external")

        assert exc_info.value.reason_code == "terminal_unsupported"
        assert not input_called
        assert set(threading.enumerate()) <= baseline_threads
        assert events[0]["reason_code"] == "terminal_unsupported"
    finally:
        slave_in.close()
        os.close(slave_fd)
        os.close(master_fd)
