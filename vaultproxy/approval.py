"""Client-side human approval guard for tool execution.

VaultProxy itself cannot execute or stop client tools, so tool approval lives
where tools run. Wrap tools in ``ToolApprovalGuard``:

- Every registered tool is treated as a ``write`` unless registered with
  ``read_only=True``.
- Unregistered tools never run.
- Write calls require explicit per-call approval (no "approve all").
- Arguments are deep-copied before approval and executed from that copy so
  mutations during or after approval cannot alter what runs.
- Sync and async tools are supported.
- Any error, timeout, EOF, missing terminal, non-True decision, or answer
  other than ``y`` / ``yes`` fails closed and emits a structured deny event.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import queue
import sys
import threading
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.notify import NotifyCallback, emit_deny_event, sanitize_tool_name
from vaultproxy.vault import RequestVault

ApprovalCallback = Callable[["ApprovalRequest"], Any]

_PROMPT_LOCK = threading.Lock()


class ToolApprovalDenied(PermissionError):
    """Raised when a tool call is blocked by ``ToolApprovalGuard``."""

    def __init__(
        self,
        tool_name: str | None,
        reason_code: str,
        event: dict[str, Any],
    ) -> None:
        self.tool_name = tool_name
        self.reason_code = reason_code
        self.event = event
        label = tool_name or "<unknown>"
        super().__init__(f"Tool call denied ({label}): {reason_code}")


@dataclass(frozen=True)
class ApprovalRequest:
    """Sanitized single-call approval prompt payload."""

    tool_name: str
    display_tool_name: str
    masked_arguments: str
    call_id: str


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    fn: Callable[..., Any]
    mode: Literal["read", "write"]


def _escape_control_chars(text: str) -> str:
    """Escape ASCII and Unicode control/format characters for safe terminal output."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F or unicodedata.category(ch).startswith("C"):
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _mask_and_escape_str(value: str, vault: RequestVault) -> str:
    try:
        spans = merge_spans(run_rule_detectors(value))
        masked = vault.mask_text(value, spans) if spans else value
    except Exception:
        masked = "[REDACTED]"
    return _escape_control_chars(masked)


def _mask_obj_for_display(obj: Any, vault: RequestVault) -> Any:
    if isinstance(obj, str):
        return _mask_and_escape_str(obj, vault)
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, dict):
        return {
            _mask_and_escape_str(str(k), vault): _mask_obj_for_display(v, vault)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_mask_obj_for_display(item, vault) for item in obj]
    return _mask_and_escape_str(repr(obj), vault)


def format_masked_arguments(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    """Format arguments with sensitive values masked and control chars escaped."""
    vault = RequestVault()
    payload: Any = {"args": list(args), "kwargs": kwargs} if args else kwargs
    masked = _mask_obj_for_display(payload, vault)
    return json.dumps(masked, ensure_ascii=True, sort_keys=True)


class _NoTerminalError(RuntimeError):
    """Raised internally when no interactive terminal is available."""


def default_terminal_approval_callback(request: ApprovalRequest) -> bool:
    """Prompt on an interactive terminal; deny unless user types ``y`` or ``yes``."""
    stdin = sys.stdin
    if stdin is None:
        raise _NoTerminalError("stdin is unavailable")
    try:
        is_tty = bool(stdin.isatty())
    except Exception as exc:
        raise _NoTerminalError("stdin is not a terminal") from exc
    if not is_tty:
        raise _NoTerminalError("stdin is not a terminal")

    prompt = (
        f"Approve write tool '{request.display_tool_name}' "
        f"with arguments {request.masked_arguments}? [y/N]: "
    )
    with _PROMPT_LOCK:
        answer = input(prompt)
    return answer.strip().lower() in ("y", "yes")


def _run_sync_callback_with_timeout(
    callback: ApprovalCallback,
    request: ApprovalRequest,
    timeout: float | None,
) -> tuple[bool, str]:
    """Execute a sync approval callback in a daemon thread so hangs fail closed."""
    if callback is default_terminal_approval_callback:
        stdin = sys.stdin
        if stdin is None:
            return False, "no_terminal"
        try:
            if not stdin.isatty():
                return False, "no_terminal"
        except Exception:
            return False, "no_terminal"

    result_q: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

    def _worker() -> None:
        try:
            decision = callback(request)
            result_q.put(("ok", decision))
        except _NoTerminalError:
            result_q.put(("no_terminal", None))
        except EOFError:
            result_q.put(("eof", None))
        except TimeoutError:
            result_q.put(("timeout", None))
        except Exception:
            result_q.put(("callback_error", None))

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    try:
        status, value = result_q.get(timeout=timeout)
    except queue.Empty:
        return False, "timeout"

    if status != "ok":
        return False, status
    if value is True:
        return True, "approved"
    if value is False:
        return False, "denied_by_user"
    return False, "invalid_decision"


class ToolApprovalGuard:
    """Wrap client-side tools with fail-closed per-call human approval."""

    def __init__(
        self,
        *,
        approval_callback: ApprovalCallback | None = None,
        approval_timeout_seconds: float | None = 60.0,
        on_deny: NotifyCallback | None = None,
    ) -> None:
        if approval_timeout_seconds is not None and approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be positive or None.")
        self._tools: dict[str, RegisteredTool] = {}
        self._approval_callback: ApprovalCallback = (
            default_terminal_approval_callback
            if approval_callback is None
            else approval_callback
        )
        self._timeout = approval_timeout_seconds
        self._on_deny = on_deny

    def register(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        read_only: bool = False,
    ) -> None:
        """Register a tool. Every tool is a write unless ``read_only=True``."""
        if not isinstance(name, str) or not name:
            raise ValueError("Tool name must be a non-empty string.")
        mode: Literal["read", "write"] = "read" if read_only else "write"
        self._tools[name] = RegisteredTool(name=name, fn=fn, mode=mode)

    def tool(
        self,
        name: str,
        *,
        read_only: bool = False,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator that registers a sync or async tool and returns a guarded wrapper."""

        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(name, fn, read_only=read_only)
            if inspect.iscoroutinefunction(fn):

                async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return await self.acall(name, *args, **kwargs)

                return _async_wrapper

            def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                return self.call(name, *args, **kwargs)

            return _sync_wrapper

        return _decorator

    def _deny(self, tool_name: str, reason_code: str) -> ToolApprovalDenied:
        event = emit_deny_event(
            "tool_write_denied",
            reason_code,
            tool_name=tool_name,
            counts={"denied": 1},
            callback=self._on_deny,
        )
        safe_name = sanitize_tool_name(tool_name)
        return ToolApprovalDenied(safe_name, reason_code, event)

    def _snapshot(
        self, tool_name: str, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        try:
            snap = copy.deepcopy((args, kwargs))
        except Exception as exc:
            raise self._deny(tool_name, "argument_copy_error") from exc
        return snap

    def _build_request(
        self,
        tool_name: str,
        frozen_args: tuple[Any, ...],
        frozen_kwargs: dict[str, Any],
    ) -> ApprovalRequest:
        display_name = _mask_and_escape_str(tool_name, RequestVault())
        if len(display_name) > 64:
            display_name = display_name[:64]
        masked_args = format_masked_arguments(frozen_args, frozen_kwargs)
        return ApprovalRequest(
            tool_name=tool_name,
            display_tool_name=display_name,
            masked_arguments=masked_args,
            call_id=uuid.uuid4().hex[:12],
        )

    def call(self, tool_name: str, *args: Any, **kwargs: Any) -> Any:
        """Execute a registered sync tool after enforcing approval for writes."""
        registered = self._tools.get(tool_name)
        if registered is None:
            raise self._deny(tool_name, "unregistered_tool")
        if inspect.iscoroutinefunction(registered.fn):
            raise TypeError(f"Tool '{tool_name}' is async; use await guard.acall(...).")

        frozen_args, frozen_kwargs = self._snapshot(tool_name, args, kwargs)
        if registered.mode == "write":
            req = self._build_request(tool_name, frozen_args, frozen_kwargs)
            if inspect.iscoroutinefunction(self._approval_callback):
                raise TypeError("Async approval callback requires await guard.acall(...).")
            approved, reason = _run_sync_callback_with_timeout(
                self._approval_callback, req, self._timeout
            )
            if not approved:
                raise self._deny(tool_name, reason)

        return registered.fn(*frozen_args, **frozen_kwargs)

    async def acall(self, tool_name: str, *args: Any, **kwargs: Any) -> Any:
        """Execute a registered sync or async tool after enforcing approval for writes."""
        registered = self._tools.get(tool_name)
        if registered is None:
            raise self._deny(tool_name, "unregistered_tool")

        frozen_args, frozen_kwargs = self._snapshot(tool_name, args, kwargs)
        if registered.mode == "write":
            req = self._build_request(tool_name, frozen_args, frozen_kwargs)
            if inspect.iscoroutinefunction(self._approval_callback):
                try:
                    decision = await asyncio.wait_for(
                        self._approval_callback(req), timeout=self._timeout
                    )
                except _NoTerminalError:
                    raise self._deny(tool_name, "no_terminal") from None
                except EOFError:
                    raise self._deny(tool_name, "eof") from None
                except TimeoutError:
                    raise self._deny(tool_name, "timeout") from None
                except Exception:
                    raise self._deny(tool_name, "callback_error") from None
                if decision is True:
                    approved, reason = True, "approved"
                elif decision is False:
                    approved, reason = False, "denied_by_user"
                else:
                    approved, reason = False, "invalid_decision"
            else:
                approved, reason = await asyncio.to_thread(
                    _run_sync_callback_with_timeout,
                    self._approval_callback,
                    req,
                    self._timeout,
                )
            if not approved:
                raise self._deny(tool_name, reason)

        if inspect.iscoroutinefunction(registered.fn):
            return await registered.fn(*frozen_args, **frozen_kwargs)
        result = registered.fn(*frozen_args, **frozen_kwargs)
        if inspect.isawaitable(result):
            return await result
        return result
