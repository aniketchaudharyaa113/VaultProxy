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
- The default terminal prompt shows distinguishable previews for destinations
  (email: first letter + full domain; UPI: first two characters + handle;
  phone, card, account, PAN, Aadhaar: last 4 characters), keeps secrets and
  API keys fully hidden, escapes control characters, and denies arguments that
  cannot be represented faithfully (custom objects, bytes, colliding keys).
- On POSIX terminals (Linux/macOS), prompt timeouts use ``select`` +
  ``termios.tcflush`` so no blocked reader thread remains and late input is
  discarded; platforms without interruptible TTY support (e.g. Windows) fail
  closed with ``terminal_unsupported``.
- Any error, timeout, EOF, missing/unsupported terminal, non-True decision, or
  answer other than ``y`` / ``yes`` fails closed and emits a structured deny
  event containing no values or previews.
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import copy
import errno
import functools
import inspect
import io
import json
import math
import os
import queue
import re
import sys
import threading
import time
import types
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

from vaultproxy.detectors import Span
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.notify import NotifyCallback, emit_deny_event, sanitize_tool_name
from vaultproxy.vault import RequestVault

_select: Any
_termios: Any
try:
    import select as _select
except ImportError:  # pragma: no cover - platform fallback
    _select = None
try:
    import termios as _termios
except ImportError:  # pragma: no cover - platform fallback
    _termios = None

ApprovalCallback = Callable[["ApprovalRequest"], Any]
ValidatorCallback = Callable[[tuple[Any, ...], dict[str, Any]], bool]

_PROMPT_LOCK = threading.Lock()
_ORIGINAL_INPUT = builtins.input
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()
_SUPPORTED_SCALAR_TYPES = (str, int, float, bool, type(None))

_LAST4_PREVIEW_TYPES = frozenset(
    {
        "MOBILE",
        "PHONE_E164",
        "US_PHONE",
        "CARD",
        "IBAN",
        "PAN",
        "AADHAAR",
    }
)
_ACCOUNT_KEY_RE = re.compile(
    r"^(?:(?:bank|dest|destination|recipient|source|from|to|beneficiary|payer|payee)_)?(?:account|acct)(?:_(?:no|num|number|id))?$"
)
_ACCOUNT_VAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .\-]*[A-Za-z0-9]$")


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


class ToolExecutionTimeout(TimeoutError):
    """Raised when an async tool exceeds its execution timeout.

    The action may already have taken effect before or after cancellation, so
    callers must treat the outcome as unknown and must not blindly retry.
    """

    def __init__(
        self,
        tool_name: str | None,
        timeout_seconds: float,
        event: dict[str, Any],
    ) -> None:
        self.tool_name = tool_name
        self.timeout_seconds = timeout_seconds
        self.outcome = "unknown"
        self.event = event
        label = tool_name or "<unknown>"
        super().__init__(
            f"Tool '{label}' execution timed out after {timeout_seconds}s: "
            "outcome unknown (the action may already have happened; do not retry blindly)."
        )


def _consume_task_exception(task: asyncio.Task[Any]) -> None:
    _BACKGROUND_TASKS.discard(task)
    if not task.cancelled():
        with contextlib.suppress(Exception):
            task.exception()


def _is_supported_annotation(ann: Any) -> bool:
    if ann is None or ann in _SUPPORTED_SCALAR_TYPES:
        return True
    if ann is list or ann is dict:
        return True
    origin = get_origin(ann)
    args = get_args(ann)
    if origin is Union or origin is types.UnionType:
        return bool(args) and all(_is_supported_annotation(a) for a in args)
    if origin is list:
        return len(args) == 0 or (len(args) == 1 and _is_supported_annotation(args[0]))
    if origin is dict:
        return len(args) == 0 or (
            len(args) == 2
            and _is_supported_annotation(args[0])
            and _is_supported_annotation(args[1])
        )
    return False


def _matches_annotation(value: Any, ann: Any) -> bool:
    if ann is None or ann is type(None):
        return value is None
    if ann is bool:
        return type(value) is bool
    if ann is int:
        return type(value) is int
    if ann is float:
        return type(value) is float
    if ann is str:
        return type(value) is str
    if ann is list:
        return type(value) is list
    if ann is dict:
        return type(value) is dict

    origin = get_origin(ann)
    args = get_args(ann)
    if origin is Union or origin is types.UnionType:
        return any(_matches_annotation(value, a) for a in args)
    if origin is list:
        if type(value) is not list:
            return False
        if not args:
            return True
        return all(_matches_annotation(item, args[0]) for item in value)
    if origin is dict:
        if type(value) is not dict:
            return False
        if not args:
            return True
        key_t, val_t = args
        return all(
            _matches_annotation(k, key_t) and _matches_annotation(v, val_t)
            for k, v in value.items()
        )
    return False


def _compile_tool_signature(
    name: str,
    fn: Callable[..., Any],
    *,
    has_validator: bool,
) -> tuple[inspect.Signature, dict[str, Any]]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Tool '{name}' signature cannot be inspected.") from exc

    target = inspect.unwrap(fn)
    hints: dict[str, Any] = {}
    hints_error: Exception | None = None
    try:
        hints = get_type_hints(target)
    except Exception as exc:
        hints_error = exc

    param_types: dict[str, Any] = {}
    for param_name, param in sig.parameters.items():
        if param.annotation is inspect.Parameter.empty:
            continue
        if param_name in hints:
            ann = hints[param_name]
        elif hints_error is not None:
            if isinstance(param.annotation, str):
                if has_validator:
                    continue
                raise ValueError(
                    f"Tool '{name}' parameter '{param_name}' annotation cannot be resolved."
                ) from hints_error
            ann = param.annotation
        else:
            ann = param.annotation

        if _is_supported_annotation(ann):
            param_types[param_name] = ann
        elif not has_validator:
            raise ValueError(
                f"Tool '{name}' parameter '{param_name}' uses unsupported annotation "
                f"{ann!r}; add a custom validator or use str/int/float/bool/list/dict/Optional/Union."
            )
    return sig, param_types


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    fn: Callable[..., Any]
    mode: Literal["read", "write"]
    signature: inspect.Signature
    param_types: dict[str, Any]
    validator: ValidatorCallback | None = None
    execution_timeout_seconds: float | None = None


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


class _UnrepresentableArgumentError(ValueError):
    """Raised when a tool argument cannot be displayed faithfully in the prompt."""


class _TerminalUnsupportedError(RuntimeError):
    """Raised when interruptible TTY prompting is unavailable on this platform."""


def _supports_interruptible_tty_prompt() -> bool:
    return sys.platform != "win32" and _select is not None and _termios is not None


def _flush_tty_input(fd: int) -> None:
    if _termios is not None:
        try:
            _termios.tcflush(fd, _termios.TCIFLUSH)
        except Exception:
            pass


def _is_account_key(key_name: str | None) -> bool:
    if not key_name:
        return False
    normalized = key_name.strip().lower().replace("-", "_")
    return bool(_ACCOUNT_KEY_RE.fullmatch(normalized))


def _detect_merged_spans_protecting_secrets(text: str) -> list[Span]:
    orig_spans = run_rule_detectors(text)
    shadow = text.replace("_", " ")
    shadow_spans = run_rule_detectors(shadow) if shadow != text else []
    raw_spans = [*orig_spans, *shadow_spans]
    merged = merge_spans(raw_spans)
    if not merged:
        return []
    secret_ranges = [(s.start, s.end) for s in raw_spans if s.type == "SECRET"]
    if not secret_ranges:
        return merged
    protected: list[Span] = []
    for sp in merged:
        if sp.type != "SECRET" and any(
            s_start < sp.end and s_end > sp.start for s_start, s_end in secret_ranges
        ):
            protected.append(
                Span(
                    start=sp.start,
                    end=sp.end,
                    type="SECRET",
                    source=sp.source,
                    score=sp.score,
                )
            )
        else:
            protected.append(sp)
    return protected


def _preview_span(span_type: str, raw: str, vault: RequestVault) -> str:
    if span_type == "EMAIL":
        local, sep, domain = raw.rpartition("@")
        if sep and local and domain:
            return f"{local[0]}***@{domain}"
    elif span_type == "UPI_ID":
        local, sep, handle = raw.rpartition("@")
        if sep and local and handle:
            return f"{local[:2]}***@{handle}"
    elif span_type in _LAST4_PREVIEW_TYPES:
        compact = "".join(ch for ch in raw if ch.isalnum())
        if len(compact) > 4:
            return f"****{compact[-4:]}"
    return vault.get_or_create_token(raw, span_type)


def _format_bare_account_preview(value: str) -> str | None:
    stripped = value.strip()
    if not _ACCOUNT_VAL_RE.fullmatch(stripped):
        return None
    compact = "".join(ch for ch in stripped if ch.isalnum())
    if len(compact) <= 4 or sum(ch.isdigit() for ch in compact) < 4:
        return None
    return f"****{compact[-4:]}"


def _mask_and_escape_str(value: str, vault: RequestVault) -> str:
    try:
        spans = _detect_merged_spans_protecting_secrets(value)
        masked = vault.mask_text(value, spans) if spans else value
    except Exception:
        masked = "[REDACTED]"
    return _escape_control_chars(masked)


def _mask_and_escape_str_for_prompt(
    value: str,
    vault: RequestVault,
    *,
    key_name: str | None = None,
) -> str:
    try:
        spans = _detect_merged_spans_protecting_secrets(value)
        if spans:
            parts: list[str] = []
            cursor = 0
            for sp in spans:
                parts.append(value[cursor : sp.start])
                parts.append(_preview_span(sp.type, value[sp.start : sp.end], vault))
                cursor = sp.end
            parts.append(value[cursor:])
            masked = "".join(parts)
        elif _is_account_key(key_name):
            acct_preview = _format_bare_account_preview(value)
            masked = acct_preview if acct_preview is not None else value
        else:
            masked = value
    except Exception:
        masked = "[REDACTED]"
    return _escape_control_chars(masked)


def _mask_int_for_prompt(
    value: int,
    vault: RequestVault,
    *,
    key_name: str | None = None,
) -> int | str:
    text = str(value)
    try:
        spans = _detect_merged_spans_protecting_secrets(text)
        if len(spans) == 1 and spans[0].start == 0 and spans[0].end == len(text):
            return _escape_control_chars(_preview_span(spans[0].type, text, vault))
        if not spans and _is_account_key(key_name):
            acct_preview = _format_bare_account_preview(text)
            if acct_preview is not None:
                return _escape_control_chars(acct_preview)
    except Exception:
        return "[REDACTED]"
    return value


def _display_dict_key(key: Any, vault: RequestVault) -> str:
    if key is None:
        return "null"
    key_type = type(key)
    if key_type is bool:
        return "true" if key else "false"
    if key_type is int:
        rendered = _mask_int_for_prompt(key, vault)
        return rendered if isinstance(rendered, str) else str(rendered)
    if key_type is float:
        if not math.isfinite(key):
            raise _UnrepresentableArgumentError("non-finite float dict key")
        return str(key)
    if key_type is str:
        return _mask_and_escape_str_for_prompt(key, vault)
    raise _UnrepresentableArgumentError(f"unsupported dict key type: {key_type.__name__}")


def _assert_faithful_types(obj: Any, _active: set[int] | None = None) -> None:
    """Reject unrepresentable values before ``copy.deepcopy`` runs custom hooks."""
    if obj is None:
        return
    obj_type = type(obj)
    if obj_type is bool or obj_type is int or obj_type is str:
        return
    if obj_type is float:
        if not math.isfinite(obj):
            raise _UnrepresentableArgumentError("non-finite float argument")
        return
    if _active is None:
        _active = set()
    if obj_type is dict:
        obj_id = id(obj)
        if obj_id in _active:
            raise _UnrepresentableArgumentError("cyclic dict argument")
        _active.add(obj_id)
        try:
            for k, v in obj.items():
                if k is not None and type(k) not in (bool, int, float, str):
                    raise _UnrepresentableArgumentError(
                        f"unsupported dict key type: {type(k).__name__}"
                    )
                if type(k) is float and not math.isfinite(k):
                    raise _UnrepresentableArgumentError("non-finite float dict key")
                _assert_faithful_types(v, _active)
        finally:
            _active.remove(obj_id)
        return
    if obj_type is list or obj_type is tuple:
        obj_id = id(obj)
        if obj_id in _active:
            raise _UnrepresentableArgumentError("cyclic sequence argument")
        _active.add(obj_id)
        try:
            for item in obj:
                _assert_faithful_types(item, _active)
        finally:
            _active.remove(obj_id)
        return
    raise _UnrepresentableArgumentError(f"unsupported argument type: {obj_type.__name__}")


def _mask_obj_for_display(
    obj: Any,
    vault: RequestVault,
    *,
    key_name: str | None = None,
    _active: set[int] | None = None,
) -> Any:
    if obj is None:
        return None
    obj_type = type(obj)
    if obj_type is bool:
        return obj
    if obj_type is int:
        return _mask_int_for_prompt(obj, vault, key_name=key_name)
    if obj_type is float:
        if not math.isfinite(obj):
            raise _UnrepresentableArgumentError("non-finite float argument")
        return obj
    if obj_type is str:
        return _mask_and_escape_str_for_prompt(obj, vault, key_name=key_name)

    if _active is None:
        _active = set()

    if obj_type is dict:
        obj_id = id(obj)
        if obj_id in _active:
            raise _UnrepresentableArgumentError("cyclic dict argument")
        _active.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in obj.items():
                display_key = _display_dict_key(k, vault)
                if display_key in out:
                    raise _UnrepresentableArgumentError("dict keys collide after conversion")
                child_key = k if type(k) is str else None
                out[display_key] = _mask_obj_for_display(
                    v, vault, key_name=child_key, _active=_active
                )
            return out
        finally:
            _active.remove(obj_id)

    if obj_type is list or obj_type is tuple:
        obj_id = id(obj)
        if obj_id in _active:
            raise _UnrepresentableArgumentError("cyclic sequence argument")
        _active.add(obj_id)
        try:
            return [_mask_obj_for_display(item, vault, _active=_active) for item in obj]
        finally:
            _active.remove(obj_id)

    raise _UnrepresentableArgumentError(f"unsupported argument type: {obj_type.__name__}")


def format_masked_arguments(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    """Format arguments with destination previews, secrets hidden, and control chars escaped.

    Raises ``_UnrepresentableArgumentError`` when any argument cannot be shown
    faithfully (custom objects, bytes, subclasses, non-finite floats, cycles, or
    dict keys that collide after conversion).
    """
    vault = RequestVault()
    payload: Any = {"args": list(args), "kwargs": kwargs} if args else kwargs
    masked = _mask_obj_for_display(payload, vault)
    return json.dumps(masked, ensure_ascii=True, sort_keys=True, allow_nan=False)


class _NoTerminalError(RuntimeError):
    """Raised internally when no interactive terminal is available."""


def _format_prompt_text(request: ApprovalRequest) -> str:
    return (
        f"Approve write tool '{request.display_tool_name}' "
        f"with arguments {request.masked_arguments}? [y/N]: "
    )


def _prompt_posix_tty(
    request: ApprovalRequest,
    timeout: float | None,
) -> tuple[bool, str]:
    """Read one approval line from a POSIX TTY without spawning a reader thread."""
    stdin = sys.stdin
    stdout = sys.stdout
    if stdin is None or stdout is None:
        return False, "no_terminal"
    try:
        if not stdin.isatty():
            return False, "no_terminal"
        fd = stdin.fileno()
        if not os.isatty(fd):
            return False, "no_terminal"
    except Exception:
        return False, "no_terminal"

    deadline = None if timeout is None else time.monotonic() + timeout
    remaining: float | None
    if deadline is None:
        acquired = _PROMPT_LOCK.acquire()
    else:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, "timeout"
        acquired = _PROMPT_LOCK.acquire(timeout=remaining)
    if not acquired:
        return False, "timeout"

    try:
        if deadline is not None and deadline - time.monotonic() <= 0:
            return False, "timeout"
        _flush_tty_input(fd)
        try:
            stdout.write(_format_prompt_text(request))
            stdout.flush()
        except Exception:
            return False, "callback_error"

        buf = bytearray()
        while True:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _flush_tty_input(fd)
                    try:
                        stdout.write("\n")
                        stdout.flush()
                    except Exception:
                        pass
                    return False, "timeout"
            else:
                remaining = None
            try:
                ready, _, _ = _select.select([fd], [], [], remaining)
            except InterruptedError:
                continue
            except OSError:
                return False, "callback_error"
            if not ready:
                _flush_tty_input(fd)
                try:
                    stdout.write("\n")
                    stdout.flush()
                except Exception:
                    pass
                return False, "timeout"
            try:
                chunk = os.read(fd, 1)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EIO:
                    return False, "eof"
                return False, "callback_error"
            if not chunk:
                if not buf:
                    return False, "eof"
                break
            if chunk in (b"\n", b"\r"):
                break
            buf.extend(chunk)

        answer = buf.decode("utf-8", errors="replace").strip().lower()
        return (True, "approved") if answer in ("y", "yes") else (False, "denied_by_user")
    finally:
        _PROMPT_LOCK.release()


def _prompt_with_monkeypatched_input(request: ApprovalRequest) -> bool:
    prompt = _format_prompt_text(request)
    with _PROMPT_LOCK:
        answer = input(prompt)
    return answer.strip().lower() in ("y", "yes")


def _run_terminal_prompt(
    request: ApprovalRequest,
    timeout: float | None,
) -> tuple[bool, str]:
    stdin = sys.stdin
    if stdin is None:
        return False, "no_terminal"
    try:
        is_tty = bool(stdin.isatty())
    except Exception:
        return False, "no_terminal"
    if not is_tty:
        return False, "no_terminal"

    try:
        fd = stdin.fileno()
        is_real_tty = os.isatty(fd)
    except (AttributeError, io.UnsupportedOperation, ValueError, OSError):
        is_real_tty = False

    if is_real_tty:
        if not _supports_interruptible_tty_prompt():
            return False, "terminal_unsupported"
        if builtins.input is not _ORIGINAL_INPUT:
            return _run_sync_callback_with_timeout(
                _prompt_with_monkeypatched_input, request, timeout
            )
        return _prompt_posix_tty(request, timeout)

    if builtins.input is not _ORIGINAL_INPUT:
        return _run_sync_callback_with_timeout(
            _prompt_with_monkeypatched_input, request, timeout
        )
    if not _supports_interruptible_tty_prompt():
        return False, "terminal_unsupported"
    return False, "no_terminal"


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

    try:
        fd = stdin.fileno()
        is_real_tty = os.isatty(fd)
    except (AttributeError, io.UnsupportedOperation, ValueError, OSError):
        is_real_tty = False

    if is_real_tty:
        if not _supports_interruptible_tty_prompt():
            raise _TerminalUnsupportedError(
                "interruptible TTY prompt is unsupported on this platform"
            )
        if builtins.input is not _ORIGINAL_INPUT:
            return _prompt_with_monkeypatched_input(request)
        approved, reason = _prompt_posix_tty(request, timeout=None)
        if approved:
            return True
        if reason == "no_terminal":
            raise _NoTerminalError("terminal is unavailable")
        if reason == "eof":
            raise EOFError("stdin closed")
        if reason == "callback_error":
            raise OSError("terminal prompt failed")
        return False

    if builtins.input is not _ORIGINAL_INPUT:
        return _prompt_with_monkeypatched_input(request)
    if not _supports_interruptible_tty_prompt():
        raise _TerminalUnsupportedError(
            "interruptible TTY prompt is unsupported on this platform"
        )
    raise _NoTerminalError("stdin has no terminal file descriptor")


def _run_sync_callback_with_timeout(
    callback: ApprovalCallback,
    request: ApprovalRequest,
    timeout: float | None,
) -> tuple[bool, str]:
    """Execute a sync approval callback in a daemon thread so hangs fail closed."""
    if callback is default_terminal_approval_callback:
        return _run_terminal_prompt(request, timeout)

    result_q: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

    def _worker() -> None:
        try:
            decision = callback(request)
            result_q.put(("ok", decision))
        except _NoTerminalError:
            result_q.put(("no_terminal", None))
        except _TerminalUnsupportedError:
            result_q.put(("terminal_unsupported", None))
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
        execution_timeout_seconds: float | None = None,
        on_deny: NotifyCallback | None = None,
    ) -> None:
        if approval_timeout_seconds is not None and approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be positive or None.")
        if execution_timeout_seconds is not None and execution_timeout_seconds <= 0:
            raise ValueError("execution_timeout_seconds must be positive or None.")
        self._tools: dict[str, RegisteredTool] = {}
        self._approval_callback: ApprovalCallback = (
            default_terminal_approval_callback
            if approval_callback is None
            else approval_callback
        )
        self._timeout = approval_timeout_seconds
        self._execution_timeout = execution_timeout_seconds
        self._on_deny = on_deny

    def register(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        read_only: bool = False,
        validator: ValidatorCallback | None = None,
        execution_timeout_seconds: float | None = None,
    ) -> None:
        """Register a tool. Every tool is a write unless ``read_only=True``.

        Parameters with unsupported annotations fail registration unless a
        custom ``validator`` is supplied. Unannotated parameters are not
        type-checked. ``execution_timeout_seconds`` is for async tools only.
        """
        if not isinstance(name, str) or not name:
            raise ValueError("Tool name must be a non-empty string.")
        if not callable(fn):
            raise TypeError("Tool handler must be callable.")
        if execution_timeout_seconds is not None:
            if execution_timeout_seconds <= 0:
                raise ValueError("execution_timeout_seconds must be positive or None.")
            if not inspect.iscoroutinefunction(fn):
                raise ValueError(
                    "execution_timeout_seconds is supported for async tools only."
                )
        sig, param_types = _compile_tool_signature(
            name, fn, has_validator=(validator is not None)
        )
        mode: Literal["read", "write"] = "read" if read_only else "write"
        self._tools[name] = RegisteredTool(
            name=name,
            fn=fn,
            mode=mode,
            signature=sig,
            param_types=param_types,
            validator=validator,
            execution_timeout_seconds=execution_timeout_seconds,
        )

    def tool(
        self,
        name: str,
        *,
        read_only: bool = False,
        validator: ValidatorCallback | None = None,
        execution_timeout_seconds: float | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator that registers a sync or async tool and returns a guarded wrapper."""

        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(
                name,
                fn,
                read_only=read_only,
                validator=validator,
                execution_timeout_seconds=execution_timeout_seconds,
            )
            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    return await self.acall(name, *args, **kwargs)

                return _async_wrapper

            @functools.wraps(fn)
            def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                return self.call(name, *args, **kwargs)

            return _sync_wrapper

        return _decorator

    def _deny(self, tool_name: Any, reason_code: str) -> ToolApprovalDenied:
        event = emit_deny_event(
            "tool_write_denied",
            reason_code,
            tool_name=tool_name,
            counts={"denied": 1},
            callback=self._on_deny,
        )
        safe_name = sanitize_tool_name(tool_name)
        return ToolApprovalDenied(safe_name, reason_code, event)

    def _validate_call(
        self,
        registered: RegisteredTool,
        frozen_args: tuple[Any, ...],
        frozen_kwargs: dict[str, Any],
    ) -> None:
        try:
            bound = registered.signature.bind(*frozen_args, **frozen_kwargs)
        except TypeError as exc:
            raise self._deny(registered.name, "invalid_arguments") from exc
        bound.apply_defaults()

        for param_name, param in registered.signature.parameters.items():
            if param_name not in registered.param_types:
                continue
            ann = registered.param_types[param_name]
            val = bound.arguments[param_name]
            if param.kind is inspect.Parameter.VAR_POSITIONAL:
                ok = all(_matches_annotation(item, ann) for item in val)
            elif param.kind is inspect.Parameter.VAR_KEYWORD:
                ok = all(_matches_annotation(v, ann) for v in val.values())
            else:
                ok = _matches_annotation(val, ann)
            if not ok:
                raise self._deny(registered.name, "invalid_arguments")

        if registered.validator is not None:
            try:
                v_args, v_kwargs = copy.deepcopy((frozen_args, frozen_kwargs))
                decision = registered.validator(v_args, v_kwargs)
            except Exception as exc:
                raise self._deny(registered.name, "validator_error") from exc
            if decision is True:
                return
            if decision is False:
                raise self._deny(registered.name, "validation_failed")
            raise self._deny(registered.name, "invalid_validator_result")

    def _snapshot(
        self,
        tool_name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        require_faithful: bool = False,
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        if require_faithful:
            try:
                _assert_faithful_types(args)
                _assert_faithful_types(kwargs)
            except _UnrepresentableArgumentError as exc:
                raise self._deny(tool_name, "unrepresentable_arguments") from exc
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
        try:
            masked_args = format_masked_arguments(frozen_args, frozen_kwargs)
        except _UnrepresentableArgumentError as exc:
            raise self._deny(tool_name, "unrepresentable_arguments") from exc
        return ApprovalRequest(
            tool_name=tool_name,
            display_tool_name=display_name,
            masked_arguments=masked_args,
            call_id=uuid.uuid4().hex[:12],
        )

    def call(self, tool_name: Any, *args: Any, **kwargs: Any) -> Any:
        """Execute a registered sync tool after validation and write approval."""
        if not isinstance(tool_name, str) or not tool_name:
            raise self._deny(tool_name, "invalid_tool_name")
        registered = self._tools.get(tool_name)
        if registered is None:
            raise self._deny(tool_name, "unregistered_tool")
        if inspect.iscoroutinefunction(registered.fn):
            raise TypeError(f"Tool '{tool_name}' is async; use await guard.acall(...).")

        frozen_args, frozen_kwargs = self._snapshot(
            tool_name, args, kwargs, require_faithful=(registered.mode == "write")
        )
        self._validate_call(registered, frozen_args, frozen_kwargs)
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

    async def acall(self, tool_name: Any, *args: Any, **kwargs: Any) -> Any:
        """Execute a registered sync or async tool after validation and write approval."""
        if not isinstance(tool_name, str) or not tool_name:
            raise self._deny(tool_name, "invalid_tool_name")
        registered = self._tools.get(tool_name)
        if registered is None:
            raise self._deny(tool_name, "unregistered_tool")

        frozen_args, frozen_kwargs = self._snapshot(
            tool_name, args, kwargs, require_faithful=(registered.mode == "write")
        )
        self._validate_call(registered, frozen_args, frozen_kwargs)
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
            exec_timeout = (
                registered.execution_timeout_seconds
                if registered.execution_timeout_seconds is not None
                else self._execution_timeout
            )
            if exec_timeout is None:
                return await registered.fn(*frozen_args, **frozen_kwargs)
            task = asyncio.create_task(registered.fn(*frozen_args, **frozen_kwargs))
            _BACKGROUND_TASKS.add(task)
            done, _pending = await asyncio.wait({task}, timeout=exec_timeout)
            if task not in done:
                task.cancel()
                # Do not await indefinitely: a tool ignoring CancelledError must
                # still return an "outcome unknown" timeout promptly without retry.
                task.add_done_callback(_consume_task_exception)
                event = emit_deny_event(
                    "tool_execution_timeout",
                    "outcome_unknown",
                    tool_name=tool_name,
                    counts={"timed_out": 1},
                    callback=self._on_deny,
                )
                raise ToolExecutionTimeout(
                    sanitize_tool_name(tool_name), exec_timeout, event
                )
            _BACKGROUND_TASKS.discard(task)
            return task.result()
        result = registered.fn(*frozen_args, **frozen_kwargs)
        if inspect.isawaitable(result):
            return await result
        return result
