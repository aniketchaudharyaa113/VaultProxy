"""Terminal output helpers (TTY-aware tags) shared across CLI commands."""

from __future__ import annotations

import os
import sys


def _use_color(stream: object | None = None) -> bool:
    target = sys.stdout if stream is None else stream
    return (
        bool(getattr(target, "isatty", lambda: False)())
        and os.getenv("NO_COLOR") is None
        and os.getenv("TERM") != "dumb"
    )


def _tag(level: str, *, use_stderr: bool = False) -> str:
    stream = sys.stderr if use_stderr else sys.stdout
    label = f"[{level}]"
    if not _use_color(stream):
        return label
    colors = {"PASS": "32", "WARN": "33", "FAIL": "31", "INFO": "36"}
    code = colors.get(level)
    return f"\033[{code}m{label}\033[0m" if code else label
