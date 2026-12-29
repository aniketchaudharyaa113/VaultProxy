"""VaultProxy public package exports."""

import tomllib
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version
from pathlib import Path

from vaultproxy.api import mask, mask_image, restore
from vaultproxy.approval import (
    ApprovalRequest,
    ToolApprovalDenied,
    ToolApprovalGuard,
    ToolExecutionTimeout,
    default_terminal_approval_callback,
)
from vaultproxy.detectors.base import DetectorSpec
from vaultproxy.notify import emit_deny_event, sanitize_tool_name, set_notify_callback
from vaultproxy.vault import RequestVault


def _read_version() -> str:
    """Resolve the package version from pyproject.toml (source tree) or metadata."""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.is_file():
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = data.get("project")
        if isinstance(project, dict) and isinstance(project.get("version"), str):
            return str(project["version"])
    try:
        return _pkg_version("vaultproxy")
    except PackageNotFoundError:
        return "0.0.0"


__version__ = _read_version()

__all__ = [
    "ApprovalRequest",
    "DetectorSpec",
    "RequestVault",
    "ToolApprovalDenied",
    "ToolApprovalGuard",
    "ToolExecutionTimeout",
    "__version__",
    "default_terminal_approval_callback",
    "emit_deny_event",
    "mask",
    "mask_image",
    "restore",
    "sanitize_tool_name",
    "set_notify_callback",
]
