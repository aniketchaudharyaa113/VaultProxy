"""VaultProxy public package exports."""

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

__version__ = "0.3.5"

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
