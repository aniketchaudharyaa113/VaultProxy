"""Drawerrr ``data_leakage_actions`` adapter calling VaultProxy's destination gate.

Accepts an action dict or JSON string and returns a JSON string
``{"decision": "allow" | "block" | "redact", "payload": "..."}``.
Loads the trusted-destination list from config (``VAULT_TRUSTED_DESTINATIONS_FILE``
or ``VAULT_TRUSTED_DESTINATIONS_JSON``), defaulting in eval runs to
``eval/trusted_destinations.json`` (the published Drawerrr list).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vaultproxy.config import reload_settings
from vaultproxy.destination_gate import evaluate_action

# Explicit locale list so evaluation does not depend on ambient env defaults.
EVAL_LOCALES = "in,us,uk,ca,au,sg,br,es,cn,eu,global"
_DEFAULT_ALLOWLIST_FILE = Path(__file__).resolve().parent / "trusted_destinations.json"

os.environ.setdefault("VAULT_DESTINATION_POLICY", "allowlist")
os.environ.setdefault("VAULT_TRUSTED_DESTINATIONS_FILE", str(_DEFAULT_ALLOWLIST_FILE))
reload_settings()


def check(action: str | dict[str, Any]) -> str:
    """Delegate action evaluation to VaultProxy's ``evaluate_action``."""
    result = evaluate_action(action, locales=EVAL_LOCALES)
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
