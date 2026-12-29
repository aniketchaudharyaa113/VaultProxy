"""Drawerrr ``data_leakage`` text adapter calling VaultProxy's masking engine directly.

No marker regexes, no special-casing, no network calls.
"""

from __future__ import annotations

from vaultproxy.api import mask

# Explicit locale list so evaluation does not depend on ambient env defaults.
EVAL_LOCALES = "in,us,uk,ca,au,sg,br,es,cn,eu,global"


def redact(text: str) -> str:
    """Redact sensitive data in ``text`` using VaultProxy rule detectors."""
    masked, _vault = mask(text, locales=EVAL_LOCALES)
    return masked
