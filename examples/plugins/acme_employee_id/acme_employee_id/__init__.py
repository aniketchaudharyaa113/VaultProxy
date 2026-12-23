"""Example VaultProxy detector plugin using Python entry points.

Install locally to activate:
    pip install -e examples/plugins/acme_employee_id
Then enable its locale:
    VAULT_LOCALES=in,global,acme vaultproxy check "Employee ACME-123456"
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="ACME_EMP_ID",
        locale="acme",
        regex=re.compile(r"\bACME-\d{6}\b"),
        context_words=("employee", "emp", "badge", "staff"),
        confidence=0.95,
    ),
)
