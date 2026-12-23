# Write Your Own Detector

VaultProxy discovers detectors via `DetectorSpec` and Python entry points under group `vaultproxy.detectors`.

## 1. Define a `DetectorSpec`
```python
import re
from vaultproxy.detectors.base import DetectorSpec

def _check_id(raw: str) -> bool:
    return not raw.endswith("000000")

DETECTORS = (
    DetectorSpec(
        name="ACME_EMP_ID",
        locale="acme",
        regex=re.compile(r"\bACME-\d{6}\b"),
        validator=_check_id,
        context_words=("employee", "emp", "badge", "staff"),
        confidence=0.95,
    ),
)
```

## 2. Register an Entry Point
See the runnable example plugin at [`examples/plugins/acme_employee_id/`](../../examples/plugins/acme_employee_id/):
```toml
[project.entry-points."vaultproxy.detectors"]
acme_employee_id = "acme_employee_id:DETECTORS"
```

## 3. Install & Enable Its Locale
```bash
pip install -e examples/plugins/acme_employee_id
VAULT_LOCALES=in,global,acme vaultproxy check "Employee badge ACME-123456"
```

## Rules for Built-In Country Packs
1. Cite an official government or standards-body source in the module docstring.
2. Validate checksums whenever one exists; require `context_words` when no checksum exists.
3. Add positive and hard-negative synthetic fixtures (never real personal data).
