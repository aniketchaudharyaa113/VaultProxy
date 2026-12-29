# Adding a Country Detector Pack

Country packs live under `vaultproxy/detectors/packs/<locale>.py` and are selected through `VAULT_LOCALES` (for example `in,us,global` or `in,us,uk,eu,global`).

## Requirements for Every Pack

1. **Official source citations in the module docstring.**
   Cite the issuing authority's specification URL or official standard name (for example SSA, IRS, HMRC, ATO, Receita Federal, GB 11643-1999, ISO 13616, UIDAI) under an `Official references:` header.
2. **Exact structural + checksum validation.**
   Prefer published check-digit algorithms (Verhoeff, Luhn, mod-11, mod-23, mod-36, mod-97) over loose digit regexes. Reject dummy or repeated placeholder numbers where the specification forbids them.
3. **Context gating for ambiguous numeric formats.**
   If a valid identifier is indistinguishable from ordinary phone numbers, order IDs, timestamps, or account IDs (for example 9-digit TFN or SIN), require nearby context keywords before emitting a span.
4. **Linear-time regexes (ReDoS safety).**
   Avoid nested quantifiers and unbounded overlapping dot/dash groups. Add an adversarial input test (256 KB under 1 s) when introducing complex patterns.
5. **Hard negatives and synthetic-only test data.**
   Never commit real personal identifiers. Build synthetic valid test IDs dynamically or from published invalid/test specs, and include look-alike negatives (invalid check digits, order numbers, dates, code identifiers).

## Step-by-Step Checklist

1. Create `vaultproxy/detectors/packs/<code_2>.py` with:
   - Module docstring listing `Official references:`.
   - `validate_<id>(raw: str) -> bool` helper(s) for checksum rules.
   - `detect_<id>(text: str) -> list[Span]` returning `Span(start, end, type, score, source="rule")`.
   - `get_<code_2>_specs() -> list[DetectorSpec]` returning the pack's detector specs.
2. Register the locale in `vaultproxy/detectors/registry.py` (`LOCALE_SPECS` / pack loader).
3. Add unit tests in `tests/test_worldwide_detectors.py` (or a dedicated `tests/test_pack_<code>.py`):
   - Positive cases (formatted, compact, separated).
   - Invalid-checksum negative cases (flip check digit or swap characters).
   - Context-missing negatives for numeric-only formats.
   - Adversarial ReDoS timing check for any new regex.
4. Confirm `tests/test_country_packs_metadata.py` passes (checks `Official references:` and checksum rejection across all packs).
5. Document the new locale code and entity types in `docs/CONFIG.md` and `docs/THREAT_MODEL.md`. Do **not** claim regulatory compliance for enabling a pack.

## Minimal Pack Skeleton

```python
"""Exampleland (``xx``) locale detector pack.

Official references:
- Example ID: Example Authority Specification (official URL or standard ID)
  https://example.gov/spec
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec, Span

_XX_ID_RE = re.compile(r"(?<!\d)(\d{9})(?!\d)")
_XX_CTX = ("example id", "xx id")


def validate_xx_id(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if len(digits) != 9:
        return False
    # Replace with the issuing authority's checksum formula.
    return sum(digits) % 10 == 0


def detect_xx_id(text: str) -> list[Span]:
    spans: list[Span] = []
    lower = text.lower()
    for match in _XX_ID_RE.finditer(text):
        value = match.group(1)
        window = lower[max(0, match.start() - 32) : match.start()]
        if any(kw in window for kw in _XX_CTX) and validate_xx_id(value):
            spans.append(Span(match.start(1), match.end(1), "XX_ID", 0.9, "rule"))
    return spans


def get_xx_specs() -> list[DetectorSpec]:
    return [
        DetectorSpec(
            name="xx:XX_ID",
            entity_type="XX_ID",
            locale="xx",
            regex=_XX_ID_RE,
            detect_fn=detect_xx_id,
        )
    ]
```

## Verification Before Opening a Pull Request

```bash
ruff check .
mypy vaultproxy
pytest tests/test_country_packs_metadata.py tests/test_worldwide_detectors.py --no-cov
```
