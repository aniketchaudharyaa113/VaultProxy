"""Spain (``es``) locale detector pack.

Official references:
- DNI (Documento Nacional de Identidad) and NIE (Número de Identificación de Extranjero):
  Ministerio del Interior / Policía Nacional (mod-23 table TRWAGMYFPDXBNJZSQVHLCKE).
  https://www.interior.gob.es/opencms/es/servicios-al-ciudadano/tramites-y-gestiones/dni/calculo-del-digito-de-control-del-nif-nie/
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

_ES_MOD23_TABLE = "TRWAGMYFPDXBNJZSQVHLCKE"
_ES_DNI_RE = re.compile(r"(?<![A-Za-z0-9])(\d{8}[- ]?[A-Z])(?![A-Za-z0-9])", re.IGNORECASE)
_ES_NIE_RE = re.compile(r"(?<![A-Za-z0-9])([XYZ][- ]?\d{7}[- ]?[A-Z])(?![A-Za-z0-9])", re.IGNORECASE)


def validate_es_dni(raw: str) -> bool:
    """Validate Spanish DNI (8 digits + mod-23 control letter)."""
    compact = re.sub(r"[- ]", "", raw).upper()
    if len(compact) != 9 or not compact[:8].isdigit():
        return False
    expected = _ES_MOD23_TABLE[int(compact[:8]) % 23]
    return compact[8] == expected


def validate_es_nie(raw: str) -> bool:
    """Validate Spanish NIE (X/Y/Z + 7 digits + mod-23 control letter)."""
    compact = re.sub(r"[- ]", "", raw).upper()
    if len(compact) != 9 or compact[0] not in "XYZ" or not compact[1:8].isdigit():
        return False
    prefix_digit = {"X": "0", "Y": "1", "Z": "2"}[compact[0]]
    expected = _ES_MOD23_TABLE[int(prefix_digit + compact[1:8]) % 23]
    return compact[8] == expected


ES_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="ES_DNI",
        locale="es",
        regex=_ES_DNI_RE,
        validator=validate_es_dni,
        confidence=0.98,
    ),
    DetectorSpec(
        name="ES_NIE",
        locale="es",
        regex=_ES_NIE_RE,
        validator=validate_es_nie,
        confidence=0.98,
    ),
)
