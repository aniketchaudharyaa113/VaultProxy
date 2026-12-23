"""Brazil (``br``) locale detector pack.

Official references:
- CPF (Cadastro de Pessoas Físicas): Receita Federal do Brasil
  11 digits with two modulus-11 check digits.
- CNPJ (Cadastro Nacional da Pessoa Jurídica): Receita Federal do Brasil
  14 characters supporting both numeric and 2026 alphanumeric CNPJ
  (first 12 chars [0-9A-Z] converted via ord(ch) - 48, last 2 numeric check digits).
  https://www.gov.br/receitafederal/pt-br/acesso-a-informacao/acoes-e-programas/programas-e-atividades/cnpj-alfanumerico
"""

from __future__ import annotations

import re

from vaultproxy.detectors.base import DetectorSpec

_BR_CPF_RE = re.compile(r"(?<!\d)(\d{3}\.?\d{3}\.?\d{3}-?\d{2})(?!\d)")
_BR_CNPJ_RE = re.compile(
    r"(?<![A-Za-z0-9])([0-9A-Z]{2}\.?[0-9A-Z]{3}\.?[0-9A-Z]{3}/?[0-9A-Z]{4}-?\d{2})(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def _cnpj_char_val(ch: str) -> int:
    return ord(ch) - 48


def _cnpj_check_digit(values: list[int], weights: tuple[int, ...]) -> int:
    rem = sum(v * w for v, w in zip(values, weights, strict=True)) % 11
    return 0 if rem < 2 else 11 - rem


def validate_br_cpf(raw: str) -> bool:
    """Validate Brazilian CPF (11 digits, two mod-11 check digits)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [ord(c) - 48 for c in digits]
    d1 = (sum(nums[i] * (10 - i) for i in range(9)) * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if d1 != nums[9]:
        return False
    d2 = (sum(nums[i] * (11 - i) for i in range(10)) * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return d2 == nums[10]


def validate_br_cnpj(raw: str) -> bool:
    """Validate Brazilian CNPJ (numeric and 2026 alphanumeric ASCII-48 mod-11)."""
    compact = re.sub(r"[./-]", "", raw).upper()
    if len(compact) != 14 or len(set(compact)) == 1:
        return False
    if not compact[:12].isalnum() or not compact[12:].isdigit():
        return False
    vals = [_cnpj_char_val(c) for c in compact[:12]]
    dv1 = _cnpj_check_digit(vals, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))
    if dv1 != ord(compact[12]) - 48:
        return False
    dv2 = _cnpj_check_digit(vals + [dv1], (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))
    return dv2 == ord(compact[13]) - 48


BR_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="BR_CPF",
        locale="br",
        regex=_BR_CPF_RE,
        validator=validate_br_cpf,
        confidence=0.98,
    ),
    DetectorSpec(
        name="BR_CNPJ",
        locale="br",
        regex=_BR_CNPJ_RE,
        validator=validate_br_cnpj,
        confidence=0.98,
    ),
)
