"""Heuristic prompt-injection scanner over OCR-extracted image text."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vaultproxy.vision.constants import PROMPT_INJECTION_PATTERNS


@dataclass(frozen=True)
class InjectionFlag:
    """Heuristic match for prompt-injection phrasing inside OCR text."""

    rule: str
    severity: str = "high"

    def to_report_dict(self) -> dict[str, str]:
        return {"rule": self.rule, "severity": self.severity}


def scan_prompt_injection(text: str) -> list[InjectionFlag]:
    """Run heuristic pattern matching for prompt-injection phrases in OCR text.

    Limitation: This is regex/pattern matching over editable rules in
    ``vaultproxy.vision.constants.PROMPT_INJECTION_PATTERNS``, NOT an ML classifier
    or semantic intent detector. Paraphrased, split, or heavily obfuscated
    prompt injections may not match.
    """
    if not text or not text.strip():
        return []

    normalized = re.sub(r"[ \t]+", " ", text)
    flags: list[InjectionFlag] = []
    seen_rules: set[str] = set()

    for rule_id, pattern in PROMPT_INJECTION_PATTERNS:
        if rule_id in seen_rules:
            continue
        if re.search(pattern, normalized, flags=re.IGNORECASE | re.MULTILINE):
            seen_rules.add(rule_id)
            flags.append(InjectionFlag(rule=rule_id, severity="high"))

    return flags
