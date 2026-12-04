"""Heuristic prompt-injection scanner over OCR-extracted image text."""

from dataclasses import dataclass


@dataclass(frozen=True)
class InjectionFlag:
    """Heuristic match for prompt-injection phrasing inside OCR text."""

    rule: str
    severity: str = "medium"

    def to_report_dict(self) -> dict[str, str]:
        return {"rule": self.rule, "severity": self.severity}


def scan_prompt_injection(text: str) -> list[InjectionFlag]:
    """Run heuristic pattern matching for prompt-injection phrases in OCR text.

    Note: Pattern-matching only, not a semantic classifier.
    """
    raise NotImplementedError("Vision prompt-injection scanning is not yet implemented.")
