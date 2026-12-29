"""Detector plugin interface and locale parsing helpers."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from vaultproxy.detectors import Span


@dataclass(frozen=True)
class DetectorSpec:
    """Declarative specification for a rule-based entity detector plugin.

    Each detector declares its entity ``name``, ``locale`` pack (e.g. ``"in"``,
    ``"global"``, ``"us"``, ``"eu"``), optional compiled ``regex``, optional
    ``validator`` (checksum or structural check), optional ``context_words``
    (required near the match when set), and ``confidence`` score.

    Complex multi-pattern detectors can supply ``detect_fn`` to return spans
    directly while still participating in locale selection and registry metadata.
    """

    name: str
    locale: str
    regex: re.Pattern[str] | None = None
    validator: Callable[[str], bool] | None = None
    context_words: tuple[str, ...] = ()
    confidence: float = 1.0
    context_window: tuple[int, int] = (40, 24)
    entity_type: str | None = None
    group: int = 0
    detect_fn: Callable[[str], list[Span]] | None = None

    @property
    def output_type(self) -> str:
        return self.entity_type or self.name


def has_context_word(
    text: str,
    start: int,
    end: int,
    context_words: tuple[str, ...],
    window: tuple[int, int] = (40, 24),
) -> bool:
    """Return True if any context word appears within ``window`` around ``[start, end)``."""
    if not context_words:
        return True
    before, after = window
    snippet = text[max(0, start - before) : min(len(text), end + after)].lower()
    for word in context_words:
        needle = word.lower()
        if re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", snippet):
            return True
    return False


def run_detector(spec: DetectorSpec, text: str) -> list[Span]:
    """Execute a single ``DetectorSpec`` against normalized text."""
    if not text:
        return []
    if spec.detect_fn is not None:
        return spec.detect_fn(text)
    if spec.regex is None:
        return []
    if spec.context_words:
        text_lower = text.lower()
        if not any(w.lower() in text_lower for w in spec.context_words):
            return []

    spans: list[Span] = []
    out_type = spec.output_type
    for match in spec.regex.finditer(text):
        grp = spec.group
        raw = match.group(grp)
        start = match.start(grp)
        end = match.end(grp)
        if spec.context_words and not has_context_word(
            text, start, end, spec.context_words, spec.context_window
        ):
            continue
        if spec.validator is not None and not spec.validator(raw):
            continue
        spans.append(
            Span(
                start=start,
                end=end,
                type=out_type,
                source="rule",
                score=spec.confidence,
            )
        )
    return spans


def parse_locales(raw: str) -> frozenset[str]:
    """Parse a comma-separated ``VAULT_LOCALES`` setting into lowercase locale tags."""
    if not raw or not raw.strip():
        return frozenset({"in", "us", "global"})
    tokens = {item.strip().lower() for item in raw.split(",") if item.strip()}
    if not tokens:
        return frozenset({"in", "us", "global"})
    return frozenset(tokens)
