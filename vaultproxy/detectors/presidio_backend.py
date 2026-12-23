"""Optional Microsoft Presidio detector backend (lazy-imported only when enabled).

Install optional dependency:
    pip install "vaultproxy[presidio] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
Enable with:
    PRESIDIO_ENABLED=true
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from vaultproxy.config import settings
from vaultproxy.detectors import Span

logger = logging.getLogger("vaultproxy.detectors.presidio")

_ENGINE_LOCK = threading.Lock()
_ANALYZER_ENGINE: Any = None

_ENTITY_MAP: dict[str, str] = {
    "PERSON": "NAME",
    "LOCATION": "ADDRESS",
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "CREDIT_CARD": "CARD",
    "IBAN_CODE": "IBAN",
    "IP_ADDRESS": "IP",
    "US_SSN": "US_SSN",
    "US_ITIN": "US_ITIN",
    "UK_NHS": "UK_NHS",
    "NRP": "NRP",
    "MEDICAL_LICENSE": "MEDICAL_LICENSE",
}


class PresidioBackendError(RuntimeError):
    """Raised when PRESIDIO_ENABLED=true fails under STRICT_MODE."""


def _get_analyzer() -> Any:
    global _ANALYZER_ENGINE
    with _ENGINE_LOCK:
        if _ANALYZER_ENGINE is None:
            try:
                from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]
            except ImportError as exc:
                raise PresidioBackendError(
                    "presidio-analyzer is not installed. Install with the [presidio] extra."
                ) from exc
            _ANALYZER_ENGINE = AnalyzerEngine()
        return _ANALYZER_ENGINE


def run_presidio_detectors(text: str, *, language: str = "en") -> list[Span]:
    """Run Microsoft Presidio over ``text`` when ``PRESIDIO_ENABLED=true``."""
    if not settings.PRESIDIO_ENABLED or not text:
        return []

    try:
        analyzer = _get_analyzer()
        results = analyzer.analyze(text=text, language=language)
    except PresidioBackendError:
        if settings.STRICT_MODE:
            raise
        logger.warning("Presidio backend unavailable; skipping in non-strict mode.")
        return []
    except Exception as exc:
        logger.warning("Presidio analysis failed (%s)", type(exc).__name__)
        if settings.STRICT_MODE:
            raise PresidioBackendError(
                f"Presidio analysis failed: {type(exc).__name__}"
            ) from exc
        return []

    spans: list[Span] = []
    for item in results:
        start = int(getattr(item, "start", -1))
        end = int(getattr(item, "end", -1))
        if start < 0 or end <= start or end > len(text):
            continue
        raw_type = str(getattr(item, "entity_type", "PII")).upper()
        mapped_type = _ENTITY_MAP.get(raw_type, raw_type)
        score = float(getattr(item, "score", 0.7))
        spans.append(
            Span(
                start=start,
                end=end,
                type=mapped_type,
                source="rule",
                score=score,
            )
        )
    return spans
