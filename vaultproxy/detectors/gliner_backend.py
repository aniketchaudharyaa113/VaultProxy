"""Optional local GLiNER name and address backend (lazy-imported only when enabled).

Install optional extra:
    pip install "vaultproxy[gliner]"
Enable with:
    GLINER_ENABLED=true
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from vaultproxy.config import settings
from vaultproxy.detectors import Span

logger = logging.getLogger("vaultproxy.detectors.gliner")

_ENGINE_LOCK = threading.Lock()
_GLINER_MODEL_INSTANCE: Any = None
_GLINER_LOADED_NAME: str = ""

_LABELS = ("person", "address", "location")
_LABEL_MAP: dict[str, str] = {
    "person": "NAME",
    "address": "ADDRESS",
    "location": "ADDRESS",
}


class GlinerBackendError(RuntimeError):
    """Raised when GLINER_ENABLED=true fails under STRICT_MODE."""


def _get_model() -> Any:
    global _GLINER_MODEL_INSTANCE, _GLINER_LOADED_NAME
    model_name = settings.GLINER_MODEL
    with _ENGINE_LOCK:
        if _GLINER_MODEL_INSTANCE is None or _GLINER_LOADED_NAME != model_name:
            try:
                from gliner import GLiNER  # type: ignore[import-not-found]
            except ImportError as exc:
                raise GlinerBackendError(
                    "gliner is not installed. Install with the [gliner] optional extra."
                ) from exc
            _GLINER_MODEL_INSTANCE = GLiNER.from_pretrained(model_name)
            _GLINER_LOADED_NAME = model_name
        return _GLINER_MODEL_INSTANCE


def run_gliner_detectors(text: str) -> list[Span]:
    """Run local GLiNER model over ``text`` when ``GLINER_ENABLED=true``."""
    if not settings.GLINER_ENABLED or not text:
        return []

    try:
        model = _get_model()
        entities = model.predict_entities(
            text,
            list(_LABELS),
            threshold=settings.GLINER_THRESHOLD,
        )
    except GlinerBackendError:
        if settings.STRICT_MODE:
            raise
        logger.warning("GLiNER backend unavailable; skipping in non-strict mode.")
        return []
    except Exception as exc:
        logger.warning("GLiNER analysis failed (%s)", type(exc).__name__)
        if settings.STRICT_MODE:
            raise GlinerBackendError(
                f"GLiNER analysis failed: {type(exc).__name__}"
            ) from exc
        return []

    spans: list[Span] = []
    for ent in entities:
        try:
            start = int(ent.get("start", -1))
            end = int(ent.get("end", -1))
            raw_label = str(ent.get("label", "")).lower()
            score = float(ent.get("score", 0.5))
        except (AttributeError, TypeError, ValueError):
            continue
        if start < 0 or end <= start or end > len(text):
            continue
        mapped = _LABEL_MAP.get(raw_label)
        if mapped is None:
            continue
        spans.append(
            Span(
                start=start,
                end=end,
                type=mapped,
                source="gliner",
                score=score,
            )
        )
    return spans
