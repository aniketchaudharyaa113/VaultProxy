"""Detector registry combining locale packs, entry-point plugins, and lists."""

from __future__ import annotations

import logging
import re
from importlib.metadata import entry_points

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.detectors.base import DetectorSpec, parse_locales, run_detector
from vaultproxy.detectors.encoded import detect_encoded_secrets
from vaultproxy.detectors.normalize import normalize_for_detection
from vaultproxy.detectors.packs.au import AU_DETECTORS
from vaultproxy.detectors.packs.br import BR_DETECTORS
from vaultproxy.detectors.packs.ca import CA_DETECTORS
from vaultproxy.detectors.packs.cn import CN_DETECTORS
from vaultproxy.detectors.packs.es import ES_DETECTORS
from vaultproxy.detectors.packs.eu import EU_DETECTORS
from vaultproxy.detectors.packs.global_pack import GLOBAL_DETECTORS
from vaultproxy.detectors.packs.india import INDIA_DETECTORS
from vaultproxy.detectors.packs.sg import SG_DETECTORS
from vaultproxy.detectors.packs.uk import UK_DETECTORS
from vaultproxy.detectors.packs.us import US_DETECTORS

logger = logging.getLogger("vaultproxy.detectors.registry")

ENTRY_POINT_GROUP = "vaultproxy.detectors"

BUILTIN_LOCALE_PACKS: dict[str, tuple[DetectorSpec, ...]] = {
    "in": INDIA_DETECTORS,
    "global": GLOBAL_DETECTORS,
    "us": US_DETECTORS,
    "uk": UK_DETECTORS,
    "ca": CA_DETECTORS,
    "au": AU_DETECTORS,
    "sg": SG_DETECTORS,
    "br": BR_DETECTORS,
    "es": ES_DETECTORS,
    "cn": CN_DETECTORS,
    "eu": EU_DETECTORS,
}


def _parse_exact_list(raw: str) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


_PLUGIN_CACHE: list[DetectorSpec] | None = None


def clear_plugin_cache() -> None:
    """Clear cached entry-point plugin detectors (useful in tests)."""
    global _PLUGIN_CACHE
    _PLUGIN_CACHE = None


def load_plugin_detectors() -> list[DetectorSpec]:
    """Discover and cache external ``DetectorSpec`` plugins via Python entry points.

    An entry point under group ``vaultproxy.detectors`` may resolve to either:
    - a single ``DetectorSpec`` instance,
    - a sequence/tuple/list of ``DetectorSpec`` instances, or
    - a zero-argument callable returning a ``DetectorSpec`` or iterable thereof.
    """
    global _PLUGIN_CACHE
    if _PLUGIN_CACHE is not None:
        return list(_PLUGIN_CACHE)

    specs: list[DetectorSpec] = []
    try:
        discovered = entry_points(group=ENTRY_POINT_GROUP)
    except Exception as exc:
        logger.warning("Failed listing detector entry points (%s)", type(exc).__name__)
        return specs

    for ep in discovered:
        try:
            loaded = ep.load()
            if callable(loaded) and not isinstance(loaded, DetectorSpec):
                loaded = loaded()
            if isinstance(loaded, DetectorSpec):
                specs.append(loaded)
            elif isinstance(loaded, (list, tuple)):
                for item in loaded:
                    if isinstance(item, DetectorSpec):
                        specs.append(item)
        except Exception as exc:
            logger.warning(
                "Skipping invalid detector plugin '%s' (%s)",
                ep.name,
                type(exc).__name__,
            )
    _PLUGIN_CACHE = specs
    return list(specs)


def available_locales() -> list[str]:
    """Return all built-in and plugin locale names sorted alphabetically."""
    names = set(BUILTIN_LOCALE_PACKS.keys())
    for spec in load_plugin_detectors():
        names.add(spec.locale.lower())
    return sorted(names)


def get_detectors_for_locales(locales_raw: str | None = None) -> list[DetectorSpec]:
    """Return active ``DetectorSpec`` objects for ``locales_raw`` (or ``settings.VAULT_LOCALES``)."""
    chosen = parse_locales(
        settings.VAULT_LOCALES if locales_raw is None else locales_raw
    )
    select_all = "all" in chosen

    active: list[DetectorSpec] = []
    for pack_locale, specs in BUILTIN_LOCALE_PACKS.items():
        if select_all or pack_locale in chosen:
            active.extend(specs)

    for plugin_spec in load_plugin_detectors():
        if select_all or plugin_spec.locale.lower() in chosen:
            active.append(plugin_spec)

    return active


def run_rule_detectors(text: str, *, locales: str | None = None) -> list[Span]:
    """Run active rule-based detectors on normalized text and map spans back to original offsets."""
    if not text:
        return []
    normalized = normalize_for_detection(text)
    normalized_text = normalized.text

    active_specs = get_detectors_for_locales(locales)

    def _run_specs(sample: str) -> list[Span]:
        found: list[Span] = []
        for spec in active_specs:
            found.extend(run_detector(spec, sample))
        return found

    raw_spans: list[Span] = _run_specs(normalized_text)
    raw_spans.extend(detect_encoded_secrets(normalized_text, _run_specs))

    denylist = _parse_exact_list(settings.VAULT_DENYLIST_EXACT)
    for term in sorted(set(denylist), key=len, reverse=True):
        norm_term = normalize_for_detection(term).text
        if not norm_term:
            continue
        for match in re.finditer(re.escape(norm_term), normalized_text):
            raw_spans.append(
                Span(
                    start=match.start(),
                    end=match.end(),
                    type="DENYLIST",
                    source="rule",
                    score=1.0,
                )
            )

    allowlist = set(_parse_exact_list(settings.VAULT_ALLOWLIST_EXACT))
    spans: list[Span] = []
    for raw_span in raw_spans:
        mapped_span = normalized.map_span(raw_span)
        if mapped_span is None:
            continue
        if allowlist:
            if (
                normalized_text[raw_span.start : raw_span.end] in allowlist
                or text[mapped_span.start : mapped_span.end] in allowlist
            ):
                continue
        spans.append(mapped_span)

    if settings.PRESIDIO_ENABLED:
        from vaultproxy.detectors.presidio_backend import run_presidio_detectors

        for p_span in run_presidio_detectors(text):
            if allowlist and text[p_span.start : p_span.end] in allowlist:
                continue
            spans.append(p_span)

    if settings.GLINER_ENABLED:
        from vaultproxy.detectors.gliner_backend import run_gliner_detectors

        for g_span in run_gliner_detectors(text):
            if allowlist and text[g_span.start : g_span.end] in allowlist:
                continue
            spans.append(g_span)

    return spans
