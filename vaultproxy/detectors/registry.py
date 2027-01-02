"""Detector registry combining locale packs, entry-point plugins, and lists."""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections import OrderedDict
from importlib.metadata import entry_points

from vaultproxy.detectors import Span
from vaultproxy.detectors.base import DetectorSpec, parse_locales, run_detector
from vaultproxy.detectors.email import is_generic_doc_email
from vaultproxy.detectors.encoded import (
    detect_encoded_mirrors,
    detect_encoded_secrets,
    detect_structural_encoded_pairs,
)
from vaultproxy.detectors.normalize import (
    collapse_spaced_chars,
    extract_broken_token_candidates,
    normalize_for_detection,
)
from vaultproxy.detectors.packs.au import AU_DETECTORS
from vaultproxy.detectors.packs.br import BR_DETECTORS
from vaultproxy.detectors.packs.ca import CA_DETECTORS
from vaultproxy.detectors.packs.cn import CN_DETECTORS
from vaultproxy.detectors.packs.es import ES_DETECTORS
from vaultproxy.detectors.packs.eu import EU_DETECTORS
from vaultproxy.detectors.packs.global_pack import (
    GLOBAL_DETECTORS,
    is_doc_ipv4,
    is_doc_ipv6,
)
from vaultproxy.detectors.packs.india import INDIA_DETECTORS
from vaultproxy.detectors.packs.sg import SG_DETECTORS
from vaultproxy.detectors.packs.uk import UK_DETECTORS
from vaultproxy.detectors.packs.us import US_DETECTORS

logger = logging.getLogger("vaultproxy.detectors.registry")

ENTRY_POINT_GROUP = "vaultproxy.detectors"

# Non-locale-pack entity types emitted by VaultProxy's denylist and optional backends.
BUILTIN_BACKEND_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "ADDRESS",
        "DENYLIST",
        "IP",
        "MEDICAL_LICENSE",
        "NAME",
        "NRP",
        "PERSON",
        "PHONE",
    }
)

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
_DETECTION_CACHE_MAX = 512
_DETECTION_CACHE_LOCK = threading.Lock()
# Maps SHA-256 digest -> tuple[Span, ...] (offsets/types only; never stores raw text).
_DETECTION_CACHE: OrderedDict[str, tuple[Span, ...]] = OrderedDict()


def clear_detection_cache() -> None:
    """Clear the bounded cross-request detection cache."""
    with _DETECTION_CACHE_LOCK:
        _DETECTION_CACHE.clear()


def _detection_cache_key(text: str, locales_raw: str) -> str:
    from vaultproxy.config import settings
    from vaultproxy.known_secrets import known_secrets_cache_tag

    h = hashlib.sha256()
    h.update(locales_raw.encode("utf-8"))
    h.update(b"\x00")
    h.update(settings.VAULT_ALLOWLIST_EXACT.encode("utf-8"))
    h.update(b"\x00")
    h.update(settings.VAULT_DENYLIST_EXACT.encode("utf-8"))
    h.update(b"\x00")
    h.update(b"1" if settings.VAULT_KEEP_DOC_EXAMPLES else b"0")
    h.update(b"\x00")
    h.update(known_secrets_cache_tag().encode("utf-8"))
    h.update(b"\x00")
    h.update(text.encode("utf-8", errors="surrogatepass"))
    return h.hexdigest()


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


def available_entity_types() -> list[str]:
    """Return all known built-in, optional-backend, and plugin entity types sorted."""
    names = set(BUILTIN_BACKEND_ENTITY_TYPES)
    for specs in BUILTIN_LOCALE_PACKS.values():
        for spec in specs:
            names.add(spec.output_type.upper())
    for plugin_spec in load_plugin_detectors():
        names.add(plugin_spec.output_type.upper())
    return sorted(names)


def get_detectors_for_locales(locales_raw: str | None = None) -> list[DetectorSpec]:
    """Return active ``DetectorSpec`` objects for ``locales_raw`` (or ``settings.VAULT_LOCALES``)."""
    from vaultproxy.config import settings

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
    from vaultproxy.config import settings
    from vaultproxy.known_secrets import detect_known_secrets

    locales_raw = settings.VAULT_LOCALES if locales is None else locales
    use_cache = not settings.PRESIDIO_ENABLED and not settings.GLINER_ENABLED and len(text) <= 65536
    cache_key = ""
    if use_cache:
        cache_key = _detection_cache_key(text, locales_raw)
        with _DETECTION_CACHE_LOCK:
            cached = _DETECTION_CACHE.get(cache_key)
            if cached is not None:
                _DETECTION_CACHE.move_to_end(cache_key)
                return list(cached)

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

    # Secondary canonical views (strictly high-confidence structured detectors)
    _STRUCTURED_CANON_TYPES = frozenset(
        {
            "SECRET",
            "CARD",
            "IBAN",
            "EMAIL",
            "CRYPTO_WALLET",
            "CRYPTO_PRIVATE_KEY",
            "US_SSN",
            "US_ITIN",
            "AADHAAR",
            "PAN",
            "GSTIN",
            "PASSPORT_MRZ",
        }
    )
    spaced_view = collapse_spaced_chars(normalized_text)
    if spaced_view is not None:
        for spec in active_specs:
            if spec.name in _STRUCTURED_CANON_TYPES or spec.output_type in _STRUCTURED_CANON_TYPES:
                for sp in run_detector(spec, spaced_view.text):
                    mapped_sp = spaced_view.map_span(sp)
                    if mapped_sp is not None:
                        raw_spans.append(mapped_sp)

    broken_views = extract_broken_token_candidates(normalized_text)
    if broken_views:
        secret_specs = [
            s for s in active_specs if s.name == "SECRET" or s.output_type == "SECRET"
        ]
        for bview, _orig_idx in broken_views:
            for spec in secret_specs:
                for sp in run_detector(spec, bview.text):
                    mapped_sp = bview.map_span(sp)
                    if mapped_sp is not None:
                        raw_spans.append(mapped_sp)

    raw_spans.extend(detect_encoded_mirrors(normalized_text, raw_spans))
    raw_spans.extend(detect_structural_encoded_pairs(normalized_text))

    if settings.VAULT_KNOWN_SECRETS_FILE:
        raw_spans.extend(detect_known_secrets(normalized_text))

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
    keep_docs = settings.VAULT_KEEP_DOC_EXAMPLES
    spans: list[Span] = []
    for raw_span in raw_spans:
        mapped_span = normalized.map_span(raw_span)
        if mapped_span is None:
            continue
        norm_slice = normalized_text[raw_span.start : raw_span.end]
        orig_slice = text[mapped_span.start : mapped_span.end]
        if keep_docs and orig_slice == norm_slice and orig_slice.isascii():
            # Only exempt literal ASCII documentation placeholders — never homoglyphs,
            # fullwidth forms, or zero-width-interrupted spoofing attempts.
            if raw_span.type == "EMAIL" and is_generic_doc_email(orig_slice):
                continue
            if raw_span.type == "IPV4" and is_doc_ipv4(orig_slice):
                continue
            if raw_span.type == "IPV6" and is_doc_ipv6(orig_slice):
                continue
        if allowlist:
            if orig_slice in allowlist:
                continue
        spans.append(mapped_span)

    if use_cache:
        with _DETECTION_CACHE_LOCK:
            _DETECTION_CACHE[cache_key] = tuple(spans)
            _DETECTION_CACHE.move_to_end(cache_key)
            while len(_DETECTION_CACHE) > _DETECTION_CACHE_MAX:
                _DETECTION_CACHE.popitem(last=False)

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
