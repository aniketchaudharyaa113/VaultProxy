"""Single-level, size-limited Base64 and URL-encoded secret detection.

Decodes each candidate at most ONE level (no recursion) under strict per-candidate
and per-call byte budgets, and only flags the encoded span when the decoded UTF-8
text triggers a high-confidence structured detector.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from collections.abc import Callable

from vaultproxy.detectors import Span

MAX_ENCODED_CANDIDATE_CHARS = 8192
MAX_DECODED_BUDGET_BYTES = 65536

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_ENC_RUN_RE = re.compile(r"(?:[^\s\"'<>]|%){6,8192}")
_URL_ENC_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_B64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{16,8192}={0,2}(?![A-Za-z0-9+/=_\-])"
)
_DATA_URI_PREFIX_RE = re.compile(r"data:[a-z]+/[a-z0-9.+-]+;base64,$", re.IGNORECASE)

_HIGH_CONFIDENCE_TYPES = frozenset(
    {
        "SECRET",
        "CARD",
        "PAN",
        "AADHAAR",
        "GSTIN",
        "IBAN",
        "EMAIL",
        "UPI_ID",
        "CRYPTO_WALLET",
        "US_SSN",
        "US_ITIN",
        "UK_NINO",
        "UK_NHS",
        "SG_NRIC",
        "CN_RESIDENT_ID",
        "BR_CPF",
        "BR_CNPJ",
        "ES_DNI",
        "ES_NIE",
        "CA_SIN",
        "PASSPORT_MRZ",
    }
)


def _is_mostly_printable(decoded: str) -> bool:
    if not decoded:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(decoded)) >= 0.95


def _try_decode_base64(token: str) -> str | None:
    if len(token) < 16 or len(token) > MAX_ENCODED_CANDIDATE_CHARS:
        return None
    if _HEX_ONLY_RE.match(token):
        return None
    if token.isalpha():
        return None
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    raw: bytes | None = None
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        try:
            raw = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError):
            return None
    if raw is None or not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not _is_mostly_printable(text):
        return None
    return text


def _pick_entity_type(inner_spans: list[Span]) -> str | None:
    relevant = [s for s in inner_spans if s.type in _HIGH_CONFIDENCE_TYPES]
    if not relevant:
        return None
    types = {s.type for s in relevant}
    return next(iter(types)) if len(types) == 1 else "SECRET"


def detect_encoded_secrets(
    text: str,
    inner_detect: Callable[[str], list[Span]],
) -> list[Span]:
    """Detect single-level URL-encoded or Base64-encoded secrets with byte budgets."""
    if not text:
        return []

    spans: list[Span] = []
    budget_used = 0

    # 1. URL-encoded segments (only when '%' appears)
    if "%" in text:
        for match in _URL_ENC_RUN_RE.finditer(text):
            if budget_used >= MAX_DECODED_BUDGET_BYTES:
                break
            raw_tok = match.group(0)
            if not _URL_ENC_PCT_RE.search(raw_tok):
                continue
            decoded = urllib.parse.unquote(raw_tok)
            if decoded == raw_tok:
                continue
            budget_used += len(decoded)
            if budget_used > MAX_DECODED_BUDGET_BYTES:
                break
            inner_spans = inner_detect(decoded)
            ent_type = _pick_entity_type(inner_spans)
            if ent_type is not None:
                spans.append(Span(match.start(), match.end(), ent_type, "rule", 0.95))

    # 2. Base64 / Base64URL tokens (skip inline data URI image/file payloads)
    for match in _B64_TOKEN_RE.finditer(text):
        if budget_used >= MAX_DECODED_BUDGET_BYTES:
            break
        start = match.start()
        prefix = text[max(0, start - 48) : start]
        if _DATA_URI_PREFIX_RE.search(prefix):
            continue
        raw_tok = match.group(0)
        decoded_b64 = _try_decode_base64(raw_tok)
        if decoded_b64 is None:
            continue
        budget_used += len(decoded_b64)
        if budget_used > MAX_DECODED_BUDGET_BYTES:
            break
        inner_spans = inner_detect(decoded_b64)
        ent_type = _pick_entity_type(inner_spans)
        if ent_type is not None:
            spans.append(Span(start, match.end(), ent_type, "rule", 0.95))

    return spans
