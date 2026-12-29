"""Bounded multi-level (up to 2 levels) Base64, hex, and URL-encoded secret detection.

Decodes candidates up to ``MAX_DECODE_DEPTH`` (2) levels across URL encoding,
Base64 / Base64URL, and hexadecimal encoding (including cross-chains such as
Base64-of-URL or hex-of-Base64) under strict per-candidate length, total decoded
byte, and wall-clock time budgets. Also locates encoded mirrors of plain secrets
already detected in the same message (for example, a labelled password repeated
in Base64 or hex).
"""

from __future__ import annotations

import base64
import binascii
import re
import time
import urllib.parse
from collections.abc import Callable

from vaultproxy.detectors import Span

MAX_DECODE_DEPTH = 2
MAX_ENCODED_CANDIDATE_CHARS = 8192
MAX_DECODED_BUDGET_BYTES = 65536
MAX_DECODE_TIME_MS = 100.0

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
# Strictly linear (no overlapping alternation).
_URL_ENC_RUN_RE = re.compile(r"[^\s\"'<>]{6,8192}")
_URL_ENC_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
# '=' is intentionally NOT in the lookbehind so key=<base64> / mirror=<base64> match.
_B64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{16,8192}={0,2}(?![A-Za-z0-9+/=_\-])"
)
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,8192}(?![0-9A-Fa-f])")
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
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not _is_mostly_printable(text):
        return None
    return text


def _try_decode_hex(token: str) -> str | None:
    n = len(token)
    if n < 16 or n > MAX_ENCODED_CANDIDATE_CHARS or (n % 2 != 0):
        return None
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    if not raw:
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


def _budget_exceeded(budget: list[int], deadline: float) -> bool:
    return budget[0] >= MAX_DECODED_BUDGET_BYTES or time.monotonic() >= deadline


def _consume_budget(decoded: str, budget: list[int]) -> bool:
    budget[0] += len(decoded)
    return budget[0] <= MAX_DECODED_BUDGET_BYTES


def _detect_recursive(
    text: str,
    inner_detect: Callable[[str], list[Span]],
    depth: int,
    budget: list[int],
    deadline: float,
) -> list[Span]:
    spans: list[Span] = []

    def _inspect_decoded(decoded: str, start: int, end: int) -> None:
        inner_spans = inner_detect(decoded)
        ent_type = _pick_entity_type(inner_spans)
        if ent_type is not None:
            spans.append(Span(start, end, ent_type, "rule", 0.95))
            return
        if depth < MAX_DECODE_DEPTH and not _budget_exceeded(budget, deadline):
            nested = _detect_recursive(decoded, inner_detect, depth + 1, budget, deadline)
            if nested:
                types = {s.type for s in nested}
                nested_type = next(iter(types)) if len(types) == 1 else "SECRET"
                spans.append(Span(start, end, nested_type, "rule", 0.92))

    # 1. URL-encoded segments (only when '%' appears)
    if "%" in text and not _budget_exceeded(budget, deadline):
        for match in _URL_ENC_RUN_RE.finditer(text):
            if _budget_exceeded(budget, deadline):
                break
            raw_tok = match.group(0)
            if not _URL_ENC_PCT_RE.search(raw_tok):
                continue
            decoded = urllib.parse.unquote(raw_tok)
            if decoded == raw_tok:
                continue
            if not _consume_budget(decoded, budget):
                break
            _inspect_decoded(decoded, match.start(), match.end())

    # 2. Base64 / Base64URL tokens (skip inline data URI image/file payloads)
    if not _budget_exceeded(budget, deadline):
        for match in _B64_TOKEN_RE.finditer(text):
            if _budget_exceeded(budget, deadline):
                break
            start = match.start()
            prefix = text[max(0, start - 48) : start]
            if _DATA_URI_PREFIX_RE.search(prefix):
                continue
            raw_tok = match.group(0)
            decoded_b64 = _try_decode_base64(raw_tok)
            if decoded_b64 is None:
                continue
            if not _consume_budget(decoded_b64, budget):
                break
            _inspect_decoded(decoded_b64, start, match.end())

    # 3. Hexadecimal tokens (only even-length >= 16 hex chars decoding to printable UTF-8)
    if not _budget_exceeded(budget, deadline):
        for match in _HEX_TOKEN_RE.finditer(text):
            if _budget_exceeded(budget, deadline):
                break
            raw_tok = match.group(0)
            decoded_hex = _try_decode_hex(raw_tok)
            if decoded_hex is None:
                continue
            if not _consume_budget(decoded_hex, budget):
                break
            _inspect_decoded(decoded_hex, match.start(), match.end())

    return spans


def detect_encoded_secrets(
    text: str,
    inner_detect: Callable[[str], list[Span]],
) -> list[Span]:
    """Detect up to 2-level URL, Base64, or hex-encoded secrets with strict budgets."""
    if not text:
        return []
    budget = [0]
    deadline = time.monotonic() + (MAX_DECODE_TIME_MS / 1000.0)
    return _detect_recursive(text, inner_detect, 1, budget, deadline)


def detect_encoded_mirrors(
    text: str,
    existing_spans: list[Span],
    *,
    min_secret_len: int = 6,
    max_secret_len: int = 256,
) -> list[Span]:
    """Mask Base64, hex, or URL-encoded copies of plain secrets already found in ``text``."""
    if not text or not existing_spans:
        return []
    seen_values: set[str] = set()
    for sp in existing_spans:
        if sp.type != "SECRET":
            continue
        val = text[sp.start : sp.end]
        if min_secret_len <= len(val) <= max_secret_len and not val.isspace():
            seen_values.add(val)
    if not seen_values:
        return []

    spans: list[Span] = []
    text_lower = text.lower()
    deadline = time.monotonic() + (MAX_DECODE_TIME_MS / 1000.0)

    for val in seen_values:
        if time.monotonic() >= deadline:
            break
        raw_bytes = val.encode("utf-8", errors="ignore")
        if not raw_bytes:
            continue
        b64_std = base64.b64encode(raw_bytes).decode("ascii")
        b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        hex_low = raw_bytes.hex()
        url_1 = urllib.parse.quote(val, safe="")
        url_2 = urllib.parse.quote(url_1, safe="")

        exact_forms = {b64_std, b64_std.rstrip("="), b64_url, b64_url.rstrip("=")}
        if url_1 != val:
            exact_forms.add(url_1)
        if url_2 != url_1:
            exact_forms.add(url_2)
        for form in exact_forms:
            if len(form) < 8:
                continue
            pos = 0
            while True:
                idx = text.find(form, pos)
                if idx < 0:
                    break
                spans.append(Span(idx, idx + len(form), "SECRET", "rule", 0.96))
                pos = idx + len(form)

        if len(hex_low) >= 12:
            pos = 0
            while True:
                idx = text_lower.find(hex_low, pos)
                if idx < 0:
                    break
                spans.append(Span(idx, idx + len(hex_low), "SECRET", "rule", 0.96))
                pos = idx + len(hex_low)

    return spans
