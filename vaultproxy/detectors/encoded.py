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
import math
import re
import time
import urllib.parse
from collections import Counter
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


def _decode_once_candidates(token: str) -> list[str]:
    """Return unique printable UTF-8 single-level decodings (URL, Base64/URL, hex)."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(val: str | None) -> None:
        if val is not None and val not in seen:
            seen.add(val)
            out.append(val)

    if "%" in token and len(token) >= 6 and len(token) <= MAX_ENCODED_CANDIDATE_CHARS:
        unq = urllib.parse.unquote(token)
        if unq != token and _is_mostly_printable(unq):
            _add(unq)

    n = len(token)
    if 8 <= n <= MAX_ENCODED_CANDIDATE_CHARS and not _HEX_ONLY_RE.match(token) and not token.isalpha():
        padded = token + ("=" * ((4 - n % 4) % 4))
        raw: bytes | None = None
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            try:
                raw = base64.urlsafe_b64decode(padded)
            except (binascii.Error, ValueError):
                raw = None
        if raw:
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                decoded = ""
            if decoded and _is_mostly_printable(decoded):
                _add(decoded)

    if 12 <= n <= MAX_ENCODED_CANDIDATE_CHARS and (n % 2 == 0):
        _add(_try_decode_hex(token) if n >= 16 else _try_decode_hex_short(token))

    return out


def _try_decode_hex_short(token: str) -> str | None:
    try:
        raw = bytes.fromhex(token)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if raw and _is_mostly_printable(text) else None


_TRIVIAL_DECODED_VALUES = frozenset(
    {"", "true", "false", "null", "none", "default", "localhost"}
)


def _find_literal_spans(text: str, needle: str, *, require_boundary: bool) -> list[Span]:
    spans: list[Span] = []
    n = len(text)
    m = len(needle)
    pos = 0
    while True:
        idx = text.find(needle, pos)
        if idx < 0:
            break
        end = idx + m
        if require_boundary:
            left_ok = idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_")
            right_ok = end == n or not (text[end].isalnum() or text[end] == "_")
            if left_ok and right_ok:
                spans.append(Span(idx, end, "SECRET", "rule", 0.96))
        else:
            spans.append(Span(idx, end, "SECRET", "rule", 0.96))
        pos = end
    return spans


def detect_encoded_mirrors(
    text: str,
    existing_spans: list[Span],
    *,
    min_secret_len: int = 6,
    max_secret_len: int = 256,
) -> list[Span]:
    """Mask encoded copies of plain secrets AND decoded copies of encoded secrets in ``text``."""
    if not text or not existing_spans:
        return []
    seen_values: list[tuple[str, int]] = []
    seen_set: set[str] = set()
    for sp in existing_spans:
        if sp.type != "SECRET":
            continue
        val = text[sp.start : sp.end]
        if min_secret_len <= len(val) <= max_secret_len and not val.isspace() and val not in seen_set:
            seen_set.add(val)
            seen_values.append((val, sp.start))
    if not seen_values:
        return []

    spans: list[Span] = []
    text_lower = text.lower()
    deadline = time.monotonic() + (MAX_DECODE_TIME_MS / 1000.0)

    for val, start_idx in seen_values:
        if time.monotonic() >= deadline:
            break
        raw_bytes = val.encode("utf-8", errors="ignore")
        if not raw_bytes:
            continue

        # Reverse direction: plain secret -> encoded copies in the same text.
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
            spans.extend(_find_literal_spans(text, form, require_boundary=False))

        if len(hex_low) >= 12:
            pos = 0
            while True:
                idx = text_lower.find(hex_low, pos)
                if idx < 0:
                    break
                spans.append(Span(idx, idx + len(hex_low), "SECRET", "rule", 0.96))
                pos = idx + len(hex_low)

        # Forward direction: encoded secret -> decoded plaintext copies in the same text
        # (up to 2 decode levels, plus user:pass password segment for Basic auth headers).
        if len(val) >= 8:
            is_basic_ctx = text[max(0, start_idx - 16) : start_idx].lower().rstrip().endswith("basic")
            decoded_queue: list[tuple[str, int]] = [
                (dec, 1) for dec in _decode_once_candidates(val)
            ]
            visited_dec: set[str] = set()
            while decoded_queue and time.monotonic() < deadline:
                dec, level = decoded_queue.pop(0)
                if dec in visited_dec:
                    continue
                visited_dec.add(dec)
                dec_clean = dec.strip()
                if len(dec_clean) >= min_secret_len and dec_clean.lower() not in _TRIVIAL_DECODED_VALUES:
                    need_bnd = dec_clean.isalpha() and len(dec_clean) < 10
                    spans.extend(_find_literal_spans(text, dec_clean, require_boundary=need_bnd))
                    if is_basic_ctx and ":" in dec_clean:
                        _user, pw_part = dec_clean.split(":", 1)
                        pw_clean = pw_part.strip()
                        if len(pw_clean) >= min_secret_len and pw_clean.lower() not in _TRIVIAL_DECODED_VALUES:
                            spans.extend(
                                _find_literal_spans(
                                    text,
                                    pw_clean,
                                    require_boundary=pw_clean.isalpha() and len(pw_clean) < 10,
                                )
                            )
                if level < MAX_DECODE_DEPTH:
                    for nested in _decode_once_candidates(dec_clean):
                        if nested not in visited_dec:
                            decoded_queue.append((nested, level + 1))

    return spans


_PAIR_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{12,8192}={0,2}(?![A-Za-z0-9+/=_\-])"
)
_PAIR_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,8192}(?![0-9A-Fa-f])")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


_CONFIG_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,39}=[^\s:=&!?]{1,64}$")
_QUERY_STR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,31}=[^&\s]+(?:&[A-Za-z_][A-Za-z0-9_.\-]{0,31}=[^&\s]+)+$")


def _is_non_sensitive_structured_value(val: str) -> bool:
    """Return True if ``val`` is a JSON object, config KEY=val, or query string with no sensitive keys."""
    import json

    from vaultproxy.detectors.secrets import is_sensitive_key

    if (val.startswith("{") and val.endswith("}")) or (val.startswith("[") and val.endswith("]")):
        try:
            parsed = json.loads(val)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, (dict, list)):
            stack: list[object] = [parsed]
            saw_sensitive = False
            while stack:
                cur = stack.pop()
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        if isinstance(k, str) and is_sensitive_key(k):
                            saw_sensitive = True
                            break
                        if isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(cur, list):
                    stack.extend(cur)
                if saw_sensitive:
                    break
            if not saw_sensitive:
                return True

    if _CONFIG_KV_RE.match(val):
        key = val.split("=", 1)[0]
        if not is_sensitive_key(key):
            return True

    if _QUERY_STR_RE.match(val):
        keys = [seg.split("=", 1)[0] for seg in val.split("&") if "=" in seg]
        if keys and not any(is_sensitive_key(k) for k in keys):
            return True

    if val.startswith("/") and "?" in val:
        path_part, query_part = val.split("?", 1)
        if (
            re.match(r"^/[A-Za-z0-9_.\-/]*$", path_part)
            and _QUERY_STR_RE.match(query_part)
        ):
            keys = [seg.split("=", 1)[0] for seg in query_part.split("&") if "=" in seg]
            if keys and not any(is_sensitive_key(k) for k in keys):
                return True

    return False


_SEMVER_RE = re.compile(
    r"^v?\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?(?:\+[0-9A-Za-z.]+)?$"
)
_ISO_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_UPPER_CODE_ID_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+){2,}$")


def _char_class_transitions(val: str) -> int:
    prev = ""
    transitions = 0
    for ch in val:
        if ch.islower():
            cur = "L"
        elif ch.isupper():
            cur = "U"
        elif ch.isdigit():
            cur = "D"
        else:
            cur = "S"
        if prev and cur != prev:
            transitions += 1
        prev = cur
    return transitions


def _is_non_secret_identifier(val: str) -> bool:
    if _SEMVER_RE.match(val) or _ISO_DATE_RE.match(val) or _UUID_RE.match(val):
        return True
    if _UPPER_CODE_ID_RE.match(val):
        # Skip structured SKUs/codes whose segments are pure words, digits, or single-letter+digit (e.g. Q4, V2).
        segs = val.split("-")
        if all(s.isalpha() or s.isdigit() or (len(s) <= 2 and s[0].isalpha() and s[1:].isdigit()) for s in segs):
            return True
    return False


def _is_high_entropy_pair_value(val: str) -> bool:
    from vaultproxy.detectors.secrets import (
        is_dotted_class_name,
        is_non_secret_path_or_filename,
        is_non_secret_url,
        is_obvious_placeholder,
    )

    if len(val) < 8 or len(set(val)) < 6:
        return False
    # Ordinary multi-word prose, titles, MIME types, and spaced paths are not unlabelled secret tokens.
    if any(ch.isspace() for ch in val):
        return False
    if _is_non_sensitive_structured_value(val):
        return False
    if (
        is_non_secret_url(val)
        or is_non_secret_path_or_filename(val)
        or is_dotted_class_name(val)
        or is_obvious_placeholder(val)
        or _is_non_secret_identifier(val)
    ):
        return False
    has_lower = any(ch.islower() for ch in val)
    has_upper = any(ch.isupper() for ch in val)
    has_digit = any(ch.isdigit() for ch in val)
    has_sym = any(not ch.isalnum() and not ch.isspace() for ch in val)
    classes = sum((has_lower, has_upper, has_digit, has_sym))
    ent = _shannon_entropy(val)
    if classes >= 4 and ent >= 3.0:
        return True
    if classes == 3 and ent >= 3.2 and _char_class_transitions(val) >= 4:
        return True
    return False


def detect_structural_encoded_pairs(text: str) -> list[Span]:
    """Detect any Base64/Base64URL/hex/URL-encoded token paired with its decoded copy.

    Order-independent and label-free: masks both the encoded token and every
    non-overlapping plaintext copy only when the decoded value is a single
    whitespace-free, secret-like token (>= 8 chars, >= 6 distinct chars,
    3+ character classes with interleaved transitions or 4 classes, and
    Shannon entropy >= 3.0/3.2 bits/char), excluding URLs without credentials,
    plain file names/paths, dotted class names, placeholders, semver/dates/SKUs,
    and non-sensitive JSON/config/query strings.
    """
    if not text or len(text) < 20:
        return []
    spans: list[Span] = []
    deadline = time.monotonic() + (MAX_DECODE_TIME_MS / 1000.0)

    def _emit_if_paired(enc_start: int, enc_end: int, decoded_raw: str) -> bool:
        dec = decoded_raw.strip()
        if not _is_high_entropy_pair_value(dec):
            return False
        dlen = len(dec)
        found_plain = False
        pos = 0
        while True:
            idx = text.find(dec, pos)
            if idx < 0:
                break
            p_end = idx + dlen
            if p_end <= enc_start or idx >= enc_end:
                found_plain = True
                spans.append(Span(idx, p_end, "SECRET", "rule", 0.96))
            pos = p_end
        if found_plain:
            spans.append(Span(enc_start, enc_end, "SECRET", "rule", 0.96))
        return found_plain

    # 1. Base64 / Base64URL tokens (padded or unpadded, >= 12 chars)
    for m in _PAIR_B64_RE.finditer(text):
        if time.monotonic() >= deadline:
            break
        start = m.start()
        prefix = text[max(0, start - 48) : start]
        if _DATA_URI_PREFIX_RE.search(prefix):
            continue
        tok = m.group(0)
        if _HEX_ONLY_RE.match(tok) or tok.isalpha():
            continue
        padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
        raw: bytes | None = None
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            try:
                raw = base64.urlsafe_b64decode(padded)
            except (binascii.Error, ValueError):
                raw = None
        if not raw:
            continue
        try:
            dec = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _is_mostly_printable(dec):
            _emit_if_paired(start, m.end(), dec)

    # 2. Hexadecimal tokens (even length >= 16)
    if time.monotonic() < deadline:
        for m in _PAIR_HEX_RE.finditer(text):
            if time.monotonic() >= deadline:
                break
            tok = m.group(0)
            dec_hex = _try_decode_hex(tok)
            if dec_hex is not None:
                _emit_if_paired(m.start(), m.end(), dec_hex)

    # 3. URL-encoded runs (1-level and 2-level; retry without trailing sentence punctuation)
    if "%" in text and time.monotonic() < deadline:
        for m in _URL_ENC_RUN_RE.finditer(text):
            if time.monotonic() >= deadline:
                break
            tok = m.group(0)
            if not _URL_ENC_PCT_RE.search(tok):
                continue
            candidates = [(m.end(), tok)]
            trimmed = tok.rstrip(".,;:!?)")
            if trimmed != tok and _URL_ENC_PCT_RE.search(trimmed):
                candidates.append((m.start() + len(trimmed), trimmed))
            for cand_end, cand_tok in candidates:
                matched = False
                dec1 = urllib.parse.unquote(cand_tok)
                if dec1 != cand_tok and _is_mostly_printable(dec1):
                    matched = _emit_if_paired(m.start(), cand_end, dec1) or matched
                dec2 = urllib.parse.unquote(dec1)
                if dec2 != dec1 and _is_mostly_printable(dec2):
                    matched = _emit_if_paired(m.start(), cand_end, dec2) or matched
                if matched:
                    break

    return spans
