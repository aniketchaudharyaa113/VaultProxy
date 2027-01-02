"""Opt-in in-memory guard for user-supplied secret values (e.g. from ``.env``).

Design rules:
- Values stay strictly in process memory. Never log, print, persist, or embed
  them in exception messages or telemetry.
- Covers ONLY the values listed in ``VAULT_KNOWN_SECRETS_FILE``.
- Ignores values shorter than ``VAULT_KNOWN_SECRETS_MIN_LEN`` (default 8) and
  common/trivial configuration tokens to reduce false positives.
- Matches listed secrets in plain, case-changed, spaced, split-concatenation,
  reversed, Base64 (standard/URL-safe), hex, and 1- or 2-level URL-encoded forms.
"""

from __future__ import annotations

import base64
import logging
import re
import threading
import urllib.parse
from pathlib import Path

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.detectors.normalize import NormalizedText

logger = logging.getLogger("vaultproxy.known_secrets")

_COMMON_NON_SECRETS = frozenset(
    {
        "",
        "true",
        "false",
        "null",
        "none",
        "nil",
        "undefined",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "production",
        "development",
        "staging",
        "testing",
        "default",
        "example",
        "password",
        "username",
        "postgres",
        "postgresql",
        "sqlite",
        "mysql",
        "redis",
        "mongodb",
        "admin",
        "utf-8",
        "utf8",
        "ascii",
        "application/json",
        "text/plain",
        "enabled",
        "disabled",
        "secret",
        "changeme",
    }
)

_ENV_LINE_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=[ \t]*(.*)$"
)
_SPLIT_CHARS = frozenset({' ', '\t', '\r', '\n', '"', "'", '`', '+'})

_LOCK = threading.Lock()
_CACHE_KEY: tuple[str, float, int, int] | None = None
_CACHE_VALUES: tuple[str, ...] = ()
_CACHE_MISSING_WARNED: str = ""


def clear_known_secrets_cache() -> None:
    """Clear the in-memory known-secrets cache."""
    global _CACHE_KEY, _CACHE_VALUES, _CACHE_MISSING_WARNED
    with _LOCK:
        _CACHE_KEY = None
        _CACHE_VALUES = ()
        _CACHE_MISSING_WARNED = ""


def _strip_wrapping_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1]
    # Strip trailing inline comment on unquoted .env lines
    if " #" in s:
        s = s.split(" #", 1)[0].rstrip()
    elif s.startswith("#"):
        return ""
    return s


def _is_eligible_secret(val: str, min_len: int) -> bool:
    if len(val) < max(1, min_len):
        return False
    low = val.lower()
    if low in _COMMON_NON_SECRETS:
        return False
    if len(set(val)) <= 2:
        return False
    if val.isdigit() and len(val) < max(10, min_len):
        return False
    return True


def _parse_secrets_text(raw: str, min_len: int) -> tuple[str, ...]:
    found: set[str] = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _ENV_LINE_RE.match(line)
        if m is not None:
            candidate = _strip_wrapping_quotes(m.group(1))
        else:
            candidate = _strip_wrapping_quotes(stripped)
        if _is_eligible_secret(candidate, min_len):
            found.add(candidate)
    return tuple(sorted(found, key=len, reverse=True))


def validate_protect_env_file(raw_path: str) -> tuple[str | None, int, str | None]:
    """Validate a ``--protect-env`` secrets file and count eligible values in memory.

    Returns ``(resolved_path, eligible_count, error_message)``. Never logs,
    prints, or embeds raw file contents or secret values.
    """
    if not raw_path or not raw_path.strip():
        return (None, 0, "Empty --protect-env path. (Fix: pass a readable .env or secrets file path.)")
    path = Path(raw_path).expanduser()
    if not path.exists():
        return (
            None,
            0,
            f"Secrets file not found: {raw_path} (Fix: verify the path exists and is readable.)",
        )
    if not path.is_file():
        return (
            None,
            0,
            f"Secrets path is not a regular file: {raw_path} (Fix: pass a file path, not a directory.)",
        )
    try:
        resolved = str(path.resolve())
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return (
            None,
            0,
            f"Could not read secrets file {raw_path} ({type(exc).__name__}). (Fix: check file permissions.)",
        )
    values = _parse_secrets_text(raw, settings.VAULT_KNOWN_SECRETS_MIN_LEN)
    return (resolved, len(values), None)


def known_secrets_cache_tag() -> str:
    """Return a secret-free cache tag for the configured known-secrets file."""
    file_raw = settings.VAULT_KNOWN_SECRETS_FILE
    if not file_raw or not file_raw.strip():
        return ""
    min_len = settings.VAULT_KNOWN_SECRETS_MIN_LEN
    path = Path(file_raw)
    try:
        st = path.stat()
    except OSError:
        return f"missing|{file_raw}|{min_len}"
    return f"{path.resolve()}|{st.st_mtime}|{st.st_size}|{min_len}"


def load_known_secrets() -> tuple[str, ...]:
    """Load eligible secret values from ``VAULT_KNOWN_SECRETS_FILE`` into memory."""
    global _CACHE_KEY, _CACHE_VALUES, _CACHE_MISSING_WARNED

    file_raw = settings.VAULT_KNOWN_SECRETS_FILE
    if not file_raw or not file_raw.strip():
        return ()
    min_len = settings.VAULT_KNOWN_SECRETS_MIN_LEN
    path = Path(file_raw)
    try:
        st = path.stat()
        resolved = str(path.resolve())
    except OSError as exc:
        with _LOCK:
            if _CACHE_MISSING_WARNED != file_raw:
                _CACHE_MISSING_WARNED = file_raw
                logger.warning(
                    "VAULT_KNOWN_SECRETS_FILE unavailable (%s); guard inactive.",
                    type(exc).__name__,
                )
        return ()

    key = (resolved, st.st_mtime, st.st_size, min_len)
    with _LOCK:
        if _CACHE_KEY == key:
            return _CACHE_VALUES

    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        logger.warning(
            "Failed reading VAULT_KNOWN_SECRETS_FILE (%s); guard inactive.",
            type(exc).__name__,
        )
        return ()

    values = _parse_secrets_text(raw, min_len)
    with _LOCK:
        _CACHE_KEY = key
        _CACHE_VALUES = values
        _CACHE_MISSING_WARNED = ""
    return values


def _build_compact_view(text: str) -> NormalizedText:
    """Strip whitespace, quotes, and '+' joiners while preserving original offsets."""
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for idx, ch in enumerate(text):
        if ch in _SPLIT_CHARS:
            continue
        chars.append(ch.lower())
        starts.append(idx)
        ends.append(idx + 1)
    return NormalizedText(
        text="".join(chars),
        orig_starts=tuple(starts),
        orig_ends=tuple(ends),
        is_identity=False,
    )


def _find_all_literal(haystack: str, needle: str, out: list[Span]) -> None:
    if not needle:
        return
    pos = 0
    nlen = len(needle)
    while True:
        idx = haystack.find(needle, pos)
        if idx < 0:
            break
        out.append(Span(idx, idx + nlen, "SECRET", "rule", 1.0))
        pos = idx + 1


def detect_known_secrets(text: str) -> list[Span]:
    """Detect user-listed known secrets across plain and obfuscated representations."""
    if not text:
        return []
    values = load_known_secrets()
    if not values:
        return []

    spans: list[Span] = []
    text_lower = text.lower()
    compact_view = _build_compact_view(text)
    compact_text = compact_view.text
    has_pct = "%" in text
    url_run_re = re.compile(r"[^\s\"'<>]{6,8192}") if has_pct else None
    url_runs: list[tuple[int, int, str]] = []
    if url_run_re is not None:
        for m in url_run_re.finditer(text):
            raw_tok = m.group(0)
            if "%" not in raw_tok:
                continue
            dec1 = urllib.parse.unquote(raw_tok)
            dec2 = urllib.parse.unquote(dec1)
            url_runs.append((m.start(), m.end(), dec2.lower()))

    for secret in values:
        s_low = secret.lower()
        rev_low = s_low[::-1]

        # 1. Plain, case-changed, and reversed literal search.
        _find_all_literal(text_lower, s_low, spans)
        if rev_low != s_low:
            _find_all_literal(text_lower, rev_low, spans)

        # 2. Spaced-out / split-concatenation / newline-broken search (case-insensitive).
        compact_sec = "".join(ch for ch in s_low if ch not in _SPLIT_CHARS)
        if len(compact_sec) >= max(6, settings.VAULT_KNOWN_SECRETS_MIN_LEN - 2):
            for variant in (compact_sec, compact_sec[::-1]):
                pos = 0
                vlen = len(variant)
                while True:
                    idx = compact_text.find(variant, pos)
                    if idx < 0:
                        break
                    mapped = compact_view.map_span(Span(idx, idx + vlen, "SECRET", "rule", 1.0))
                    if mapped is not None:
                        spans.append(mapped)
                    pos = idx + 1

        # 3. Base64 (standard & urlsafe, padded & stripped) and hex.
        raw_bytes = secret.encode("utf-8", errors="ignore")
        if raw_bytes:
            b64_std = base64.b64encode(raw_bytes).decode("ascii")
            b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            for enc in {b64_std, b64_std.rstrip("="), b64_url, b64_url.rstrip("=")}:
                if len(enc) >= 8:
                    _find_all_literal(text, enc, spans)
            hex_low = raw_bytes.hex()
            if len(hex_low) >= 12:
                _find_all_literal(text_lower, hex_low, spans)

        # 4. URL-encoded forms (1 and 2 levels).
        if url_runs:
            for start, end, decoded_low in url_runs:
                if s_low in decoded_low or rev_low in decoded_low:
                    spans.append(Span(start, end, "SECRET", "rule", 1.0))

    return spans
