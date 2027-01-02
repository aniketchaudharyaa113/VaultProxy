import json
import re
from typing import Any

from vaultproxy.detectors import Span

_EXISTING_TOKEN_RE = re.compile(r"\[[A-Za-z][A-Za-z0-9_]*_\d+\]")

# Provider-signed or encrypted fields that must be round-tripped verbatim.
OPAQUE_PROTECTED_KEYS: frozenset[str] = frozenset(
    {
        "encrypted_content",
        "encrypted_index",
        "signature",
        "thought_signature",
        "redacted_data",
    }
)
OPAQUE_DATA_BLOCK_TYPES: frozenset[str] = frozenset(
    {"redacted_thinking", "advisor_redacted_result"}
)


def is_opaque_protected_field(parent: dict[str, Any], key: Any) -> bool:
    """Return True if ``parent[key]`` is an encrypted/signature field that must never be edited."""
    if not isinstance(key, str):
        return False
    # User-supplied messages cannot legitimately carry provider-signed opaque fields.
    if parent.get("role") == "user":
        return False
    if key in OPAQUE_PROTECTED_KEYS:
        return True
    return key == "data" and parent.get("type") in OPAQUE_DATA_BLOCK_TYPES


class RequestVault:
    """Per-request vault mapping raw values to typed tokens (and vice versa)."""

    def __init__(self) -> None:
        self.value_to_token: dict[str, str] = {}
        self.token_to_value: dict[str, str] = {}
        self.type_counts: dict[str, int] = {}
        self._next_index: dict[str, int] = {}
        self._reserved_tokens: set[str] = set()

    @property
    def has_tokens(self) -> bool:
        return len(self.value_to_token) > 0

    def reserve_existing_tokens(self, text: str) -> None:
        """Reserve any placeholder-shaped literals already present (case-insensitive)."""
        if not text or "[" not in text:
            return
        for match in _EXISTING_TOKEN_RE.finditer(text):
            self._reserved_tokens.add(match.group(0).lower())

    def reserve_from_payload(self, obj: Any, _depth: int = 0) -> None:
        """Recursively reserve placeholder-shaped literals anywhere in a JSON payload."""
        if _depth > 150:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str):
                    self.reserve_existing_tokens(k)
                if k in ("arguments", "content", "output") and isinstance(v, str) and (
                    "{" in v or "[" in v
                ):
                    self.reserve_existing_tokens(v)
                    try:
                        parsed = json.loads(v)
                    except (json.JSONDecodeError, TypeError, RecursionError):
                        parsed = None
                    if isinstance(parsed, (dict, list)):
                        self.reserve_from_payload(parsed, _depth + 1)
                        continue
                self.reserve_from_payload(v, _depth + 1)
        elif isinstance(obj, list):
            for item in obj:
                self.reserve_from_payload(item, _depth + 1)
        elif isinstance(obj, str):
            self.reserve_existing_tokens(obj)

    def get_or_create_token(self, value: str, entity_type: str) -> str:
        if value in self.value_to_token:
            return self.value_to_token[value]

        idx = self._next_index.get(entity_type, 0)
        while True:
            idx += 1
            token = f"[{entity_type}_{idx}]"
            if token.lower() not in self._reserved_tokens:
                break

        self._next_index[entity_type] = idx
        self._reserved_tokens.add(token.lower())
        self.type_counts[entity_type] = self.type_counts.get(entity_type, 0) + 1
        self.value_to_token[value] = token
        self.token_to_value[token] = value
        return token

    def mask_text(self, text: str, spans: list[Span]) -> str:
        if not text or not spans:
            return text

        sorted_spans = sorted(spans, key=lambda s: s.start, reverse=True)
        res = text
        for span in sorted_spans:
            val = text[span.start : span.end]
            token = self.get_or_create_token(val, span.type)
            res = res[: span.start] + token + res[span.end :]
        return res

    def clear(self) -> None:
        self.value_to_token.clear()
        self.token_to_value.clear()
        self.type_counts.clear()
        self._next_index.clear()
        self._reserved_tokens.clear()
