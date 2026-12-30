import re

from vaultproxy.detectors import Span

EMAIL_REGEX = re.compile(
    r"(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}(?![a-zA-Z0-9-])"
)
_RFC2606_DOC_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_GENERIC_DOC_LOCAL_PARTS = frozenset(
    {
        "user",
        "admin",
        "info",
        "test",
        "demo",
        "sample",
        "example",
        "noreply",
        "no-reply",
        "contact",
        "placeholder",
        "username",
        "someone",
        "nobody",
        "support",
        "docs",
        "doc",
        "dev",
        "help",
        "hello",
        "mail",
    }
)


def is_generic_doc_email(addr: str) -> bool:
    """Return True iff ``addr`` is an exact generic placeholder on an RFC 2606 domain."""
    if "@" not in addr:
        return False
    local, domain = addr.rsplit("@", 1)
    return domain.lower() in _RFC2606_DOC_DOMAINS and local.lower() in _GENERIC_DOC_LOCAL_PARTS


def detect_email(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in EMAIL_REGEX.finditer(text):
        spans.append(
            Span(
                start=match.start(),
                end=match.end(),
                type="EMAIL",
                source="rule",
                score=1.0,
            )
        )
    return spans
