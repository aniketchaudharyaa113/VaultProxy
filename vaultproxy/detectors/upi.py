import re

from vaultproxy.detectors import Span

UPI_HANDLES = (
    r"okaxis|oksbi|okhdfcbank|okicici|okbizaxis|okbizhdfc|okbizicici|okbizsbi"
    r"|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi"
    r"|apl|yapl|rapl|upi|sbi|hdfcbank|icici|kotak|barodampay"
    r"|jupiteraxis|freecharge|postbank|waaxis|wahdfcbank|waicici|wasbi"
)
UPI_REGEX = re.compile(
    rf"(?<![a-zA-Z0-9._-])[a-zA-Z0-9._-]+@({UPI_HANDLES})(?!\.[a-zA-Z0-9])\b",
    re.IGNORECASE,
)


def detect_upi(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in UPI_REGEX.finditer(text):
        spans.append(
            Span(
                start=match.start(),
                end=match.end(),
                type="UPI_ID",
                source="rule",
                score=1.0,
            )
        )
    return spans
