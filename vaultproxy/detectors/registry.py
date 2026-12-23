import re

from vaultproxy.config import settings
from vaultproxy.detectors import Span
from vaultproxy.detectors.aadhaar import detect_aadhaar
from vaultproxy.detectors.card import detect_card
from vaultproxy.detectors.email import detect_email
from vaultproxy.detectors.epic import detect_epic
from vaultproxy.detectors.gstin import detect_gstin
from vaultproxy.detectors.ifsc import detect_ifsc
from vaultproxy.detectors.indic import normalize_indic_digits
from vaultproxy.detectors.mobile import detect_mobile
from vaultproxy.detectors.pan import detect_pan
from vaultproxy.detectors.passport import detect_passport
from vaultproxy.detectors.secrets import detect_secrets
from vaultproxy.detectors.upi import detect_upi


def _parse_exact_list(raw: str) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def run_rule_detectors(text: str) -> list[Span]:
    """Run all rule-based detectors on text after Indic numeral normalization."""
    normalized_text = normalize_indic_digits(text)

    spans: list[Span] = []
    spans.extend(detect_aadhaar(normalized_text))
    spans.extend(detect_card(normalized_text))
    spans.extend(detect_gstin(normalized_text))
    spans.extend(detect_epic(normalized_text))
    spans.extend(detect_passport(normalized_text))
    spans.extend(detect_pan(normalized_text))
    spans.extend(detect_mobile(normalized_text))
    spans.extend(detect_upi(normalized_text))
    spans.extend(detect_ifsc(normalized_text))
    spans.extend(detect_email(normalized_text))
    spans.extend(detect_secrets(normalized_text))

    denylist = _parse_exact_list(settings.VAULT_DENYLIST_EXACT)
    for term in sorted(set(denylist), key=len, reverse=True):
        for match in re.finditer(re.escape(term), normalized_text):
            spans.append(
                Span(
                    start=match.start(),
                    end=match.end(),
                    type="DENYLIST",
                    source="rule",
                    score=1.0,
                )
            )

    allowlist = set(_parse_exact_list(settings.VAULT_ALLOWLIST_EXACT))
    if allowlist:
        spans = [
            s
            for s in spans
            if normalized_text[s.start : s.end] not in allowlist
            and text[s.start : s.end] not in allowlist
        ]
    return spans
