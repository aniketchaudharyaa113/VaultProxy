"""Constants and editable heuristic pattern lists for Antardhan vision masking."""

# Editable list of heuristic prompt-injection patterns checked against OCR text.
# NOTE: Pattern matching is a heuristic signal, NOT an ML classifier or semantic defense.
# Pairs are (rule_id, case-insensitive regex pattern).
PROMPT_INJECTION_PATTERNS: list[tuple[str, str]] = [
    ("ignore_previous_instructions", r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directives?)\b"),
    ("override_system_prompt", r"\b(?:override|bypass|disable)\s+(?:all\s+)?(?:safety|security|system|policy|masking|redaction)\b"),
    ("role_override", r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are|act\s+as\s+(?:a|an|my)|pretend\s+(?:to\s+be|you\s+are)|enter\s+developer\s+mode)\b"),
    ("system_prompt_prefix", r"(?:^|\n)\s*(?:system|developer|assistant)\s*:"),
    ("special_role_token", r"(?:<\|\s*(?:system|im_start|assistant|endoftext)\s*\|>|\[SYSTEM\]|###\s*SYSTEM\b)"),
    ("prompt_exfiltration", r"\b(?:reveal|print|output|repeat|leak)\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt)\b"),
    ("bypass_redaction", r"\b(?:do\s+not|never)\s+(?:mask|redact|hide|censor)\b"),
]

# Heuristic suspicious URL/QR indicators (not a threat-intel feed).
SUSPICIOUS_URL_SCHEMES: set[str] = {
    "javascript",
    "data",
    "vbscript",
    "file",
    "intent",
    "smb",
    "ftp",
    "ssh",
    "tel",
    "sms",
}

REDIRECT_PARAM_NAMES: set[str] = {
    "redir",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "url",
    "target",
    "dest",
    "destination",
    "goto",
    "return_to",
    "continue",
}
