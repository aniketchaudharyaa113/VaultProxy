import difflib
import os
import re
import warnings
from urllib.parse import urlparse

from pydantic import ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

CONTACT_AND_NETWORK_TYPES = frozenset(
    {"EMAIL", "MOBILE", "PHONE_E164", "US_PHONE", "IPV4", "IPV6", "MAC"}
)
_BLOCK_TYPE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]+$")


def parse_exact_allowlist(raw: str) -> frozenset[str]:
    """Parse comma-separated exact literal allowlist values (case-sensitive)."""
    if not raw:
        return frozenset()
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _format_invalid_list_error(
    setting_name: str,
    invalid_tokens: list[str],
    valid_names: list[str],
) -> str:
    valid_str = ", ".join(valid_names)
    parts_msg: list[str] = []
    for tok in invalid_tokens:
        matches = difflib.get_close_matches(tok, valid_names, n=1, cutoff=0.6)
        if matches:
            parts_msg.append(f"'{tok}' (Did you mean '{matches[0]}'?)")
        else:
            parts_msg.append(f"'{tok}'")
    joined = ", ".join(parts_msg)
    return f"Invalid {setting_name}: {joined}. Valid values are: {valid_str}."


def normalize_locales(raw: str) -> str:
    """Validate and normalize a comma-separated ``VAULT_LOCALES`` string."""
    if not raw or not raw.strip():
        return ""
    from vaultproxy.detectors.registry import available_locales

    valid_list = sorted(set(available_locales()) | {"all"})
    valid_set = set(valid_list)
    parts = list(dict.fromkeys(item.strip().lower() for item in raw.split(",") if item.strip()))
    if not parts:
        return ""
    invalid = [p for p in parts if p not in valid_set]
    if invalid:
        raise ValueError(_format_invalid_list_error("VAULT_LOCALES", invalid, valid_list))
    return ",".join(parts)


def normalize_block_types(raw: str) -> str:
    """Validate and normalize a ``VAULT_BLOCK_TYPES`` policy string."""
    if not raw or not raw.strip():
        return ""
    low = raw.strip().lower()
    if low == "all":
        return "all"
    if low in ("high-risk", "high_risk", "secrets-and-ids"):
        return "high-risk"
    parts = sorted({item.strip().upper() for item in raw.split(",") if item.strip()})
    if not parts:
        return ""
    from vaultproxy.detectors.registry import available_entity_types

    entity_types = available_entity_types()
    valid_display = ["all", "high-risk", *entity_types]
    valid_set = set(entity_types)
    invalid = [p for p in parts if not _BLOCK_TYPE_TOKEN_RE.match(p) or p not in valid_set]
    if invalid:
        raise ValueError(
            _format_invalid_list_error("VAULT_BLOCK_TYPES", invalid, valid_display)
        )
    return ",".join(parts)


def blocked_types_in_counts(counts: dict[str, int], policy_raw: str) -> dict[str, int]:
    """Return subset of ``counts`` that must be blocked under ``policy_raw``."""
    norm = normalize_block_types(policy_raw) if policy_raw else ""
    if not norm or not counts:
        return {}
    if norm == "all":
        return {k: v for k, v in counts.items() if v > 0}
    if norm == "high-risk":
        return {
            k: v
            for k, v in counts.items()
            if v > 0 and k.upper() not in CONTACT_AND_NETWORK_TYPES
        }
    chosen = frozenset(norm.split(","))
    return {k: v for k, v in counts.items() if v > 0 and k.upper() in chosen}


def build_upstream_url(base_url: str, endpoint: str) -> str:
    """Build upstream URL following OpenAI SDK conventions.

    Treats UPSTREAM_BASE_URL like base_url: appends endpoint (e.g. chat/completions,
    embeddings, models). If base_url has no path component at all, /v1 is added.
    """
    parsed = urlparse(base_url.rstrip("/"))
    clean_endpoint = endpoint.lstrip("/")
    base_path = parsed.path.rstrip("/")

    if not base_path:
        path = f"/v1/{clean_endpoint}"
    else:
        path = f"{base_path}/{clean_endpoint}"

    hostname = parsed.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        host_str = f"[{hostname}]"
    else:
        host_str = hostname
    port_str = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{host_str}{port_str}{path}"


class Settings(BaseSettings):
    UPSTREAM_BASE_URL: str = "http://localhost:8001"
    UPSTREAM_API_KEY: str = ""

    GEMMA_BACKEND: str = "off"
    OLLAMA_URL: str = "http://localhost:11434"
    GEMMA_MODEL: str = "gemma4:e2b"
    GEMMA_AUTODISCOVER: bool = False
    GEMINI_API_KEY: str = ""
    GEMMA_TIMEOUT_SECONDS: float = 8.0
    GEMMA_QUEUE_TIMEOUT_SECONDS: float = 2.0
    GEMMA_CONCURRENCY_LIMIT: int = 4
    GEMMA_CIRCUIT_BREAKER_FAILURES: int = 3
    GEMMA_CIRCUIT_BREAKER_COOLDOWN_SECONDS: float = 30.0
    GEMMA_KEEP_ALIVE: str = "5m"
    GEMMA_TEMPERATURE: float = 0.0
    GEMMA_MAX_TOKENS: int = 512

    STRICT_MODE: bool = False
    DEMO_MODE: bool = False

    VAULT_PROFILE: str = "development"
    NON_TEXT_POLICY: str = ""

    # Phase 5: Production safety settings
    VAULT_AUTH_TOKEN: str = ""  # Client auth token for production access
    VAULT_AUTH_HEADER: str = "x-vault-auth-token"  # Separate header when PASS_THROUGH_CLIENT_AUTH=true
    PASS_THROUGH_CLIENT_AUTH: bool = False  # Opt-in client auth forwarding when UPSTREAM_API_KEY is empty
    VAULT_ALLOWED_HOSTS: str = ""  # Comma-separated extra allowed Host/Origin values (loopback always allowed; '*' disables check)
    VAULT_ALLOW_UNAUTH_BIND: bool = False  # Explicit override for non-loopback bind without VAULT_AUTH_TOKEN when UPSTREAM_API_KEY is set
    MAX_BODY_BYTES: int = 10485760  # 10MB max request body size limit
    MAX_RESPONSE_BYTES: int = 10485760  # 10MB max non-streaming upstream response size limit
    REQUEST_TIMEOUT_SECONDS: float = 60.0  # Max total request execution timeout in seconds
    MAX_CONCURRENT_REQUESTS: int = 50  # Max concurrent in-flight requests before HTTP 429

    # Locale packs for rule detectors (comma-separated, e.g. 'in,us,global' or 'all')
    VAULT_LOCALES: str = "in,us,global"

    # Optional exact-match allowlist / denylist (comma-separated literal values)
    VAULT_ALLOWLIST_EXACT: str = ""
    VAULT_DENYLIST_EXACT: str = ""

    # Opt-in dry-run (reports what would be masked without modifying requests; refused in production)
    VAULT_DRY_RUN: bool = False

    # Opt-in request block policy: "", "high-risk", "all", or comma-separated types (e.g. "SECRET,CARD,PAN")
    VAULT_BLOCK_TYPES: str = ""

    # Keep exact generic RFC 2606 doc emails and RFC 5737/3849 doc IPs unmasked by default.
    # Real-looking local parts (e.g. alice@example.com) and non-doc IPs stay masked.
    VAULT_KEEP_DOC_EXAMPLES: bool = True

    # Opt-in in-memory guard for user-supplied secret values (e.g. .env path)
    VAULT_KNOWN_SECRETS_FILE: str = ""
    VAULT_KNOWN_SECRETS_MIN_LEN: int = 8

    # Per-tool restore gate (empty defaults by profile: 'allowlist' in production, 'all' in development)
    VAULT_TOOL_POLICY: str = ""
    VAULT_TOOL_ALLOWLIST: str = ""

    # Opt-in reply scan: scan model replies/errors for fresh secrets BEFORE restoring placeholders
    VAULT_SCAN_REPLIES: bool = False

    # Opt-in destination allowlist gate for agent actions and proxied tool calls
    VAULT_DESTINATION_POLICY: str = ""
    VAULT_TRUSTED_DESTINATIONS_FILE: str = ""
    VAULT_TRUSTED_DESTINATIONS_JSON: str = ""
    VAULT_DESTINATION_RESTORE_TRUSTED: bool = False
    VAULT_DESTINATION_STRICT_ARGS: bool = False

    # Optional Presidio / GLiNER detector backends (default OFF; require [presidio] / [gliner] extras)
    PRESIDIO_ENABLED: bool = False
    GLINER_ENABLED: bool = False
    GLINER_MODEL: str = "urchade/gliner_multi-v2.1"
    GLINER_THRESHOLD: float = 0.5

    # Antardhan Vision Masking (default OFF)
    VISION_ENABLED: bool = False
    VISION_OCR_BACKEND: str = "rapidocr"
    VISION_OCR_LANGS: str = ""
    VISION_SELF_VERIFY: bool = True
    VISION_QR_SCAN: bool = True
    VISION_REDACT_QR: bool = True
    VISION_QR_POLICY: str = "redact"
    VISION_LABEL_REDACTION: bool = True
    VISION_REDACT_FACES: bool = False
    VISION_REDACT_SIGNATURES: bool = True
    VISION_CONCURRENCY_LIMIT: int = 2
    VISION_MAX_IMAGE_BYTES: int = 5242880  # 5MB max decoded image size

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("VAULT_KNOWN_SECRETS_MIN_LEN")
    @classmethod
    def validate_known_secrets_min_len(cls, v: int) -> int:
        if v < 1:
            raise ValueError("VAULT_KNOWN_SECRETS_MIN_LEN must be >= 1")
        return v

    @field_validator("VAULT_PROFILE")
    @classmethod
    def validate_profile(cls, v: str) -> str:
        v_lower = v.lower()
        if v_lower not in {"development", "production"}:
            raise ValueError("VAULT_PROFILE must be 'development' or 'production'")
        return v_lower

    @field_validator("NON_TEXT_POLICY")
    @classmethod
    def validate_non_text_policy(cls, v: str) -> str:
        if not v:
            return ""
        v_lower = v.lower()
        if v_lower not in {"allow", "block"}:
            raise ValueError("NON_TEXT_POLICY must be 'allow' or 'block'")
        return v_lower

    @property
    def effective_non_text_policy(self) -> str:
        if self.NON_TEXT_POLICY:
            return self.NON_TEXT_POLICY.lower()
        return "block" if self.VAULT_PROFILE.lower() == "production" else "allow"

    @field_validator("GEMMA_BACKEND")
    @classmethod
    def validate_gemma_backend(cls, v: str) -> str:
        v_lower = v.lower()
        if v_lower == "gemini":
            raise ValueError(
                "GEMMA_BACKEND='gemini' has been removed because it sent unmasked text to Google. "
                "Use GEMMA_BACKEND='ollama' (local) or 'off'. "
                "Gemini remains supported as an ordinary UPSTREAM_BASE_URL provider."
            )
        valid_backends = {"off", "ollama"}
        if v_lower not in valid_backends:
            allowed = ", ".join(sorted(valid_backends))
            raise ValueError(
                f"Invalid GEMMA_BACKEND '{v}'. Allowed values are: {allowed}."
            )
        return v_lower

    @field_validator("GEMMA_MODEL")
    @classmethod
    def validate_gemma_model(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("GEMMA_MODEL cannot be empty.")
        return v.strip()

    @field_validator("VISION_OCR_BACKEND")
    @classmethod
    def validate_vision_ocr_backend(cls, v: str) -> str:
        valid_backends = {"rapidocr", "tesseract", "easyocr", "auto"}
        v_lower = v.strip().lower()
        if v_lower not in valid_backends:
            allowed = ", ".join(sorted(valid_backends))
            raise ValueError(
                f"Invalid VISION_OCR_BACKEND '{v}'. Allowed values are: {allowed}."
            )
        return v_lower

    @field_validator("VISION_QR_POLICY")
    @classmethod
    def validate_vision_qr_policy(cls, v: str) -> str:
        valid_policies = {"redact", "block_suspicious", "block"}
        v_lower = v.strip().lower()
        if v_lower not in valid_policies:
            allowed = ", ".join(sorted(valid_policies))
            raise ValueError(
                f"Invalid VISION_QR_POLICY '{v}'. Allowed values are: {allowed}."
            )
        return v_lower

    @field_validator("VAULT_AUTH_HEADER")
    @classmethod
    def validate_vault_auth_header(cls, v: str) -> str:
        header = v.strip().lower()
        forbidden = {
            "",
            "authorization",
            "x-api-key",
            "api-key",
            "proxy-authorization",
            "host",
            "content-type",
            "content-length",
        }
        if header in forbidden:
            raise ValueError(
                f"VAULT_AUTH_HEADER cannot be '{v}'. Choose a dedicated header such as 'x-vault-auth-token'."
            )
        return header

    @field_validator("VAULT_TOOL_POLICY")
    @classmethod
    def validate_vault_tool_policy(cls, v: str) -> str:
        if not v or not v.strip():
            return ""
        valid_policies = {"all", "allowlist"}
        v_lower = v.strip().lower()
        if v_lower not in valid_policies:
            allowed = ", ".join(sorted(valid_policies))
            raise ValueError(
                f"Invalid VAULT_TOOL_POLICY '{v}'. Allowed values are: {allowed}."
            )
        return v_lower

    @property
    def effective_tool_policy(self) -> str:
        if self.VAULT_TOOL_POLICY:
            return self.VAULT_TOOL_POLICY.strip().lower()
        return "allowlist" if self.VAULT_PROFILE.lower() == "production" else "all"

    @field_validator("VAULT_DESTINATION_POLICY")
    @classmethod
    def validate_vault_destination_policy(cls, v: str) -> str:
        if not v or not v.strip():
            return ""
        v_lower = v.strip().lower()
        if v_lower not in {"off", "allowlist"}:
            raise ValueError(
                f"Invalid VAULT_DESTINATION_POLICY '{v}'. Allowed values are: off, allowlist."
            )
        return v_lower

    @field_validator("GLINER_THRESHOLD")
    @classmethod
    def validate_gliner_threshold(cls, v: float) -> float:
        if not (0.0 < v <= 1.0):
            raise ValueError("GLINER_THRESHOLD must be in (0.0, 1.0].")
        return v

    @field_validator("VISION_MAX_IMAGE_BYTES")
    @classmethod
    def validate_vision_max_image_bytes(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("VISION_MAX_IMAGE_BYTES must be positive.")
        return v

    @field_validator(
        "MAX_BODY_BYTES",
        "MAX_RESPONSE_BYTES",
        "MAX_CONCURRENT_REQUESTS",
        "GEMMA_CONCURRENCY_LIMIT",
        "VISION_CONCURRENCY_LIMIT",
    )
    @classmethod
    def validate_positive_ints(cls, v: int, info: object) -> int:
        field_name = getattr(info, "field_name", "value")
        if v <= 0:
            raise ValueError(f"{field_name} must be a positive integer.")
        return v

    @field_validator(
        "REQUEST_TIMEOUT_SECONDS",
        "GEMMA_TIMEOUT_SECONDS",
        "GEMMA_QUEUE_TIMEOUT_SECONDS",
    )
    @classmethod
    def validate_positive_floats(cls, v: float, info: object) -> float:
        field_name = getattr(info, "field_name", "value")
        if v <= 0:
            raise ValueError(f"{field_name} must be greater than zero.")
        return v

    @field_validator("VAULT_LOCALES")
    @classmethod
    def validate_vault_locales(cls, v: str) -> str:
        return normalize_locales(v)

    @field_validator("VAULT_BLOCK_TYPES")
    @classmethod
    def validate_vault_block_types(cls, v: str) -> str:
        return normalize_block_types(v)

    @model_validator(mode="after")
    def check_production_constraints(self) -> "Settings":
        """Validate startup production rules."""
        if self.VAULT_PROFILE.lower() == "production":
            if self.DEMO_MODE:
                raise ValueError("DEMO_MODE=true is refused when VAULT_PROFILE=production.")
            if self.VAULT_DRY_RUN:
                raise ValueError(
                    "VAULT_DRY_RUN=true is refused when VAULT_PROFILE=production (nothing would be protected)."
                )
            if not self.VAULT_AUTH_TOKEN or len(self.VAULT_AUTH_TOKEN) < 24:
                raise ValueError(
                    "VAULT_AUTH_TOKEN is required in production profile and must be at least 24 characters long."
                )
        return self


def format_config_error(exc: ValidationError) -> str:
    """Format a Pydantic ``ValidationError`` into a single-line actionable error message."""
    err_str = str(exc)
    if "GEMMA_BACKEND='gemini' has been removed" in err_str:
        return (
            "Configuration error: GEMMA_BACKEND='gemini' has been removed because it sent unmasked text to Google. "
            "Fix: set GEMMA_BACKEND=ollama (local) or GEMMA_BACKEND=off. "
            "To use Gemini as your LLM provider, set UPSTREAM_BASE_URL to Gemini's OpenAI-compatible endpoint."
        )
    if "Invalid GEMMA_BACKEND" in err_str:
        backend_val = os.getenv("GEMMA_BACKEND", "")
        return (
            f"Configuration error: Invalid GEMMA_BACKEND '{backend_val}'. Allowed values are: off, ollama."
        )
    if "Invalid VISION_OCR_BACKEND" in err_str:
        ocr_val = os.getenv("VISION_OCR_BACKEND", "")
        return (
            f"Configuration error: Invalid VISION_OCR_BACKEND '{ocr_val}'. Allowed values are: auto, easyocr, rapidocr, tesseract."
        )
    if "Invalid VISION_QR_POLICY" in err_str:
        qr_val = os.getenv("VISION_QR_POLICY", "")
        return (
            f"Configuration error: Invalid VISION_QR_POLICY '{qr_val}'. Allowed values are: block, block_suspicious, redact."
        )
    if "Invalid VAULT_TOOL_POLICY" in err_str:
        tool_policy_val = os.getenv("VAULT_TOOL_POLICY", "")
        return (
            f"Configuration error: Invalid VAULT_TOOL_POLICY '{tool_policy_val}'. Allowed values are: all, allowlist."
        )
    if "Invalid VAULT_DESTINATION_POLICY" in err_str:
        dest_policy_val = os.getenv("VAULT_DESTINATION_POLICY", "")
        return (
            f"Configuration error: Invalid VAULT_DESTINATION_POLICY '{dest_policy_val}'. Allowed values are: off, allowlist."
        )
    if "VAULT_AUTH_HEADER" in err_str:
        hdr_val = os.getenv("VAULT_AUTH_HEADER", "")
        return (
            f"Configuration error: Invalid VAULT_AUTH_HEADER '{hdr_val}'. "
            "Choose a dedicated header such as 'x-vault-auth-token' (cannot be authorization, x-api-key, or api-key)."
        )
    if "VAULT_AUTH_TOKEN" in err_str:
        return (
            "Configuration error: VAULT_AUTH_TOKEN is required in production profile and must be at least 24 characters long. "
            "Fix: run 'vaultproxy init' or set a strong VAULT_AUTH_TOKEN (>=24 chars) in your environment."
        )
    if "VAULT_DRY_RUN=true is refused" in err_str:
        return (
            "Configuration error: VAULT_DRY_RUN=true is refused when VAULT_PROFILE=production "
            "(nothing would be protected). Fix: set VAULT_DRY_RUN=false."
        )
    if "Invalid VAULT_BLOCK_TYPES" in err_str or "Invalid VAULT_LOCALES" in err_str:
        for item in exc.errors():
            loc = item.get("loc", ())
            if loc and loc[0] in ("VAULT_BLOCK_TYPES", "VAULT_LOCALES"):
                msg = str(item.get("msg", "")).removeprefix("Value error, ").strip()
                if msg:
                    return f"Configuration error: {msg}"
        return (
            "Configuration error: Invalid VAULT_BLOCK_TYPES value. "
            "Fix: use 'all', 'high-risk', or comma-separated entity types such as SECRET,CARD,PAN."
        )
    if "DEMO_MODE=true is refused" in err_str:
        return (
            "Configuration error: DEMO_MODE=true is refused when VAULT_PROFILE=production. "
            "Fix: set DEMO_MODE=false (or switch VAULT_PROFILE=development for local demos)."
        )
    return f"Configuration error: {err_str}"


def load_settings(*, _env_file: str | None = ".env") -> tuple[Settings | None, str | None]:
    """Load and validate ``Settings``, returning ``(settings, None)`` or ``(None, error_message)``.

    Never calls ``sys.exit()`` so library callers, CLI entry points, and servers
    decide how to handle configuration errors.
    """
    effective_env_file: str | None = (
        None if os.getenv("VAULT_IGNORE_DOTENV") == "1" else _env_file
    )
    try:
        return Settings(_env_file=effective_env_file), None  # type: ignore[call-arg]
    except ValidationError as exc:
        return None, format_config_error(exc)


class _InvalidSettings(Settings):
    """Sentinel stored in ``settings`` when initial env validation fails.

    Prevents silent fallback to unauthenticated development defaults while
    keeping ``import vaultproxy.config`` free of ``sys.exit()``.
    """

    def __getattribute__(self, name: str) -> object:
        if name.startswith("_") or name in {"model_fields", "__class__", "__dict__"}:
            return object.__getattribute__(self, name)
        err = object.__getattribute__(self, "__dict__").get("_config_error")
        if isinstance(err, str):
            raise RuntimeError(err)
        return object.__getattribute__(self, name)


config_error: str | None = None
_loaded_settings, _loaded_error = load_settings()
if _loaded_settings is not None:
    settings: Settings = _loaded_settings
else:
    config_error = _loaded_error or "Configuration error."
    warnings.warn(config_error, RuntimeWarning, stacklevel=2)
    settings = _InvalidSettings.model_construct()
    object.__getattribute__(settings, "__dict__")["_config_error"] = config_error


def reload_settings() -> Settings:
    """Re-read ``Settings`` from the current environment and update ``settings`` in place.

    Preserves the singleton object identity so modules that executed
    ``from vaultproxy.config import settings`` observe updated values.
    """
    global config_error
    fresh, err = load_settings()
    if err is not None or fresh is None:
        config_error = err or "Configuration error."
        raise ValueError(config_error)
    config_error = None
    settings_dict = object.__getattribute__(settings, "__dict__")
    settings_dict.pop("_config_error", None)
    for field_name in Settings.model_fields:
        setattr(settings, field_name, getattr(fresh, field_name))
    return settings
