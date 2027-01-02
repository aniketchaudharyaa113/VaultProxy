import re

from vaultproxy.detectors import Span

# Cloud & Source Control Tokens
AKIA_REGEX = re.compile(r"\bAKIA[0-9A-Z]{16,24}\b")
ASIA_REGEX = re.compile(r"\bASIA[0-9A-Z]{16,24}\b")
GHP_REGEX = re.compile(r"\bghp_[a-zA-Z0-9]{20,}\b")
GITHUB_PAT_REGEX = re.compile(r"\bgithub_pat_[a-zA-Z0-9_]+\b")
GITHUB_OTHER_REGEX = re.compile(r"\b(?:gho|ghs|ghu|ghr)_[a-zA-Z0-9]{20,}\b")
GITLAB_PAT_REGEX = re.compile(r"\bglpat-[0-9a-zA-Z_\-]{20,}\b")
JWT_REGEX = re.compile(r"\beyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b")

# AI & SaaS Provider Keys
OPENAI_REGEX = re.compile(r"\bsk-(?:proj-|admin-|svcacct-)?[a-zA-Z0-9_\-]{20,}\b")
ANTHROPIC_REGEX = re.compile(r"\bsk-ant-[a-zA-Z0-9_\-]{20,}\b")
GOOGLE_API_KEY_REGEX = re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")
STRIPE_REGEX = re.compile(
    r"(?<![A-Za-z0-9_])(?:[A-Za-z0-9]+_)?(?:sk|rk)_(?:live|test)_(?:[0-9a-zA-Z]{24,}|(?=[0-9a-zA-Z_]*[0-9])[0-9a-zA-Z_]{12,})(?![A-Za-z0-9])"
)
STRIPE_WEBHOOK_REGEX = re.compile(r"\bwhsec_[0-9a-zA-Z]{24,}\b")
SLACK_TOKEN_REGEX = re.compile(
    r"\bxox[baprs]-[0-9a-zA-Z]{10,48}-[0-9a-zA-Z]{10,48}-[0-9a-zA-Z]{24,32}\b"
)
SLACK_APP_TOKEN_REGEX = re.compile(r"\bxapp-\d-[A-Z0-9]{8,}-\d{8,}-[a-zA-Z0-9]{32,}\b")
DIGITALOCEAN_TOKEN_REGEX = re.compile(r"\bdop_v1_[a-f0-9]{64}\b")
SLACK_WEBHOOK_REGEX = re.compile(
    r"https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z_]+\/B[0-9A-Z_]+\/[0-9a-zA-Z_]+"
)
HUGGINGFACE_REGEX = re.compile(r"\bhf_[a-zA-Z0-9]{34,}\b")
PYPI_TOKEN_REGEX = re.compile(r"\bpypi-AgEIcHlwaS5vcmc[a-zA-Z0-9_\-]{50,}\b")
NPM_TOKEN_REGEX = re.compile(r"\bnpm_[a-zA-Z0-9_]{32,40}\b")
SENDGRID_REGEX = re.compile(r"\bSG\.[a-zA-Z0-9_\-\.]{32,80}\b")
TWILIO_REGEX = re.compile(r"\bSK[0-9a-fA-F]{32}\b")
SENTRY_DSN_REGEX = re.compile(r"\bhttps:\/\/[a-f0-9]{32}@[a-zA-Z0-9_\.\-]+\/[0-9]+\b")

# Official provider prefix citations (Phase 2.1):
# - Google OAuth client secret: GOCSPX- (Google Cloud OAuth 2.0)
# - Google OAuth access token: ya29. (Google OAuth 2.0)
# - Discord bot token: 3 dot-separated base64url segments
# - Telegram bot token: <8-10 digit bot_id>:<35 chars> (https://core.telegram.org/bots/api)
# - Shopify: shpat_, shpss_, shpca_, shppa_ + 32 hex (https://shopify.dev/docs/apps/build/authentication-authorization)
# - Databricks PAT: dapi + 32 hex (https://docs.databricks.com/en/dev-tools/auth/pat.html)
# - Supabase: sbp_ + 32-64 hex; sb_secret_ + 32+ chars (https://supabase.com/docs/guides/api/api-keys)
# - Notion: ntn_ + 40-50 alnum; legacy secret_ + 43 alnum (https://developers.notion.com/reference/authentication)
# - Replicate: r8_ + 37 alnum (https://replicate.com/docs/reference/http)
# - Linear: lin_api_ + 40 alnum (https://developers.linear.app/docs/graphql/working-with-the-graphql-api)
GOOGLE_OAUTH_SECRET_REGEX = re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{24,}\b")
GOOGLE_OAUTH_TOKEN_REGEX = re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}\b")
DISCORD_BOT_TOKEN_REGEX = re.compile(
    r"(?<![A-Za-z0-9_\-])[MN][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}(?![A-Za-z0-9_\-])"
)
TELEGRAM_BOT_TOKEN_REGEX = re.compile(
    r"(?<!\d)\d{8,10}:[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])"
)
SHOPIFY_TOKEN_REGEX = re.compile(r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}\b")
DATABRICKS_PAT_REGEX = re.compile(r"\bdapi[0-9a-fA-F]{32}\b")
SUPABASE_PAT_REGEX = re.compile(r"\bsbp_[0-9a-fA-F]{32,64}\b")
SUPABASE_SECRET_REGEX = re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{32,}\b")
NOTION_TOKEN_REGEX = re.compile(r"\b(?:ntn_[A-Za-z0-9]{40,50}|secret_[A-Za-z0-9]{43})\b")
REPLICATE_TOKEN_REGEX = re.compile(r"\br8_[A-Za-z0-9]{37}\b")
LINEAR_API_KEY_REGEX = re.compile(r"\blin_api_[A-Za-z0-9]{40}\b")

# Official provider prefix citations:
# - Cloudflare: cfk_, cfut_, cfat_ (https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
# - Vercel: vcp_, vca_ (https://vercel.com/docs/rest-api/authentication)
# - Groq: gsk_ (https://console.groq.com/docs/api-keys)
# - xAI: xai- (https://docs.x.ai/)
CLOUDFLARE_TOKEN_REGEX = re.compile(r"\b(?:cfk|cfut|cfat)_[A-Za-z0-9_\-]{30,}\b")
VERCEL_TOKEN_REGEX = re.compile(r"\b(?:vcp|vca)_[A-Za-z0-9]{24,}\b")
GROQ_API_KEY_REGEX = re.compile(r"\bgsk_[A-Za-z0-9]{24,}\b")
XAI_API_KEY_REGEX = re.compile(r"\bxai-[A-Za-z0-9_\-]{24,}\b")
AZURE_CONN_STRING_REGEX = re.compile(
    r"DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{32,}(?:;[^\s\"'<>]*)?",
    re.IGNORECASE,
)

# Infrastructure & Private Keys
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN ((?:[A-Z0-9_\- ]+ )?PRIVATE KEY(?: BLOCK)?)-----"
)
_PEM_END_RE = re.compile(
    r"-----END ((?:[A-Z0-9_\- ]+ )?PRIVATE KEY(?: BLOCK)?)-----"
)
PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN (?:[A-Z0-9_\- ]+ )?PRIVATE KEY(?: BLOCK)?-----"
    r"(?:(?!-----BEGIN )[\s\S])*?"
    r"-----END (?:[A-Z0-9_\- ]+ )?PRIVATE KEY(?: BLOCK)?-----"
)
OPENSSH_KEY_REGEX = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S])*?-----END OPENSSH PRIVATE KEY-----"
)
PGP_PRIVATE_KEY_REGEX = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----(?:(?!-----BEGIN )[\s\S])*?-----END PGP PRIVATE KEY BLOCK-----"
)

# Database & Cache Connection Strings
CONNECTION_STRING_REGEX = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis[s]?|amqp[s]?|mssql|mariadb|clickhouse|snowflake):\/\/[^\s\n\r\"'<>]+(?<![.,;:!?)])",
    re.IGNORECASE,
)

# Logins embedded inside HTTP/FTP/SSH URLs (bounded user/pass segments for linear time)
URL_LOGIN_REGEX = re.compile(
    r"\b(?:https?|ftp|ftps|sftp|ssh):\/\/[^/\s:@\"'<>]{1,128}:[^@\s\"'<>]{1,256}@[^\s\n\r\"'<>]+(?<![.,;:!?)])",
    re.IGNORECASE,
)

# Passwords / passphrases / passcodes stated in natural-language sentences
SENTENCE_PASSWORD_REGEX = re.compile(
    r"(?i)\b(?:password|passphrase|passcode|passwd|pwd)"
    r"(?:[ \t]+(?:for|to|of)[ \t]+[^.,;:!?\r\n]{1,40}?)??"
    r"(?P<sep>[,;]?[ \t]+it[ \t]+is|[ \t]+(?:is|was|=|:)|[ \t]*[:=]|[ \t]+(?=[0-9]))"
    r"[ \t]*(?:\"\"|''|\"(?P<dq>[^\"\\\r\n]{4,128})\"|'(?P<sq>[^'\\\r\n]{4,128})'|(?P<val>[^\s'\",;<>]{3,128}))"
)
_ENGLISH_AS_PASSWORD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{6,128})"
    r"[ \t]+as[ \t]+(?:the|your|my|our|a|this)[ \t]+(?:password|passphrase|passcode|passwd)\b"
    r"(?![ \t]+(?:manager|policy|field|hash|reset|store|vault|header|hint|prompt|check|rule|setting|label|input|box|form|screen|generator|strength|length|requirement|error|message|helper|service|tool|client))"
)
_HINGLISH_PASSWORD_RE = re.compile(
    r"(?i)\b(?:password|passphrase|passcode|passwd|pwd|secret)[ \t]+"
    r"(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})[ \t]+(?:hai|tha|thi)\b"
)

_NON_SECRET_PROSE_WORDS = frozenset(
    {
        "required", "expired", "reset", "changed", "updated", "weak", "strong",
        "invalid", "incorrect", "wrong", "empty", "missing", "forgotten",
        "unknown", "secret", "set", "not", "too", "very", "must", "should",
        "needs", "need", "being", "been", "still", "always", "never",
        "encrypted", "hashed", "hidden", "redacted", "masked", "stored",
        "saved", "shared", "leaked", "compromised", "protected", "secure",
        "safe", "valid", "optional", "mandatory", "default", "different",
        "same", "the", "your", "our", "their", "this", "that", "here",
        "there", "now", "yet", "also", "just", "only", "none", "null",
        "true", "false", "string", "number", "boolean", "object", "array",
        "length", "policy", "field", "error", "mismatch", "failed", "ok",
        "good", "bad", "old", "new", "min", "max",
    }
)

# Bearer & Basic Authorization Tokens (mask token part only)
BEARER_TOKEN_REGEX = re.compile(
    r"(?i)\bBearer\s+((?=[A-Za-z0-9_\-\.]*[0-9_\-\.])[A-Za-z0-9_\-\.]{16,}|[A-Za-z]{24,})\b"
)
BASIC_AUTH_REGEX = re.compile(
    r"(?i)\bauthorization['\"]?[ \t]*:[ \t]*['\"]?basic[ \t]+([A-Za-z0-9+/=_\-]{8,})"
)

# AWS Secret Access Key key-value and prose patterns
AWS_SECRET_KEY_REGEX = re.compile(
    r"(?i)\b(?:aws_secret_access_key|aws_secret_key|secret_access_key|aws[ \t]+secret(?:[ \t]+access)?[ \t]+key|secret[ \t]+access[ \t]+key)"
    r"(?:[ \t]+(?:is|was)|[ \t]*[:=]|[ \t]+)['\"]?([A-Za-z0-9/+=]{40})['\"]?"
)

_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d?$")
_COOKIE_ATTR_NAMES = frozenset(
    {
        "path",
        "domain",
        "expires",
        "max-age",
        "samesite",
        "secure",
        "httponly",
        "priority",
        "partitioned",
    }
)
_COOKIE_HEADER_RE = re.compile(r"(?im)^[ \t]*(?:set-cookie|cookie)[ \t]*:[ \t]*([^\r\n]+)")
_STANDALONE_COOKIE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-])(?:connect\.sid|sessionid|session_id|jsessionid|phpsessid|asp\.net_sessionid|csrftoken|xsrf-token|auth_token)[ \t]*=[ \t]*['\"]?([^;\s'\",<>]{8,256})"
)
_SPLIT_CONCAT_RE = re.compile(
    r"(?:(?:\[[ \t]*['\"](?P<skey>[A-Za-z0-9_\-.]{1,64})['\"][ \t]*\])|(?P<key>[A-Za-z_$][A-Za-z0-9_$]{0,63}))"
    r"[ \t]*(?::=|:|=)[ \t]*\(?"
    r"(?P<rhs>(?:(?:\"[^\"\\\r\n]{1,128}\"|'[^'\\\r\n]{1,128}'|`[^`\\\r\n]{1,128}`)"
    r"(?:[ \t]*(?:\r?\n[ \t]*)?(?:<<|[+.])[ \t]*(?:\r?\n[ \t]*)?|[ \t]*(?:\r?\n[ \t]*)?)){1,11}"
    r"(?:\"[^\"\\\r\n]{1,128}\"|'[^'\\\r\n]{1,128}'|`[^`\\\r\n]{1,128}`))\)?"
)
_SPLIT_DESCRIPTOR_WORDS = (
    r"(?:split|parted|parts|joined|concat|combined|broken|chunked|chunks|fragment|fragments)"
)
_SPLIT_DESCRIPTOR_SET = frozenset(
    {
        "split", "parted", "parts", "joined", "concat", "combined",
        "broken", "chunked", "chunks", "fragment", "fragments",
    }
)
_UNQUOTED_SPLIT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?P<label>[A-Za-z][A-Za-z0-9_\-]{1,39}(?:[ \t]+"
    + _SPLIT_DESCRIPTOR_WORDS
    + r")?|"
    + _SPLIT_DESCRIPTOR_WORDS
    + r"[ \t]+[A-Za-z][A-Za-z0-9_\-]{1,39})"
    r"[ \t]*(?::=|=|:)[ \t]*"
    r"(?P<rhs>[A-Za-z0-9_!@#$%^&*\-.]{1,64}(?:[ \t]*\+[ \t]*[A-Za-z0-9_!@#$%^&*\-.]{1,64}){1,11})"
)
_QUOTED_LIT_RE = re.compile(r'"([^"\\\r\n]*)"|\'([^\'\\\r\n]*)\'|`([^`\\\r\n]*)`')

# CLI credential flags (strictly command-anchored, case-sensitive short flags, boundary-checked)
# Supports quoted passwords with spaces, multiple -u/--proxy-user flags, and '\' continuations.
_CURL_CMD_RE = re.compile(r"(?i:\bcurl\b)(?:[^\r\n\\]|\\[^\r\n]|\\\r?\n){0,600}")
_CURL_FLAG_RE = re.compile(
    r"(?:^|[\s;'\"])(?:-[uU]|--(?:proxy-)?user)(?:[ \t]*=|[ \t]+|(?=['\"]))"
    r"(?:\"(?P<dqu>[^:\"<>]+):(?P<qpw>[^\"<>]+)\"|'(?P<squ>[^:'<>]+):(?P<sqpw>[^'<>]+)'|(?P<uu>[^:\s'\"<>]+):(?P<pw>[^\s'\"<>]+))"
)
_SHELL_VAR_ONLY_RE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
_MYSQL_PASS_RE = re.compile(
    r"(?i:\b(?:mysql|mysqldump|mariadb)\b)[^\r\n]{0,200}?(?:^|[\s;'\"])(?:--password=(?P<eqpw>[^\s'\"<>|;&]+)|-p['\"]?(?P<tpw>[^\s'\"<>|;&]+)['\"]?)"
)
_REDIS_AUTH_RE = re.compile(
    r"(?i:\bredis-cli\b)[^\r\n]{0,200}?(?:^|[\s;'\"])(?:-a|--pass)[ \t]+['\"]?(?P<pw>[^-\s'\"<>|;&][^\s'\"<>|;&]*)['\"]?"
)
_SSHPASS_RE = re.compile(
    r"(?i:\bsshpass\b)[^\r\n]{0,120}?(?:^|[\s;'\"])-p(?:[ \t]+(?P<sppw>[^-\s'\"<>|;&][^\s'\"<>|;&]*)|['\"]?(?P<tpw>[^\s'\"<>|;&]+)['\"]?)"
)
# XML/markup tags carrying secrets, incl. CDATA, namespaces, and bounded multiline bodies
_XML_TAG_RE = re.compile(
    r"<(?P<tag>[A-Za-z][A-Za-z0-9_:.\-]{0,63})(?:[ \t][^>\r\n]{0,160})?>"
    r"[ \t\r\n]{0,16}(?:<!\[CDATA\[(?P<cdata>(?:(?!\]\]>)[\s\S]){1,512})\]\]>|(?P<val>[^<]{1,512}))[ \t\r\n]{0,16}"
    r"</(?P=tag)>"
)
_XML_PROP_VALUE_RE = re.compile(
    r"<property[ \t]+[^>]{0,120}\bname=['\"](?P<pname>[A-Za-z][A-Za-z0-9_.\-]{0,63})['\"][^>]{0,120}>"
    r"[ \t\r\n]{0,32}<value[^>]{0,64}>[ \t\r\n]{0,16}"
    r"(?:<!\[CDATA\[(?P<cdata>(?:(?!\]\]>)[\s\S]){1,512})\]\]>|(?P<val>[^<]{1,512}))[ \t\r\n]{0,16}</value>"
)

_CONTEXT_SECRET_RE = re.compile(
    r"(?i)\b(?:(?:webhook|api|client|signing|app|auth|shared|master|encryption|verification|private|service|consumer|session)[ \t]+){0,2}"
    r"secret(?:[ \t]+(?:for|to|of)[ \t]+[A-Za-z0-9_.\-]{1,40})?"
    r"(?P<sep>[ \t]+(?:is|was)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
_PIN_OTP_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:(?:pickup|delivery|bank|atm|security|temp(?:orary)?|one-time|verification|access|login|card|account|reset)[ \t]+){0,2}"
    r"(?:pin|otp|passcode|código[ \t]+pin|codice[ \t]+pin|code[ \t]+pin|pin-code|पिन)"
    r"(?:[ \t]+(?:is|was|es|era|est|ist|lautet|é|è)[ \t]+|[ \t]*[:=][ \t]*|[ \t]+)(?P<val>\d{4,8})(?![A-Za-z0-9])"
)
_HINDI_SECRET_RE = re.compile(
    r"(?:पासवर्ड|गुप्त[ \t]+कुंजी|गुप्त[ \t]+कोड|सीक्रेट)"
    r"(?:[ \t]+(?:है|था|थी)|[ \t]*[:=]|[ \t]+)(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_SPANISH_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zÀ-ÿ])(?:contraseña|clave[ \t]+secreta|clave[ \t]+de[ \t]+acceso|secreto)"
    r"(?P<gap>[ \t]+[^.,;:!?\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:es|era|son)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
_FRENCH_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zÀ-ÿ])(?:mot[ \t]+de[ \t]+passe|clé[ \t]+secrète|code[ \t]+secret)"
    r"(?P<gap>[ \t]+[^.,;:!?\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:est|était)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
_GERMAN_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zÀ-ÿ])(?:passwort|kennwort|geheimschlüssel|geheimnis)"
    r"(?P<gap>[ \t]+[^.,;:!?\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:ist|lautet|war)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
_PORTUGUESE_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zÀ-ÿ])(?:senha|chave[ \t]+secreta|chave[ \t]+de[ \t]+acesso|segredo)"
    r"(?P<gap>[ \t]+[^.,;:!?\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:é|era)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
_ITALIAN_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zÀ-ÿ])(?:(?:parola[ \t]+d['’]ordine|chiave[ \t]+segreta|segreto)"
    r"(?P<gap>[ \t]+[^.,;:!?\r\n:=]{1,50}?)??"
    r"|password(?:[ \t]+(?:del|della|di|per)[ \t]+[^.,;:!?\r\n:=]{1,50}?|(?=[ \t]+(?:è|era)[ \t])))"
    r"(?P<sep>[ \t]+(?:è|era)|[ \t]*[:=])[ \t]*['\"]?(?P<val>[^\s'\",;<>।]{4,128})['\"]?"
)
# Non-Latin labels strictly require ASCII token-shaped unquoted values so ordinary
# CJK/Kana/Hangul/Cyrillic/Arabic instructions mentioning "password" are never masked.
_JAPANESE_SECRET_RE = re.compile(
    r"(?:パスワード|秘密鍵(?:パスフレーズ)?|パスフレーズ|シークレット)"
    r"(?P<sep>[ \t]*[:=：＝]|[ \t]*は)[ \t]*['\"「“]?(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_KOREAN_SECRET_RE = re.compile(
    r"(?:비밀번호|비밀키|시크릿|암호)"
    r"(?P<sep>[ \t]*[:=：＝]|[ \t]*[은는])[ \t]*['\"「“]?(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_CHINESE_SECRET_RE = re.compile(
    r"(?:密码|密碼|密钥|密鑰|口令)"
    r"(?P<sep>[ \t]*[:=：＝]|[ \t]*[是为為])[ \t]*['\"「“]?(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_RUSSIAN_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-zА-Яа-яЁё])(?:пароль|секретный[ \t]+(?:ключ|код)|секрет)"
    r"(?P<gap>[ \t]+[^.,;:!?—–\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:это|был|была)|[ \t]*[:=—–])[ \t]*['\"«“]?(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_ARABIC_SECRET_RE = re.compile(
    r"(?:كلمة[ \t]+المرور|كلمة[ \t]+السر|المفتاح[ \t]+السري)"
    r"(?P<gap>[ \t]+[^.,;:!?،؛\r\n:=]{1,50}?)??"
    r"(?P<sep>[ \t]+(?:هي|هو)|[ \t]*[:=：])[ \t]*['\"«“]?(?P<val>[A-Za-z0-9_!@#$%^&*()\-+=./\\?~]{4,128})"
)
_REVERSED_LABEL_RE = re.compile(
    r"(?i)\b(?:password|passphrase|passcode|passwd|pwd|secret|token|api[ \t]*key|key)"
    r"[^\r\n:=]{0,40}\b(?:reversed|backwards?|in[ \t]+reverse)\b\)?"
    r"(?P<sep>[ \t]*(?:[:=—–]|is|was))[ \t]*['\"]?(?P<val>[^\s'\",;<>]{6,128})['\"]?"
)
_MULTILANG_NON_SECRET_WORDS = frozenset(
    {
        "segura", "seguro", "fuerte", "debil", "débil", "invalida", "inválida",
        "requerida", "requerido", "obligatoria", "secreta", "cambiada", "caducada",
        "obrigatória", "obrigatoria", "obrigatório", "obrigatorio", "fraca", "forte",
        "sicura", "sicuro", "debole", "obbligatoria", "obbligatorio", "scaduta",
        "fort", "faible", "requis", "requise", "invalide", "valide", "temporaire",
        "secret", "secrete", "secrète", "obligatoire", "modifie", "modifié",
        "stark", "schwach", "ungueltig", "ungültig", "falsch", "erforderlich",
        "gueltig", "gültig", "geheim", "sicher", "vergessen", "geändert",
    }
)

# Environment Variable & DevOps Config Key-Value Line Pattern
ENV_LINE_REGEX = re.compile(
    r"(?m)^(?P<prefix>[ \t]*(?:export[ \t]+|ENV[ \t]+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)[ \t]*(?P<sep>[:=])[ \t]*)(?P<val>[^\r\n]*)"
)

_CODE_KEYWORD_PREFIX_RE = re.compile(
    r"^(?:lambda\s+|await\s+|async\s+|new\s+|typeof\s+|function\s+|yield\s+|return\s+|not\s+|if\s+|"
    r"(?:self|this|super|cls|os|sys|process|request|req|response|res|ssl)\.)"
)
_CALL_EXPR_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$.]*\([^\r\n]*\)(?:\.[A-Za-z_$][A-Za-z0-9_$]*\([^\r\n]*\))*;?$"
)
_SUBSCRIPT_EXPR_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$.]*\[[^\r\n]*\](?:\.[A-Za-z_$][A-Za-z0-9_$.[\]]*)*;?$"
)
_DOTTED_ATTR_RE = re.compile(
    r"^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*;?$"
)
_OPERATOR_EXPR_RE = re.compile(
    r"(?:\s+(?:or|and|if|else|\?\?|\|\||&&|=>|\+|-|\*|/)\s+)"
)
_TYPE_ANNOTATION_RE = re.compile(
    r"^(?:(?:Optional|Union|List|Dict|Tuple|Set|Sequence|Mapping|Iterable|Callable|Literal|Annotated|list|dict|tuple|set|frozenset)\[[^\r\n]+\]"
    r"|str|int|float|bool|bytes|bytearray|object|Any|None|string|number|boolean|unknown|never|void|bigint|symbol)"
    r"(?:\s*\|\s*(?:None|str|int|float|bool|bytes|Any|null|undefined|string|number))?\s*,?$"
)


def _is_code_expression(key: str, val: str, sep: str) -> bool:
    """Return True if an unquoted assignment RHS is clearly a code expression."""
    v = val.strip()
    if not v:
        return False
    v_no_semi = v[:-1].rstrip() if v.endswith(";") else v
    if not v_no_semi:
        return False

    if _CODE_KEYWORD_PREFIX_RE.match(v_no_semi):
        return True
    if _CALL_EXPR_RE.match(v):
        return True
    if _SUBSCRIPT_EXPR_RE.match(v):
        return True
    if not key.isupper() and _DOTTED_ATTR_RE.match(v):
        return True
    if sep == ":" and _TYPE_ANNOTATION_RE.match(v_no_semi):
        return True
    if _OPERATOR_EXPR_RE.search(v_no_semi):
        return True
    if (
        (v_no_semi.startswith("(") and v_no_semi.endswith(")"))
        or (v_no_semi.startswith("[") and v_no_semi.endswith("]"))
        or (v_no_semi.startswith("{") and v_no_semi.endswith("}"))
    ) and (len(v_no_semi) == 2 or any(ch in v_no_semi for ch in (",", ":")) or " for " in v_no_semi):
        return True
    if not key.isupper() and ";" in v_no_semi:
        parts = [p.strip() for p in v_no_semi.split(";") if p.strip()]
        if len(parts) >= 2 and _is_code_expression(key, parts[0], sep):
            rest_all_code = True
            for part in parts[1:]:
                if "=" in part:
                    lhs, rhs = part.split("=", 1)
                    if not lhs.strip().isidentifier() or not _is_code_expression(
                        lhs.strip(), rhs.strip(), "="
                    ):
                        rest_all_code = False
                        break
                elif not _is_code_expression(key, part, sep):
                    rest_all_code = False
                    break
            if rest_all_code:
                return True
    return False

# Quoted key/value pairs in JSON, Python dicts, JS objects, logs (linear unrolled escape loops)
QUOTED_KV_DOUBLE_REGEX = re.compile(
    r'"(?P<key>[A-Za-z_][A-Za-z0-9_\-.]{0,63})"[ \t]*[:=][ \t]*"(?P<val>[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)"'
)
QUOTED_KV_SINGLE_REGEX = re.compile(
    r"'(?P<key>[A-Za-z_][A-Za-z0-9_\-.]{0,63})'[ \t]*[:=][ \t]*'(?P<val>[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*)'"
)

# JS/TS variable declarations with quoted string literals (linear unrolled escape loops)
JS_ASSIGN_REGEX = re.compile(
    r"(?:^|(?<=[\s;{]))(?:export[ \t]+)?(?:const|let|var)[ \t]+(?P<key>[A-Za-z_$][A-Za-z0-9_$]{0,63})[ \t]*=[ \t]*"
    r'(?:"(?P<dval>[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)"'
    r"|'(?P<sval>[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*)'"
    r"|`(?P<bval>[^`\\\r\n]*(?:\\.[^`\\\r\n]*)*)`)"
)

_PLACEHOLDER_TOKEN_RE = re.compile(r"^\[[A-Za-z][A-Za-z0-9_]*_\d+\]$")

SENSITIVE_WORDS = {
    "SECRET",
    "SECRETS",
    "TOKEN",
    "TOKENS",
    "PASS",
    "PASSWORD",
    "PASSWORDS",
    "PASSWD",
    "PWD",
    "CREDENTIAL",
    "CREDENTIALS",
    "PRIVATE",
    "SIGNING",
    "SALT",
    "APIKEY",
    "DSN",
    "PASSPHRASE",
    "ENCRYPTION",
    "BEARER",
}

AUTH_WORDS = {"AUTH", "AUTHENTICATION", "AUTHORIZATION", "OAUTH"}

SENSITIVE_COMPOUNDS = (
    "DATABASE_URL",
    "DB_URL",
    "REDIS_URL",
    "MONGO_URL",
    "AMQP_URL",
    "WEBHOOK",
    "ACCESS_KEY",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "API_KEY",
    "SESSION_SECRET",
    "SIGNING_KEY",
    "SSH_KEY",
    "MASTER_KEY",
)

# Split camelCase, PascalCase, kebab-case, and ALL_CAPS_UNDERSCORE keys cleanly.
# Note: '\b' treats '_' as a word char, which broke INTERNAL_HOOK_SECRET_VALUE.
WORD_TOKEN_PATTERN = re.compile(
    r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Za-z][a-z0-9]*"
)

TRIVIAL_CONFIG_VALUES = {
    "",
    "true",
    "false",
    "null",
    "none",
    "nil",
    "undefined",
    "0",
    "1",
    "localhost",
    "127.0.0.1",
    "off",
    "on",
    "default",
    "[",
    "]",
    "{",
    "}",
    "(",
    ")",
    ",",
    ";",
}


NON_SECRET_METADATA_KEYS = {
    "MAX_TOKENS",
    "MAX_COMPLETION_TOKENS",
    "PROMPT_TOKENS",
    "COMPLETION_TOKENS",
    "INPUT_TOKENS",
    "OUTPUT_TOKENS",
    "TOTAL_TOKENS",
    "CACHED_TOKENS",
    "REASONING_TOKENS",
    "TOKENS_USED",
    "TOKEN_COUNT",
    "NUM_TOKENS",
    "TOKEN_LIMIT",
    "KEY_COUNT",
    "KEY_LENGTH",
    "PASSWORD_LENGTH",
    "MIN_PASSWORD_LENGTH",
    "MAX_PASSWORD_LENGTH",
    "PASSWORD_POLICY",
    "TOKEN_TYPE",
    "AUTH_TYPE",
    "AUTH_MODE",
    "AUTH_SCHEME",
    "KEY_TYPE",
    "KEY_ALGORITHM",
    "KEY_NAME",
    "SECRET_NAME",
    "PASSWORD_FIELD",
    "PASSWORD_LABEL",
    "TOKEN_LABEL",
    "KEY_LABEL",
    "SECRET_LABEL",
    "AUTH_LABEL",
    "PROMPT_CACHE_KEY",
    "CACHE_KEY",
    "IDEMPOTENCY_KEY",
    "ROUTING_KEY",
    "PARTITION_KEY",
    "SAFETY_IDENTIFIER",
    "PREVIOUS_RESPONSE_ID",
    "RESPONSE_ID",
    "THREAD_ID",
    "ASSISTANT_ID",
    "RUN_ID",
    "FILE_ID",
    "VECTOR_STORE_IDS",
    "PROMPT_ID",
    "CLIENT_REQUEST_ID",
    "CORRELATION_ID",
    "TRACE_ID",
    "SPAN_ID",
    "CONVERSATION",
    "TOOL_CALL_ID",
}

_SCHEMA_TYPE_VALUES = {
    "string",
    "number",
    "integer",
    "boolean",
    "object",
    "array",
    "null",
    "any",
    "void",
    "enum",
}

_AMBIGUOUS_KEY_METADATA_VALUES = {
    "id",
    "uuid",
    "name",
    "type",
    "value",
    "val",
    "key",
    "index",
    "label",
    "title",
    "code",
    "slug",
    "field",
    "path",
    "user",
    "email",
    "host",
    "port",
    "mode",
    "role",
    "kind",
    "tag",
    "ref",
    "pk",
    "fk",
    "status",
    "url",
    "uri",
}


_METADATA_TEXT_SUFFIXES = frozenset(
    {
        "HINT",
        "DESCRIPTION",
        "DESC",
        "HELP",
        "PROMPT",
        "PLACEHOLDER",
        "MESSAGE",
        "MSG",
        "ERROR",
        "TOOLTIP",
        "TITLE",
        "LABEL",
        "POLICY",
        "REGEX",
        "PATTERN",
        "FORMAT",
        "RULES",
        "REQUIREMENTS",
        "NOTE",
        "NOTES",
        "ENDPOINT",
        "ENDPOINTS",
        "ALIAS",
        "ALIASES",
        "ENCODER",
        "ENCODERS",
        "POLICIES",
        "ALGORITHM",
        "ALGO",
        "REALM",
        "SCHEME",
        "VERSION",
    }
)
_TEMPLATE_REF_RE = re.compile(
    r"^(?:\$\{[^}\s]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}\s]+\}\}|%\([A-Za-z_][A-Za-z0-9_]*\)s)$"
)
_URL_SCHEME_RE = re.compile(
    r"^(?:https?|wss?|grpcs?|ftps?|sftp|ssh|ldaps?|rediss?|amqps?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?)://\S+$",
    re.IGNORECASE,
)
_COMMON_NON_SECRET_EXTS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "tsv", "txt",
        "md", "rst", "log", "json", "yaml", "yml", "xml", "toml", "ini", "cfg",
        "conf", "html", "htm", "css", "js", "ts", "jsx", "tsx", "py", "go", "rs",
        "java", "c", "cc", "cpp", "h", "rb", "php", "sh", "sql", "zip", "tar",
        "gz", "tgz", "bz2", "xz", "7z", "rar", "png", "jpg", "jpeg", "gif",
        "svg", "webp", "ico", "bmp", "tif", "tiff", "mp3", "mp4", "wav", "ogg",
        "mov", "avi", "mkv", "woff", "woff2", "ttf", "otf", "eot", "bak", "tmp",
        "lock", "map", "wasm", "whl", "jar", "apk", "dmg", "iso", "exe", "dll",
        "so", "dylib", "jks", "crt", "cer", "pub", "csr",
    }
)
_PATH_ALLOWED_CHARS_RE = re.compile(r"^(?:[A-Za-z]:\\)?[A-Za-z0-9_.\-/\\]+$")
_DOTTED_CLASS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_CLASS_PACKAGE_ROOTS = frozenset(
    {
        "com", "org", "net", "io", "dev", "app", "edu", "gov", "java", "javax",
        "jakarta", "sun", "scala", "kotlin", "android", "python", "django",
        "flask", "fastapi", "system", "microsoft", "apache", "spring",
    }
)
_CLASS_TYPE_SUFFIX_RE = re.compile(
    r"(?:Encoder|Decoder|Provider|Factory|Service|Handler|Manager|Policy|Validator|"
    r"Filter|Interceptor|Resolver|Adapter|Strategy|Builder|Config|Configuration|"
    r"Module|Helper|Client|Impl|Context|Verifier|Hasher|Cipher|Signer|"
    r"Authenticator|Authorizer|Controller|Repository|Store|Realm|Scheme)$"
)
_CLASS_SEG_RE = re.compile(
    r"^(?:[a-z][a-z0-9_]{0,31}|(?:[A-Z][a-z]{1,31}|[A-Z]{2,8}|[0-9]{1,4})(?:[A-Z][a-z]{1,31}|[A-Z]{2,8}|[0-9]{1,4}|_)*)$"
)
_EXACT_PLACEHOLDERS = frozenset(
    {
        "CHANGE_ME", "CHANGEME", "CHANGE-ME", "REPLACE_ME", "REPLACEME",
        "REPLACE-ME", "INSERT_HERE", "ENTER_HERE", "PUT_HERE", "REDACTED",
        "MASKED", "OMITTED", "PLACEHOLDER", "TODO", "TBD", "FIXME", "N/A",
        "NA", "NOT_SET", "NOT-SET", "UNSET", "NO_PASSWORD", "NO_SECRET",
        "SEE_VAULT", "FROM_ENV", "OVERRIDE_ME", "SET_IN_ENV", "SET_IN_VAULT",
        "SET_ME",
    }
)
_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[A-Za-z][A-Za-z0-9_\- ]{1,40}>$")
_BRACKET_PLACEHOLDER_RE = re.compile(r"^(?:\[[A-Z][A-Z0-9_\- ]{2,40}\]|\{[A-Z][A-Z0-9_\- ]{2,40}\})$")
_REPEATED_MASK_CHAR_RE = re.compile(r"^([*xX•.\-#?_])\1{2,}$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(
    r"^(?:(?:YOUR|REPLACE_WITH|INSERT|ENTER|PUT|SET|ADD)[_\-][A-Za-z_\-]{2,48}|(?:TODO|TBD|FIXME)(?:[_\-][A-Za-z_\-]{1,48})?)$"
)
_PROSE_COMMENT_RE = re.compile(
    r"^(?://|# |/\*)(?=.*\s)[A-Za-z0-9\s.,;\-/'()]+(?:\*/)?$"
)


def _has_dense_random_mixing(seg: str) -> bool:
    """Return True if a single path/filename segment looks like interleaved random chars."""
    has_u = any(c.isupper() for c in seg)
    has_l = any(c.islower() for c in seg)
    has_d = any(c.isdigit() for c in seg)
    if not (has_u and has_l and has_d):
        return False
    prev = ""
    transitions = 0
    for ch in seg:
        cur = "U" if ch.isupper() else ("L" if ch.islower() else ("D" if ch.isdigit() else "_"))
        if prev and cur != prev:
            transitions += 1
        prev = cur
    return transitions >= 4


def is_non_secret_url(value: str) -> bool:
    """Return True if ``value`` is a URL without embedded credentials or sensitive query params."""
    import urllib.parse

    v = value.strip()
    if not v or not _URL_SCHEME_RE.match(v):
        return False
    try:
        parsed = urllib.parse.urlsplit(v)
    except ValueError:
        return False
    if not parsed.netloc:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    if parsed.query:
        for k, qv in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
            if is_sensitive_key(k) and qv.strip() and sensitive_value_span(k, qv) is not None:
                return False
    return True


def is_non_secret_path_or_filename(value: str) -> bool:
    """Return True if ``value`` looks like a plain filesystem path or non-secret filename."""
    v = value.strip()
    if not v or any(ch.isspace() for ch in v):
        return False
    if not _PATH_ALLOWED_CHARS_RE.match(v):
        return False
    norm = v.replace("\\", "/")
    is_path = norm.startswith(("/", "./", "../")) or (len(v) >= 3 and v[1] == ":" and v[2] == "\\")
    parts = [p for p in norm.split("/") if p and p not in (".", "..")]
    if not parts:
        return False
    if is_path and len(parts) >= 2:
        if any(_has_dense_random_mixing(p) for p in parts):
            return False
        return True
    last = parts[-1]
    if "." not in last:
        return False
    ext = last.rsplit(".", 1)[-1].lower()
    if ext not in _COMMON_NON_SECRET_EXTS:
        return False
    stem = last.rsplit(".", 1)[0]
    if not stem or _has_dense_random_mixing(stem):
        return False
    if any(_has_dense_random_mixing(p) for p in parts[:-1]):
        return False
    return any(c.isalpha() for c in stem)


def is_dotted_class_name(value: str) -> bool:
    """Return True if ``value`` resembles a dotted Java/C#/Python class or package name."""
    v = value.strip()
    if not v or not _DOTTED_CLASS_RE.match(v):
        return False
    parts = v.split(".")
    if any(len(p) > 64 or not _CLASS_SEG_RE.match(p) for p in parts):
        return False
    last = parts[-1]
    if len(parts) >= 3:
        if parts[0].lower() in _CLASS_PACKAGE_ROOTS:
            return True
        if parts[0][0].isupper() and any(c.islower() for c in last) and last[0].isupper():
            return True
        if _CLASS_TYPE_SUFFIX_RE.search(last):
            return True
    if len(parts) == 2 and _CLASS_TYPE_SUFFIX_RE.search(last):
        return True
    return False


def is_obvious_placeholder(value: str) -> bool:
    """Return True for generic config placeholders (no test-marker or dummy/fake rules)."""
    v = value.strip()
    if not v:
        return True
    up = v.upper()
    if up in _EXACT_PLACEHOLDERS:
        return True
    if _ANGLE_PLACEHOLDER_RE.match(v) or _BRACKET_PLACEHOLDER_RE.match(v):
        return True
    if _REPEATED_MASK_CHAR_RE.match(v):
        return True
    if (v.isupper() or v.islower()) and _TEMPLATE_PLACEHOLDER_RE.match(up):
        return True
    return False


def _is_non_secret_xml_value(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    if is_non_secret_url(v):
        return True
    if is_non_secret_path_or_filename(v):
        return True
    if is_dotted_class_name(v):
        return True
    if is_obvious_placeholder(v):
        return True
    if _PROSE_COMMENT_RE.match(v) and len(v.split()) >= 3:
        return True
    return False


def is_sensitive_key(key: str) -> bool:
    """Classify whether a configuration or environment variable key holds secrets."""
    key_upper = key.upper()
    if key_upper in NON_SECRET_METADATA_KEYS:
        return False
    # Split by underscore, hyphen, or camelCase so passwordPolicy matches PASSWORD_POLICY too.
    ordered_words = [w.upper() for w in WORD_TOKEN_PATTERN.findall(key)]
    canonical = "_".join(ordered_words)
    if canonical in NON_SECRET_METADATA_KEYS:
        return False
    if len(ordered_words) >= 2 and ordered_words[-1] in _METADATA_TEXT_SUFFIXES:
        return False
    if any(c in key_upper for c in SENSITIVE_COMPOUNDS):
        return True
    words_upper = set(ordered_words)

    if words_upper & SENSITIVE_WORDS:
        return True
    if words_upper & AUTH_WORDS:
        return True
    if "KEY" in words_upper:
        return True
    if "PIN" in words_upper:
        return True
    if "CERT" in words_upper or "CERTIFICATE" in words_upper:
        return True
    return False


_NUMERIC_BOOL_METADATA_SUFFIXES = frozenset(
    {
        "LENGTH",
        "LEN",
        "TTL",
        "EXPIRY",
        "EXPIRES",
        "EXPIRE",
        "TIMEOUT",
        "ENABLED",
        "DISABLED",
        "COUNT",
        "LIMIT",
        "MIN",
        "MAX",
        "SIZE",
        "RETRIES",
        "INTERVAL",
        "SECONDS",
        "MINUTES",
        "HOURS",
        "DAYS",
        "MS",
        "REQUIRED",
    }
)
_NUMERIC_OR_BOOL_VALUE_RE = re.compile(r"^(?:\d+(?:\.\d+)?|true|false|yes|no)$", re.IGNORECASE)


def _is_non_secret_metadata_setting(key: str, value: str) -> bool:
    """Return True for numeric or boolean config settings ending in metadata suffixes."""
    words = WORD_TOKEN_PATTERN.findall(key)
    if not words or words[-1].upper() not in _NUMERIC_BOOL_METADATA_SUFFIXES:
        return False
    return _NUMERIC_OR_BOOL_VALUE_RE.match(value.strip()) is not None


def sensitive_value_span(key: str, value: str) -> tuple[int, int] | None:
    """Return ``(start, end)`` within ``value`` to mask when ``key`` is sensitive.

    Skips trivial config values, JSON-schema type names, token-count metadata,
    numeric/boolean metadata settings, existing placeholders, and ambiguous
    ``{"key": "id"}``-style metadata entries.
    """
    if not key or not value or not is_sensitive_key(key):
        return None

    stripped = value.strip()
    if not stripped:
        return None
    val_lower = stripped.lower()
    if val_lower in TRIVIAL_CONFIG_VALUES:
        return None
    if _is_non_secret_metadata_setting(key, stripped):
        return None
    if _PLACEHOLDER_TOKEN_RE.match(stripped):
        return None
    if _TEMPLATE_REF_RE.match(stripped):
        return None
    if val_lower in _SCHEMA_TYPE_VALUES:
        return None

    key_lower = key.strip().lower()
    if key_lower in ("key", "keys") and val_lower in _AMBIGUOUS_KEY_METADATA_VALUES:
        return None

    lead_ws = len(value) - len(value.lstrip())
    end = len(value.rstrip())
    if val_lower.startswith("bearer ") and len(stripped) > 7:
        lead_ws += len("bearer ")
    if lead_ws >= end:
        return None
    return (lead_ws, end)


def _detect_env_line_secrets(text: str) -> list[Span]:
    """Detect sensitive credentials leaked inside .env / config / export lines."""
    spans: list[Span] = []
    for match in ENV_LINE_REGEX.finditer(text):
        key = match.group("key")
        if not is_sensitive_key(key):
            continue

        prefix_len = len(match.group("prefix"))
        val_raw = match.group("val")
        val_start_in_text = match.start() + prefix_len

        # Case 1: Double-quoted value
        if val_raw.startswith('"'):
            match_end = re.search(r'(?<!\\)"', val_raw[1:])
            if match_end:
                end_quote_idx = 1 + match_end.start()
                inner_val = val_raw[1:end_quote_idx]
                if (
                    inner_val.strip().lower() not in TRIVIAL_CONFIG_VALUES
                    and not _is_non_secret_metadata_setting(key, inner_val)
                ):
                    spans.append(
                        Span(
                            start=val_start_in_text + 1,
                            end=val_start_in_text + end_quote_idx,
                            type="SECRET",
                            source="rule",
                            score=1.0,
                        )
                    )
            continue

        # Case 2: Single-quoted value
        if val_raw.startswith("'"):
            match_end = re.search(r"(?<!\\)'", val_raw[1:])
            if match_end:
                end_quote_idx = 1 + match_end.start()
                inner_val = val_raw[1:end_quote_idx]
                if (
                    inner_val.strip().lower() not in TRIVIAL_CONFIG_VALUES
                    and not _is_non_secret_metadata_setting(key, inner_val)
                ):
                    spans.append(
                        Span(
                            start=val_start_in_text + 1,
                            end=val_start_in_text + end_quote_idx,
                            type="SECRET",
                            source="rule",
                            score=1.0,
                        )
                    )
            continue

        # Case 3: Unquoted value (strip inline comments # ...)
        val_clean = val_raw.split("#")[0].rstrip()
        leading_ws = len(val_clean) - len(val_clean.lstrip())
        val_clean = val_clean.lstrip()
        bearer_offset = 0
        val_clean_low = val_clean.lower()
        if val_clean_low.startswith("bearer ") and len(val_clean) > 7:
            bearer_offset = len("bearer ")
            val_clean = val_clean[bearer_offset:]
        elif val_clean_low.startswith("basic ") and len(val_clean) > 6:
            after_basic = val_clean[6:].strip()
            if after_basic.startswith("<") and after_basic.endswith(">") and " " not in after_basic:
                continue
            bearer_offset = len("basic ")
            val_clean = val_clean[bearer_offset:]

        if val_clean.strip().lower() in TRIVIAL_CONFIG_VALUES:
            continue
        if bearer_offset == 0 and _is_non_secret_metadata_setting(key, val_clean):
            continue
        if _YAML_BLOCK_SCALAR_RE.match(val_clean.strip()):
            prefix_str = match.group("prefix")
            key_indent = len(prefix_str) - len(prefix_str.lstrip(" \t"))
            pos = match.end()
            while pos < len(text):
                if text[pos] == "\r":
                    pos += 1
                    if pos < len(text) and text[pos] == "\n":
                        pos += 1
                    break
                if text[pos] == "\n":
                    pos += 1
                    break
                break
            while pos < len(text):
                nl = text.find("\n", pos)
                line_end = len(text) if nl < 0 else nl
                raw_line = text[pos:line_end].rstrip("\r")
                if not raw_line.strip():
                    if nl < 0:
                        break
                    pos = nl + 1
                    continue
                line_indent = len(raw_line) - len(raw_line.lstrip(" \t"))
                if line_indent <= key_indent:
                    break
                val_s = pos + line_indent
                val_e = pos + len(raw_line.rstrip())
                if val_e > val_s:
                    spans.append(Span(start=val_s, end=val_e, type="SECRET", source="rule", score=1.0))
                if nl < 0:
                    break
                pos = nl + 1
            continue
        if bearer_offset == 0 and _is_code_expression(key, val_clean, match.group("sep")):
            continue
        spans.append(
            Span(
                start=val_start_in_text + leading_ws + bearer_offset,
                end=val_start_in_text + leading_ws + bearer_offset + len(val_clean),
                type="SECRET",
                source="rule",
                score=1.0,
            )
        )

    return spans


    return spans


def _detect_quoted_and_js_secrets(text: str) -> list[Span]:
    """Detect secrets in quoted key/value pairs (JSON/dicts/logs) and JS const/let/var."""
    spans: list[Span] = []

    for regex in (QUOTED_KV_DOUBLE_REGEX, QUOTED_KV_SINGLE_REGEX):
        for match in regex.finditer(text):
            key = match.group("key")
            val = match.group("val")
            rel = sensitive_value_span(key, val)
            if rel is not None:
                val_start = match.start("val")
                spans.append(
                    Span(
                        start=val_start + rel[0],
                        end=val_start + rel[1],
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )

    for match in JS_ASSIGN_REGEX.finditer(text):
        key = match.group("key")
        for grp in ("dval", "sval", "bval"):
            val = match.group(grp)
            if val is None:
                continue
            rel = sensitive_value_span(key, val)
            if rel is not None:
                val_start = match.start(grp)
                spans.append(
                    Span(
                        start=val_start + rel[0],
                        end=val_start + rel[1],
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )
            break

    return spans


def _looks_like_secret_token(val: str, *, strict_prose: bool) -> bool:
    low = val.lower()
    if low in _NON_SECRET_PROSE_WORDS or low in _MULTILANG_NON_SECRET_WORDS or low in TRIVIAL_CONFIG_VALUES:
        return False
    if _PLACEHOLDER_TOKEN_RE.match(val):
        return False
    if not strict_prose:
        return len(val) >= 4
    # In natural prose ("secret is ..."), require digits/symbols (or mixed-case high-entropy
    # ASCII >= 12 chars) so ordinary words like "obligatoire" or "disabled" stay intact.
    if len(val) < 4:
        return False
    if any(not c.isalpha() for c in val):
        return True
    if (
        val.isascii()
        and len(val) >= 12
        and any(c.islower() for c in val)
        and sum(1 for c in val[1:] if c.isupper()) >= 2
    ):
        return True
    return False


def _detect_cookie_secrets(text: str) -> list[Span]:
    """Mask session cookie values in Cookie/Set-Cookie headers and standalone assignments."""
    spans: list[Span] = []
    text_lower = text.lower()
    if "cookie" in text_lower:
        for match in _COOKIE_HEADER_RE.finditer(text):
            body = match.group(1)
            body_start = match.start(1)
            pos = 0
            while pos < len(body):
                semi = body.find(";", pos)
                seg_end = len(body) if semi < 0 else semi
                seg = body[pos:seg_end]
                eq = seg.find("=")
                if eq > 0:
                    name = seg[:eq].strip().lower()
                    val_raw = seg[eq + 1 :]
                    val_trim = val_raw.strip()
                    if (
                        name
                        and name not in _COOKIE_ATTR_NAMES
                        and val_trim.lower() not in TRIVIAL_CONFIG_VALUES
                        and val_trim.lower() != "deleted"
                        and len(val_trim) >= 6
                    ):
                        lead = len(val_raw) - len(val_raw.lstrip())
                        s_idx = body_start + pos + eq + 1 + lead
                        e_idx = body_start + pos + eq + 1 + len(val_raw.rstrip())
                        if e_idx > s_idx:
                            spans.append(Span(s_idx, e_idx, "SECRET", "rule", 0.98))
                if semi < 0:
                    break
                pos = semi + 1
    if "=" in text and any(
        tok in text_lower
        for tok in ("sid", "sessionid", "session_id", "csrftoken", "xsrf-token", "auth_token")
    ):
        for match in _STANDALONE_COOKIE_RE.finditer(text):
            val = match.group(1)
            if val.lower() not in TRIVIAL_CONFIG_VALUES and not _PLACEHOLDER_TOKEN_RE.match(val):
                spans.append(Span(match.start(1), match.end(1), "SECRET", "rule", 0.96))
    return spans


def _trim_secret_punct(val: str) -> str:
    """Strip sentence punctuation while preserving password-ending '!' on complex tokens."""
    trimmed = val.rstrip(".,;:?।")
    if trimmed.endswith("!"):
        core = trimmed[:-1]
        if not any(ch.isdigit() or ch in "#@$%^&*-_+=" for ch in core):
            trimmed = core
    return trimmed


def _detect_cli_and_xml_secrets(text: str, text_lower: str) -> list[Span]:
    """Detect CLI password flags (curl -u incl. quoted spaces, mysql -p, redis-cli -a, sshpass -p) and XML secret/CDATA tags."""
    spans: list[Span] = []
    if "curl" in text_lower and ("-u" in text_lower or "--user" in text_lower or "--proxy-user" in text_lower):
        for cm in _CURL_CMD_RE.finditer(text):
            cmd_start = cm.start()
            cmd_text = cm.group(0)
            for fm in _CURL_FLAG_RE.finditer(cmd_text):
                for grp in ("qpw", "sqpw", "pw"):
                    pw = fm.group(grp)
                    if not pw:
                        continue
                    if (
                        pw.lower() not in TRIVIAL_CONFIG_VALUES
                        and not _PLACEHOLDER_TOKEN_RE.match(pw)
                        and not _SHELL_VAR_ONLY_RE.match(pw.strip())
                    ):
                        spans.append(
                            Span(cmd_start + fm.start(grp), cmd_start + fm.end(grp), "SECRET", "rule", 0.98)
                        )
                    break

    if any(cmd in text_lower for cmd in ("mysql", "mysqldump", "mariadb")) and (
        "-p" in text or "--password" in text_lower
    ):
        for m in _MYSQL_PASS_RE.finditer(text):
            for grp in ("eqpw", "tpw"):
                pw = m.group(grp)
                if pw and pw.lower() not in TRIVIAL_CONFIG_VALUES and not _PLACEHOLDER_TOKEN_RE.match(pw):
                    spans.append(Span(m.start(grp), m.end(grp), "SECRET", "rule", 0.98))
                    break

    if "redis-cli" in text_lower and ("-a" in text or "--pass" in text):
        for m in _REDIS_AUTH_RE.finditer(text):
            pw = m.group("pw")
            if pw and pw.lower() not in TRIVIAL_CONFIG_VALUES and not _PLACEHOLDER_TOKEN_RE.match(pw):
                spans.append(Span(m.start("pw"), m.end("pw"), "SECRET", "rule", 0.98))

    if "sshpass" in text_lower and "-p" in text_lower:
        for m in _SSHPASS_RE.finditer(text):
            for grp in ("sppw", "tpw"):
                pw = m.group(grp)
                if pw and pw.lower() not in TRIVIAL_CONFIG_VALUES and not _PLACEHOLDER_TOKEN_RE.match(pw):
                    spans.append(Span(m.start(grp), m.end(grp), "SECRET", "rule", 0.98))
                    break

    if "<" in text and "</" in text:
        for m in _XML_TAG_RE.finditer(text):
            raw_tag = m.group("tag")
            tag = raw_tag.rsplit(":", 1)[-1]
            for grp in ("cdata", "val"):
                val = m.group(grp)
                if val is None:
                    continue
                if _is_non_secret_xml_value(val):
                    break
                rel = sensitive_value_span(tag, val)
                if rel is not None:
                    vstart = m.start(grp)
                    spans.append(Span(vstart + rel[0], vstart + rel[1], "SECRET", "rule", 0.97))
                break
        if "<property" in text_lower and "<value" in text_lower:
            for m in _XML_PROP_VALUE_RE.finditer(text):
                pname = m.group("pname")
                for grp in ("cdata", "val"):
                    val = m.group(grp)
                    if val is None:
                        continue
                    if _is_non_secret_xml_value(val):
                        break
                    rel = sensitive_value_span(pname, val)
                    if rel is not None:
                        vstart = m.start(grp)
                        spans.append(Span(vstart + rel[0], vstart + rel[1], "SECRET", "rule", 0.97))
                    break

    return spans


_REASSEMBLE_TOKEN_SPECS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat_", GITHUB_PAT_REGEX),
    ("sk_live_", STRIPE_REGEX),
    ("sk_test_", STRIPE_REGEX),
    ("rk_live_", STRIPE_REGEX),
    ("rk_test_", STRIPE_REGEX),
    ("sb_secret_", SUPABASE_SECRET_REGEX),
    ("lin_api_", LINEAR_API_KEY_REGEX),
    ("GOCSPX-", GOOGLE_OAUTH_SECRET_REGEX),
    ("glpat-", GITLAB_PAT_REGEX),
    ("whsec_", STRIPE_WEBHOOK_REGEX),
    ("sk-proj-", OPENAI_REGEX),
    ("sk-ant-", ANTHROPIC_REGEX),
    ("ghp_", GHP_REGEX),
    ("gho_", GITHUB_OTHER_REGEX),
    ("ghs_", GITHUB_OTHER_REGEX),
    ("ghu_", GITHUB_OTHER_REGEX),
    ("ghr_", GITHUB_OTHER_REGEX),
    ("AKIA", AKIA_REGEX),
    ("ASIA", ASIA_REGEX),
    ("AIza", GOOGLE_API_KEY_REGEX),
    ("xoxb-", SLACK_TOKEN_REGEX),
    ("xoxp-", SLACK_TOKEN_REGEX),
    ("xoxa-", SLACK_TOKEN_REGEX),
    ("xoxr-", SLACK_TOKEN_REGEX),
    ("xoxs-", SLACK_TOKEN_REGEX),
    ("xapp-", SLACK_APP_TOKEN_REGEX),
    ("dop_v1_", DIGITALOCEAN_TOKEN_REGEX),
    ("SG.", SENDGRID_REGEX),
    ("npm_", NPM_TOKEN_REGEX),
    ("hf_", HUGGINGFACE_REGEX),
    ("gsk_", GROQ_API_KEY_REGEX),
    ("xai-", XAI_API_KEY_REGEX),
    ("sbp_", SUPABASE_PAT_REGEX),
    ("ntn_", NOTION_TOKEN_REGEX),
    ("r8_", REPLICATE_TOKEN_REGEX),
    ("ya29.", GOOGLE_OAUTH_TOKEN_REGEX),
    ("shpat_", SHOPIFY_TOKEN_REGEX),
    ("dapi", DATABRICKS_PAT_REGEX),
    ("eyJhbGci", JWT_REGEX),
)

# Structural glue allowed strictly between split secret chunks (no phrase hardcoding).
# Ordered longest-first so compound delimiters like ' | p2=' or '", "right": "' consume atomically.
_SPLIT_GLUE_RE = re.compile(
    r"(?:"
    r"\"[ \t]*,[ \t]*\"[A-Za-z_][A-Za-z0-9_]{0,16}\"[ \t]*:[ \t]*\""
    r"|'[ \t]*,[ \t]*'[A-Za-z_][A-Za-z0-9_]{0,16}'[ \t]*:[ \t]*'"
    r"|[ \t]*[|,+][ \t]*(?:[A-Za-z_][A-Za-z0-9_]{0,16}[ \t]*[:=][ \t]*[\"'`]?)?"
    r"|\r?\n[ \t]*(?:[-*•][ \t]+|[0-9]+[.)][ \t]+|[A-Za-z_][A-Za-z0-9_]{0,16}[ \t]*[:=][ \t]*[\"'`]?|\"[A-Za-z_][A-Za-z0-9_]{0,16}\"[ \t]*:[ \t]*\")"
    r"|\.append\("
    r"|<<"
    r"|[\"'\(\)\[\]\\,|+`]"
    r"|[ \t\r\n]"
    r")+"
)
_CHUNK_HEADER_RE = re.compile(
    r"(?i)\b(?:password|passwd|passphrase|secret|token|credential|credentials|hmac|api[_\s]?key|apikey|key)\b"
)
_CHUNK_LINE_RE = re.compile(
    r"^[ \t]*(?:[-*•]|[0-9]+[.)]|#[ \t]*[A-Za-z0-9_ ]{1,16}:|[A-Za-z0-9_]{1,24}[ \t]*[:=])[ \t]*['\"]?([^\s'\"|,;]{4,48})['\"]?[ \t]*$"
)


def _detect_reassembled_known_tokens(text: str) -> list[Span]:
    """Label-free structural reassembly of known-format tokens split across chunks.

    When fragments separated only by code/list/delimiter syntax concatenate to a
    valid high-confidence provider regex, masks each individual chunk span.
    """
    n = len(text)
    if n < 20:
        return []
    spans: list[Span] = []
    seen_starts: set[int] = set()
    budget = 0
    for prefix, regex in _REASSEMBLE_TOKEN_SPECS:
        if prefix not in text:
            continue
        pos = 0
        while budget < 200:
            idx = text.find(prefix, pos)
            if idx < 0:
                break
            pos = idx + len(prefix)
            if idx in seen_starts:
                continue
            if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
                continue
            budget += 1
            limit = min(n, idx + 420)
            if regex.match(text[idx:limit]) is not None:
                continue
            chars: list[str] = []
            c_idx: list[int] = []
            chunks: list[tuple[int, int]] = []
            j = idx
            chunk_start = idx
            while j < limit:
                ch = text[j]
                if ch.isalnum() or ch in "_-" or (ch == "." and not text.startswith(".append(", j)):
                    chars.append(ch)
                    c_idx.append(j)
                    j += 1
                    continue
                if j > chunk_start:
                    chunks.append((chunk_start, j))
                # Stop if we hit a quote closing followed by non-glue prose word
                gm = _SPLIT_GLUE_RE.match(text[j:limit])
                if gm is None:
                    break
                glue_len = gm.end()
                if glue_len == 0:
                    break
                if len(chunks) >= 8:
                    break
                j += glue_len
                chunk_start = j
                # Skip opening quote immediately before next fragment if present
                while j < limit and text[j] in ('"', "'", "`"):
                    j += 1
                    chunk_start = j
            if j > chunk_start and len(chunks) < 8:
                chunks.append((chunk_start, j))
            if len(chunks) < 2:
                continue
            last_cs, last_ce = chunks[-1]
            last_val = text[last_cs:last_ce]
            last_quoted = (
                last_cs > 0
                and text[last_cs - 1] in ('"', "'", "`")
                and last_ce < n
                and text[last_ce] in ('"', "'", "`")
            )
            prefix_len = sum(e - s for s, e in chunks[:-1])
            chars_prefix = "".join(chars[:prefix_len])
            if (
                not last_quoted
                and last_val.islower()
                and last_val.isalpha()
                and regex.match(chars_prefix) is not None
            ):
                chunks = chunks[:-1]
                joined = chars_prefix
            else:
                joined = "".join(chars)
            m = regex.match(joined)
            if m is None:
                continue
            seen_starts.add(idx)
            matched_len = m.end()
            matched_last_orig = c_idx[matched_len - 1] + 1
            for cs, ce in chunks:
                if cs >= matched_last_orig:
                    break
                c_end = min(ce, matched_last_orig)
                if c_end > cs:
                    spans.append(Span(cs, c_end, "SECRET", "rule", 0.97))
    return spans


def _detect_structured_secret_blocks(text: str) -> list[Span]:
    """Mask short high-entropy secret chunks listed on consecutive lines under a sensitive header."""
    if "\n" not in text:
        return []
    lines = text.splitlines(keepends=True)
    if len(lines) < 3:
        return []
    spans: list[Span] = []
    offsets: list[int] = []
    cur = 0
    for ln in lines:
        offsets.append(cur)
        cur += len(ln)

    i = 0
    n_lines = len(lines)
    while i < n_lines - 1:
        header = lines[i]
        if not _CHUNK_HEADER_RE.search(header):
            i += 1
            continue
        found_chunks: list[tuple[int, int, str]] = []
        j = i + 1
        while j < n_lines and len(found_chunks) < 8:
            raw_ln = lines[j].rstrip("\r\n")
            if not raw_ln.strip():
                break
            cm = _CHUNK_LINE_RE.match(raw_ln)
            if cm is None:
                break
            val = cm.group(1)
            low = val.lower()
            if low in TRIVIAL_CONFIG_VALUES or low in _NON_SECRET_PROSE_WORDS or _PLACEHOLDER_TOKEN_RE.match(val):
                break
            found_chunks.append((offsets[j] + cm.start(1), offsets[j] + cm.end(1), val))
            j += 1
        if len(found_chunks) >= 2:
            strong = sum(
                1
                for _s, _e, v in found_chunks
                if any(not ch.isalpha() for ch in v)
                or (v.isascii() and len(v) >= 6 and any(c.isupper() for c in v) and any(c.islower() for c in v))
            )
            if strong >= max(2, (len(found_chunks) + 1) // 2):
                for s_idx, e_idx, _v in found_chunks:
                    spans.append(Span(s_idx, e_idx, "SECRET", "rule", 0.94))
                i = j
                continue
        i += 1
    return spans


def _detect_split_string_secrets(text: str) -> list[Span]:
    """Mask quoted (incl. multiline/subscript) and unquoted '+' secret concatenations."""
    has_quotes = "\"" in text or "'" in text or "`" in text
    has_plus = "+" in text
    if not has_quotes and not has_plus:
        return []
    spans: list[Span] = []

    if has_quotes:
        for match in _SPLIT_CONCAT_RE.finditer(text):
            key = match.group("skey") or match.group("key")
            if not key or not is_sensitive_key(key):
                continue
            rhs = match.group("rhs")
            joined = "".join(
                g for m in _QUOTED_LIT_RE.finditer(rhs) for g in m.groups() if g is not None
            )
            joined_core = joined[7:] if joined.lower().startswith("bearer ") else joined
            if len(joined_core) < 8 or joined_core.lower() in TRIVIAL_CONFIG_VALUES:
                continue
            spans.append(Span(match.start("rhs"), match.end("rhs"), "SECRET", "rule", 0.97))

    if has_plus:
        for match in _UNQUOTED_SPLIT_RE.finditer(text):
            end_pos = match.end("rhs")
            if end_pos < len(text) and text[end_pos] == "(":
                continue
            label_words = [w for w in re.split(r"[ \t]+", match.group("label").strip()) if w]
            if not any(is_sensitive_key(w) for w in label_words):
                continue
            rhs = match.group("rhs")
            parts = [p.strip() for p in rhs.split("+")]
            if len(parts) < 2:
                continue
            has_split_desc = any(w.lower() in _SPLIT_DESCRIPTOR_SET for w in label_words)
            if not has_split_desc and any(
                "." in p and all(seg.isidentifier() for seg in p.split(".")) for p in parts
            ):
                continue
            joined = "".join(parts)
            if len(joined) < 6 or joined.lower() in TRIVIAL_CONFIG_VALUES:
                continue
            has_secret_fragment = any(
                p.startswith("_") or any(not ch.isalpha() for ch in p) for p in parts
            )
            if has_split_desc or (has_secret_fragment and len(joined) >= 8):
                spans.append(Span(match.start("rhs"), end_pos, "SECRET", "rule", 0.96))

    return spans


_REVERSED_TOKEN_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AIKA", AKIA_REGEX),
    ("AISA", ASIA_REGEX),
    ("_phg", GHP_REGEX),
    ("_ohg", GITHUB_OTHER_REGEX),
    ("_shg", GITHUB_OTHER_REGEX),
    ("_uhg", GITHUB_OTHER_REGEX),
    ("_rhg", GITHUB_OTHER_REGEX),
    ("_tap_buhtig", GITHUB_PAT_REGEX),
    ("-taplg", GITLAB_PAT_REGEX),
    ("-tna-ks", ANTHROPIC_REGEX),
    ("-jorp-ks", OPENAI_REGEX),
    ("-ks", OPENAI_REGEX),
    ("_evil_ks", STRIPE_REGEX),
    ("_tset_ks", STRIPE_REGEX),
    ("_evil_kr", STRIPE_REGEX),
    ("_tset_kr", STRIPE_REGEX),
    ("_ceshw", STRIPE_WEBHOOK_REGEX),
    ("azIA", GOOGLE_API_KEY_REGEX),
    ("-bxox", SLACK_TOKEN_REGEX),
    ("-pxox", SLACK_TOKEN_REGEX),
    ("-axox", SLACK_TOKEN_REGEX),
    ("-rxox", SLACK_TOKEN_REGEX),
    ("-sxox", SLACK_TOKEN_REGEX),
    ("-ppax", SLACK_APP_TOKEN_REGEX),
    ("_fh", HUGGINGFACE_REGEX),
    ("_mpn", NPM_TOKEN_REGEX),
    ("_ksg", GROQ_API_KEY_REGEX),
    ("-iax", XAI_API_KEY_REGEX),
    ("-XPSCOG", GOOGLE_OAUTH_SECRET_REGEX),
    (".92ay", GOOGLE_OAUTH_TOKEN_REGEX),
    ("_pbs", SUPABASE_PAT_REGEX),
    ("_terces_bs", SUPABASE_SECRET_REGEX),
    ("_ntn", NOTION_TOKEN_REGEX),
    ("_ipa_nil", LINEAR_API_KEY_REGEX),
    ("_8r", REPLICATE_TOKEN_REGEX),
    ("_1v_pod", DIGITALOCEAN_TOKEN_REGEX),
    ("_tapsh", SHOPIFY_TOKEN_REGEX),
    ("_tufc", CLOUDFLARE_TOKEN_REGEX),
    ("_pcv", VERCEL_TOKEN_REGEX),
)


def _detect_reversed_secrets(text: str, text_lower: str) -> list[Span]:
    """Detect reversed high-confidence known-format tokens and reversal-labelled secrets."""
    spans: list[Span] = []
    n = len(text)
    for rev_prefix, regex in _REVERSED_TOKEN_CHECKS:
        if rev_prefix not in text:
            continue
        plen = len(rev_prefix)
        pos = 0
        while True:
            idx = text.find(rev_prefix, pos)
            if idx < 0:
                break
            end = idx + plen
            pos = end
            if end < n and (text[end].isalnum() or text[end] == "_"):
                continue
            start = idx
            limit = max(0, end - 160)
            while start > limit and (text[start - 1].isalnum() or text[start - 1] in "_-."):
                start -= 1
            candidate = text[start:end][::-1]
            m = regex.match(candidate)
            if m is not None:
                spans.append(Span(end - m.end(), end, "SECRET", "rule", 0.97))

    if "revers" in text_lower or "backward" in text_lower:
        for m in _REVERSED_LABEL_RE.finditer(text):
            val = _trim_secret_punct(m.group("val"))
            if _looks_like_secret_token(val, strict_prose=True):
                spans.append(
                    Span(m.start("val"), m.start("val") + len(val), "SECRET", "rule", 0.95)
                )

    return spans


def _detect_contextual_and_multilingual_secrets(text: str, text_lower: str) -> list[Span]:
    """Detect contextual English and multilingual secrets (HI/ES/FR/DE/PT/IT) plus PIN/OTP."""
    spans: list[Span] = []
    if "secret" in text_lower:
        for m in _CONTEXT_SECRET_RE.finditer(text):
            raw_val = m.group("val")
            trimmed = _trim_secret_punct(raw_val)
            sep_s = m.group("sep").strip().lower()
            nl_idx = text.find("\n", m.start("val"))
            line_rhs = text[m.start("val") : (len(text) if nl_idx < 0 else nl_idx)]
            if _is_code_expression("secret", line_rhs, sep_s) or _is_code_expression(
                "secret", trimmed, sep_s
            ):
                continue
            if _looks_like_secret_token(trimmed, strict_prose=(sep_s in ("is", "was"))):
                spans.append(
                    Span(m.start("val"), m.start("val") + len(trimmed), "SECRET", "rule", 0.94)
                )

    if any(k in text_lower for k in ("pin", "otp", "passcode", "पिन")):
        for m in _PIN_OTP_RE.finditer(text):
            spans.append(Span(m.start("val"), m.end("val"), "SECRET", "rule", 0.93))

    if any(k in text for k in ("पासवर्ड", "गुप्त", "सीक्रेट")):
        for m in _HINDI_SECRET_RE.finditer(text):
            trimmed = _trim_secret_punct(m.group("val"))
            if _looks_like_secret_token(trimmed, strict_prose=False):
                spans.append(
                    Span(m.start("val"), m.start("val") + len(trimmed), "SECRET", "rule", 0.94)
                )

    for triggers, regex, prose_seps in (
        (("contraseña", "clave", "secreto"), _SPANISH_SECRET_RE, ("es", "era", "son")),
        (("mot de passe", "clé secrète", "code secret"), _FRENCH_SECRET_RE, ("est", "était")),
        (("passwort", "kennwort", "geheimschlüssel", "geheimnis"), _GERMAN_SECRET_RE, ("ist", "lautet", "war")),
        (("senha", "chave", "segredo"), _PORTUGUESE_SECRET_RE, ("é", "era")),
        (("password", "parola", "chiave segreta", "segreto"), _ITALIAN_SECRET_RE, ("è", "era")),
        (("パスワード", "秘密鍵", "パスフレーズ", "シークレット"), _JAPANESE_SECRET_RE, ("は",)),
        (("비밀번호", "비밀키", "시크릿", "암호"), _KOREAN_SECRET_RE, ("은", "는")),
        (("密码", "密碼", "密钥", "密鑰", "口令"), _CHINESE_SECRET_RE, ("是", "为", "為")),
        (("пароль", "секретный", "секрет"), _RUSSIAN_SECRET_RE, ("это", "был", "была", "—", "–")),
        (("كلمة", "المفتاح"), _ARABIC_SECRET_RE, ("هي", "هو")),
    ):
        if any(t in text_lower for t in triggers):
            for m in regex.finditer(text):
                raw_val = m.group("val")
                trimmed = _trim_secret_punct(raw_val)
                sep_s = m.group("sep").strip().lower()
                gap_s = m.groupdict().get("gap")
                nl_idx = text.find("\n", m.start("val"))
                line_rhs = text[m.start("val") : (len(text) if nl_idx < 0 else nl_idx)]
                if _is_code_expression("password", line_rhs, sep_s) or _is_code_expression(
                    "password", trimmed, sep_s
                ):
                    continue
                is_strict = sep_s in prose_seps or bool(gap_s)
                if _looks_like_secret_token(trimmed, strict_prose=is_strict):
                    spans.append(
                        Span(m.start("val"), m.start("val") + len(trimmed), "SECRET", "rule", 0.94)
                    )
    return spans


def _detect_pem_private_keys(text: str) -> list[Span]:
    """Detect PEM/OpenSSH/PGP private key blocks in guaranteed linear time."""
    if "-----BEGIN " not in text or "-----END " not in text:
        return []
    spans: list[Span] = []
    pos = 0
    while True:
        m_begin = _PEM_BEGIN_RE.search(text, pos)
        if m_begin is None:
            break
        m_end = _PEM_END_RE.search(text, m_begin.end())
        if m_end is None:
            break
        spans.append(
            Span(
                start=m_begin.start(),
                end=m_end.end(),
                type="SECRET",
                source="rule",
                score=1.0,
            )
        )
        pos = m_end.end()
    return spans


def detect_secrets(text: str) -> list[Span]:
    """Run all secrets detectors on text: tokens, keys, certs, DB URIs, and
    .env lines."""
    spans: list[Span] = []

    # 1. Direct Regex Pattern Matching with exact literal pre-filters
    # (100% equivalent to running every regex unconditionally, but avoids ~40 full
    # scans when the required prefix characters are absent).
    has_colon = ":" in text
    has_eq = "=" in text
    has_sep = has_colon or has_eq
    has_scheme = has_colon and "://" in text

    direct_patterns: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
        (("AKIA",), AKIA_REGEX),
        (("ASIA",), ASIA_REGEX),
        (("ghp_",), GHP_REGEX),
        (("github_pat_",), GITHUB_PAT_REGEX),
        (("gho_", "ghs_", "ghu_", "ghr_"), GITHUB_OTHER_REGEX),
        (("glpat-",), GITLAB_PAT_REGEX),
        (("eyJ",), JWT_REGEX),
        (("sk-",), OPENAI_REGEX),
        (("sk-ant-",), ANTHROPIC_REGEX),
        (("AIza",), GOOGLE_API_KEY_REGEX),
        (("sk_live_", "sk_test_", "rk_live_", "rk_test_"), STRIPE_REGEX),
        (("whsec_",), STRIPE_WEBHOOK_REGEX),
        (("xox",), SLACK_TOKEN_REGEX),
        (("xapp-",), SLACK_APP_TOKEN_REGEX),
        (("hooks.slack.com",), SLACK_WEBHOOK_REGEX),
        (("dop_v1_",), DIGITALOCEAN_TOKEN_REGEX),
        (("hf_",), HUGGINGFACE_REGEX),
        (("pypi-AgEIcHlwaS5vcmc",), PYPI_TOKEN_REGEX),
        (("npm_",), NPM_TOKEN_REGEX),
        (("SG.",), SENDGRID_REGEX),
        (("SK",), TWILIO_REGEX),
        (("https://",), SENTRY_DSN_REGEX),
        (("cfk_", "cfut_", "cfat_"), CLOUDFLARE_TOKEN_REGEX),
        (("vcp_", "vca_"), VERCEL_TOKEN_REGEX),
        (("gsk_",), GROQ_API_KEY_REGEX),
        (("xai-",), XAI_API_KEY_REGEX),
        (("GOCSPX-",), GOOGLE_OAUTH_SECRET_REGEX),
        (("ya29.",), GOOGLE_OAUTH_TOKEN_REGEX),
        (("M", "N"), DISCORD_BOT_TOKEN_REGEX),
        ((":",), TELEGRAM_BOT_TOKEN_REGEX),
        (("shp",), SHOPIFY_TOKEN_REGEX),
        (("dapi",), DATABRICKS_PAT_REGEX),
        (("sbp_",), SUPABASE_PAT_REGEX),
        (("sb_secret_",), SUPABASE_SECRET_REGEX),
        (("ntn_", "secret_"), NOTION_TOKEN_REGEX),
        (("r8_",), REPLICATE_TOKEN_REGEX),
        (("lin_api_",), LINEAR_API_KEY_REGEX),
    )

    for prefixes, regex in direct_patterns:
        if any(p in text for p in prefixes):
            for match in regex.finditer(text):
                spans.append(
                    Span(
                        start=match.start(),
                        end=match.end(),
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )

    text_lower: str | None = None
    if has_eq:
        text_lower = text.lower()
        if "accountkey=" in text_lower:
            for match in AZURE_CONN_STRING_REGEX.finditer(text):
                spans.append(
                    Span(
                        start=match.start(),
                        end=match.end(),
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )

    if has_scheme:
        for match in CONNECTION_STRING_REGEX.finditer(text):
            spans.append(
                Span(
                    start=match.start(),
                    end=match.end(),
                    type="SECRET",
                    source="rule",
                    score=1.0,
                )
            )
        if "@" in text:
            for match in URL_LOGIN_REGEX.finditer(text):
                spans.append(
                    Span(
                        start=match.start(),
                        end=match.end(),
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )

    spans.extend(_detect_pem_private_keys(text))

    # 2. Bearer & Basic Authorization Tokens (mask token part only)
    if " " in text or "\t" in text or "\n" in text:
        if text_lower is None:
            text_lower = text.lower()
        if "bearer" in text_lower:
            for match in BEARER_TOKEN_REGEX.finditer(text):
                spans.append(
                    Span(
                        start=match.start(1),
                        end=match.end(1),
                        type="SECRET",
                        source="rule",
                        score=1.0,
                    )
                )
        if "basic" in text_lower and "authorization" in text_lower:
            for match in BASIC_AUTH_REGEX.finditer(text):
                tok = match.group(1)
                if not tok.isalpha() or len(tok) >= 12:
                    spans.append(
                        Span(
                            start=match.start(1),
                            end=match.end(1),
                            type="SECRET",
                            source="rule",
                            score=0.99,
                        )
                    )

    # 3. AWS Secret Access Key patterns (key-value and prose)
    if text_lower is None:
        text_lower = text.lower()
    if "secret" in text_lower:
        for match in AWS_SECRET_KEY_REGEX.finditer(text):
            spans.append(
                Span(
                    start=match.start(1),
                    end=match.end(1),
                    type="SECRET",
                    source="rule",
                    score=1.0,
                )
            )

    if has_sep:
        # 4. Environment Variables / Config Line Secrets (incl. YAML block scalars)
        spans.extend(_detect_env_line_secrets(text))

        # 5. Quoted key/value pairs (JSON/dicts/logs), JS const/let/var, and split-string concat
        spans.extend(_detect_quoted_and_js_secrets(text))
        spans.extend(_detect_split_string_secrets(text))

    # 6. Passwords stated in natural-language sentences
    if has_sep or " " in text or "\t" in text:
        if "pass" in text_lower or "pwd" in text_lower:
            for match in SENTENCE_PASSWORD_REGEX.finditer(text):
                sep_str = match.group("sep").strip().lower()
                quoted_grp = "dq" if match.group("dq") is not None else ("sq" if match.group("sq") is not None else None)
                if quoted_grp is not None:
                    qval = match.group(quoted_grp)
                    if (
                        qval.strip().lower() in _NON_SECRET_PROSE_WORDS
                        or qval.strip().lower() in TRIVIAL_CONFIG_VALUES
                        or _PLACEHOLDER_TOKEN_RE.match(qval.strip())
                    ):
                        continue
                    spans.append(
                        Span(
                            start=match.start(quoted_grp),
                            end=match.end(quoted_grp),
                            type="SECRET",
                            source="rule",
                            score=0.95,
                        )
                    )
                    continue
                raw_val = match.group("val")
                if raw_val is None:
                    continue
                if _is_code_expression("password", raw_val, sep_str):
                    continue
                trimmed = _trim_secret_punct(raw_val)
                if len(trimmed) < 3:
                    continue
                low = trimmed.lower()
                if low in _NON_SECRET_PROSE_WORDS or low in TRIVIAL_CONFIG_VALUES:
                    continue
                if _PLACEHOLDER_TOKEN_RE.match(trimmed):
                    continue
                if _is_code_expression("password", trimmed, sep_str):
                    continue
                if sep_str in ("is", "was") or "it" in sep_str:
                    if not _looks_like_secret_token(trimmed, strict_prose=True):
                        continue
                spans.append(
                    Span(
                        start=match.start("val"),
                        end=match.start("val") + len(trimmed),
                        type="SECRET",
                        source="rule",
                        score=0.95,
                    )
                )
            if " as " in text_lower:
                for match in _ENGLISH_AS_PASSWORD_RE.finditer(text):
                    trimmed = _trim_secret_punct(match.group("val"))
                    if _looks_like_secret_token(trimmed, strict_prose=True):
                        spans.append(
                            Span(
                                start=match.start("val"),
                                end=match.start("val") + len(trimmed),
                                type="SECRET",
                                source="rule",
                                score=0.94,
                            )
                        )
        if ("hai" in text_lower or "tha" in text_lower or "thi" in text_lower) and (
            "pass" in text_lower or "pwd" in text_lower or "secret" in text_lower
        ):
            for match in _HINGLISH_PASSWORD_RE.finditer(text):
                trimmed = _trim_secret_punct(match.group("val"))
                if _looks_like_secret_token(trimmed, strict_prose=True):
                    spans.append(
                        Span(
                            start=match.start("val"),
                            end=match.start("val") + len(trimmed),
                            type="SECRET",
                            source="rule",
                            score=0.94,
                        )
                    )

    # 7. Session cookies, CLI/XML secrets, reversed secrets, reassembled/block splits, and multilingual secrets + PIN/OTP
    spans.extend(_detect_cookie_secrets(text))
    spans.extend(_detect_cli_and_xml_secrets(text, text_lower))
    spans.extend(_detect_reversed_secrets(text, text_lower))
    spans.extend(_detect_reassembled_known_tokens(text))
    spans.extend(_detect_structured_secret_blocks(text))
    spans.extend(_detect_contextual_and_multilingual_secrets(text, text_lower))

    return spans

