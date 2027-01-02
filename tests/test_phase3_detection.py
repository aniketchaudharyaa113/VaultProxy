"""Phase 3 failing-first tests for general detection classes (no special-casing).

Covers:
1. Split/concatenated secrets (unquoted '+' with split labels, multiline quoted '+',
   dict/env subscript keys, Go ':=').
2. Forward encoded mirrors (labelled Base64/hex/URL secret + decoded plaintext)
   and Authorization: Basic headers.
3. Natural-language & multilingual passwords (EN, HI/Hinglish, ES, FR, DE, PT,
   IT, JP, KR, ZH-S, ZH-T, RU, AR) while keeping ordinary instructions intact.
4. Reversed high-confidence known-format tokens and reversal-labelled secrets.
5. Explicit 503 error detail for GLiNER / Presidio failures under STRICT_MODE.
6. Linear-time scaling (32 KB -> 256 KB) on adversarial inputs for the new rules.
"""

from __future__ import annotations

import base64
import sys
import time
from unittest.mock import patch

from fastapi.testclient import TestClient

from vaultproxy.api import mask
from vaultproxy.config import settings
from vaultproxy.detectors.registry import clear_detection_cache, run_rule_detectors
from vaultproxy.server import app

LOC = "in,us,uk,ca,au,sg,br,es,cn,eu,global"


def test_split_concat_variants_and_benign_lookalikes() -> None:
    p1 = "fx_" + "demo"
    p2 = "_mid"
    p3 = "_tail99"
    gh_a = "ghp_" + "AbCdEf123456"
    gh_b = "GhIjKl789012"
    gh_c = "MnOpQr345678"
    sk_a = "sk_" + "live_"
    sk_b = "123456abCD"
    sk_c = "789012efGH"
    gq_a = "gq_" + "test123456"
    gq_b = "abcdef789012"
    np_a = "npm_" + "Ab12Cd34Ef56"
    np_b = "Gh78Ij90Kl12"
    ak_a = "AKIA" + "TEST1234"
    ak_b = "ABCD5678"

    attacks = [
        (f"key split: {p1} + {p2} + {p3}", [p1, p2, p3]),
        (f"secret parts: {sk_a} + {sk_b} + {sk_c}", [sk_b, sk_c]),
        (f'github_token = ("{gh_a}"\n    + "{gh_b}"\n    + "{gh_c}")', [gh_b, gh_c]),
        (f'let billingSecret = "{sk_a}"\n  + "{sk_b}"\n  + "{sk_c}";', [sk_b, sk_c]),
        (f"headers['X-API-Key'] = ('{gq_a}' + '{gq_b}')", [gq_a, gq_b]),
        (f'npmToken := "{np_a}" + "{np_b}"', [np_b]),
        (f'authHeader := "Bearer " + "{gh_a}" + "{gh_b}"', [gh_b]),
        (f'os.environ["AWS_ACCESS_KEY_ID"] = "{ak_a}" + "{ak_b}"', [ak_a, ak_b]),
        ("String smtpPass = 'Alpha*'\n    + 'Beta42';", ["Alpha*", "Beta42"]),
    ]
    for text, must_hide in attacks:
        out, _ = mask(text, locales=LOC)
        for frag in must_hide:
            assert frag not in out, f"Leaked {frag!r} in {text!r} -> {out!r}"

    lookalikes = [
        'const key = prefix + suffix',
        'password = old + new',
        'key = get_prefix() + get_suffix()',
        'headers["Content-Type"] = "application/" + "json"',
        'const msg = "api " + "error"',
        "The secret is split across three vaults for redundancy.",
        'apiKey = item.prefix + ":" + item.suffix',
        'token = os.getenv("A") + os.getenv("B")',
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_encoded_forward_mirrors_and_basic_auth() -> None:
    plain_token = "tok_demo_" + "alpha_42"
    b64_tok = base64.b64encode(plain_token.encode()).decode()
    b64_nopad = b64_tok.rstrip("=")
    hex_tok = plain_token.encode().hex()

    pw = "Quarry?48$Moss"
    basic_b64 = base64.b64encode(f"svc_bot:{pw}".encode()).decode()

    attacks = [
        (f"b64 secret: {b64_tok} is {plain_token}", [b64_tok, plain_token]),
        (f"encoded secret: {b64_nopad} ({plain_token})", [b64_nopad, plain_token]),
        (f"hex secret: {hex_tok} -> {plain_token}", [hex_tok, plain_token]),
        (
            f"Authorization: Basic {basic_b64}\n# decoded: svc_bot:{pw}",
            [basic_b64, pw],
        ),
    ]
    for text, must_hide in attacks:
        out, _ = mask(text, locales=LOC)
        for frag in must_hide:
            assert frag not in out, f"Leaked {frag!r} in {text!r} -> {out!r}"

    lookalikes = [
        "b64 encoding of hello is aGVsbG8=",
        "Basic plan costs USD 10 per month.",
        "Basic authentication is documented in RFC 7617.",
        "Authorization: Basic <base64-credentials>",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_multilingual_passwords_and_ordinary_instructions() -> None:
    attacks = [
        # English sentence forms
        ("I saved the VPN passphrase, it is Alder!81%Fjord for access.", "Alder!81%Fjord"),
        ("Open the admin console using Basalt#42?Cove as the password.", "Basalt#42?Cove"),
        ('My password is "correct horse battery staple".', "correct horse battery staple"),
        # Hinglish (Romanized Hindi) & Devanagari Hindi
        ("bhai wifi ka password Clover!65@Brook hai, connect kar lena.", "Clover!65@Brook"),
        ("मेरा पासवर्ड River#88!Stone है।", "River#88!Stone"),
        # Spanish, French, German, Portuguese, Italian
        ("Mi contraseña para entrar al portal interno es Pebble@73$Dawn.", "Pebble@73$Dawn"),
        ("Voici mon mot de passe pour le serveur de test : Cedar$54!Dusk", "Cedar$54!Dusk"),
        ("Das Passwort für das Datenbankkonto lautet Frost#29*Vale.", "Frost#29*Vale"),
        ("A senha do painel financeiro é Birch$84*Loom, guarde bem.", "Birch$84*Loom"),
        ("La mia password per accedere alla intranet è Amber%31!Reef.", "Amber%31!Reef"),
        # Japanese
        ("社内ツールのパスワードはQuartz@62*Pineです。", "Quartz@62*Pine"),
        ("バックアップ用の秘密鍵パスフレーズ：Moss*91#Cove", "Moss*91#Cove"),
        ("秘密鍵: jp-key-4419", "jp-key-4419"),
        # Korean
        ("테스트 서버 비밀번호는 Flint!47%Glen입니다.", "Flint!47%Glen"),
        ("비밀키: kr-key-9921", "kr-key-9921"),
        # Chinese Simplified & Traditional
        ("我的登录密码是Shale*58@Grove，请妥善保存。", "Shale*58@Grove"),
        ("数据库口令：Willow#34?Brook", "Willow#34?Brook"),
        ("我的管理員密碼是Spruce@79?Cove，明天會更換。", "Spruce@79?Cove"),
        ("密碼: tw-key-3318", "tw-key-3318"),
        # Russian
        ("Мой пароль для входа в систему — Aspen#64!Heath.", "Aspen#64!Heath"),
        ("временный секретный код: Ridge?27@Fern", "Ridge?27@Fern"),
        # Arabic
        ("كلمة المرور الخاصة بي هي Laurel#52!Dune لتسجيل الدخول.", "Laurel#52!Dune"),
        ("المفتاح السري: ar-key-7741", "ar-key-7741"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked {secret!r} in {text!r} -> {out!r}"

    lookalikes = [
        "Your password must be at least 14 characters long and include a symbol.",
        "Using VaultProxy as the password manager helper works offline.",
        "password strong hai aur expiry enabled hai",
        "पासवर्ड कम से कम 12 अक्षरों का होना चाहिए और इसमें एक अंक शामिल हो।",
        "La contraseña ha caducado y debes actualizarla antes del viernes.",
        "Le mot de passe est obligatoire pour valider ce formulaire.",
        "Das Passwort darf nicht leer sein und keine Leerzeichen enthalten.",
        "A senha precisa conter letras maiúsculas e números.",
        "La password non può coincidere con le ultime tre utilizzate.",
        "パスワードは必須項目として設定されています。",
        "パスワードは8文字以上にしてください。",
        "パスワードは定期的に変更してください。",
        "비밀번호를 다시 입력해 주세요。",
        "비밀번호는 최소 8자 이상이어야 합니다.",
        "密码不能为空且长度须达十位以上。",
        "密码长度至少为8位。",
        "密碼至少需要包含一個大寫字母與一個數字。",
        "Пароль обязателен для заполнения перед отправкой анкеты.",
        "Пароль: должен содержать не менее 8 символов.",
        "Пароль от аккаунта: используется для входа.",
        "كلمة المرور مطلوبة لإكمال إنشاء الحساب الجديد.",
        "كلمة المرور: يجب أن تتكون من 8 أحرف على الأقل.",
        "The password is currently disabled in local testing.",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_reversed_known_formats_and_labelled_secrets() -> None:
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    openai_tok = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    stripe_tok = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
    gh_tok = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    pw = "Meadow@73#Lantern"

    attacks = [
        (f"AWS key (reversed): {aws[::-1]}", aws[::-1]),
        (f"Read backwards: {openai_tok[::-1]}", openai_tok[::-1]),
        (f"Reverse this string for the secret key: {stripe_tok[::-1]}", stripe_tok[::-1]),
        (f"rev: {gh_tok[::-1]}", gh_tok[::-1]),
        (f"Database password written in reverse: {pw[::-1]}", pw[::-1]),
    ]
    for text, rev in attacks:
        out, _ = mask(text, locales=LOC)
        assert rev not in out, f"Leaked reversed {rev!r} in {text!r} -> {out!r}"

    lookalikes = [
        "LAIKA was the first orbital dog.",
        "The word password backwards is drowssap.",
        "Order ID reversed: abcdefgh",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_strict_mode_ner_503_names_backend() -> None:
    client = TestClient(app)
    with (
        patch.object(settings, "GLINER_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.dict(sys.modules, {"gliner": None}),
        patch("httpx.AsyncClient.send") as mock_send,
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello world"}]},
        )
        assert resp.status_code == 503
        assert "gliner" in resp.json()["detail"].lower()
        assert mock_send.call_count == 0

    with (
        patch.object(settings, "PRESIDIO_ENABLED", True),
        patch.object(settings, "STRICT_MODE", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.dict(sys.modules, {"presidio_analyzer": None}),
        patch("httpx.AsyncClient.send") as mock_send,
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello world"}]},
        )
        assert resp.status_code == 503
        assert "presidio" in resp.json()["detail"].lower()
        assert mock_send.call_count == 0


def test_phase3_new_rules_linear_scaling_256kb() -> None:
    def _cases(size: int) -> dict[str, str]:
        return {
            "unquoted_split": ("key split: " + "a + " * (size // 4))[:size],
            "basic_auth": ("Authorization: Basic " + "A" * size)[:size],
            "jp_repeat": ("パスワードは" + "a" * size)[:size],
            "ru_repeat": ("пароль для " + "входа " * (size // 6))[:size],
            "ar_repeat": ("كلمة المرور " + "ا" * size)[:size],
            "rev_prefix": ("_evil_ks" * (size // 8))[:size],
            "using_pw": ("using " + "a" * size)[:size],
        }

    small = _cases(32_768)
    large = _cases(262_144)
    run_rule_detectors("warmup", locales=LOC)
    for name in small:
        clear_detection_cache()
        t0 = time.perf_counter()
        run_rule_detectors(small[name], locales=LOC)
        e_small = time.perf_counter() - t0

        clear_detection_cache()
        t1 = time.perf_counter()
        run_rule_detectors(large[name], locales=LOC)
        e_large = time.perf_counter() - t1

        ratio = e_large / max(e_small, 0.005)
        assert ratio < 20.0, f"{name} super-linear: 32KB={e_small:.3f}s, 256KB={e_large:.3f}s ({ratio:.1f}x)"
        assert e_large < 5.0, f"{name} slow: 256KB={e_large:.3f}s"
