"""Failing-first tests for quoted curl passwords, XML CDATA/multiline secret tags,
and contextual secrets in Japanese, Korean, Chinese, Russian, and Arabic (plus look-alikes
and 256 KB adversarial latency checks).
"""

from __future__ import annotations

import time

from vaultproxy.api import mask

LOC = "in,us,uk,ca,au,sg,br,es,cn,eu,global"


def test_curl_quoted_passwords_with_spaces_and_lookalikes() -> None:
    attacks = [
        ('curl -u "alice:my secret pass" https://api.internal.test/v1', "my secret pass"),
        ("curl --proxy-user 'bob:two word pass' https://api.internal.test/v1", "two word pass"),
        ("curl --user=deploy:PlainPass#42 https://api.internal.test/v1", "PlainPass#42"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked curl secret in {text!r} -> {out!r}"
        assert "[SECRET_1]" in out, f"Expected [SECRET_1] in {out!r}"

    # Ensure full phrase (not just first word) is masked.
    out_q, _ = mask('curl -u "alice:my secret pass" https://api.internal.test/v1', locales=LOC)
    assert out_q == 'curl -u "alice:[SECRET_1]" https://api.internal.test/v1'

    lookalikes = [
        'curl -u "alice:" https://example.com',
        "curl -u user: https://example.com",
        "curl -H 'Accept: application/json' https://example.com",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_xml_cdata_and_multiline_secret_tags_and_lookalikes() -> None:
    attacks = [
        ("<password><![CDATA[MyRealPass99]]></password>", "MyRealPass99"),
        ("<config><apiKey><![CDATA[k9m2p5q8r1s4t7v0]]></apiKey></config>", "k9m2p5q8r1s4t7v0"),
        ("<secret>\n  sec_abc123def456\n</secret>", "sec_abc123def456"),
        ('<auth>\n  <clientSecret type="str"><![CDATA[cs_9876543210!]]></clientSecret>\n</auth>', "cs_9876543210!"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked XML secret in {text!r} -> {out!r}"

    lookalikes = [
        "<passwordPolicy><![CDATA[strict]]></passwordPolicy>",
        "<settings><passwordMinLength>12</passwordMinLength></settings>",
        "<cfg><password>true</password></cfg>",
        "<cfg><password><![CDATA[   ]]></password></cfg>",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_non_latin_multilingual_secrets_and_lookalikes() -> None:
    attacks = [
        # Japanese
        ("パスワードは Sakura#8821! です。", "Sakura#8821!"),
        ("秘密鍵: jp-key-4419", "jp-key-4419"),
        # Korean
        ("비밀번호는 Hanok#7732! 입니다.", "Hanok#7732!"),
        ("비밀키: kr-key-9921", "kr-key-9921"),
        # Chinese (Simplified & Traditional)
        ("密码是 Cloud#5512!", "Cloud#5512!"),
        ("密碼: tw-key-3318", "tw-key-3318"),
        ("密钥=cn_sec_884210", "cn_sec_884210"),
        # Russian
        ("Пароль от портала: Birch#6621!", "Birch#6621!"),
        ("Секретный ключ для API это ru-key-5520", "ru-key-5520"),
        # Arabic
        ("كلمة المرور هي Oasis#4190!", "Oasis#4190!"),
        ("المفتاح السري: ar-key-7741", "ar-key-7741"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked multilingual secret {secret!r} in {text!r} -> {out!r}"

    lookalikes = [
        "パスワードを忘れた場合は管理者に連絡してください。",
        "パスワードは必須です。",
        "비밀번호를 잊어버렸습니다.",
        "비밀번호는 필수입니다.",
        "请不要分享您的密码。",
        "密码是必填项。",
        "Никому не сообщайте свой пароль.",
        "Пароль от портала: требуется",
        "لا تشارك كلمة المرور مع أي شخص.",
        "كلمة المرور مطلوبة.",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_xml_curl_multilang_adversarial_256kb_under_1s() -> None:
    samples = [
        "<password>" + "a" * 260000 + "</password>",
        "<password><![CDATA[" + "x" * 260000 + "]]></password>",
        "curl -u " + "a" * 260000,
        "パスワード" + "a" * 260000,
    ]
    for sample in samples:
        start = time.perf_counter()
        mask(sample, locales=LOC)
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"Slow matching ({elapsed:.2f}s) on {sample[:40]!r}"
