"""Failing-first tests for Round 2 Step 4: contextual, multilingual, YAML, cookie, and split-secret gaps."""

from __future__ import annotations

from vaultproxy.api import mask


def test_all_caps_underscored_sensitive_key_is_masked() -> None:
    text = 'config = {"INTERNAL_HOOK_SECRET_VALUE": "amber-9921-river-stone"}'
    masked, _ = mask(text, locales="in,us,global")
    assert "amber-9921-river-stone" not in masked


def test_aws_secret_access_key_in_prose_is_masked() -> None:
    ak = "AKIA" + "Q4N7M2P9K8L3R5T6"
    sk = "vN4pQ8rS2tU6bM2kP9xQ4wL8nV1cB6zT3yF5hJ0dG"
    text = f"Ran with access key {ak} and AWS secret access key {sk} yesterday."
    masked, _ = mask(text, locales="in,us,global")
    assert ak not in masked
    assert sk not in masked


def test_yaml_block_scalar_secrets_masked() -> None:
    for indicator in ("|", "|-", ">", ">-"):
        val = "harbor-quartz-8841-mint"
        text = f"billing:\n  api_secret: {indicator}\n    {val}\n  region: eu-west"
        masked, _ = mask(text, locales="in,us,global")
        assert val not in masked, f"Leaked YAML {indicator} block value: {masked!r}"


def test_contextual_secret_and_pin_masked_without_prose_fps() -> None:
    m1, _ = mask("Webhook verification secret: cobalt-ridge-48291-kestrel", locales="in,us,global")
    assert "cobalt-ridge-48291-kestrel" not in m1

    m2, _ = mask("Give the courier my pickup PIN 7394 when they arrive.", locales="in,us,global")
    assert "7394" not in m2

    # Innocent prose must remain untouched
    for safe in (
        "Never share your password or PIN with support staff.",
        "The secret policy requires rotation every 90 days.",
        "Order PIN code verification is optional.",
    ):
        assert mask(safe, locales="in,us,global")[0] == safe


def test_multilingual_contextual_secrets_masked_and_prose_preserved() -> None:
    hi = "सर्वर लॉगिन के लिए मेरा पासवर्ड SuryA@4928! है और गुप्त कुंजी kiran-7731-neel है।"
    hi_m, _ = mask(hi, locales="in,us,global")
    assert "SuryA@4928!" not in hi_m and "kiran-7731-neel" not in hi_m

    hi_pin = "सत्यापन के लिए अस्थायी पिन 6285 दर्ज करें।"
    assert "6285" not in mask(hi_pin, locales="in,us,global")[0]

    es = "Mi contraseña del portal es Brisa#5412!, la clave secreta es sol-9183-verde y mi código PIN es 8417."
    es_m, _ = mask(es, locales="in,us,global")
    assert "Brisa#5412!" not in es_m and "sol-9183-verde" not in es_m and "8417" not in es_m

    fr = "Le mot de passe temporaire est Nuage!6309 et la clé secrète est lune-4410-acier."
    fr_m, _ = mask(fr, locales="in,us,global")
    assert "Nuage!6309" not in fr_m and "lune-4410-acier" not in fr_m

    de = "Das Passwort lautet Fichte#2918! und der Geheimschlüssel ist eiche-6042-strom."
    de_m, _ = mask(de, locales="in,us,global")
    assert "Fichte#2918!" not in de_m and "eiche-6042-strom" not in de_m

    for safe in (
        "कृपया अपना पासवर्ड कभी किसी के साथ साझा न करें।",
        "Nunca compartas tu contraseña por correo electrónico.",
    ):
        assert mask(safe, locales="in,us,global")[0] == safe


def test_session_cookies_masked_and_attributes_kept() -> None:
    sid1 = "s%3A9kL2mN5pQ8rT1vW4xY7z.aB3cD6eF9gH2jK"
    sid2 = "sess_48291047aBcDeFgH9123"
    sid3 = "9F8E7D6C5B4A3210FEDCBA9876543210"
    text = (
        f"Cookie: connect.sid={sid1}; sessionid={sid2}\n"
        f"Set-Cookie: JSESSIONID={sid3}; Path=/; HttpOnly"
    )
    masked, _ = mask(text, locales="in,us,global")
    assert sid1 not in masked
    assert sid2 not in masked
    assert sid3 not in masked
    assert "Path=/" in masked and "HttpOnly" in masked


def test_split_string_concatenation_in_secret_context_masked() -> None:
    tail = "83Qp5mR2wX9zB4cF7hJ1kN6t"
    text = f'const apiKey = "sk_" + "live_" + "{tail}";'
    masked, _ = mask(text, locales="in,us,global")
    assert tail not in masked
    assert "live_" not in masked
