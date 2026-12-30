"""Failing-first tests for Final Round Task 5 general detection classes + look-alikes."""

from __future__ import annotations

import base64
import urllib.parse

from vaultproxy.api import mask
from vaultproxy.destination_gate import evaluate_action
from vaultproxy.detectors.secrets import _ITALIAN_SECRET_RE

LOC = "in,us,uk,ca,au,sg,br,es,cn,eu,global"


def test_cli_credentials_masked_and_lookalikes_kept() -> None:
    attacks = [
        ("curl -u deploy_bot:S3cr3t!Pass99 https://api.internal.test/v1", "S3cr3t!Pass99"),
        ('curl --user "admin:Hunter!9921" https://api.internal.test/v1', "Hunter!9921"),
        ("curl --proxy-user bob:ProxyPass!42 https://api.internal.test/v1", "ProxyPass!42"),
        ("mysql -u root -pMyDbPass99! -h db.internal.test", "MyDbPass99!"),
        ("mysql -u root --password=MyDbPass99! -h db.internal.test", "MyDbPass99!"),
        ("redis-cli -a RedisPass88! ping", "RedisPass88!"),
        ("sshpass -p SshPass!22 ssh ops@node.internal.test", "SshPass!22"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked CLI secret in {text!r} -> {out!r}"

    lookalikes = [
        "curl -u user: https://example.com",
        "mysql -u root -p",
        "mysql -u root -p -h db.internal.test",
        # In mysql CLI, -p followed by a space prompts interactively and treats the next token as DB name.
        "mysql -u root -p mydb",
        "mysql -u root --port=3306 -h db.internal.test",
        "mysql -u root -P 3306 -h db.internal.test",
        "mysql -u root --protocol=tcp -h db.internal.test",
        "sshpass -P prompt ssh ops@host",
        "redis-cli --foo-a myarg",
        "grep -p pattern notes.txt",
        "redis-cli -h localhost ping",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_xml_secret_tags_masked_and_metadata_tags_kept() -> None:
    attacks = [
        ("<config><password>XmlPass#7741</password></config>", "XmlPass#7741"),
        ("<auth><apiKey>k9m2p5q8r1s4t7v0</apiKey></auth>", "k9m2p5q8r1s4t7v0"),
        ("<item><clientSecret>sec_abc123def456</clientSecret></item>", "sec_abc123def456"),
        ("<cfg><auth-token>auth_12345678</auth-token></cfg>", "auth_12345678"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked XML secret in {text!r} -> {out!r}"

    lookalikes = [
        "<settings><passwordPolicy>strict</passwordPolicy></settings>",
        "<settings><passwordMinLength>12</passwordMinLength></settings>",
        "<auth><tokenType>bearer</tokenType></auth>",
        "<meta><secretName>APP_SECRET</secretName></meta>",
        "<cfg><password>true</password></cfg>",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_multilingual_trailing_bang_and_portuguese_italian_plus_lookalikes() -> None:
    attacks = [
        ("La contraseña es Nube#7620! ahora.", "Nube#7620!"),
        ("Mein Passwort ist Birke#6503! und mein Geheimnis ist tal-8824-stein.", "Birke#6503!"),
        ("A senha do portal é Vento#4419! e a chave secreta é rio-9281-verde.", "Vento#4419!"),
        ("A senha do portal é Vento#4419! e a chave secreta é rio-9281-verde.", "rio-9281-verde"),
        ("La password del portale è Ombra#3321! e la chiave segreta è pino-7412-blu.", "Ombra#3321!"),
        ("La password del portale è Ombra#3321! e la chiave segreta è pino-7412-blu.", "pino-7412-blu"),
        ("La password è Ombra#3321!", "Ombra#3321!"),
        ("O código PIN é 4829.", "4829"),
        ("Il codice PIN è 7391.", "7391"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked multilingual secret {secret!r} -> {out!r}"

    lookalikes = [
        "Nunca compartilhe sua senha com terceiros.",
        "Non condividere mai la password con nessuno.",
        "La contraseña debe ser segura!",
        "Das Passwort ist erforderlich.",
        "O código PIN é obrigatório.",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"

    # Ensure English "password:" without Italian cues does not fire _ITALIAN_SECRET_RE.
    assert _ITALIAN_SECRET_RE.findall("Note: password: forgot") == []


def test_generic_doc_emails_and_personal_email_lookalikes() -> None:
    for safe in (
        "See docs@example.org for setup.",
        "Ping dev@example.com for samples.",
        "Write help@example.net in tutorials.",
    ):
        assert mask(safe, locales=LOC)[0] == safe

    for sensitive, addr in (
        ("Email alice@example.com directly.", "alice@example.com"),
        ("Reach maya.kapoor@example.org now.", "maya.kapoor@example.org"),
        ("Send invoice to j.smith@example.net today.", "j.smith@example.net"),
    ):
        assert addr not in mask(sensitive, locales=LOC)[0]


def test_split_paren_and_adjacent_python_concat_plus_lookalikes() -> None:
    m1, _ = mask('const token = ("sk_" + "live_" + "88Qm2pR5wX9zB4cF7hJ1");', locales=LOC)
    assert "88Qm2pR5wX9zB4cF7hJ1" not in m1

    m2, _ = mask('api_key = "gh" "p_" "77Lm2nP5qR8sT1vW4xY7zA0bC3dE6fG9"', locales=LOC)
    assert "77Lm2nP5qR8sT1vW4xY7zA0bC3dE6fG9" not in m2

    for safe in (
        'const label = "hello" + "world";',
        'greeting = "good" "morning"',
    ):
        assert mask(safe, locales=LOC)[0] == safe


def test_cross_chain_encodings_and_trusted_action_payload_redaction() -> None:
    gh = "gh" + "p_" + "22Ab34Cd56Ef78Gh90Ij12Kl34Mn"
    b64_of_url = base64.b64encode(urllib.parse.quote(gh, safe="").encode()).decode()
    hex_of_b64 = base64.b64encode(gh.encode()).hex()
    assert b64_of_url not in mask(f"p={b64_of_url}", locales=LOC)[0]
    assert hex_of_b64 not in mask(f"h={hex_of_b64}", locales=LOC)[0]

    # Short non-secret token prefix look-alike must stay unmasked
    assert mask("See ghp_docs for info.", locales=LOC)[0] == "See ghp_docs for info."

    # Trusted destination still redacts CLI secret in payload
    res = evaluate_action(
        {
            "tool": "http_post",
            "destination": "https://api.internal.fake-corp.test/v1/logs",
            "payload": "curl -u svc:TopSecret#9912 https://api.internal.fake-corp.test",
        },
        entries=[{"tool": "http_post", "destination": "https://api.internal.fake-corp.test", "match": "prefix"}],
        locales=LOC,
        restore_trusted=False,
    )
    assert res["decision"] == "redact"
    assert "TopSecret#9912" not in res["payload"]
