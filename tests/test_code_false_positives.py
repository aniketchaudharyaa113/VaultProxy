"""Tests for Task 1.2: avoid masking unquoted code expressions while keeping real secrets."""

from __future__ import annotations

import pytest

from vaultproxy.api import mask
from vaultproxy.restore import restore_text

CODE_FALSE_POSITIVES = [
    "key = item.id",
    "pwd = os.getcwd()",
    "token = tokenizer.encode(text)",
    "key=lambda s: s.start",
    "sorted(items, key=lambda x: x.score)",
    'api_key = os.environ.get("API_KEY")',
    'password = request.form.get("pw")',
    "secret = config.secret",
    "token = match.group(1)",
    "auth_token = await client.get_token()",
    "cert = ssl.create_default_context()",
    "pin = pins[idx]",
    "signing_key = self._signing_key",
    "private_key = this.keyPair",
    "password = None",
    "api_key = undefined",
    "token = null",
    "secret = primary or fallback",
    "token = prefix + suffix",
    "key = a if cond else b",
    "password: str",
    "api_key: Optional[str]",
    "auth_token: string",
    "token: list[str]",
    "api_key = new KeyProvider()",
    "token = tokens[0]",
    "password = input_val.strip()",
    "auth = header_val ?? default_auth",
    "key = (a, b)",
    "tokens = [t for t in raw_tokens]",
    "secret = {k: v for k, v in items}",
]


@pytest.mark.parametrize("line", CODE_FALSE_POSITIVES)
def test_code_expressions_not_masked(line: str) -> None:
    masked, vault = mask(line)
    assert masked == line, f"False positive on {line!r} -> {masked!r}"
    assert not vault.has_tokens


def test_real_env_quoted_and_known_tokens_still_masked() -> None:
    oa_tok = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3"
    gh_tok = "gh" + "p_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    db_url = "postgres://" + "app:dbpass123@db.internal:5432/main"
    secret_pairs = [
        ("SECRET_KEY=supersecretkey", "supersecretkey"),
        ("PASSWORD=hunter2hunter2", "hunter2hunter2"),
        ("DB_PASSWORD=my.dotted.pass", "my.dotted.pass"),
        ("export AUTH_TOKEN=raw_bearer_token_abc123", "raw_bearer_token_abc123"),
        (f"DATABASE_URL={db_url}", db_url),
        ('api_key = "fake_quoted_secret_12345"', "fake_quoted_secret_12345"),
        ("password = 'fake_quoted_password_xyz'", "fake_quoted_password_xyz"),
        ('key = "item.id"', "item.id"),
        ('pwd = "os.getcwd()"', "os.getcwd()"),
        (f"API_KEY={oa_tok}", oa_tok),
        (f"key = {oa_tok}", oa_tok),
        (f"token = {gh_tok}", gh_tok),
        ("PASSWORD=myPass(2026)!", "myPass(2026)!"),
    ]
    for text, expected_secret in secret_pairs:
        masked, vault = mask(text)
        assert expected_secret not in masked, f"Leaked secret in {text!r} -> {masked!r}"
        assert "[SECRET_" in masked, f"Expected [SECRET_n] for {text!r} -> {masked!r}"
        assert restore_text(masked, vault) == text
