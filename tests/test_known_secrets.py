"""Failing-first tests for Round 2 Step 3: opt-in known-secret guard."""

from __future__ import annotations

import base64
import logging
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from vaultproxy.api import mask
from vaultproxy.config import settings
from vaultproxy.destination_gate import evaluate_action
from vaultproxy.detectors.registry import clear_detection_cache


def test_known_secret_guard_masks_all_obfuscated_forms_and_ignores_common_values(
    tmp_path: Path, caplog
) -> None:
    secret_a = "kestrel-8241-moss"
    secret_b = "nordic-pulse-9482-zeta"
    env_file = tmp_path / "app.env"
    env_file.write_text(
        "\n".join(
            [
                "# Fake secrets for unit test",
                f'BILLING_MASTER_TOKEN="{secret_a}"',
                f"export INTERNAL_HOOK_SECRET='{secret_b}'",
                "SHORT=abc12",
                "ENV_NAME=production",
                "HOST=localhost",
                "FLAG=true",
                "REPEATED=aaaaaaaaaaaa",
            ]
        ),
        encoding="utf-8",
    )

    spaced_a = " ".join(secret_a)
    split_a = '"kestrel-" + "8241-" + "moss"'
    reversed_b = secret_b[::-1]
    case_changed_a = secret_a.upper()
    b64_a = base64.b64encode(secret_a.encode()).decode()
    hex_a = secret_a.encode().hex()
    url_a = urllib.parse.quote(urllib.parse.quote(secret_a, safe=""), safe="")

    clear_detection_cache()
    with (
        caplog.at_level(logging.DEBUG),
        patch.object(settings, "VAULT_KNOWN_SECRETS_FILE", str(env_file)),
        patch.object(settings, "VAULT_KNOWN_SECRETS_MIN_LEN", 8),
    ):
        samples = [
            (f"plain {secret_a}", secret_a),
            (f"upper {case_changed_a}", case_changed_a),
            (f"spaced {spaced_a}", spaced_a),
            (f"split {split_a}", "8241-"),
            (f"rev {reversed_b}", reversed_b),
            (f"b64 {b64_a}", b64_a),
            (f"hex {hex_a}", hex_a),
            (f"url2 {url_a}", url_a),
        ]
        for text, needle in samples:
            masked, _ = mask(text, locales="in,us,global")
            assert needle not in masked, f"Failed masking {needle!r} in {masked!r}"

        # Short and common config values must stay unmasked.
        innocent = "Running abc12 on localhost in production where flag is true."
        assert mask(innocent, locales="in,us,global")[0] == innocent

        # Also applies to tool arguments evaluated via destination gate.
        allowlist = [{"destination": "https://api.internal.fake-corp.test", "match": "prefix", "tool": "http_post"}]
        res = evaluate_action(
            {
                "tool": "http_post",
                "arguments": {
                    "url": "https://api.internal.fake-corp.test/v1",
                    "body": f"rev={reversed_b}",
                },
            },
            entries=allowlist,
            restore_trusted=False,
        )
        assert res["decision"] == "redact"
        assert reversed_b not in res["payload"]

    # Raw values must never appear in logs.
    joined_logs = caplog.text
    assert secret_a not in joined_logs
    assert secret_b not in joined_logs
    clear_detection_cache()


def test_known_secret_guard_handles_plain_lines_and_missing_file_safely(tmp_path: Path) -> None:
    plain_file = tmp_path / "secrets.txt"
    tok = "harbor-ember-7741-quartz"
    plain_file.write_text(f"# comment\n{tok}\n", encoding="utf-8")

    clear_detection_cache()
    with patch.object(settings, "VAULT_KNOWN_SECRETS_FILE", str(plain_file)):
        masked, _ = mask(f"leaked {tok.upper()}", locales="in,us,global")
        assert tok.upper() not in masked

    missing = tmp_path / "does-not-exist.env"
    clear_detection_cache()
    with patch.object(settings, "VAULT_KNOWN_SECRETS_FILE", str(missing)):
        # Should fail safely without leaking paths/secrets or crashing ordinary text masking.
        out, _ = mask("hello world", locales="in,us,global")
        assert out == "hello world"
    clear_detection_cache()
