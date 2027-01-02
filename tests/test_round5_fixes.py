"""Round 5 failing-first tests: fail-closed chunked staged scan, high-risk hook
policy, PR #17 curl/CDATA ports, structural split & paired Base64/hex/URL
detection, and critical/high CLI/hook/scan reviewer findings.

All synthetic tokens are assembled via string concatenation.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

from vaultproxy.api import mask
from vaultproxy.cli import main
from vaultproxy.config import reload_settings, settings
from vaultproxy.known_secrets import (
    clear_known_secrets_cache,
    detect_known_secrets,
    load_known_secrets,
    validate_protect_env_file,
)
from vaultproxy.masking import MaskingEngine
from vaultproxy.vault import RequestVault

LOC = "in,us,uk,ca,au,sg,br,es,cn,eu,global"


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def _init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init")
    _git(path, "config", "core.autocrlf", "false")
    return path


def test_staged_scan_chunks_large_text_and_fails_closed_on_binary(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _init_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)
    tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"

    # Large file (> 1 MB) with secret near the end AND secret spanning a 256 KB boundary
    big = repo / "dump.txt"
    prefix = ("# clean log line\n" * 70_000)  # > 1.1 MB
    big.write_text(prefix + f"\nAPI_KEY={tok}\n", encoding="utf-8")
    _git(repo, "add", "dump.txt")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["files_scanned"] == 1
    assert "dump.txt" in data["blocking_findings"]
    assert tok not in json.dumps(data)

    # Secret crossing 262144-byte chunk boundary
    _git(repo, "rm", "--cached", "-f", "dump.txt")
    pad_len = 262_144 - 8
    cross = repo / "cross.txt"
    cross.write_text("x" * (pad_len - 1) + " " + tok + "\n" + "y" * 2000, encoding="utf-8")
    _git(repo, "add", "cross.txt")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    cdata = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert cdata["blocking_findings"]["cross.txt"]["SECRET"] == 1

    # Binary file blocks by default unless --allow-unscanned is passed
    _git(repo, "rm", "--cached", "-f", "cross.txt")
    binf = repo / "blob.bin"
    binf.write_bytes(b"\x00\x01\x02" + tok.encode("ascii"))
    _git(repo, "add", "blob.bin")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    bdata = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert any(u["path"] == "blob.bin" for u in bdata["unscanned_files"])

    rc_allow = main(["scan", "--staged", "--fail-on-secrets", "--allow-unscanned", "--json"])
    assert rc_allow == 0
    _ = capsys.readouterr()

    # UTF-16 BOM text file is decoded and scanned rather than treated as binary
    _git(repo, "rm", "--cached", "-f", "blob.bin")
    u16 = repo / "notes_u16.txt"
    u16.write_bytes(f"token={tok}\n".encode("utf-16"))
    _git(repo, "add", "notes_u16.txt")
    rc_u16 = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    udata = json.loads(capsys.readouterr().out)
    assert rc_u16 == 1
    assert "notes_u16.txt" in udata["blocking_findings"]


def test_hook_and_staged_scan_warn_on_contact_details_and_block_high_risk(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _init_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)

    # Email only -> warns (exit 0) by default
    contact = repo / "AUTHORS.md"
    contact.write_text("Maintainer: dev.author@gmail.com\nHost: 192.168.1.10\n", encoding="utf-8")
    _git(repo, "add", "AUTHORS.md")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["blocking_findings"] == {}
    assert "AUTHORS.md" in data["warning_findings"]
    assert "dev.author@gmail.com" not in json.dumps(data)

    # With --block-types all -> email blocks
    rc_all = main(["scan", "--staged", "--fail-on-secrets", "--block-types", "all", "--json"])
    data_all = json.loads(capsys.readouterr().out)
    assert rc_all == 1
    assert "AUTHORS.md" in data_all["blocking_findings"]

    # High-risk ID (PAN) -> blocks by default
    id_file = repo / "id.txt"
    id_file.write_text("PAN: ABCPB1234F\n", encoding="utf-8")
    _git(repo, "add", "id.txt")
    rc_id = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    idata = json.loads(capsys.readouterr().out)
    assert rc_id == 1
    assert "id.txt" in idata["blocking_findings"]
    assert "ABCPB1234F" not in json.dumps(idata)


def test_curl_quoted_passwords_with_spaces_and_xml_cdata() -> None:
    attacks = [
        ('curl -u "alice:my secret pass" https://api.internal.test/v1', "my secret pass"),
        ("curl -sS -u\"bot:two word#42\" https://api.internal.test/v1", "two word#42"),
        ("curl --proxy-user 'bob:px pass 99' --user 'api:rd pass 77' https://api.internal.test", "px pass 99"),
        ("curl --proxy-user 'bob:px pass 99' --user 'api:rd pass 77' https://api.internal.test", "rd pass 77"),
        ("<password><![CDATA[MyRealPass99!]]></password>", "MyRealPass99!"),
        ('<sec:password xmlns:sec="urn:ex"><![CDATA[sMMS!NsGbujc9RhYg]]></sec:password>', "sMMS!NsGbujc9RhYg"),
        ("<secret>\n  sec_abc123def456\n</secret>", "sec_abc123def456"),
        ('<property name="apiSecret">\n  <value><![CDATA[bZ6L3wWWU1FP@vQxr$Q]]></value>\n</property>', "bZ6L3wWWU1FP@vQxr$Q"),
    ]
    for text, secret in attacks:
        out, _ = mask(text, locales=LOC)
        assert secret not in out, f"Leaked {secret!r} in {text!r} -> {out!r}"

    lookalikes = [
        'curl -u "alice:" https://example.com',
        'curl --user "$SVC_USER:$SVC_PASS" https://internal.example.org/ready',
        "curl -H 'Accept: application/json' https://example.com",
        "<passwordPolicy><![CDATA[strict]]></passwordPolicy>",
        "<settings><passwordMinLength>12</passwordMinLength></settings>",
        "<cfg><password><![CDATA[true]]></password></cfg>",
        "<cfg><password><![CDATA[   ]]></password></cfg>",
        "<script><![CDATA[function f(a){return a+1;}]]></script>",
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_structural_paired_encoded_and_split_pieces() -> None:
    raw = "tok_R5_" + "Qx7!mP2#z9"
    b64 = base64.b64encode(raw.encode()).decode()
    b64u = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
    hx = raw.encode().hex().upper()
    gh_p1 = "ghp_" + "qns0Wgsj7YjaZB"
    gh_p2 = "k293X9VnXUR2LTt6b49M6L"
    sk_p1 = "sk_" + "live_Sqz"
    sk_p2 = "YPBgCfqr4k"
    sk_p3 = "PZi9ByYJYKY"
    op_p1 = "sk-" + "proj-_X"
    op_p2 = "-5aLwWUQSM"
    op_p3 = "mqK_ysM5f0"
    op_p4 = "IzI3eJUFyf"

    attacks = [
        # Both orders, no explicit label
        (f"{raw} | {b64}", [raw, b64]),
        (f"{b64u}\n{raw}", [raw, b64u]),
        (f"note ({raw}) and hex ({hx})", [raw, hx]),
        # Diverse structural splits (no phrase hardcoding!)
        (f'api_val = "".join(["{op_p1}", "{op_p2}", "{op_p3}", "{op_p4}"])', [op_p2, op_p3, op_p4]),
        (f'Join these segments:\n["{gh_p1}", "{gh_p2}"]', [gh_p1, gh_p2]),
        (f'key in pieces:\n- {sk_p1}\n- {sk_p2}\n- {sk_p3}', [sk_p2, sk_p3]),
        (f'cred = "{gh_p1}" + "{gh_p2}"', [gh_p2]),
        ('redis_pass = "oxjCR7hd" << "iGz%ZWm3" << "et9cnVgj"', ["iGz%ZWm3", "et9cnVgj"]),
    ]
    for text, must_hide in attacks:
        out, _ = mask(text, locales=LOC)
        for frag in must_hide:
            assert frag not in out, f"Leaked {frag!r} in {text!r} -> {out!r}"

    lookalikes = [
        'hello -> aGVsbG8=',
        'This is a test: VGhpcyBpcyBhIHRlc3Q=',
        'trace_id=4bf92f3577b34da6a3ce929d0e0e4736',
        'token_label = "design" + "-" + "surface"',
        'cache_key = "catalog:" + region_slug + ":" + "featured"',
        'key fields:\n- email\n- phone\n- role',
    ]
    for text in lookalikes:
        assert mask(text, locales=LOC)[0] == text, f"FP on {text!r}"


def test_reviewer_critical_and_high_cli_regressions(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _init_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)
    tok = "ghp_" + "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6"

    # Critical #1: installed hook includes -P (safe path) so repo vaultproxy.py cannot hijack
    assert main(["hook", "install"]) == 0
    _ = capsys.readouterr()
    hook_text = (repo / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
    assert " -P -m vaultproxy" in hook_text
    if os.name != "nt":
        (repo / "vaultproxy.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        (repo / "leak.txt").write_text(f"tok={tok}\n", encoding="utf-8")
        _git(repo, "add", "leak.txt")
        cres = _git(repo, "commit", "-m", "hijack attempt", check=False)
        assert cres.returncode != 0
        assert tok not in cres.stdout + cres.stderr
        (repo / "vaultproxy.py").unlink()
        _git(repo, "rm", "--cached", "-f", "leak.txt")

    # Critical #2: repo .env with VAULT_ALLOWLIST_EXACT must not bypass scan --staged hook
    (repo / ".env").write_text(f"VAULT_ALLOWLIST_EXACT={tok}\n", encoding="utf-8")
    (repo / "leak2.txt").write_text(f"tok={tok}\n", encoding="utf-8")
    _git(repo, "add", "leak2.txt")
    if os.name != "nt":
        cres2 = _git(repo, "commit", "-m", "dotenv bypass", check=False)
        assert cres2.returncode != 0
        assert tok not in cres2.stdout + cres2.stderr
    (repo / ".env").unlink()
    _git(repo, "rm", "--cached", "-f", "leak2.txt")

    # Critical #3: unstaged worktree .vaultproxyignore must NOT suppress staged scan
    (repo / ".vaultproxyignore").write_text("*\n", encoding="utf-8")
    (repo / "leak3.txt").write_text(f"tok={tok}\n", encoding="utf-8")
    _git(repo, "add", "leak3.txt")
    rc3 = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    d3 = json.loads(capsys.readouterr().out)
    assert rc3 == 1
    assert "leak3.txt" in d3["blocking_findings"]
    (repo / ".vaultproxyignore").unlink()
    _git(repo, "rm", "--cached", "-f", "leak3.txt")

    # Critical #4: POSIX filename with literal backslash vs slash
    if os.name != "nt":
        (repo / "a").mkdir(exist_ok=True)
        (repo / "a" / "b.txt").write_text("clean\n", encoding="utf-8")
        bs = repo / r"a\b.txt"
        bs.write_text(f"tok={tok}\n", encoding="utf-8")
        _git(repo, "add", "a/b.txt", r"a\b.txt")
        rc4 = main(["scan", "--staged", "--fail-on-secrets", "--json"])
        d4 = json.loads(capsys.readouterr().out)
        assert rc4 == 1
        assert d4["files_with_findings"] >= 1

    # High #5: Turkish dotted capital İ case-fold expansion does not crash or shift spans
    ktok = "cobalt_quartz_9941_maple"
    kfile = tmp_path / "k.env"
    kfile.write_text(f"\ufeffAPI_TOKEN=\"{ktok}\" # prod\nTAB_TOK={ktok}_t\t# comment\n", encoding="utf-8")
    old_f = settings.VAULT_KNOWN_SECRETS_FILE
    try:
        settings.VAULT_KNOWN_SECRETS_FILE = str(kfile)
        clear_known_secrets_cache()
        loaded = load_known_secrets()
        assert ktok in loaded
        assert f"{ktok}_t" in loaded
        res_text = MaskingEngine(RequestVault()).mask_text("İ" * 3 + " " + ktok)
        assert ktok not in res_text
        res_text2 = MaskingEngine(RequestVault()).mask_text("İ" * 4 + " " + ktok + " trailing words")
        assert ktok not in res_text2
        assert "trailing words" in res_text2
        assert validate_protect_env_file(str(kfile))[1] >= 2
        assert detect_known_secrets("plain " + ktok)
    finally:
        settings.VAULT_KNOWN_SECRETS_FILE = old_f
        clear_known_secrets_cache()
        reload_settings()

    # High #7: .vaultproxyignore preserves dotfiles like .env and .github/workflows/ci.yml
    from vaultproxy.cli_scan import _match_ignore_pattern

    assert _match_ignore_pattern(".env", False, ".env") is True
    assert _match_ignore_pattern(".env", False, "env") is False
    assert _match_ignore_pattern(".github/workflows/ci.yml", False, ".github/workflows/*.yml") is True
    assert _match_ignore_pattern("sub/secret.txt", False, "/secret.txt") is False
    assert _match_ignore_pattern("secrets/api.env", False, "/secrets/") is True
    assert _match_ignore_pattern("foo.txt", False, "**/foo.txt") is True


def test_encoded_pairs_skip_ordinary_text_and_keep_secrets() -> None:
    import urllib.parse

    benign_cases = [
        # Ordinary prose (Base64)
        (
            "monthly status meeting moved to Thursday afternoon",
            base64.b64encode(b"monthly status meeting moved to Thursday afternoon").decode().rstrip("="),
        ),
        (
            "please review updated onboarding checklist before Friday",
            base64.b64encode(b"please review updated onboarding checklist before Friday").decode(),
        ),
        # File names and paths (URL, hex, Base64)
        (
            "/srv/docs/2026/Q4 Finance/quarterly-report-2026.pdf",
            urllib.parse.quote("/srv/docs/2026/Q4 Finance/quarterly-report-2026.pdf", safe=""),
        ),
        (
            "backup_archive_v2.tar.gz",
            b"backup_archive_v2.tar.gz".hex(),
        ),
        (
            "invoice_layout_template.docx",
            b"invoice_layout_template.docx".hex().upper(),
        ),
        (
            "/home/builder/artifacts/release/checksums.txt",
            base64.b64encode(b"/home/builder/artifacts/release/checksums.txt").decode(),
        ),
        # URLs without credentials, SKUs, semver, MIME type
        (
            "https://wiki.example.org/pages/Release Notes/Winter 2026",
            urllib.parse.quote("https://wiki.example.org/pages/Release Notes/Winter 2026", safe=""),
        ),
        (
            "SKU-PRINTER-2026-Q4",
            b"SKU-PRINTER-2026-Q4".hex(),
        ),
        (
            "v2.18.0-rc.1+build.42",
            base64.urlsafe_b64encode(b"v2.18.0-rc.1+build.42").decode().rstrip("="),
        ),
        (
            "text/csv; charset=utf-8; header=present",
            base64.b64encode(b"text/csv; charset=utf-8; header=present").decode(),
        ),
        (
            "/docs?tab=intro&v=2",
            urllib.parse.quote(urllib.parse.quote("/docs?tab=intro&v=2", safe=""), safe="") + ".",
        ),
    ]
    for plain, enc in benign_cases:
        sample = f"plain={plain}\nencoded={enc}"
        assert mask(sample, locales=LOC)[0] == sample, f"FP on {sample!r}"

    # Companion real attacks (including trailing sentence period on URL-encoded secret)
    sec_url = "r9&=Wq4NzM2/KP8XBT"
    sec_url_enc = urllib.parse.quote(sec_url, safe="")
    out_url, _ = mask(f"Secret {sec_url} escaped as {sec_url_enc}.", locales=LOC)
    assert sec_url not in out_url
    assert sec_url_enc not in out_url
    assert out_url.endswith(".")

    sec_b64 = "aZ8!kQ2#mP7$rX4"
    sec_b64_enc = base64.b64encode(sec_b64.encode()).decode()
    out_b64, _ = mask(f"raw {sec_b64} and copy {sec_b64_enc}", locales=LOC)
    assert sec_b64 not in out_b64
    assert sec_b64_enc not in out_b64


def test_xml_cdata_skips_urls_classes_placeholders_and_metadata() -> None:
    benign_xml = [
        "<config><secretEndpoint><![CDATA[https://vault.internal.example/v1/kv/app]]></secretEndpoint></config>",
        "<oauth><tokenUrl>https://sso.portal.example/oauth2/token</tokenUrl><authEndpoint><![CDATA[wss://events.portal.example/ws/auth]]></authEndpoint></oauth>",
        "<service><passwordResetUrl><![CDATA[https://account.example.org/reset?version=2&format=json]]></passwordResetUrl></service>",
        "<security><password><![CDATA[https://portal.example.org/docs/auth]]></password></security>",
        "<security><passwordEncoder><![CDATA[com.example.auth.Argon2PasswordEncoder]]></passwordEncoder></security>",
        '<bean id="auth"><property name="passwordEncoder"><value>org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder</value></property></bean>',
        "<runtime><secretProvider><![CDATA[Acme.Security.KeyVaultSecretProvider]]></secretProvider></runtime>",
        "<pipeline><keyFactory>app.security.jwt.RsaKeyFactory</keyFactory></pipeline>",
        "<db><password><![CDATA[CHANGE_ME]]></password></db>",
        "<client><apiKey><![CDATA[YOUR_PASSWORD_HERE]]></apiKey></client>",
        "<webhook><secret><![CDATA[REDACTED]]></secret></webhook>",
        "<session><token><![CDATA[<secret>]]></token></session>",
        "<smtp><password>********</password></smtp>",
        "<integration><clientSecret><![CDATA[TODO_SET_IN_VAULT]]></clientSecret></integration>",
        "<tls><keystorePath><![CDATA[/etc/ssl/certs/app-truststore.jks]]></keystorePath><keyAlias><![CDATA[tls-leaf-2026]]></keyAlias></tls>",
        "<auth><authRealm>internal-portal</authRealm><tokenAlgorithm>ES256</tokenAlgorithm></auth>",
        '<sec:passwordPolicy xmlns:sec="urn:ex:sec"><![CDATA[min-length-14-no-reuse]]></sec:passwordPolicy>',
        "<flags><passwordRequired>true</passwordRequired><secretVersion>4</secretVersion></flags>",
        "<cfg:secretConfig xmlns:cfg=\"urn:ex:cfg\"><![CDATA[// no inline credential; loaded from env]]></cfg:secretConfig>",
    ]
    for sample in benign_xml:
        assert mask(sample, locales=LOC)[0] == sample, f"FP on {sample!r}"

    # Real secrets, credentials in URLs, and sensitive query params MUST still be masked
    pw = "kL8#mN2!pQ9$vR5w"
    tok = "whsec_" + "fgLVdJxbu9nlIK2oS0xbZ4gz"
    url_cred = "svc_app:=FUG6Q=BKOinZOeH"
    attacks = [
        (f"<user><password><![CDATA[{pw}]]></password></user>", pw),
        (f"<auth:signingKey xmlns:auth=\"urn:ex\"><![CDATA[{tok}]]></auth:signingKey>", tok),
        (f"<datasource><secretEndpoint>postgresql://{url_cred}@db.internal:5432/app</secretEndpoint></datasource>", url_cred),
        (f"<cfg><password>https://api.example.com/v1?api_key={pw}</password></cfg>", pw),
        (f'<bean><property name="apiSecret"><value><![CDATA[{pw}]]></value></property></bean>', pw),
    ]
    for sample, secret in attacks:
        out, _ = mask(sample, locales=LOC)
        assert secret not in out, f"Leaked {secret!r} in {sample!r} -> {out!r}"
