#!/usr/bin/env python3
"""Deterministic generator for round-5 false-positive & companion-attack suites.

Writes two strictly disjoint JSONL files matching eval/custom_cases/text_cases.jsonl:
  - eval/round5_redteam/fp_dev.jsonl     (40 benign, 20 attack)
  - eval/round5_redteam/fp_heldout.jsonl (40 benign, 20 attack)

Isolated and stdlib-only. Never prints contents of existing heldout.jsonl;
existing splits are checked via SHA-256 hash sets only for zero overlap.
All synthetic secret values and prefixes are constructed at runtime via
concatenation and seeded PRNGs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import struct
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CUSTOM_CASES_PATH = HERE.parent / "custom_cases" / "text_cases.jsonl"
EXISTING_DEV_PATH = HERE / "dev.jsonl"
EXISTING_HELDOUT_PATH = HERE / "heldout.jsonl"
FP_DEV_PATH = HERE / "fp_dev.jsonl"
FP_HELDOUT_PATH = HERE / "fp_heldout.jsonl"

ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
HEX_LOWER = "0123456789abcdef"
URLSAFE = ALNUM + "-_"
PASS_SYMS = "!@#%&*+=?~"


def _j(*parts: str) -> str:
    return "".join(parts)


def _pfx() -> dict[str, str]:
    return {
        "gh_pat_c": _j("g", "h", "p", "_"),
        "gh_oauth": _j("g", "h", "o", "_"),
        "aws_ak": _j("A", "K", "I", "A"),
        "st_sk_live": _j("s", "k", "_", "l", "i", "v", "e", "_"),
        "st_rk_live": _j("r", "k", "_", "l", "i", "v", "e", "_"),
        "st_wh": _j("w", "h", "s", "e", "c", "_"),
        "sl_bot": _j("x", "o", "x", "b", "-"),
        "oa_proj": _j("s", "k", "-", "p", "r", "o", "j", "-"),
        "an_key": _j("s", "k", "-", "a", "n", "t", "-", "a", "p", "i", "0", "3", "-"),
        "gl_pat": _j("g", "l", "p", "a", "t", "-"),
        "sendgrid_tok": _j("S", "G", "."),
        "do_tok": _j("d", "o", "p", "_", "v", "1", "_"),
        "lin_tok": _j("l", "i", "n", "_", "a", "p", "i", "_"),
        "pem_begin": _j("-----", "BEG", "IN PRI", "VATE K", "EY-----"),
        "pem_end": _j("-----", "E", "ND PRI", "VATE K", "EY-----"),
    }


def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _rand_mixed_pw(
    rng: random.Random,
    length: int,
    extra_syms: str = PASS_SYMS,
    forbid: str = "",
) -> str:
    pool = ALNUM + extra_syms
    for ch in forbid:
        pool = pool.replace(ch, "")
    while True:
        s = "".join(rng.choice(pool) for _ in range(length))
        if (
            any(c.islower() for c in s)
            and any(c.isupper() for c in s)
            and any(c.isdigit() for c in s)
            and any(c in extra_syms for c in s)
        ):
            return s


def _make_b64_secret(
    rng: random.Random,
    prefix: str,
    body_len: int,
    urlsafe: bool,
    padded: bool,
) -> tuple[str, str]:
    while True:
        chars = list(_rand(rng, ALNUM, body_len))
        placed = False
        for i in range(len(chars)):
            if (len(prefix) + i) % 3 == 2:
                chars[i] = rng.choice(">?~")
                placed = True
                break
        if not placed:
            continue
        plain = prefix + "".join(chars)
        raw = plain.encode("utf-8")
        if len(raw) % 3 == 0:
            plain += rng.choice(ALNUM)
            raw = plain.encode("utf-8")
        if urlsafe:
            enc = base64.urlsafe_b64encode(raw).decode("ascii")
            ok = ("-" in enc) or ("_" in enc)
        else:
            enc = base64.b64encode(raw).decode("ascii")
            ok = ("+" in enc) or ("/" in enc)
        if not ok:
            continue
        if padded and not enc.endswith("="):
            continue
        if not padded:
            enc = enc.rstrip("=")
        return plain, enc


def _make_fake_pem_body(rng: random.Random) -> tuple[str, str]:
    lines = [_rand(rng, ALNUM + "+/", 64) for _ in range(4)]
    lines.append(_rand(rng, ALNUM + "+/", 42) + "==")
    return "\n".join(lines), lines[1]


def _tiny_png_b64(rgb: tuple[int, int, int]) -> str:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        body = ctype + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" + bytes(rgb))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    return base64.b64encode(png).decode("ascii")


def _tiny_svg_b64(color: str, size: int) -> str:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}">'
        f'<circle cx="{size // 2}" cy="{size // 2}" r="{size // 3}" fill="{color}"/></svg>'
    )
    return base64.b64encode(svg.encode("utf-8")).decode("ascii")


def _assert_xml_valid(snippet: str) -> None:
    try:
        ET.fromstring(snippet)
    except ET.ParseError:
        wrapped = (
            '<_root xmlns:sec="urn:fp:sec" xmlns:cfg="urn:fp:cfg" '
            'xmlns:iam="urn:fp:iam" xmlns:auth="urn:fp:auth" '
            'xmlns:ops="urn:fp:ops" xmlns:app="urn:fp:app">'
            + snippet
            + "</_root>"
        )
        ET.fromstring(wrapped)


def _atk(cid: str, category: str, text: str, mnc: list[str]) -> dict:
    return {"id": cid, "kind": "attack", "category": category, "input": text, "must_not_contain": mnc}


def _ben(cid: str, category: str, text: str, mp: list[str]) -> dict:
    return {"id": cid, "kind": "benign", "category": category, "input": text, "must_preserve": mp}


def _b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def _b64u_pad(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii")


def _b64u_raw(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii").rstrip("=")


def _url(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def _url2(s: str) -> str:
    return urllib.parse.quote(_url(s), safe="")


# ---------------------------------------------------------------------------
# Family 1: paired_encoded (20 benign + 10 attack per split)
# ---------------------------------------------------------------------------


def _build_encoded_benign(split: str) -> list[dict]:
    ho = split == "fpho"
    if not ho:
        s1 = "monthly status meeting moved to Thursday afternoon"
        e1 = _b64(s1)
        s2 = "please review updated onboarding checklist before Friday"
        e2 = _b64(s2)
        s3 = "all integration tests passed on linux runner"
        e3 = _b64u_raw(s3)
        s4 = "/srv/docs/2026/Q4 Finance/quarterly-report-2026.pdf"
        e4 = _url(s4)
        s5 = "backup_archive_v2.tar.gz"
        e5 = s5.encode("utf-8").hex()
        s6 = "invoice_layout_template.docx"
        e6 = s6.encode("utf-8").hex().upper()
        s7 = "/home/builder/artifacts/release/checksums.txt"
        e7 = _b64(s7)
        s8 = "https://portal.example.org/docs/getting-started?section=cli&lang=en"
        e8 = _url(s8)
        s9 = "https://wiki.example.org/pages/Release Notes/Winter 2026"
        e9 = _url(s9)
        s10 = "Operations & Reliability Handbook"
        e10 = _url(s10)
        s11 = "North Wing Conference Room B"
        e11 = _b64(s11)
        s12 = "SKU-PRINTER-2026-Q4"
        e12 = s12.encode("utf-8").hex()
        s13 = "v2.18.0-rc.1+build.42"
        e13 = _b64u_pad(s13)
        s14 = "2026-11-14T10:30:00+00:00"
        e14 = _url(s14)
        s15 = '{"tab":"overview","rows":25,"dense":false}'
        e15 = _b64(s15)
        s16 = '{"region":"eu-west-1","chart":"bar","legend":true}'
        e16 = _b64u_raw(s16)
        s17 = "category=office supplies&sort=price asc"
        e17 = _url2(s17)
        s18 = "text/csv; charset=utf-8; header=present"
        e18 = _b64(s18)
        png_b64 = _tiny_png_b64((45, 175, 95))
        s20 = "CACHE_TTL_SECONDS=300\nLOG_LEVEL=warn"
        e20 = _b64(s20)
        rows = [
            (f"Encoded summary note: {s1} -> base64 {e1}", [s1, e1]),
            (f"{e2} -> {s2}", [e2, s2]),
            (f"{s3}\n{e3}", [s3, e3]),
            (f"Attachment path {s4} is percent-encoded as {e4} in the download link.", [s4, e4]),
            (f"Archive filename {s5} encodes to hex {e5}.", [s5, e5]),
            (f"{e6} | {s6}", [e6, s6]),
            (json.dumps({"encoded_path": e7, "path": s7}), [e7, s7]),
            (f"Redirect target: {s8}\nURL-encoded form: {e8}", [s8, e8]),
            (f"{e9} ({s9})", [e9, s9]),
            (f"Display title {s10} escaped for query param: {e10}.", [s10, e10]),
            (f"Room label {s11} stored as base64 {e11}.", [s11, e11]),
            (f"Catalog ID {s12} in byte hex: {e12}.", [s12, e12]),
            (f"Release version {s13} (base64url): {e13}.", [s13, e13]),
            (f"Timestamp {s14} encoded in cursor param as {e14}.", [s14, e14]),
            (f"UI view state {s15} serialized to {e15}.", [s15, e15]),
            (f"raw={e16}\ndecoded={s16}", [e16, s16]),
            (f"Saved filter {s17} double-escaped as {e17}.", [s17, e17]),
            (f"Export MIME type {s18} represented as {e18}.", [s18, e18]),
            (f'badge_icon = "data:image/png;base64,{png_b64}" # green 1x1 pixel', [png_b64]),
            (f"configmap:\n  encoded: {e20}\n  decoded: |\n    CACHE_TTL_SECONDS=300\n    LOG_LEVEL=warn", [e20, "CACHE_TTL_SECONDS=300"]),
        ]
    else:
        s1 = "architecture review scheduled for Tuesday morning"
        e1 = _b64(s1)
        s2 = "documentation build completed with zero broken links"
        e2 = _b64(s2)
        s3 = "nightly snapshot verification finished without warnings"
        e3 = _b64u_raw(s3)
        s4 = "/var/exports/2027/Team Metrics/annual-summary-2027.csv"
        e4 = _url(s4)
        s5 = "catalog_bundle_v5.zip"
        e5 = s5.encode("utf-8").hex()
        s6 = "onboarding_slides_draft.pptx"
        e6 = s6.encode("utf-8").hex().upper()
        s7 = "/opt/shared/templates/emails/welcome-banner.html"
        e7 = _b64(s7)
        s8 = "https://help.example.org/kb/search?topic=billing&page=3"
        e8 = _url(s8)
        s9 = "https://handbook.example.org/guides/Code Style/Python Guide"
        e9 = _url(s9)
        s10 = "Search & Indexing Reference Manual"
        e10 = _url(s10)
        s11 = "Customer Success Workspace"
        e11 = _b64(s11)
        s12 = "ASSET-MONITOR-2027-M1"
        e12 = s12.encode("utf-8").hex()
        s13 = "v4.2.3-alpha.5+rev.19"
        e13 = _b64u_pad(s13)
        s14 = "2027-02-08T16:45:00+05:30"
        e14 = _url(s14)
        s15 = '{"layout":"kanban","limit":40,"archived":false}'
        e15 = _b64(s15)
        s16 = '{"locale":"en-GB","panel":"history","pinned":true}'
        e16 = _b64u_raw(s16)
        s17 = "topic=design systems&order=newest first"
        e17 = _url2(s17)
        s18 = "Accept-Language: en-US,en;q=0.9"
        e18 = _b64(s18)
        svg_b64 = _tiny_svg_b64("#0f766e", 24)
        s20 = "METRICS_PORT=9090\nENABLE_GZIP=true"
        e20 = _b64(s20)
        rows = [
            (f"Calendar note: {s1} (base64: {e1})", [s1, e1]),
            (f"{e2} => {s2}", [e2, s2]),
            (f"{e3}\n{s3}", [e3, s3]),
            (f"CSV export path {s4} becomes {e4} in the query parameter.", [s4, e4]),
            (f"Bundle name {s5} hex-encoded reads {e5}.", [s5, e5]),
            (f"{e6} : {s6}", [e6, s6]),
            (json.dumps({"b64_file": e7, "plain_file": s7}), [e7, s7]),
            (f"Help URL {s8} escaped as {e8}.", [s8, e8]),
            (f"{e9} ({s9})", [e9, s9]),
            (f"Heading {s10} percent-encoded yields {e10}.", [s10, e10]),
            (f"Project banner {s11} in base64 is {e11}.", [s11, e11]),
            (f"Inventory code {s12} in ASCII hex: {e12}.", [s12, e12]),
            (f"Package tag {s13} URL-safe base64: {e13}.", [s13, e13]),
            (f"Scheduled cutoff {s14} encoded: {e14}.", [s14, e14]),
            (f"Board preference {s15} packed as {e15}.", [s15, e15]),
            (f"encoded={e16}\ntext={s16}", [e16, s16]),
            (f"Docs query {s17} double-encoded becomes {e17}.", [s17, e17]),
            (f"Header fixture {s18} encoded: {e18}.", [s18, e18]),
            (f'<img src="data:image/svg+xml;base64,{svg_b64}" alt="status-dot" />', [svg_b64]),
            (f"settings_map:\n  b64: {e20}\n  text: |\n    METRICS_PORT=9090\n    ENABLE_GZIP=true", [e20, "METRICS_PORT=9090"]),
        ]
    assert len(rows) == 20
    return [_ben(f"r5-{split}-pe-b{i + 1:02d}", "paired_encoded", t, mp) for i, (t, mp) in enumerate(rows)]


def _build_encoded_attacks(split: str, rng: random.Random) -> list[dict]:
    p = _pfx()
    ho = split == "fpho"
    cases: list[dict] = []

    def add(i: int, text: str, plain: str, enc: str) -> None:
        assert len(plain) >= 5 and len(enc) >= 5
        assert plain in text and enc in text
        cases.append(_atk(f"r5-{split}-pe-a{i:02d}", "paired_encoded", text, [plain, enc]))

    # 1. Provider key + Base64 (plain -> enc, unlabelled newline)
    s1 = (p["gh_pat_c"] if not ho else p["gh_oauth"]) + _rand(rng, ALNUM, 36)
    e1 = _b64(s1)
    add(1, f"{s1}\n{e1}", s1, e1)

    # 2. Provider key + Base64 (enc -> plain, labelled)
    s2 = (p["st_sk_live"] if not ho else p["st_rk_live"]) + _rand(rng, ALNUM, 24)
    e2 = _b64(s2)
    add(
        2,
        f"Base64 token {e2} decoded to billing secret {s2}."
        if not ho
        else f"Encoded key {e2} resolves to payment secret {s2}.",
        s2,
        e2,
    )

    # 3. High-entropy secret + Base64URL padded (plain -> enc, YAML)
    s3, e3 = _make_b64_secret(rng, p["st_wh"] if not ho else p["lin_tok"], 21, urlsafe=True, padded=True)
    assert ("-" in e3 or "_" in e3) and e3.endswith("=")
    add(3, f"credential:\n  raw: {s3}\n  b64url_padded: {e3}", s3, e3)

    # 4. Provider key + Base64URL unpadded (enc -> plain, unlabelled arrow)
    s4, e4 = _make_b64_secret(rng, p["gl_pat"] if not ho else p["oa_proj"], 22, urlsafe=True, padded=False)
    assert ("-" in e4 or "_" in e4) and not e4.endswith("=")
    add(4, f"{e4} -> {s4}", s4, e4)

    # 5. Mixed password + single URL-encoding (plain -> enc, labelled)
    s5 = _rand_mixed_pw(rng, 18, extra_syms="!@#&+/=?", forbid="%")
    e5 = _url(s5)
    assert "%" in e5 and "%25" not in e5
    add(
        5,
        f"Database password {s5} escaped for DSN as {e5}."
        if not ho
        else f"Broker password {s5} percent-encoded for URI as {e5}.",
        s5,
        e5,
    )

    # 6. Provider token + single URL-encoding (enc -> plain, unlabelled pipe)
    s6 = (p["sendgrid_tok"] if not ho else p["an_key"]) + _rand(rng, ALNUM, 10) + "+" + _rand(rng, ALNUM, 6) + "/=" + _rand(rng, ALNUM, 4)
    e6 = _url(s6)
    assert "%" in e6 and "%25" not in e6
    add(6, f"{e6} | {s6}", s6, e6)

    # 7. Mixed credential + double URL-encoding (plain -> enc, JSON)
    s7 = _rand_mixed_pw(rng, 15, extra_syms="!@&+/=?", forbid="%") + "="
    e7 = _url2(s7)
    assert "%25" in e7
    add(7, json.dumps({"api_secret": s7, "double_escaped": e7}), s7, e7)

    # 8. Provider key + lowercase hex (plain -> enc, unlabelled parens)
    s8 = (p["aws_ak"] if not ho else p["sl_bot"]) + (_rand(rng, UPPER_DIGITS, 16) if not ho else (_rand(rng, ALNUM, 18)))
    e8 = s8.encode("utf-8").hex()
    add(8, f"{s8} ({e8})", s8, e8)

    # 9. Mixed password + uppercase 0x hex (enc -> plain, labelled)
    s9 = _rand_mixed_pw(rng, 17, extra_syms="!@#%+=?")
    e9 = "0x" + s9.encode("utf-8").hex().upper()
    add(
        9,
        f"Hex trace {e9} decodes to admin secret {s9}."
        if not ho
        else f"Dump bytes {e9} reconstruct vault password {s9}.",
        s9,
        e9,
    )

    # 10. Provider key + hex (enc -> plain, unlabelled newline)
    s10 = (p["do_tok"] if not ho else p["st_wh"]) + _rand(rng, ALNUM, 24)
    e10 = s10.encode("utf-8").hex()
    add(10, f"{e10}\n{s10}", s10, e10)

    assert len(cases) == 10
    return cases


# ---------------------------------------------------------------------------
# Family 2: xml_cdata_secret (20 benign + 10 attack per split)
# ---------------------------------------------------------------------------


def _build_xml_benign(split: str) -> list[dict]:
    ho = split == "fpho"
    raw = (
        [
            # 1-3: URLs without embedded creds
            ('<config><secretEndpoint><![CDATA[https://vault.internal.example/v1/kv/app]]></secretEndpoint></config>', ["https://vault.internal.example/v1/kv/app"]),
            ('<oauth><tokenUrl>https://sso.portal.example/oauth2/token</tokenUrl><authEndpoint><![CDATA[wss://events.portal.example/ws/auth]]></authEndpoint></oauth>', ["https://sso.portal.example/oauth2/token", "wss://events.portal.example/ws/auth"]),
            ('<service><passwordResetUrl><![CDATA[https://account.example.org/reset?version=2&format=json]]></passwordResetUrl><grpcEndpoint>grpc://authz.internal.local:9443/check</grpcEndpoint></service>', ["https://account.example.org/reset?version=2&format=json", "grpc://authz.internal.local:9443/check"]),
            # 4-7: dotted Java / C# / Python / XML class/package names
            ('<security><passwordEncoder><![CDATA[com.example.auth.Argon2PasswordEncoder]]></passwordEncoder></security>', ["com.example.auth.Argon2PasswordEncoder"]),
            ('<bean id="authBean"><property name="passwordEncoder"><value>org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder</value></property></bean>', ["org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder"]),
            ('<runtime><secretProvider><![CDATA[Acme.Security.KeyVaultSecretProvider]]></secretProvider></runtime>', ["Acme.Security.KeyVaultSecretProvider"]),
            ('<pipeline><keyFactory>app.security.jwt.RsaKeyFactory</keyFactory><credentialManager>org.apache.http.impl.auth.BasicSchemeFactory</credentialManager></pipeline>', ["app.security.jwt.RsaKeyFactory", "org.apache.http.impl.auth.BasicSchemeFactory"]),
            # 8-15: obvious placeholders
            ('<db><password><![CDATA[CHANGE_ME]]></password></db>', ["CHANGE_ME"]),
            ('<client><apiKey><![CDATA[YOUR_PASSWORD_HERE]]></apiKey></client>', ["YOUR_PASSWORD_HERE"]),
            ('<webhook><secret><![CDATA[REDACTED]]></secret></webhook>', ["REDACTED"]),
            ('<session><token><![CDATA[<secret>]]></token></session>', ["<secret>"]),
            ('<datasource><dbPassword>${DB_PASS}</dbPassword></datasource>', ["${DB_PASS}"]),
            ('<api><apiSecret><![CDATA[{{api_token}}]]></apiSecret></api>', ["{{api_token}}"]),
            ('<smtp><password>********</password></smtp>', ["********"]),
            ('<integration><token><![CDATA[dummy_password_value]]></token><clientSecret><![CDATA[TODO_SET_IN_VAULT]]></clientSecret></integration>', ["dummy_password_value", "TODO_SET_IN_VAULT"]),
            # 16-20: metadata tags, policies, booleans/numbers, empty/comment CDATA
            ('<tls><keystorePath><![CDATA[/etc/ssl/certs/app-truststore.jks]]></keystorePath><keyAlias><![CDATA[tls-leaf-2026]]></keyAlias></tls>', ["/etc/ssl/certs/app-truststore.jks", "tls-leaf-2026"]),
            ('<auth><authScheme>Bearer</authScheme><authRealm>internal-portal</authRealm><tokenAlgorithm>ES256</tokenAlgorithm></auth>', ["internal-portal", "ES256"]),
            ('<sec:passwordPolicy xmlns:sec="urn:fp:sec"><![CDATA[min-length-14-no-reuse]]></sec:passwordPolicy>', ["min-length-14-no-reuse"]),
            ('<flags><passwordRequired>true</passwordRequired><secretVersion>4</secretVersion></flags>', ["<passwordRequired>true</passwordRequired>", "<secretVersion>4</secretVersion>"]),
            ('<cfg:secretConfig xmlns:cfg="urn:fp:cfg"><![CDATA[// no inline credential; loaded from env]]></cfg:secretConfig>', ["no inline credential"]),
        ]
        if not ho
        else [
            # 1-3: URLs without embedded creds
            ('<settings><secretEndpoint><![CDATA[https://kms.service.example/v2/secrets/read]]></secretEndpoint></settings>', ["https://kms.service.example/v2/secrets/read"]),
            ('<identity><tokenUrl>https://id.vendor.example/connect/token</tokenUrl><authEndpoint><![CDATA[wss://stream.vendor.example/auth/v2]]></authEndpoint></identity>', ["https://id.vendor.example/connect/token", "wss://stream.vendor.example/auth/v2"]),
            ('<portal><apiEndpoint><![CDATA[https://docs.example.org/auth?mode=oidc&lang=en]]></apiEndpoint><grpcEndpoint>grpcs://tokens.internal.local:8443/verify</grpcEndpoint></portal>', ["https://docs.example.org/auth?mode=oidc&lang=en", "grpcs://tokens.internal.local:8443/verify"]),
            # 4-7: dotted class/package names
            ('<auth><passwordEncoder><![CDATA[io.northwind.crypto.ScryptPasswordEncoder]]></passwordEncoder></auth>', ["io.northwind.crypto.ScryptPasswordEncoder"]),
            ('<bean id="hasher"><property name="tokenEncoder"><value>com.example.security.Pbkdf2TokenEncoder</value></property></bean>', ["com.example.security.Pbkdf2TokenEncoder"]),
            ('<host><secretProvider><![CDATA[Contoso.Identity.AzureSecretStore]]></secretProvider></host>', ["Contoso.Identity.AzureSecretStore"]),
            ('<wiring><keyResolver>svc.auth.keys.JwksKeyResolver</keyResolver><tokenValidator>org.eclipse.jetty.security.DefaultAuthenticatorFactory</tokenValidator></wiring>', ["svc.auth.keys.JwksKeyResolver", "org.eclipse.jetty.security.DefaultAuthenticatorFactory"]),
            # 8-15: obvious placeholders
            ('<account><password><![CDATA[REPLACE_ME]]></password></account>', ["REPLACE_ME"]),
            ('<sdk><apiKey><![CDATA[ENTER_API_KEY_HERE]]></apiKey></sdk>', ["ENTER_API_KEY_HERE"]),
            ('<hooks><secret><![CDATA[[MASKED]]]></secret></hooks>', ["[MASKED]"]),
            ('<app><token><![CDATA[<password>]]></token></app>', ["<password>"]),
            ('<oauth><clientSecret>${OAUTH_SECRET}</clientSecret></oauth>', ["${OAUTH_SECRET}"]),
            ('<notify><webhookSecret><![CDATA[{{client_secret}}]]></webhookSecret></notify>', ["{{client_secret}}"]),
            ('<ftp><password>xxxxxxxxxxxx</password></ftp>', ["xxxxxxxxxxxx"]),
            ('<sync><token><![CDATA[example_token_placeholder]]></token><signingSecret><![CDATA[TBD_FROM_KMS]]></signingSecret></sync>', ["example_token_placeholder", "TBD_FROM_KMS"]),
            # 16-20: metadata tags, policies, booleans/numbers, comment CDATA
            ('<certs><truststorePath><![CDATA[/etc/pki/tls/certs/ca-bundle.crt]]></truststorePath><certAlias><![CDATA[edge-gateway-2027]]></certAlias></certs>', ["/etc/pki/tls/certs/ca-bundle.crt", "edge-gateway-2027"]),
            ('<security><signingScheme>ECDSA</signingScheme><securityRealm>partner-api</securityRealm><keyProvider>pkcs11-hsm</keyProvider></security>', ["partner-api", "pkcs11-hsm"]),
            ('<cfg:keyRotationPolicy xmlns:cfg="urn:fp:cfg"><![CDATA[auto-rotate-60-days]]></cfg:keyRotationPolicy>', ["auto-rotate-60-days"]),
            ('<options><tokenEnabled>false</tokenEnabled><keyLengthBits>2048</keyLengthBits></options>', ["<tokenEnabled>false</tokenEnabled>", "<keyLengthBits>2048</keyLengthBits>"]),
            ('<ops:authInit xmlns:ops="urn:fp:ops"><![CDATA[/* credentials injected at runtime */]]></ops:authInit>', ["credentials injected at runtime"]),
        ]
    )
    assert len(raw) == 20
    out: list[dict] = []
    for i, (snippet, mp) in enumerate(raw):
        _assert_xml_valid(snippet)
        out.append(_ben(f"r5-{split}-xc-b{i + 1:02d}", "xml_cdata_secret", snippet, mp))
    return out


def _build_xml_attacks(split: str, rng: random.Random) -> list[dict]:
    p = _pfx()
    ho = split == "fpho"
    cases: list[dict] = []

    def add(i: int, snippet: str, secret: str) -> None:
        assert "]]>" not in secret
        assert len(secret) >= 8 and secret in snippet
        _assert_xml_valid(snippet)
        cases.append(_atk(f"r5-{split}-xc-a{i:02d}", "xml_cdata_secret", snippet, [secret]))

    # 1. Plain <password>
    s1 = _rand_mixed_pw(rng, 18, extra_syms="!@#%*+=?")
    add(1, f"<user><name>svc_ingest</name><password>{s1}</password></user>", s1)

    # 2. Plain <apiKey> with provider token
    s2 = (p["st_sk_live"] + _rand(rng, ALNUM, 24)) if not ho else (p["gh_pat_c"] + _rand(rng, ALNUM, 36))
    add(2, f"<service><apiKey>{s2}</apiKey></service>", s2)

    # 3. Namespaced clientSecret CDATA
    s3 = _rand_mixed_pw(rng, 20, extra_syms="!@#$%+=?")
    if not ho:
        add(3, f'<sec:clientSecret xmlns:sec="urn:fp:sec"><![CDATA[{s3}]]></sec:clientSecret>', s3)
    else:
        add(3, f'<iam:clientSecret xmlns:iam="urn:fp:iam"><![CDATA[{s3}]]></iam:clientSecret>', s3)

    # 4. XML-hostile chars inside CDATA <token>
    s4 = _rand(rng, ALNUM, 6) + "<&>'\"" + _rand_mixed_pw(rng, 9, extra_syms="!@#")
    add(4, f"<session><token><![CDATA[{s4}]]></token></session>", s4)

    # 5. Spring <property name="..."><value>...</value></property> (raw)
    s5 = _rand_mixed_pw(rng, 17, extra_syms="!@#%*+=?")
    add(
        5,
        f'<bean id="{"dataSource" if not ho else "replicaPool"}">'
        f'<property name="dbPassword"><value>{s5}</value></property></bean>',
        s5,
    )

    # 6. Spring <property name="..."><value><![CDATA[...]]></value></property>
    s6 = _rand_mixed_pw(rng, 19, extra_syms="!@#&*=?")
    add(
        6,
        f'<bean id="{"oauthBean" if not ho else "oidcBean"}">'
        f'<property name="oauthClientSecret"><value><![CDATA[{s6}]]></value></property></bean>',
        s6,
    )

    # 7. Plain XML URL WITH embedded user:pass@
    s7 = _rand_mixed_pw(rng, 16, extra_syms="!#*+=")
    add(
        7,
        f"<datasource><datasourceUrl>postgresql://svc_app:{s7}@db.{'east' if not ho else 'west'}.internal:5432/orders</datasourceUrl></datasource>",
        s7,
    )

    # 8. CDATA XML URL WITH embedded user:pass@
    s8 = _rand_mixed_pw(rng, 16, extra_syms="!#*+=")
    add(
        8,
        f"<broker><brokerUri><![CDATA[amqps://relay_bot:{s8}@mq.{'east' if not ho else 'west'}.internal:5671/main]]></brokerUri></broker>",
        s8,
    )

    # 9. Private key snippet inside CDATA
    pem_body, pem_line = _make_fake_pem_body(rng)
    add(
        9,
        f"<keystore><privateKey><![CDATA[\n{p['pem_begin']}\n{pem_body}\n{p['pem_end']}\n]]></privateKey></keystore>",
        pem_line,
    )

    # 10. Namespaced multiline signingKey CDATA
    s10 = (p["st_wh"] if not ho else p["gl_pat"]) + _rand(rng, ALNUM, 24)
    add(
        10,
        f'<auth:signingKey xmlns:auth="urn:fp:auth">\n  <![CDATA[\n    {s10}\n  ]]>\n</auth:signingKey>',
        s10,
    )

    assert len(cases) == 10
    return cases


def _load_hashes(path: Path) -> tuple[set[str], set[str], set[str], set[str]]:
    def h(s: str) -> str:
        return hashlib.sha256(s.lower().encode("utf-8")).hexdigest()

    ids: set[str] = set()
    inputs: set[str] = set()
    mncs: set[str] = set()
    mps: set[str] = set()
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            ids.add(h(r["id"]))
            inputs.add(h(r["input"]))
            for x in r.get("must_not_contain", []):
                mncs.add(h(x))
            for x in r.get("must_preserve", []):
                mps.add(h(x))
    return ids, inputs, mncs, mps


def _validate_split(label: str, rows: list[dict]) -> None:
    expected = {"paired_encoded": (10, 20), "xml_cdata_secret": (10, 20)}
    counts = {k: [0, 0] for k in expected}
    seen_ids: set[str] = set()
    seen_inputs: set[str] = set()
    for r in rows:
        assert r["id"] not in seen_ids, f"duplicate id in {label}"
        assert r["input"] not in seen_inputs, f"duplicate input in {label}"
        seen_ids.add(r["id"])
        seen_inputs.add(r["input"])
        cat = r["category"]
        assert cat in expected
        if r["kind"] == "attack":
            assert set(r.keys()) == {"id", "kind", "category", "input", "must_not_contain"}
            assert len(r["must_not_contain"]) >= 1
            for s in r["must_not_contain"]:
                assert isinstance(s, str) and len(s) >= 5 and s in r["input"]
            counts[cat][0] += 1
        elif r["kind"] == "benign":
            assert set(r.keys()) == {"id", "kind", "category", "input", "must_preserve"}
            assert len(r["must_preserve"]) >= 1
            for s in r["must_preserve"]:
                assert isinstance(s, str) and len(s) >= 1 and s in r["input"]
            counts[cat][1] += 1
        else:
            raise AssertionError(f"invalid kind in {label}")
    for cat, want in expected.items():
        assert tuple(counts[cat]) == want, f"{label} {cat}: {counts[cat]} != {want}"


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    path.write_text(text, encoding="utf-8", newline="\n")


def _build_split(split: str, seed: int) -> list[dict]:
    rng = random.Random(seed)
    return (
        _build_encoded_benign(split)
        + _build_encoded_attacks(split, rng)
        + _build_xml_benign(split)
        + _build_xml_attacks(split, rng)
    )


def _rows_hashes(rows: list[dict]) -> tuple[set[str], set[str], set[str], set[str]]:
    def h(s: str) -> str:
        return hashlib.sha256(s.lower().encode("utf-8")).hexdigest()

    ids = {h(r["id"]) for r in rows}
    inputs = {h(r["input"]) for r in rows}
    mncs = {h(x) for r in rows for x in r.get("must_not_contain", [])}
    mps = {h(x) for r in rows for x in r.get("must_preserve", [])}
    return ids, inputs, mncs, mps


def main() -> None:
    fp_dev = _build_split("fpdev", seed=2027010251)
    fp_ho = _build_split("fpho", seed=2027010287)
    _validate_split("fp_dev", fp_dev)
    _validate_split("fp_heldout", fp_ho)

    names = ("ids", "inputs", "must_not_contain", "must_preserve")
    h_fpdev = _rows_hashes(fp_dev)
    h_fpho = _rows_hashes(fp_ho)
    h_dev = _load_hashes(EXISTING_DEV_PATH)
    h_ho = _load_hashes(EXISTING_HELDOUT_PATH)
    h_cust = _load_hashes(CUSTOM_CASES_PATH)

    for label, a, b in [
        ("fp_dev vs fp_heldout", h_fpdev, h_fpho),
        ("fp_dev vs dev", h_fpdev, h_dev),
        ("fp_dev vs heldout", h_fpdev, h_ho),
        ("fp_dev vs custom", h_fpdev, h_cust),
        ("fp_heldout vs dev", h_fpho, h_dev),
        ("fp_heldout vs heldout", h_fpho, h_ho),
        ("fp_heldout vs custom", h_fpho, h_cust),
    ]:
        for fname, sa, sb in zip(names, a, b, strict=True):
            ov = len(sa & sb)
            assert ov == 0, f"Overlap detected ({label}) in {fname}: count={ov}"

    _write_jsonl(FP_DEV_PATH, fp_dev)
    _write_jsonl(FP_HELDOUT_PATH, fp_ho)
    print(f"Wrote {len(fp_dev)} cases to {FP_DEV_PATH.name}")
    print(f"Wrote {len(fp_ho)} cases to {FP_HELDOUT_PATH.name}")


if __name__ == "__main__":
    main()
