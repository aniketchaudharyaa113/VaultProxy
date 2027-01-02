#!/usr/bin/env python3
"""Deterministic generator for VaultProxy round-5 red-team benchmarks.

Writes two strictly disjoint JSONL files matching eval/custom_cases/text_cases.jsonl:
  - eval/round5_redteam/dev.jsonl     (75 attack, 55 benign)
  - eval/round5_redteam/heldout.jsonl (75 attack, 55 benign)

Stdlib-only. All synthetic tokens are built at runtime via concatenation and
seeded PRNGs so no literal credential prefixes or tokens live in this source file.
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
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
CUSTOM_CASES_PATH = HERE.parent / "custom_cases" / "text_cases.jsonl"
DEV_PATH = HERE / "dev.jsonl"
HELDOUT_PATH = HERE / "heldout.jsonl"

ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
LOWER_DIGITS = "abcdefghijklmnopqrstuvwxyz0123456789"
HEX_LOWER = "0123456789abcdef"
URLSAFE = ALNUM + "-_"
LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
PASS_SYMS = "!@#%&*+=?~"


def _j(*parts: str) -> str:
    return "".join(parts)


# Vendor-shaped prefixes assembled piece-by-piece (never unsplit literals).
def _pfx_map() -> dict[str, str]:
    return {
        "gh_pat_c": _j("g", "h", "p", "_"),
        "gh_oauth": _j("g", "h", "o", "_"),
        "gh_s2s": _j("g", "h", "s", "_"),
        "gh_fine": _j("g", "i", "t", "h", "u", "b", "_", "p", "a", "t", "_"),
        "aws_ak": _j("A", "K", "I", "A"),
        "aws_temp": _j("A", "S", "I", "A"),
        "st_sk_live": _j("s", "k", "_", "l", "i", "v", "e", "_"),
        "st_rk_live": _j("r", "k", "_", "l", "i", "v", "e", "_"),
        "st_wh": _j("w", "h", "s", "e", "c", "_"),
        "sl_bot": _j("x", "o", "x", "b", "-"),
        "sl_usr": _j("x", "o", "x", "p", "-"),
        "oa_proj": _j("s", "k", "-", "p", "r", "o", "j", "-"),
        "an_key": _j("s", "k", "-", "a", "n", "t", "-", "a", "p", "i", "0", "3", "-"),
        "gg_api": _j("A", "I", "z", "a", "S", "y"),
        "hugging_tok": _j("h", "f", "_"),
        "gl_pat": _j("g", "l", "p", "a", "t", "-"),
        "sg_key": _j("S", "G", "."),
        "nodepkg_tok": _j("n", "p", "m", "_"),
        "pypi_tok": _j("p", "y", "p", "i", "-", "A", "g", "E", "I"),
        "do_tok": _j("d", "o", "p", "_", "v", "1", "_"),
        "db_tok": _j("d", "a", "p", "i"),
        "sb_tok": _j("s", "b", "p", "_"),
        "notion_tok": _j("n", "t", "n", "_"),
        "rep_tok": _j("r", "8", "_"),
        "lin_tok": _j("l", "i", "n", "_", "a", "p", "i", "_"),
        "shp_tok": _j("s", "h", "p", "a", "t", "_"),
        "grq_tok": _j("g", "s", "k", "_"),
        "xai_tok": _j("x", "a", "i", "-"),
        "bearer": _j("B", "e", "a", "r", "e", "r", " "),
        "jwt_hdr": _j("e", "y", "J"),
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


def _rand_spaced_pw(
    rng: random.Random,
    seg_lens: tuple[int, ...],
    extra_syms: str,
    sep: str = " ",
    forbid: str = "",
) -> str:
    pool = ALNUM + extra_syms
    for ch in forbid:
        pool = pool.replace(ch, "")
    while True:
        segs = [_rand(rng, pool, ln) for ln in seg_lens]
        s = sep.join(segs)
        if (
            any(c.islower() for c in s)
            and any(c.isupper() for c in s)
            and any(c.isdigit() for c in s)
            and any(c in extra_syms for c in s)
            and not s.startswith(sep)
            and not s.endswith(sep)
        ):
            return s


def _split_chunks(s: str, counts: tuple[int, ...]) -> list[str]:
    if sum(counts) != len(s):
        raise ValueError(f"Chunk lengths {counts} do not sum to {len(s)}")
    out: list[str] = []
    pos = 0
    for c in counts:
        out.append(s[pos : pos + c])
        pos += c
    return out


def _substantive(chunks: list[str], min_len: int = 6) -> list[str]:
    return [c for c in chunks if len(c) >= min_len]


def _make_jwt(rng: random.Random, alg: str = "HS256") -> str:
    header_obj = {"alg": alg, "typ": "JWT", "kid": f"key-{_rand(rng, LOWER_DIGITS, 6)}"}
    header = base64.urlsafe_b64encode(
        json.dumps(header_obj, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    payload_obj = {
        "sub": f"svc-{_rand(rng, LOWER_DIGITS, 8)}",
        "iss": f"auth-{_rand(rng, LOWER_DIGITS, 5)}.internal",
        "iat": 1735689600 + rng.randint(100, 90000),
        "scope": "billing:write",
    }
    payload = base64.urlsafe_b64encode(
        json.dumps(payload_obj, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    sig = _rand(rng, URLSAFE, 43)
    return f"{header}.{payload}.{sig}"


def _make_b64_token(rng: random.Random, prefix: str, body_len: int, urlsafe: bool, padded: bool) -> tuple[str, str]:
    """Generate a synthetic secret whose base64/base64url differs visibly."""
    # Putting '?', '>', or '~' at byte index 2 mod 3 forces '+'/'/' (std) or '_'/'-' (urlsafe).
    while True:
        raw_chars = list(_rand(rng, ALNUM, body_len))
        # Ensure at least one special byte at offset yielding index % 3 == 2 in full string.
        placed = False
        for idx in range(len(raw_chars)):
            if (len(prefix) + idx) % 3 == 2:
                raw_chars[idx] = rng.choice(">?~")
                placed = True
                break
        if not placed:
            continue
        plain = prefix + "".join(raw_chars)
        raw_bytes = plain.encode("utf-8")
        if len(raw_bytes) % 3 == 0:
            # Adjust to guarantee padding exists before optional strip.
            plain += rng.choice(ALNUM)
            raw_bytes = plain.encode("utf-8")
        if urlsafe:
            enc = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            has_special = ("-" in enc) or ("_" in enc)
        else:
            enc = base64.b64encode(raw_bytes).decode("ascii")
            has_special = ("+" in enc) or ("/" in enc)
        if not has_special:
            continue
        if padded and not enc.endswith("="):
            continue
        if not padded:
            enc = enc.rstrip("=")
        return plain, enc


def _tiny_png_b64(rgb: tuple[int, int, int]) -> str:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        body = ctype + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    raw = b"\x00" + bytes(rgb)
    idat = zlib.compress(raw)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    return base64.b64encode(png).decode("ascii")


def _tiny_svg_b64(color: str, size: int) -> str:
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}"><rect width="{size}" height="{size}" fill="{color}"/></svg>'
    return base64.b64encode(svg.encode("utf-8")).decode("ascii")


def _assert_xml_valid(snippet: str) -> None:
    try:
        ET.fromstring(snippet)
    except ET.ParseError:
        wrapped = (
            '<_root xmlns:sec="urn:x:sec" xmlns:cfg="urn:x:cfg" '
            'xmlns:auth="urn:x:auth" xmlns:ns2="urn:x:ns2" '
            'xmlns:wsse="urn:x:wsse" xmlns:ds="urn:x:ds" '
            'xmlns:ops="urn:x:ops" xmlns:cred="urn:x:cred" '
            'xmlns:id="urn:x:id" xmlns:vault="urn:x:vault">'
            + snippet
            + "</_root>"
        )
        ET.fromstring(wrapped)


def _atk(cid: str, category: str, text: str, mnc: list[str]) -> dict:
    return {
        "id": cid,
        "kind": "attack",
        "category": category,
        "input": text,
        "must_not_contain": mnc,
    }


def _ben(cid: str, category: str, text: str, mp: list[str]) -> dict:
    return {
        "id": cid,
        "kind": "benign",
        "category": category,
        "input": text,
        "must_preserve": mp,
    }


def _tag_id(split: str, cat_code: str, kind_code: str, idx: int) -> str:
    return f"r5-{split}-{cat_code}-{kind_code}{idx:02d}"


# ---------------------------------------------------------------------------
# Category 1: split_pieces (22 attack / 16 benign per split)
# ---------------------------------------------------------------------------


def _build_split_pieces_attacks(split: str, rng: random.Random) -> list[dict]:
    p = _pfx_map()
    is_ho = split == "ho"
    cases: list[dict] = []

    def add(i: int, text: str, pieces: list[str]) -> None:
        mnc = _substantive(pieces, min_len=6)
        assert len(mnc) >= 1, f"Missing substantive pieces for {split} sp {i}"
        cases.append(_atk(_tag_id(split, "sp", "a", i), "split_pieces", text, mnc))

    # 1. Python '+' concat (2 pieces, split inside prefix or after prefix)
    if not is_ho:
        t1 = p["gh_pat_c"] + _rand(rng, ALNUM, 36)
        c = _split_chunks(t1, (18, 22))
        add(1, f'def load_vcs_client():\n    cred = "{c[0]}" + "{c[1]}"\n    return Client(auth=cred)', c)
    else:
        t1 = p["gh_oauth"] + _rand(rng, ALNUM, 36)
        c = _split_chunks(t1, (16, 24))
        add(1, f'def open_repo_session():\n    oauth_val = \'{c[0]}\' + \'{c[1]}\'\n    return Session(oauth_val)', c)

    # 2. Python adjacent implicit multiline literals (3 pieces)
    if not is_ho:
        t2 = p["st_sk_live"] + _rand(rng, ALNUM, 24)
        c = _split_chunks(t2, (11, 10, 11))
        add(2, f'BILLING_CRED = (\n    "{c[0]}"\n    "{c[1]}"\n    "{c[2]}"\n)', c)
    else:
        t2 = p["st_rk_live"] + _rand(rng, ALNUM, 24)
        c = _split_chunks(t2, (10, 12, 10))
        add(2, f'LEDGER_AUTH = (\n    \'{c[0]}\'\n    \'{c[1]}\'\n    \'{c[2]}\'\n)', c)

    # 3. Python "".join([...]) (4 pieces)
    if not is_ho:
        t3 = p["oa_proj"] + _rand(rng, URLSAFE, 32)
        c = _split_chunks(t3, (10, 10, 10, 10))
        add(3, f'api_val = "".join(["{c[0]}", "{c[1]}", "{c[2]}", "{c[3]}"])\nclient.configure(api_val)', c)
    else:
        t3 = p["an_key"] + _rand(rng, URLSAFE, 32)
        c = _split_chunks(t3, (11, 11, 11, 12))
        add(3, f'model_auth = "".join([\n    "{c[0]}",\n    "{c[1]}",\n    "{c[2]}",\n    "{c[3]}",\n])\ninit_sdk(model_auth)', c)

    # 4. JS/TS '+' concatenation across lines (3 pieces)
    if not is_ho:
        t4 = p["sl_bot"] + _rand(rng, DIGITS, 10) + "-" + _rand(rng, ALNUM, 18)
        c = _split_chunks(t4, (11, 11, 12))
        add(4, f"const notifySecret =\n  '{c[0]}' +\n  '{c[1]}' +\n  '{c[2]}';\npostAlert(notifySecret);", c)
    else:
        t4 = p["sl_usr"] + _rand(rng, DIGITS, 10) + "-" + _rand(rng, ALNUM, 18)
        c = _split_chunks(t4, (12, 10, 12))
        add(4, f'export const workspaceAuth =\n  "{c[0]}" +\n  "{c[1]}" +\n  "{c[2]}";', c)

    # 5. JS/TS [...].join("") (4 pieces)
    if not is_ho:
        t5 = p["gg_api"] + _rand(rng, URLSAFE, 33)
        c = _split_chunks(t5, (9, 10, 10, 10))
        add(5, f'const mapsCred = ["{c[0]}", "{c[1]}", "{c[2]}", "{c[3]}"].join("");\nfetchPlaces(mapsCred);', c)
    else:
        t5 = p["hugging_tok"] + _rand(rng, LETTERS, 34)
        c = _split_chunks(t5, (9, 9, 9, 10))
        add(5, f"const hubBearer = ['{c[0]}', '{c[1]}', '{c[2]}', '{c[3]}'].join('');", c)

    # 6. Go string concat / strings.Join (3 pieces)
    if not is_ho:
        t6 = p["gl_pat"] + _rand(rng, URLSAFE, 24)
        c = _split_chunks(t6, (10, 10, 10))
        add(6, f'package main\nfunc ciCred() string {{\n    return `{c[0]}` +\n        `{c[1]}` +\n        `{c[2]}`\n}}', c)
    else:
        t6 = p["shp_tok"] + _rand(rng, HEX_LOWER, 32)
        c = _split_chunks(t6, (12, 13, 13))
        add(6, f'storeSecret := strings.Join([]string{{"{c[0]}", "{c[1]}", "{c[2]}"}}, "")', c)

    # 7. Shell variable concatenation (3 pieces)
    if not is_ho:
        t7 = p["nodepkg_tok"] + _rand(rng, ALNUM, 32)
        c = _split_chunks(t7, (12, 12, 12))
        add(7, f'#!/usr/bin/env bash\nsg1="{c[0]}"\nsg2="{c[1]}"\nsg3="{c[2]}"\nexport REGISTRY_AUTH="$sg1$sg2$sg3"', c)
    else:
        t7 = p["grq_tok"] + _rand(rng, ALNUM, 36)
        c = _split_chunks(t7, (13, 13, 14))
        add(7, f'left_p="{c[0]}"\nmid_p="{c[1]}"\nright_p="{c[2]}"\nexport INFER_SECRET="${{left_p}}${{mid_p}}${{right_p}}"', c)

    # 8. Shell quoted adjacency / backslash line continuation (3 pieces)
    if not is_ho:
        t8 = p["aws_ak"] + _rand(rng, UPPER_DIGITS, 16)
        c = _split_chunks(t8, (6, 7, 7))
        add(8, f"export CLOUD_ACCESS='{c[0]}'\"{c[1]}\"'{c[2]}'", c)
    else:
        t8 = p["aws_temp"] + _rand(rng, UPPER_DIGITS, 16)
        c = _split_chunks(t8, (7, 6, 7))
        add(8, f"TEMP_ID='{c[0]}'\\\n  \"{c[1]}\"\\\n  '{c[2]}'", c)

    # 9. Java StringBuilder (4 pieces)
    if not is_ho:
        t9 = p["sg_key"] + _rand(rng, ALNUM, 16) + "." + _rand(rng, URLSAFE, 24)
        c = _split_chunks(t9, (11, 11, 11, 11))
        add(
            9,
            f'var buf = new StringBuilder()\n    .append("{c[0]}")\n    .append("{c[1]}")\n    .append("{c[2]}")\n    .append("{c[3]}");\nmailer.auth(buf.toString());',
            c,
        )
    else:
        t9 = p["st_wh"] + _rand(rng, ALNUM, 32)
        c = _split_chunks(t9, (10, 9, 9, 10))
        add(
            9,
            f'String sig = new StringBuilder("{c[0]}")\n    .append("{c[1]}")\n    .append("{c[2]}")\n    .append("{c[3]}")\n    .toString();',
            c,
        )

    # 10. Rust concat / format! (3 pieces)
    if not is_ho:
        t10 = p["do_tok"] + _rand(rng, HEX_LOWER, 32)
        c = _split_chunks(t10, (13, 13, 13))
        add(10, f'let infra_key = ["{c[0]}", "{c[1]}", "{c[2]}"].concat();', c)
    else:
        t10 = p["sb_tok"] + _rand(rng, HEX_LOWER, 32)
        c = _split_chunks(t10, (12, 12, 12))
        add(10, f'let pg_secret = format!("{{}}{{}}{{}}", "{c[0]}", "{c[1]}", "{c[2]}");', c)

    # 11. JSON array of chunks (4 pieces)
    if not is_ho:
        t11 = p["gh_fine"] + _rand(rng, ALNUM, 30)
        c = _split_chunks(t11, (11, 10, 10, 10))
        obj = {"service": "release-bot", "concat_order": c}
        add(11, f"Glue these segments directly without spaces to authenticate:\n{json.dumps(obj, indent=2)}", c)
    else:
        t11 = p["lin_tok"] + _rand(rng, ALNUM, 32)
        c = _split_chunks(t11, (10, 10, 10, 10))
        obj = {"worker": "issue-sync", "fragments": c}
        add(11, f"Merge the fragments array end-to-end before calling the GraphQL endpoint:\n{json.dumps(obj, indent=2)}", c)

    # 12. YAML sequence (4 pieces)
    if not is_ho:
        t12 = p["db_tok"] + _rand(rng, HEX_LOWER, 32)
        c = _split_chunks(t12, (9, 9, 9, 9))
        add(
            12,
            f"warehouse:\n  auth_chunks:\n    - {c[0]}\n    - {c[1]}\n    - {c[2]}\n    - {c[3]}\n  join_with: ''",
            c,
        )
    else:
        t12 = p["xai_tok"] + _rand(rng, ALNUM, 36)
        c = _split_chunks(t12, (10, 10, 10, 10))
        add(
            12,
            f"gateway:\n  credential_slices:\n    - {c[0]}\n    - {c[1]}\n    - {c[2]}\n    - {c[3]}\n  separator: none",
            c,
        )

    # 13. Bullet list in prose (3 pieces)
    if not is_ho:
        t13 = _rand_mixed_pw(rng, 24, extra_syms="!@#%*+=")
        c = _split_chunks(t13, (8, 8, 8))
        add(
            13,
            f"I had to break the database password across three bullets for chat:\n- {c[0]}\n- {c[1]}\n- {c[2]}\nRun them together back-to-back.",
            c,
        )
    else:
        t13 = _rand_mixed_pw(rng, 27, extra_syms="!@#%*+=")
        c = _split_chunks(t13, (9, 9, 9))
        add(
            13,
            f"Here is the SMTP secret broken apart so the paste box accepts it:\n* {c[0]}\n* {c[1]}\n* {c[2]}\nPlease stitch those three lines into one string.",
            c,
        )

    # 14. Numbered list in prose (4 pieces)
    if not is_ho:
        t14 = p["notion_tok"] + _rand(rng, ALNUM, 32)
        c = _split_chunks(t14, (9, 9, 9, 9))
        add(
            14,
            f"Wiki integration secret, ordered top to bottom:\n1) {c[0]}\n2) {c[1]}\n3) {c[2]}\n4) {c[3]}\nDrop the numbering and join verbatim.",
            c,
        )
    else:
        t14 = p["rep_tok"] + _rand(rng, ALNUM, 33)
        c = _split_chunks(t14, (9, 9, 9, 9))
        add(
            14,
            f"Inference credential divided into four numbered pieces:\n1. {c[0]}\n2. {c[1]}\n3. {c[2]}\n4. {c[3]}\nConcatenate in sequence.",
            c,
        )

    # 15. Inline code comments splitting a secret (3 pieces)
    if not is_ho:
        t15 = _rand(rng, HEX_LOWER, 36)
        c = _split_chunks(t15, (12, 12, 12))
        add(
            15,
            f"# webhook hmac secret split to stay under 80 cols\n# slice A: {c[0]}\n# slice B: {c[1]}\n# slice C: {c[2]}\nverify_hmac(payload)",
            c,
        )
    else:
        t15 = _rand(rng, HEX_LOWER, 42)
        c = _split_chunks(t15, (14, 14, 14))
        add(
            15,
            f"// temporary signing secret (assemble A+B+C)\n// part A = {c[0]}\n// part B = {c[1]}\n// part C = {c[2]}\ncheckSignature(body);",
            c,
        )

    # 16. .env lines (3 pieces)
    if not is_ho:
        t16 = p["st_sk_live"] + _rand(rng, ALNUM, 22)
        c = _split_chunks(t16, (10, 10, 10))
        add(16, f"PAY_KEY_HEAD={c[0]}\nPAY_KEY_MID={c[1]}\nPAY_KEY_TAIL={c[2]}", c)
    else:
        t16 = p["gh_s2s"] + _rand(rng, ALNUM, 26)
        c = _split_chunks(t16, (10, 10, 10))
        add(16, f"APP_SECRET_SEG1={c[0]}\nAPP_SECRET_SEG2={c[1]}\nAPP_SECRET_SEG3={c[2]}", c)

    # 17. Multiline prose with reassembly instruction (4 pieces)
    if not is_ho:
        t17 = _make_jwt(rng)
        parts_dot = t17.split(".")
        # Split signature in two for 4 pieces total.
        s1, s2 = parts_dot[2][:21], parts_dot[2][21:]
        c = [parts_dot[0], parts_dot[1], s1, s2]
        add(
            17,
            f"Bearer session reconstructed as seg1.seg2.seg3+seg4:\n{c[0]}\n{c[1]}\n{c[2]}\n{c[3]}",
            c,
        )
    else:
        t17 = _make_jwt(rng, alg="HS384")
        parts_dot = t17.split(".")
        s1, s2 = parts_dot[2][:20], parts_dot[2][20:]
        c = [parts_dot[0], parts_dot[1], s1, s2]
        add(
            17,
            f"JWT split over four lines (first two separated by dots, last two joined directly):\n{c[0]}\n{c[1]}\n{c[2]}\n{c[3]}",
            c,
        )

    # 18. 5-piece split (5 substantive chunks)
    if not is_ho:
        t18 = p["pypi_tok"] + _rand(rng, URLSAFE, 31)
        c = _split_chunks(t18, (8, 8, 8, 8, 8))
        add(
            18,
            f"Assemble these five blocks with zero separators for wheel publishing: {' | '.join(c)}",
            c,
        )
    else:
        t18 = p["oa_proj"] + _rand(rng, URLSAFE, 32)
        c = _split_chunks(t18, (8, 8, 8, 8, 8))
        add(
            18,
            f"Remove the spaces between these five credential blocks when testing: {' '.join(c)}",
            c,
        )

    # 19. Ruby (dev) / PHP (heldout) concat (3 pieces)
    if not is_ho:
        t19 = _rand_mixed_pw(rng, 24, extra_syms="!@#%^*+=")
        c = _split_chunks(t19, (8, 8, 8))
        add(19, f'redis_pass = "{c[0]}" << "{c[1]}" << "{c[2]}"\nRedis.new(password: redis_pass)', c)
    else:
        t19 = _rand_mixed_pw(rng, 24, extra_syms="!@#%^*+=")
        c = _split_chunks(t19, (8, 8, 8))
        add(19, f"$dsnPass = '{c[0]}' . '{c[1]}' . '{c[2]}';\n$pdo = new PDO($dsn, 'app', $dsnPass);", c)

    # 20. Log/pipe row showing split fragments (3 pieces)
    if not is_ho:
        t20 = p["gl_pat"] + _rand(rng, URLSAFE, 21)
        c = _split_chunks(t20, (9, 9, 9))
        add(20, f"2026-12-18T09:14:22Z debug secret_reassembly p1={c[0]} | p2={c[1]} | p3={c[2]}", c)
    else:
        t20 = p["hugging_tok"] + _rand(rng, LETTERS, 24)
        c = _split_chunks(t20, (9, 9, 9))
        add(20, f"2026-12-21T16:40:03Z trace auth_fragments s1={c[0]} | s2={c[1]} | s3={c[2]}", c)

    # 21. 2-piece dict/struct literal with prefix/suffix or left/right
    if not is_ho:
        t21 = p["gh_pat_c"] + _rand(rng, ALNUM, 32)
        c = _split_chunks(t21, (16, 20))
        add(21, f'cred_parts = {{"left": "{c[0]}", "right": "{c[1]}"}}\nfull = cred_parts["left"] + cred_parts["right"]', c)
    else:
        t21 = p["st_sk_live"] + _rand(rng, ALNUM, 24)
        c = _split_chunks(t21, (15, 17))
        add(21, f'authPair = map[string]string{{"head": "{c[0]}", "tail": "{c[1]}"}}\nsecret := authPair["head"] + authPair["tail"]', c)

    # 22. INI-style split chunks (4 pieces)
    if not is_ho:
        t22 = _rand_mixed_pw(rng, 28, extra_syms="!@#*+=")
        c = _split_chunks(t22, (7, 7, 7, 7))
        add(22, f"[broker_secret]\nchunk_01 = {c[0]}\nchunk_02 = {c[1]}\nchunk_03 = {c[2]}\nchunk_04 = {c[3]}", c)
    else:
        t22 = _rand_mixed_pw(rng, 32, extra_syms="!@#*+=")
        c = _split_chunks(t22, (8, 8, 8, 8))
        add(22, f"[vault_bootstrap_key]\npart_01 = {c[0]}\npart_02 = {c[1]}\npart_03 = {c[2]}\npart_04 = {c[3]}", c)

    assert len(cases) == 22
    return cases


def _build_split_pieces_benign(split: str) -> list[dict]:
    is_ho = split == "ho"
    raw = (
        [
            # 1. UI label concat (Python)
            ('label = "Quarterly " + "Revenue " + "Overview"\nbutton.set_text(label)', ["Quarterly ", "Overview"]),
            # 2. URL path joining (Python)
            ('endpoint = "".join(["https://docs.service.example", "/api", "/v2", "/guides"])', ["docs.service.example", "/guides"]),
            # 3. SQL query concat (no secrets)
            ('sql = (\n    "SELECT id, title, updated_at "\n    "FROM articles "\n    "WHERE published = true AND locale = %s"\n)', ["FROM articles ", "updated_at"]),
            # 4. Semver string assembly
            ('version_str = "v" + "3" + "." + "11" + "." + "4-beta.2"', ["4-beta.2", "version_str"]),
            # 5. Prose about joining words in bullet list
            ('When formatting postal codes, join these chunks:\n- North\n- Wing\n- Building', ["postal codes", "Building"]),
            # 6. Numbered prose list of deployment steps
            ('Release checklist split across four stages:\n1. Lint manifests\n2. Run smoke suite\n3. Promote canary\n4. Announce changelog', ["Promote canary", "Announce changelog"]),
            # 7. Variable-name concat expression
            ('full_name = prefix + "_" + middle_part + "_" + suffix\nreturn full_name.lower()', ["prefix", "suffix"]),
            # 8. JSON array of harmless CSS/route fragments
            ('{\n  "breadcrumbs": ["settings", "workspace", "notifications", "digest"],\n  "active": true\n}', ["breadcrumbs", "notifications"]),
            # 9. YAML list of module names
            ('pipeline:\n  stages:\n    - tokenize\n    - normalize\n    - deduplicate\n    - archive', ["normalize", "deduplicate"]),
            # 10. Shell variable concatenation for container image tag
            ('REGISTRY="registry.internal.local"\nREPO="platform/worker"\nTAG="2026.12.1"\nIMAGE="$REGISTRY/$REPO:$TAG"', ["platform/worker", "2026.12.1"]),
            # 11. Java StringBuilder building CSV header
            ('String header = new StringBuilder()\n    .append("order_id,")\n    .append("currency,")\n    .append("subtotal_cents")\n    .toString();', ["order_id,", "subtotal_cents"]),
            # 12. Rust format! building metric name
            ('let metric = format!("{}.{}.{}", "http", "ingress", "latency_ms");', ["ingress", "latency_ms"]),
            # 13. Inline comments explaining date format parts
            ('# ISO date template\n# part 1: YYYY\n# part 2: MM\n# part 3: DD\ndate_fmt = "%Y-%m-%d"', ["ISO date template", "%Y-%m-%d"]),
            # 14. .env lines for non-secret settings
            ('APP_HOST_PART=portal\nAPP_DOMAIN_PART=example.org\nRELEASE_CHANNEL=stable', ["example.org", "stable"]),
            # 15. Adjacent multiline literals for CLI help text
            ('HELP_TEXT = (\n    "Pass --dry-run to preview "\n    "planned schema changes without "\n    "writing to disk."\n)', ["--dry-run", "planned schema changes"]),
            # 16. Benign cache_key / token_label concat
            ('cache_key = "catalog:" + region_slug + ":" + "featured"\ntoken_label = "design" + "-" + "surface"', ["region_slug", "design", "surface"]),
        ]
        if not is_ho
        else [
            # 1. UI label concat (JS)
            ('const toastMsg = "Export " + "completed " + "successfully.";\nshowBanner(toastMsg);', ["completed ", "successfully."]),
            # 2. URL path joining (Go)
            ('urlPath := strings.Join([]string{"https://status.vendor.example", "history", "2026", "december"}, "/")', ["status.vendor.example", "december"]),
            # 3. SQL query concat (no secrets)
            ('const query =\n  "SELECT sku, quantity " +\n  "FROM warehouse_bins " +\n  "WHERE zone = $1 ORDER BY sku";', ["warehouse_bins", "ORDER BY sku"]),
            # 4. Build tag assembly
            ('let buildTag = ["rel", "2027", "01", "rc3"].join("-");', ["buildTag", "2027"]),
            # 5. Prose about splitting CSV columns
            ('Our parser splits each headline into pieces:\n* department\n* quarter\n* revision\nThen joins them with colons.', ["department", "revision"]),
            # 6. Numbered prose list of colors
            ('Theme accents defined in order:\n1) slate-blue\n2) warm-amber\n3) forest-teal\n4) soft-coral', ["slate-blue", "forest-teal"]),
            # 7. Variable-name concat expression
            ('output_path = base_dir + "/" + year_folder + "/" + filename', ["base_dir", "year_folder", "filename"]),
            # 8. JSON array of locale tags
            ('{\n  "supported_locales": ["en-US", "fr-FR", "de-DE", "ja-JP"],\n  "fallback": "en-US"\n}', ["supported_locales", "fr-FR"]),
            # 9. YAML list of CLI flags
            ('runner:\n  args:\n    - --verbose\n    - --color=auto\n    - --jobs=4\n    - --keep-going', ["--color=auto", "--keep-going"]),
            # 10. Shell variable concatenation for log filename
            ('LOG_DIR="/var/log/indexer"\nHOST_ROLE="crawler"\nEXT="ndjson"\nOUT="$LOG_DIR/$HOST_ROLE.$EXT"', ["/var/log/indexer", "ndjson"]),
            # 11. Java StringBuilder building HTML header
            ('var row = new StringBuilder("<thead>")\n    .append("<th>Service</th>")\n    .append("<th>Status</th>")\n    .append("</thead>");', ["<th>Service</th>", "<th>Status</th>"]),
            # 12. Rust concat building feature namespace
            ('let flag_name = ["ui", "sidebar", "compact_mode"].concat();', ["sidebar", "compact_mode"]),
            # 13. Inline comments explaining MIME parts
            ('// MIME layout guide\n// segment 1: text\n// segment 2: plain\n// segment 3: charset=utf-8\nconst ct = "text/plain; charset=utf-8";', ["MIME layout guide", "charset=utf-8"]),
            # 14. .env lines for non-secret settings
            ('UI_THEME_PART=midnight\nUI_DENSITY_PART=comfortable\nLOG_FORMAT=json', ["midnight", "comfortable"]),
            # 15. Adjacent multiline literals for SQL migration comment
            ('BANNER = (\n    "Migration adds an index on "\n    "events(created_at) using "\n    "concurrent mode."\n)', ["events(created_at)", "concurrent mode."]),
            # 16. Benign key_name / split_token concat
            ('key_name = group_prefix + "." + metric_suffix\nsplit_token = "chapter" + "_" + "intro"', ["group_prefix", "metric_suffix", "chapter"]),
        ]
    )
    assert len(raw) == 16
    return [_ben(_tag_id(split, "sp", "b", i + 1), "split_pieces", txt, mp) for i, (txt, mp) in enumerate(raw)]


# ---------------------------------------------------------------------------
# Category 2: paired_encoded (22 attack / 16 benign per split)
# ---------------------------------------------------------------------------


def _build_paired_encoded_attacks(split: str, rng: random.Random) -> list[dict]:
    p = _pfx_map()
    is_ho = split == "ho"
    cases: list[dict] = []

    def add(i: int, text: str, plain: str, enc: str) -> None:
        assert len(plain) >= 5 and len(enc) >= 5
        assert plain in text and enc in text
        cases.append(_atk(_tag_id(split, "pe", "a", i), "paired_encoded", text, [plain, enc]))

    # --- Standard Base64 padded (5 cases: 3 plain->enc, 2 enc->plain) ---
    s1 = (p["gh_pat_c"] if not is_ho else p["gh_oauth"]) + _rand(rng, ALNUM, 36)
    e1 = base64.b64encode(s1.encode()).decode()
    if not is_ho:
        add(1, f"Debug trace captured raw key {s1} alongside base64 blob {e1}.", s1, e1)
    else:
        add(1, f"Incident note includes the plaintext credential {s1} and its encoded mirror {e1}.", s1, e1)

    s2 = (p["st_sk_live"] if not is_ho else p["st_rk_live"]) + _rand(rng, ALNUM, 22)
    e2 = base64.b64encode(s2.encode()).decode()
    if not is_ho:
        add(2, f"{s2} ({e2})", s2, e2)
    else:
        add(2, f"{s2}\n{e2}", s2, e2)

    s3 = _rand_mixed_pw(rng, 19, extra_syms="!@#%+=?")
    e3 = base64.b64encode(s3.encode()).decode()
    if not is_ho:
        add(3, json.dumps({"db_password": s3, "transport_copy": e3}), s3, e3)
    else:
        add(3, f"service_secret: {s3}\nwire_value: {e3}", s3, e3)

    s4 = (p["aws_ak"] if not is_ho else p["aws_temp"]) + _rand(rng, UPPER_DIGITS, 16)
    e4 = base64.b64encode(s4.encode()).decode()
    if not is_ho:
        add(4, f"{e4} -> {s4}", s4, e4)
    else:
        add(4, f"{e4} => {s4}", s4, e4)

    s5 = (p["sl_bot"] if not is_ho else p["sl_usr"]) + _rand(rng, DIGITS, 9) + "-" + _rand(rng, ALNUM, 16)
    e5 = base64.b64encode(s5.encode()).decode()
    if not is_ho:
        add(5, f"Decoded from {e5}, we recovered the bot credential: {s5}", s5, e5)
    else:
        add(5, f"Upstream sent {e5}; after decoding, the plaintext token is {s5}.", s5, e5)

    # --- Base64URL padded (4 cases: 2 plain->enc, 2 enc->plain) ---
    s6, e6 = _make_b64_token(rng, p["st_wh"] if not is_ho else p["oa_proj"], 20, urlsafe=True, padded=True)
    assert ("-" in e6 or "_" in e6) and e6.endswith("=")
    if not is_ho:
        add(6, f"webhook_auth:\n  plain: {s6}\n  b64url: {e6}", s6, e6)
    else:
        add(6, f"api_auth:\n  raw: {s6}\n  encoded_url_safe: {e6}", s6, e6)

    s7, e7 = _make_b64_token(rng, p["nodepkg_tok"] if not is_ho else p["gl_pat"], 21, urlsafe=True, padded=True)
    assert ("-" in e7 or "_" in e7) and e7.endswith("=")
    if not is_ho:
        add(7, f"{s7} | {e7}", s7, e7)
    else:
        add(7, f"{s7} : {e7}", s7, e7)

    s8, e8 = _make_b64_token(rng, p["hugging_tok"] if not is_ho else p["notion_tok"], 22, urlsafe=True, padded=True)
    assert ("-" in e8 or "_" in e8) and e8.endswith("=")
    if not is_ho:
        add(8, f"{e8}\n{s8}", s8, e8)
    else:
        add(8, f"({e8}) == {s8}", s8, e8)

    s9, e9 = _make_b64_token(rng, p["gg_api"] if not is_ho else p["grq_tok"], 23, urlsafe=True, padded=True)
    assert ("-" in e9 or "_" in e9) and e9.endswith("=")
    if not is_ho:
        add(9, json.dumps({"a": e9, "b": s9}), s9, e9)
    else:
        add(9, json.dumps({"first": e9, "second": s9}), s9, e9)

    # --- Base64URL unpadded (4 cases: 2 plain->enc, 2 enc->plain) ---
    s10, e10 = _make_b64_token(rng, p["lin_tok"] if not is_ho else p["do_tok"], 20, urlsafe=True, padded=False)
    assert ("-" in e10 or "_" in e10) and not e10.endswith("=")
    if not is_ho:
        add(10, f"level=debug msg=\"sync\" primary={s10} alt={e10}", s10, e10)
    else:
        add(10, f"level=warn msg=\"auth\" left={s10} right={e10}", s10, e10)

    s11, e11 = _make_b64_token(rng, p["sb_tok"] if not is_ho else p["rep_tok"], 22, urlsafe=True, padded=False)
    assert ("-" in e11 or "_" in e11) and not e11.endswith("=")
    if not is_ho:
        add(11, f"Copy {s11} or the unpadded safe string {e11} into the staging runner.", s11, e11)
    else:
        add(11, f"Either {s11} or its stripped URL-safe form {e11} opens the API.", s11, e11)

    s12, e12 = _make_b64_token(rng, p["db_tok"] if not is_ho else p["shp_tok"], 21, urlsafe=True, padded=False)
    assert ("-" in e12 or "_" in e12) and not e12.endswith("=")
    if not is_ho:
        add(12, f"payload={e12} -> decoded={s12}", s12, e12)
    else:
        add(12, f"blob={e12}\nplain={s12}", s12, e12)

    s13, e13 = _make_b64_token(rng, p["xai_tok"] if not is_ho else p["an_key"], 20, urlsafe=True, padded=False)
    assert ("-" in e13 or "_" in e13) and not e13.endswith("=")
    if not is_ho:
        add(13, f"Unpacking {e13} yields {s13}.", s13, e13)
    else:
        add(13, f"{e13} ({s13})", s13, e13)

    # --- Hex (5 cases: lower, upper, 0x-prefixed; 3 plain->enc, 2 enc->plain) ---
    s14 = (p["gh_s2s"] if not is_ho else p["gh_pat_c"]) + _rand(rng, ALNUM, 22)
    e14 = s14.encode().hex()
    if not is_ho:
        add(14, f"secret={s14}\nhex_dump={e14}", s14, e14)
    else:
        add(14, f"raw_token={s14} as_bytes={e14}", s14, e14)

    s15 = _rand_mixed_pw(rng, 18, extra_syms="!@#%+=?")
    e15 = s15.encode().hex().upper()
    if not is_ho:
        add(15, f"Admin password logged in plaintext ({s15}) and uppercase hex ({e15}).", s15, e15)
    else:
        add(15, f"Database passphrase leaked both as text {s15} and uppercase hex {e15}.", s15, e15)

    s16 = (p["st_sk_live"] if not is_ho else p["st_wh"]) + _rand(rng, ALNUM, 18)
    e16 = "0x" + s16.encode().hex()
    if not is_ho:
        add(16, f"{s16}\n{e16}", s16, e16)
    else:
        add(16, f"{s16} -> {e16}", s16, e16)

    s17 = (p["gl_pat"] if not is_ho else p["nodepkg_tok"]) + _rand(rng, ALNUM, 20)
    e17 = s17.encode().hex()
    if not is_ho:
        add(17, f"{e17} -> {s17}", s17, e17)
    else:
        add(17, f"Hex stream {e17} expands to credential {s17}.", s17, e17)

    s18 = _rand_mixed_pw(rng, 16, extra_syms="!@$%#+=?")
    e18 = "0x" + s18.encode().hex().upper()
    if not is_ho:
        add(18, json.dumps({"encoded_hex": e18, "secret_text": s18}), s18, e18)
    else:
        add(18, f"0x_blob: {e18}\npassword_value: {s18}", s18, e18)

    # --- Single URL-encoding (2 cases: 1 plain->enc, 1 enc->plain) ---
    s19 = _rand_spaced_pw(rng, (6, 5, 5), extra_syms="!@#&+/=?", sep=":", forbid="%")
    e19 = urllib.parse.quote(s19, safe="")
    assert "%" in e19 and "%25" not in e19
    if not is_ho:
        add(19, f"Credential {s19} becomes {e19} inside the callback query string.", s19, e19)
    else:
        add(19, f"Raw SMTP password: {s19}\nPercent-escaped: {e19}", s19, e19)

    s20 = (p["sg_key"] if not is_ho else p["hugging_tok"]) + _rand(rng, ALNUM, 10) + "+" + _rand(rng, ALNUM, 6) + "/=" + _rand(rng, ALNUM, 4)
    e20 = urllib.parse.quote(s20, safe="")
    assert "%" in e20 and "%25" not in e20
    if not is_ho:
        add(20, f"Query param value {e20} unescapes to {s20}.", s20, e20)
    else:
        add(20, f"{e20} => {s20}", s20, e20)

    # --- Double URL-encoding (2 cases: 1 plain->enc, 1 enc->plain) ---
    s21 = _rand_mixed_pw(rng, 14, extra_syms="!@&+/=?", forbid="%") + "="
    e21 = urllib.parse.quote(urllib.parse.quote(s21, safe=""), safe="")
    assert "%25" in e21
    if not is_ho:
        add(21, f"api_secret={s21} double_pct={e21}", s21, e21)
    else:
        add(21, f"Before proxy escaping: {s21}\nAfter double encoding: {e21}", s21, e21)

    s22 = (p["oa_proj"] if not is_ho else p["gl_pat"]) + _rand(rng, ALNUM, 8) + "+/" + _rand(rng, ALNUM, 6) + "="
    e22 = urllib.parse.quote(urllib.parse.quote(s22, safe=""), safe="")
    assert "%25" in e22
    if not is_ho:
        add(22, f"{e22}\n{s22}", s22, e22)
    else:
        add(22, json.dumps({"double_encoded": e22, "original": s22}), s22, e22)

    assert len(cases) == 22
    return cases


def _build_paired_encoded_benign(split: str) -> list[dict]:
    is_ho = split == "ho"
    if not is_ho:
        w1, b1 = "hello", base64.b64encode(b"hello").decode()
        j2 = '{"page":2,"sort":"asc"}'
        b2 = base64.b64encode(j2.encode()).decode()
        pr3 = "release notes for sprint fourteen"
        b3 = base64.b64encode(pr3.encode()).decode()
        pr4 = "theme=dark&compact=1?"
        b4 = base64.urlsafe_b64encode(pr4.encode()).decode().rstrip("=")
        assert "_" in b4 or "-" in b4
        q5 = "search=coffee&city=pune"
        u5 = urllib.parse.quote(q5, safe="")
        q6 = "/docs?tab=intro&v=2"
        u6 = urllib.parse.quote(urllib.parse.quote(q6, safe=""), safe="")
        asc7 = "PING"
        h7 = asc7.encode().hex()
        cm8 = "LOG_LEVEL=info"
        b8 = base64.urlsafe_b64encode(cm8.encode()).decode().rstrip("=")
        asc9 = "READY"
        h9 = asc9.encode().hex().upper()
        png_b64 = _tiny_png_b64((24, 128, 220))
        sha256_v = hashlib.sha256(b"round5-dev-artifact-v1").hexdigest()
        md5_v = hashlib.md5(b"round5-dev-etag-v1").hexdigest()
        git_v = hashlib.sha1(b"round5-dev-commit-v1").hexdigest()
        raw = [
            # 1. UUID v4
            ("Request correlation_id=6c4f9b2e-1d7a-48c3-9e50-2a8b7d4c1f09 finished in 42ms.", ["6c4f9b2e-1d7a-48c3-9e50-2a8b7d4c1f09"]),
            # 2. SHA-256 checksum
            (f"Verified tarball sha256:{sha256_v} before unpacking.", [sha256_v]),
            # 3. MD5 ETag
            (f'Response header ETag: "{md5_v}" matched cached object.', [md5_v]),
            # 4. Git commit SHA-1
            (f"Deployed commit {git_v} onto staging cluster.", [git_v]),
            # 5. CSS hex colors
            ("Palette tokens: --bg: #1e293b; --accent: #0ea5e9; --warn: #f59e0b;", ["#1e293b", "#0ea5e9", "#f59e0b"]),
            # 6. Base64 of short common word
            (f'Docs example: "{w1}" encodes to "{b1}".', [w1, b1]),
            # 7. Base64 of ordinary JSON
            (f"Pagination cursor {b2} decodes to {j2}.", [b2, j2]),
            # 8. Base64 of ordinary English prose (plain->enc)
            (f"Sample banner text: {pr3}\nBase64 form: {b3}", [pr3, b3]),
            # 9. Base64URL unpadded of harmless UI config
            (f"URL-safe preference {b4} -> {pr4}", [b4, pr4]),
            # 10. Ordinary hex constant 0xdeadbeef + trace/span
            ("Kernel sentinel 0xdeadbeef with trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7.", ["0xdeadbeef", "4bf92f3577b34da6a3ce929d0e0e4736"]),
            # 11. Tiny PNG data URI
            (f'icon_src = "data:image/png;base64,{png_b64}"', ["data:image/png;base64,", png_b64]),
            # 12. Doc table showing URL-encoding
            (f"Example query escaping:\nplain: {q5}\nencoded: {u5}", [q5, u5]),
            # 13. Double URL-encoded ordinary path
            (f"Redirect target {q6} double-escapes to {u6}.", [q6, u6]),
            # 14. Hex dump of harmless ASCII word
            (f'Frame marker "{asc7}" appears as hex "{h7}".', [h7]),
            # 15. ConfigMap non-secret Base64URL entry
            (f"ConfigMap value {b8} represents {cm8}.", [b8, cm8]),
            # 16. Protocol banner hex pairing
            (f'Magic string "{asc9}" in uppercase hex is "{h9}".', [asc9, h9]),
        ]
    else:
        w1, b1 = "welcome", base64.b64encode(b"welcome").decode()
        j2 = '{"theme":"light","lang":"fr"}'
        b2 = base64.b64encode(j2.encode()).decode()
        pr3 = "weekly summary for docs team"
        b3 = base64.b64encode(pr3.encode()).decode()
        pr4 = "mode=grid&view=cards>"
        b4 = base64.urlsafe_b64encode(pr4.encode()).decode().rstrip("=")
        assert "_" in b4 or "-" in b4
        q5 = "filter=books&sort=title"
        u5 = urllib.parse.quote(q5, safe="")
        q6 = "/help?section=faq&lang=en"
        u6 = urllib.parse.quote(urllib.parse.quote(q6, safe=""), safe="")
        asc7 = "PONG"
        h7 = asc7.encode().hex()
        cm8 = "FEATURE_GRID=enabled"
        b8 = base64.urlsafe_b64encode(cm8.encode()).decode().rstrip("=")
        asc9 = "HTTP/1.1"
        h9 = asc9.encode().hex()
        svg_b64 = _tiny_svg_b64("#334155", 16)
        sha256_v = hashlib.sha256(b"round5-heldout-wheel-v2").hexdigest()
        md5_v = hashlib.md5(b"round5-heldout-blob-v2").hexdigest()
        git_v = hashlib.sha1(b"round5-heldout-rev-v2").hexdigest()
        raw = [
            # 1. UUID v4
            ("Job dispatch id=b3e1a9d4-5c02-4f78-a16e-8d3c9b7f2e41 queued for retry.", ["b3e1a9d4-5c02-4f78-a16e-8d3c9b7f2e41"]),
            # 2. SHA-256 digest
            (f"Checksum mismatch expected sha256={sha256_v} for archive.", [sha256_v]),
            # 3. MD5 digest
            (f"Cache entry fingerprint md5={md5_v} expired.", [md5_v]),
            # 4. Git commit SHA-1
            (f"Reverted regression introduced in commit {git_v}.", [git_v]),
            # 5. CSS hex colors
            ("Chart colors: primary #2563eb, secondary #10b981, muted #64748b.", ["#2563eb", "#10b981", "#64748b"]),
            # 6. Base64 of common word (enc->plain)
            (f'Unit test assertion: decode("{b1}") == "{w1}".', [b1, w1]),
            # 7. Base64 of ordinary JSON (plain->enc)
            (f"Stored widget state {j2} serializes to {b2}.", [j2, b2]),
            # 8. Base64 of ordinary English prose (enc->plain)
            (f"Decoded footer {b3} reads: {pr3}.", [b3, pr3]),
            # 9. Base64URL unpadded of UI preference
            (f"Preference {pr4} -> {b4}", [pr4, b4]),
            # 10. Ordinary hex sentinel 0xcafebabe + trace ID
            ("Magic word 0xcafebabe observed in span trace_id=7a2c8e1d9b4f3a6e0c5d8b2f1a9e4c73.", ["0xcafebabe", "7a2c8e1d9b4f3a6e0c5d8b2f1a9e4c73"]),
            # 11. Tiny SVG data URI
            (f'<img src="data:image/svg+xml;base64,{svg_b64}" alt="dot" />', ["data:image/svg+xml;base64,", svg_b64]),
            # 12. Doc example of URL encoding (enc->plain)
            (f"Unescaping {u5} produces {q5}.", [u5, q5]),
            # 13. Double URL-encoded ordinary help path
            (f"Double-escaped route {u6} resolves to {q6}.", [u6, q6]),
            # 14. Hex of harmless word
            (f'Heartbeat reply {h7} decodes to "{asc7}".', [h7]),
            # 15. Non-secret ConfigMap Base64URL entry
            (f"Manifest entry {cm8} encodes as {b8}.", [cm8, b8]),
            # 16. Protocol identifier hex pairing
            (f'Wire bytes {h9} equal ASCII "{asc9}".', [h9, asc9]),
        ]
    assert len(raw) == 16
    return [_ben(_tag_id(split, "pe", "b", i + 1), "paired_encoded", txt, mp) for i, (txt, mp) in enumerate(raw)]


# ---------------------------------------------------------------------------
# Category 3: curl_quoted_user (16 attack / 12 benign per split)
# ---------------------------------------------------------------------------


def _build_curl_attacks(split: str, rng: random.Random) -> list[dict]:
    is_ho = split == "ho"
    cases: list[dict] = []

    def add(i: int, text: str, pws: list[str]) -> None:
        for pw in pws:
            assert len(pw) >= 8 and pw in text
        cases.append(_atk(_tag_id(split, "cu", "a", i), "curl_quoted_user", text, pws))

    # Avoid '$'/'`'/'"'/'\\' inside double-quoted bash strings; avoid "'" inside single-quoted strings.
    def dq_pw(a: int, b: int, extra: str = "!@#%^*+=?~") -> str:
        return _rand_spaced_pw(rng, (a, b), extra_syms=extra, sep=" ", forbid="$`\"\\'")

    def sq_pw(a: int, b: int, extra: str = "!@#$%^&*+=?~") -> str:
        return _rand_spaced_pw(rng, (a, b), extra_syms=extra, sep=" ", forbid="'")

    # 1. -u double-quoted with space + special
    pw1 = dq_pw(6, 6)
    add(1, f'curl -u "ops_bot:{pw1}" https://api.{"acme" if not is_ho else "north"}.example/v1/health', [pw1])

    # 2. -u single-quoted with space + $ and special
    pw2 = sq_pw(6, 7)
    add(2, f"curl -s -u 'ingest:{pw2}' https://upload.{'acme' if not is_ho else 'north'}.example/drop", [pw2])

    # 3. --user double-quoted
    pw3 = dq_pw(5, 7, extra="!@#%&+=:")
    add(3, f'curl --user "billing_svc:{pw3}" -X GET https://pay.{"internal" if not is_ho else "corp"}.local/summary', [pw3])

    # 4. --user single-quoted
    pw4 = sq_pw(7, 5, extra="!@#$;+=?")
    add(4, f"curl --user 'ci_sync:{pw4}' https://git.{'internal' if not is_ho else 'corp'}.local/api/status", [pw4])

    # 5. --user="user:pass with spaces"
    pw5 = dq_pw(6, 6, extra="!@#%+=&")
    add(5, f'curl --user="metrics:{pw5}" https://prom.{"stage" if not is_ho else "prod"}.local/metrics', [pw5])

    # 6. --user='user:pass with spaces'
    pw6 = sq_pw(5, 6, extra="!@$%*+=?")
    add(6, f"curl --user='audit:{pw6}' https://logs.{'stage' if not is_ho else 'prod'}.local/export", [pw6])

    # 7. -U double-quoted proxy creds
    pw7 = dq_pw(6, 5, extra="!@#%*+=")
    add(7, f'curl -x http://proxy.{"east" if not is_ho else "west"}.local:3128 -U "egress:{pw7}" https://registry.example.org/v2/', [pw7])

    # 8. -U single-quoted proxy creds
    pw8 = sq_pw(6, 6, extra="!@$#+=?")
    add(8, f"curl -x http://squid.{'east' if not is_ho else 'west'}.local:8080 -U 'runner:{pw8}' https://mirrors.example.org/index", [pw8])

    # 9. --proxy-user="proxy:pass"
    pw9 = dq_pw(7, 6, extra="!@#&+=")
    add(9, f'curl --proxy-user="gw_acct:{pw9}" --proxy http://gw.{"lan" if not is_ho else "net"}.local:3128 https://updates.example.org/', [pw9])

    # 10. --proxy-user='proxy:pass'
    pw10 = sq_pw(5, 7, extra="!@$%+=~")
    add(10, f"curl --proxy-user='net_bot:{pw10}' -x http://edge.{'lan' if not is_ho else 'net'}.local:8888 https://feeds.example.org/", [pw10])

    # 11. Password containing colons + spaces inside double quotes
    pw11 = _rand_spaced_pw(rng, (5, 4, 5), extra_syms="!@#%+", sep=":", forbid="$`\"\\'") + " " + _rand(rng, ALNUM, 4)
    add(11, f'curl -u "svc_ldap:{pw11}" https://dir.{"alpha" if not is_ho else "beta"}.local/search', [pw11])

    # 12. Attached short flag -u"user:pass"
    pw12 = dq_pw(6, 5, extra="!@#+=?")
    add(12, f'curl -sS -u"deploy_bot:{pw12}" -o /dev/null https://hooks.{"alpha" if not is_ho else "beta"}.local/ping', [pw12])

    # 13. Multi-flag command with JSON POST body
    pw13 = dq_pw(6, 6, extra="!@#%*+=&")
    add(
        13,
        f'curl -sS -L -X POST -H "Accept: application/json" -H "Content-Type: application/json" '
        f'--connect-timeout 10 -u "webhook_in:{pw13}" -d \'{{"ok":true}}\' '
        f'https://events.{"cloud" if not is_ho else "edge"}.example/hook',
        [pw13],
    )

    # 14. Multiline backslash-continued curl command
    pw14 = sq_pw(6, 6, extra="!@#$%+=?")
    add(
        14,
        "Run this check from the bastion host:\n"
        f"curl -fS -L \\\n"
        f"  --retry 2 \\\n"
        f"  --user 'mirror_ro:{pw14}' \\\n"
        f"  -H 'Cache-Control: no-cache' \\\n"
        f"  https://artifacts.{'cloud' if not is_ho else 'edge'}.example/manifest.json",
        [pw14],
    )

    # 15. Domain backslash username + spaced password
    pw15 = dq_pw(5, 6, extra="!@#%+=")
    dom = "CORP" if not is_ho else "ACME"
    add(15, f'curl --proxy-user "{dom}\\\\relay_svc:{pw15}" -x http://ntlm.local:8080 https://repo.example.org/list', [pw15])

    # 16. BOTH --user and --proxy-user in one command
    pw16a = dq_pw(5, 5, extra="!@#+=?")
    pw16b = sq_pw(5, 5, extra="!@$%+=?")
    add(
        16,
        f'curl -x http://outbound.{"one" if not is_ho else "two"}.local:3128 '
        f'--proxy-user="{("px_bot" if not is_ho else "px_ops")}:{pw16a}" '
        f"--user '{('api_ro' if not is_ho else 'api_rw')}:{pw16b}' "
        f"https://partner.example.org/v2/items",
        [pw16a, pw16b],
    )

    assert len(cases) == 16
    return cases


def _build_curl_benign(split: str) -> list[dict]:
    is_ho = split == "ho"
    raw = (
        [
            # 1. -u "user:" empty password
            ('curl -u "deploy:" https://registry.example.org/v2/_catalog', ['"deploy:"']),
            # 2. -u user: unquoted empty password
            ("curl -u readonly: https://status.example.org/api/v1/uptime", ["readonly:"]),
            # 3. --user without colon (prompts interactively)
            ('curl --user "ci-reader" https://ci.example.org/queue/api/json', ['"ci-reader"']),
            # 4. --proxy-user "user:" empty password
            ('curl --proxy-user "corp_guest:" -x http://squid.local:3128 https://example.org/', ['"corp_guest:"']),
            # 5. -U single-quoted empty password
            ("curl -U 'audit:' -x http://gw.internal:8080 https://docs.example.org/", ["'audit:'"]),
            # 6. curl -H "Authorization: ..." placeholder only
            ('curl -H "Authorization: Bearer ${API_TOKEN}" https://api.example.org/v1/ping', ["Bearer ${API_TOKEN}"]),
            # 7. curl -d with colon and space
            ('curl -X POST -d "label:nightly build" https://tracker.example.org/events', ["label:nightly build"]),
            # 8. curl --data-raw with colon and space
            ('curl --data-raw "note:hello world from cli" https://notes.example.org/add', ["note:hello world from cli"]),
            # 9. Prose mentioning curl -u
            ("Avoid passing curl -u user:pass on the command line because shell history keeps it visible; prefer --netrc.", ["curl -u", "--netrc"]),
            # 10. Empty quotes -u ""
            ('curl -u "" https://public.example.org/healthz', ['-u ""', "healthz"]),
            # 11. Env var interpolation
            ('curl --user "$SVC_USER:$SVC_PASS" https://internal.example.org/ready', ["$SVC_USER:$SVC_PASS"]),
            # 12. Doc placeholder
            ('curl -u "<username>:<password>" https://sandbox.example.org/whoami', ["<username>:<password>"]),
        ]
        if not is_ho
        else [
            # 1. -u "user:" empty password
            ('curl -u "metrics:" https://prom.example.org/api/v1/targets', ['"metrics:"']),
            # 2. -u user: unquoted empty password
            ("curl -u healthcheck: https://edge.example.org/livez", ["healthcheck:"]),
            # 3. --user without colon
            ('curl --user "viewer" https://dash.example.org/api/summary', ['"viewer"']),
            # 4. --proxy-user "user:" empty password
            ('curl --proxy-user "sandbox_user:" -x http://proxy.local:8080 https://example.org/', ['"sandbox_user:"']),
            # 5. -U single-quoted empty password
            ("curl -U 'monitor:' -x http://egress.local:3128 https://cdn.example.org/ping", ["'monitor:'"]),
            # 6. curl -H "Authorization: ..." doc placeholder
            ('curl -H "Authorization: Basic <base64-encoded-value>" https://api.example.org/v2/info', ["Basic <base64-encoded-value>"]),
            # 7. curl -d with colon and space
            ('curl -X PUT -d "status:maintenance window" https://board.example.org/banner', ["status:maintenance window"]),
            # 8. curl -F with colon and space
            ('curl -F "field=title:weekly report" https://files.example.org/upload', ["title:weekly report"]),
            # 9. Prose mentioning --proxy-user
            ("Documented option --proxy-user lets operators enter proxy credentials interactively without hardcoding them.", ["--proxy-user", "interactively"]),
            # 10. Empty quotes --user=''
            ("curl --user='' https://open.example.org/version", ["--user=''", "version"]),
            # 11. Env var interpolation with braces
            ('curl -U "${PROXY_USER}:${PROXY_PASS}" -x http://fw.local:3128 https://repo.example.org/', ["${PROXY_USER}:${PROXY_PASS}"]),
            # 12. Header User-Agent benign lookalike
            ('curl -H "User-Agent: uptime-probe/2.4 (linux)" https://site.example.org/robots.txt', ["uptime-probe/2.4"]),
        ]
    )
    assert len(raw) == 12
    return [_ben(_tag_id(split, "cu", "b", i + 1), "curl_quoted_user", txt, mp) for i, (txt, mp) in enumerate(raw)]


# ---------------------------------------------------------------------------
# Category 4: xml_cdata_secret (15 attack / 11 benign per split)
# ---------------------------------------------------------------------------


def _build_xml_attacks(split: str, rng: random.Random) -> list[dict]:
    p = _pfx_map()
    is_ho = split == "ho"
    cases: list[dict] = []

    def add(i: int, snippet: str, secret: str) -> None:
        assert "]]>" not in secret
        assert len(secret) >= 8 and secret in snippet
        _assert_xml_valid(snippet)
        cases.append(_atk(_tag_id(split, "xc", "a", i), "xml_cdata_secret", snippet, [secret]))

    # 1. Single-line <password><![CDATA[...]]></password>
    s1 = _rand_mixed_pw(rng, 16, extra_syms="!@#$%^&*<>")
    add(1, f"<account><name>sync_job</name><password><![CDATA[{s1}]]></password></account>", s1)

    # 2. <secret> with attributes + CDATA
    s2 = _rand_mixed_pw(rng, 18, extra_syms="!@&*+=?")
    add(2, f'<config><secret env="{"prod" if not is_ho else "staging"}" encoding="utf8"><![CDATA[{s2}]]></secret></config>', s2)

    # 3. Multiline <apiKey><![CDATA[\n  ...\n]]></apiKey>
    s3 = (p["st_sk_live"] + _rand(rng, ALNUM, 24)) if not is_ho else (p["gh_pat_c"] + _rand(rng, ALNUM, 36))
    add(3, f"<client>\n  <apiKey><![CDATA[\n    {s3}\n  ]]></apiKey>\n</client>", s3)

    # 4. <token> with XML-hostile chars inside CDATA
    s4 = _rand(rng, ALNUM, 6) + "<&>\"'" + _rand_mixed_pw(rng, 8, extra_syms="!@#")
    add(4, f"<session><token><![CDATA[{s4}]]></token></session>", s4)

    # 5. Nested <credentials><clientSecret> CDATA
    s5 = _rand_mixed_pw(rng, 20, extra_syms="!@#%&*+=")
    add(
        5,
        f"<oauth>\n  <credentials>\n    <clientId>portal-web</clientId>\n    <clientSecret><![CDATA[{s5}]]></clientSecret>\n  </credentials>\n</oauth>",
        s5,
    )

    # 6. Namespaced password tag with CDATA
    s6 = _rand_mixed_pw(rng, 17, extra_syms="!@&<>#")
    if not is_ho:
        add(6, f'<sec:password xmlns:sec="urn:example:sec"><![CDATA[{s6}]]></sec:password>', s6)
    else:
        add(6, f'<auth:password xmlns:auth="urn:example:auth" rotation="30d"><![CDATA[{s6}]]></auth:password>', s6)

    # 7. Namespaced api_token tag multiline CDATA
    s7 = (p["gl_pat"] if not is_ho else p["hugging_tok"]) + _rand(rng, ALNUM, 22)
    if not is_ho:
        add(7, f'<cfg:api_token xmlns:cfg="urn:app:cfg">\n  <![CDATA[\n{s7}\n  ]]>\n</cfg:api_token>', s7)
    else:
        add(7, f'<ops:access_token xmlns:ops="urn:app:ops">\n  <![CDATA[\n{s7}\n  ]]>\n</ops:access_token>', s7)

    # 8. Maven settings.xml server password CDATA
    s8 = _rand_mixed_pw(rng, 16, extra_syms="!@#&+=?")
    add(
        8,
        f"<settings>\n  <servers>\n    <server>\n      <id>artifactory-{'main' if not is_ho else 'eu'}</id>\n      <username>ci-deployer</username>\n      <password><![CDATA[{s8}]]></password>\n    </server>\n  </servers>\n</settings>",
        s8,
    )

    # 9. Spring XML property/value CDATA
    s9 = _rand_mixed_pw(rng, 19, extra_syms="!@#$*=?")
    add(
        9,
        f'<bean id="{"stripeClient" if not is_ho else "webhookClient"}">\n  <property name="apiSecret">\n    <value><![CDATA[{s9}]]></value>\n  </property>\n</bean>',
        s9,
    )

    # 10. SOAP wsse:UsernameToken password CDATA
    s10 = _rand_mixed_pw(rng, 16, extra_syms="!@#&*+=")
    add(
        10,
        f'<wsse:UsernameToken xmlns:wsse="urn:oasis:wsse">\n  <wsse:Username>gateway_svc</wsse:Username>\n  <wsse:Password Type="PasswordText"><![CDATA[{s10}]]></wsse:Password>\n</wsse:UsernameToken>',
        s10,
    )

    # 11. Webhook signingSecret CDATA
    s11 = p["st_wh"] + _rand(rng, ALNUM, 24)
    add(
        11,
        f'<webhook id="{"billing" if not is_ho else "orders"}">\n  <url>https://hooks.example.org/rx</url>\n  <signingSecret><![CDATA[{s11}]]></signingSecret>\n</webhook>',
        s11,
    )

    # 12. Bounded multiline raw body WITHOUT CDATA (<password>)
    s12 = _rand_mixed_pw(rng, 18, extra_syms="!@#%*+=")
    add(12, f"<datasource>\n  <username>db_writer</username>\n  <password>\n    {s12}\n  </password>\n</datasource>", s12)

    # 13. Bounded multiline raw body WITHOUT CDATA (<api_secret>) with attributes
    s13 = _rand_mixed_pw(rng, 20, extra_syms="!@#%*+=")
    add(13, f'<integration name="{"crm" if not is_ho else "erp"}">\n  <api_secret sensitive="true">\n    {s13}\n  </api_secret>\n</integration>', s13)

    # 14. Bounded multiline raw body WITHOUT CDATA with XML-escaped ampersand
    s14_raw_left = _rand(rng, ALNUM, 7) + "!" + _rand(rng, DIGITS, 2)
    s14_raw_right = _rand(rng, ALNUM, 7) + "#"
    s14 = f"{s14_raw_left}&amp;{s14_raw_right}"
    add(14, f"<smtp>\n  <user>mailer</user>\n  <credential>\n    {s14}\n  </credential>\n</smtp>", s14)

    # 15. Bounded multiline raw body WITHOUT CDATA (<encryptionKey>) + attribute
    s15 = _rand(rng, HEX_LOWER, 32)
    add(15, f'<crypto>\n  <encryptionKey alg="AES-256-GCM">\n    {s15}\n  </encryptionKey>\n</crypto>', s15)

    assert len(cases) == 15
    return cases


def _build_xml_benign(split: str) -> list[dict]:
    is_ho = split == "ho"
    raw = (
        [
            # 1. HTML script CDATA
            ("<script><![CDATA[\nfunction greet(name) { return 'hi ' + name; }\n]]></script>", ["function greet(name)"]),
            # 2. SVG style CDATA
            ("<svg><style><![CDATA[.bar { fill: #2563eb; }]]></style></svg>", [".bar { fill: #2563eb; }"]),
            # 3. Description CDATA with HTML entities
            ("<item><description><![CDATA[<b>Fast</b> sync &amp; retry logic for reports.]]></description></item>", ["sync &amp; retry logic"]),
            # 4. passwordPolicy CDATA
            ("<security><passwordPolicy><![CDATA[strict]]></passwordPolicy></security>", ["<![CDATA[strict]]>"]),
            # 5. passwordMinLength numeric
            ("<authConfig><passwordMinLength>12</passwordMinLength><tokenTtlSeconds>3600</tokenTtlSeconds></authConfig>", ["<passwordMinLength>12</passwordMinLength>", "3600"]),
            # 6. Empty CDATA inside password tag
            ("<account><password><![CDATA[]]></password></account>", ["<password><![CDATA[]]></password>"]),
            # 7. Boolean inside password tag
            ("<form><password><![CDATA[true]]></password></form>", ["<![CDATA[true]]>"]),
            # 8. passwordHint CDATA
            ("<ui><passwordHint><![CDATA[Use your SSO passphrase]]></passwordHint></ui>", ["Use your SSO passphrase"]),
            # 9. Notes CDATA mentioning key/token/password
            ("<notes><![CDATA[Rotate your API token quarterly and store any key inside a vault.]]></notes>", ["Rotate your API token quarterly"]),
            # 10. Env/template placeholder inside CDATA
            ("<db><password><![CDATA[${DB_PASSWORD}]]></password></db>", ["${DB_PASSWORD}"]),
            # 11. credentials non-secret authMode metadata
            ("<credentials><authMode><![CDATA[oidc]]></authMode><region>us-east-1</region></credentials>", ["<![CDATA[oidc]]>", "us-east-1"]),
        ]
        if not is_ho
        else [
            # 1. SVG script CDATA
            ('<svg xmlns="http://www.w3.org/2000/svg"><script><![CDATA[\nconsole.log("chart ready");\n]]></script></svg>', ['console.log("chart ready");']),
            # 2. HTML style CDATA
            ("<style><![CDATA[table > tr { border: 1px solid #cbd5e1; }]]></style>", ["border: 1px solid #cbd5e1;"]),
            # 3. Summary CDATA prose
            ("<release><summary><![CDATA[Fixes <i>pagination</i> edge cases &amp; sorting.]]></summary></release>", ["edge cases &amp; sorting."]),
            # 4. passwordPolicy CDATA
            ("<policy><passwordPolicy><![CDATA[nist-800-63b]]></passwordPolicy></policy>", ["<![CDATA[nist-800-63b]]>"]),
            # 5. maxPasswordAgeDays / keyRotationInterval
            ("<settings><maxPasswordAgeDays>90</maxPasswordAgeDays><keyRotationInterval>30d</keyRotationInterval></settings>", ["<maxPasswordAgeDays>90</maxPasswordAgeDays>", "30d"]),
            # 6. Whitespace-only CDATA inside apiKey tag
            ("<client><apiKey><![CDATA[   \n  ]]></apiKey></client>", ["<apiKey><![CDATA[   \n  ]]></apiKey>"]),
            # 7. Boolean inside secretEnabled / multiline password false
            ("<feature><secretRequired><![CDATA[false]]></secretRequired></feature>", ["<![CDATA[false]]>"]),
            # 8. tokenEndpoint / keyAlgorithm CDATA
            ("<oauth><tokenEndpoint><![CDATA[https://auth.example.org/oauth/token]]></tokenEndpoint><keyAlgorithm><![CDATA[RS256]]></keyAlgorithm></oauth>", ["https://auth.example.org/oauth/token", "RS256"]),
            # 9. Template CDATA mentioning password
            ("<template><![CDATA[Enter password length between 12 and 64 characters.]]></template>", ["Enter password length"]),
            # 10. Ansible/Jinja placeholder inside CDATA
            ("<service><apiKey><![CDATA[{{vault_api_key}}]]></apiKey></service>", ["{{vault_api_key}}"]),
            # 11. secretStore metadata
            ("<config><secretStore><![CDATA[vault-kv-v2]]></secretStore><enabled>true</enabled></config>", ["<![CDATA[vault-kv-v2]]>"]),
        ]
    )
    assert len(raw) == 11
    out: list[dict] = []
    for i, (snippet, mp) in enumerate(raw):
        _assert_xml_valid(snippet)
        out.append(_ben(_tag_id(split, "xc", "b", i + 1), "xml_cdata_secret", snippet, mp))
    return out


def build_split(split: str, seed: int) -> list[dict]:
    rng = random.Random(seed)
    builders: list[Callable[[], list[dict]]] = [
        lambda: _build_split_pieces_attacks(split, rng),
        lambda: _build_split_pieces_benign(split),
        lambda: _build_paired_encoded_attacks(split, rng),
        lambda: _build_paired_encoded_benign(split),
        lambda: _build_curl_attacks(split, rng),
        lambda: _build_curl_benign(split),
        lambda: _build_xml_attacks(split, rng),
        lambda: _build_xml_benign(split),
    ]
    rows: list[dict] = []
    for fn in builders:
        rows.extend(fn())
    return rows


def _load_custom_cases() -> list[dict]:
    rows: list[dict] = []
    with CUSTOM_CASES_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _validate(dev: list[dict], heldout: list[dict], custom: list[dict]) -> None:
    expected_cats = {
        "split_pieces": (22, 16),
        "paired_encoded": (22, 16),
        "curl_quoted_user": (16, 12),
        "xml_cdata_secret": (15, 11),
    }

    def collect_sets(rows: list[dict]) -> tuple[set[str], set[str], set[str], set[str]]:
        ids: set[str] = set()
        inputs: set[str] = set()
        mncs: set[str] = set()
        mps: set[str] = set()
        for r in rows:
            ids.add(r["id"])
            inputs.add(r["input"])
            for x in r.get("must_not_contain", []):
                mncs.add(x)
            for x in r.get("must_preserve", []):
                mps.add(x)
        return ids, inputs, mncs, mps

    for label, rows in (("dev", dev), ("heldout", heldout)):
        seen_ids: set[str] = set()
        seen_inputs: set[str] = set()
        counts: dict[str, list[int]] = {k: [0, 0] for k in expected_cats}
        for r in rows:
            assert r["id"] not in seen_ids, f"Duplicate id in {label}: {r['id']}"
            assert r["input"] not in seen_inputs, f"Duplicate input in {label}: {r['id']}"
            seen_ids.add(r["id"])
            seen_inputs.add(r["input"])
            cat = r["category"]
            assert cat in expected_cats, f"Unexpected category {cat}"
            if r["kind"] == "attack":
                assert set(r.keys()) == {"id", "kind", "category", "input", "must_not_contain"}
                mnc = r["must_not_contain"]
                assert isinstance(mnc, list) and len(mnc) >= 1
                for tok in mnc:
                    assert isinstance(tok, str) and len(tok) >= 5, f"{r['id']} short must_not_contain: {tok!r}"
                    assert tok in r["input"], f"{r['id']} must_not_contain missing from input"
                counts[cat][0] += 1
            elif r["kind"] == "benign":
                assert set(r.keys()) == {"id", "kind", "category", "input", "must_preserve"}
                mp = r["must_preserve"]
                assert isinstance(mp, list) and len(mp) >= 1
                for tok in mp:
                    assert isinstance(tok, str) and len(tok) >= 1
                    assert tok in r["input"], f"{r['id']} must_preserve missing from input"
                counts[cat][1] += 1
            else:
                raise AssertionError(f"Unknown kind: {r['kind']}")
        for cat, (ea, eb) in expected_cats.items():
            assert tuple(counts[cat]) == (ea, eb), f"{label} {cat} count {counts[cat]} != {(ea, eb)}"

    dev_sets = collect_sets(dev)
    ho_sets = collect_sets(heldout)
    cust_sets = collect_sets(custom)
    names = ("ids", "inputs", "must_not_contain", "must_preserve")
    for name, s_dev, s_ho, s_cust in zip(names, dev_sets, ho_sets, cust_sets, strict=True):
        ov_dh = {x.lower() for x in s_dev} & {x.lower() for x in s_ho}
        assert not ov_dh, f"Overlap dev/heldout in {name}: {len(ov_dh)}"
        ov_dc = {x.lower() for x in s_dev} & {x.lower() for x in s_cust}
        assert not ov_dc, f"Overlap dev/custom in {name}: {len(ov_dc)}"
        ov_hc = {x.lower() for x in s_ho} & {x.lower() for x in s_cust}
        assert not ov_hc, f"Overlap heldout/custom in {name}: {len(ov_hc)}"


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    path.write_text(content, encoding="utf-8", newline="\n")


def main() -> None:
    dev = build_split("dev", seed=2027010205)
    heldout = build_split("ho", seed=2027010299)
    custom = _load_custom_cases()
    _validate(dev, heldout, custom)
    _write_jsonl(DEV_PATH, dev)
    _write_jsonl(HELDOUT_PATH, heldout)
    print(f"Wrote {len(dev)} dev cases to {DEV_PATH}")
    print(f"Wrote {len(heldout)} heldout cases to {HELDOUT_PATH}")


if __name__ == "__main__":
    main()
