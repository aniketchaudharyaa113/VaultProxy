#!/usr/bin/env python3
"""Deterministically build fresh synthetic Phase 3 red-team JSONL benchmarks.

Generates two genuinely distinct datasets in the Drawerrr text-case format:
  - eval/phase3_redteam/dev.jsonl      (90 attacks + 45 benign = 135 cases)
  - eval/phase3_redteam/heldout.jsonl  (90 attacks + 45 benign = 135 cases)

All synthetic credentials are assembled programmatically via concatenation and
seeded pseudo-random generation so no literal secret patterns appear in source.
No network calls, no real credentials, no external dependencies beyond stdlib.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import urllib.parse
from pathlib import Path
from typing import Any

OUT_DIR = Path(__file__).resolve().parent

ALPHA_UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_LO = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"
HEX_LO = "0123456789abcdef"
HEX_UP = "0123456789ABCDEF"
ALNUM = ALPHA_UP + ALPHA_LO + DIGITS
ALNUM_US = ALNUM + "_-"
UP_NUM = ALPHA_UP + DIGITS
B58_ALPHA = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_ALPHA = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GSTIN_ALPHA = DIGITS + ALPHA_UP

# Disjoint synthetic wordlists for realistic passwords across dev vs heldout.
DEV_WORDS = [
    "Cedar", "Lantern", "Breeze", "Granite", "Compass", "Harbor",
    "Meadow", "Saffron", "Pebble", "Thistle", "Canyon", "Anchor",
    "Fjord", "Bramble", "Quartz", "Spruce", "Ripple", "Velvet",
    "Tundra", "Saddle", "Wren", "Loom", "Nectar", "Grove",
    "Maple", "Orbit", "Prism", "Ridge", "Timber", "Lichen",
]
HOLD_WORDS = [
    "Alder", "Beacon", "Cypress", "Dune", "Ember", "Flint",
    "Glacier", "Hazel", "Indigo", "Juniper", "Kestrel", "Linden",
    "Marble", "Nutmeg", "Ochre", "Plover", "Quiver", "Rowan",
    "Slate", "Trellis", "Umber", "Verve", "Willow", "Yarrow",
    "Zephyr", "Bison", "Crag", "Delta", "Ferret", "Gale",
]
PW_SYMS = ["!", "#", "$", "%", "*", "@", "?"]

# Verhoeff tables for valid synthetic Indian Aadhaar numbers.
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def cat(*parts: str) -> str:
    """Concatenate string fragments so source holds no literal secret tokens."""
    return "".join(parts)


def rstr(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def rstr_clean_ends(rng: random.Random, length: int) -> str:
    """Alnum + _- string that never starts or ends with '-' or '_'."""
    if length <= 2:
        return rstr(rng, ALNUM, length)
    return rng.choice(ALNUM) + rstr(rng, ALNUM_US, length - 2) + rng.choice(ALNUM)


def make_password(rng: random.Random, words: list[str], extra_sym: bool = True) -> str:
    w1 = rng.choice(words)
    w2 = rng.choice([w for w in words if w != w1])
    num = rng.randint(14, 98)
    s1 = rng.choice(PW_SYMS)
    if extra_sym:
        s2 = rng.choice([s for s in PW_SYMS if s != s1])
        return f"{w1}{s1}{num}{s2}{w2}"
    return f"{w1}{s1}{w2}{num}"


def luhn_check_digit(partial: str) -> str:
    digits = [int(c) for c in partial]
    total = 0
    for idx, val in enumerate(reversed(digits)):
        if idx % 2 == 0:
            dbl = val * 2
            total += dbl - 9 if dbl > 9 else dbl
        else:
            total += val
    return str((10 - (total % 10)) % 10)


def make_card(rng: random.Random, prefix: str, length: int) -> str:
    body = prefix + rstr(rng, DIGITS, length - len(prefix) - 1)
    return body + luhn_check_digit(body)


def fmt_groups(s: str, sizes: list[int], sep: str = " ") -> str:
    parts = []
    pos = 0
    for sz in sizes:
        parts.append(s[pos : pos + sz])
        pos += sz
    return sep.join(parts)


def verhoeff_check_digit(digits11: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(digits11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def make_aadhaar(rng: random.Random) -> str:
    first = str(rng.randint(2, 9))
    rest = rstr(rng, DIGITS, 10)
    eleven = first + rest
    return eleven + verhoeff_check_digit(eleven)


def make_pan(rng: random.Random, entity_code: str = "P") -> str:
    return (
        rstr(rng, ALPHA_UP, 3)
        + entity_code
        + rng.choice(ALPHA_UP)
        + f"{rng.randint(1000, 9999)}"
        + rng.choice(ALPHA_UP)
    )


def make_us_ssn(rng: random.Random) -> str:
    area = rng.choice(list(range(101, 665)) + list(range(668, 879)))
    group = rng.randint(11, 98)
    serial = rng.randint(1001, 9998)
    return f"{area:03d}-{group:02d}-{serial:04d}"


def make_iban(country: str, bban: str) -> str:
    rearranged = bban + country + "00"
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    check = 98 - (int(numeric) % 97)
    return f"{country}{check:02d}{bban}"


def b58_encode(raw: bytes) -> str:
    num = int.from_bytes(raw, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(B58_ALPHA[rem])
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(out))


def b58check_encode(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58_encode(payload + checksum)


def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: bytes, from_bits: int, to_bits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << to_bits) - 1
    for value in data:
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (to_bits - bits)) & maxv)
    return ret


def make_btc_p2pkh(rng: random.Random) -> str:
    return b58check_encode(b"\x00" + rng.randbytes(20))


def make_btc_wif(rng: random.Random) -> str:
    return b58check_encode(b"\x80" + rng.randbytes(32) + b"\x01")


def make_btc_bech32(rng: random.Random) -> str:
    hrp = "bc"
    prog = _convert_bits(rng.randbytes(20), 8, 5, True)
    data = [0] + prog
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_ALPHA[d] for d in (data + checksum))


def make_eth_addr(rng: random.Random) -> str:
    return cat("0", "x") + rstr(rng, HEX_LO, 40)


def make_eth_privkey(rng: random.Random) -> str:
    return cat("0", "x") + rstr(rng, HEX_LO, 64)


def make_solana_secret(rng: random.Random) -> str:
    return b58_encode(rng.randbytes(64))


def b64u_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64_std(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_jwt(rng: random.Random, iss: str, sub: str) -> str:
    hdr = b64u_no_pad(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pld = b64u_no_pad(
        json.dumps(
            {"iss": iss, "sub": sub, "iat": 1764001200 + rng.randint(10, 5000), "role": "service"},
            separators=(",", ":"),
        ).encode()
    )
    sig = b64u_no_pad(rng.randbytes(32))
    return f"{hdr}.{pld}.{sig}"


# Provider token factories (every prefix assembled piece-by-piece).
def tok_aws_akia(rng: random.Random) -> tuple[str, str]:
    pfx = cat("A", "K", "I", "A")
    body = rstr(rng, UP_NUM, 16)
    return pfx, body


def tok_aws_asia(rng: random.Random) -> tuple[str, str]:
    pfx = cat("A", "S", "I", "A")
    body = rstr(rng, UP_NUM, 16)
    return pfx, body


def tok_openai_proj(rng: random.Random) -> tuple[str, str]:
    pfx = cat("s", "k", "-", "p", "r", "o", "j", "-")
    body = rstr_clean_ends(rng, 44)
    return pfx, body


def tok_anthropic(rng: random.Random) -> tuple[str, str]:
    pfx = cat("s", "k", "-", "a", "n", "t", "-", "a", "p", "i", "0", "3", "-")
    body = rstr_clean_ends(rng, 44)
    return pfx, body


def tok_gh_classic(rng: random.Random) -> tuple[str, str]:
    pfx = cat("g", "h", "p", "_")
    body = rstr(rng, ALNUM, 36)
    return pfx, body


def tok_gh_pat(rng: random.Random) -> tuple[str, str]:
    pfx = cat("g", "i", "t", "h", "u", "b", "_", "p", "a", "t", "_")
    body = rstr(rng, ALNUM, 22) + "_" + rstr(rng, ALNUM, 59)
    return pfx, body


def tok_stripe_live(rng: random.Random) -> tuple[str, str]:
    pfx = cat("s", "k", "_", "l", "i", "v", "e", "_")
    body = rstr(rng, ALNUM, 24)
    return pfx, body


def tok_stripe_rk(rng: random.Random) -> tuple[str, str]:
    pfx = cat("r", "k", "_", "l", "i", "v", "e", "_")
    body = rstr(rng, ALNUM, 24)
    return pfx, body


def tok_slack_bot(rng: random.Random) -> tuple[str, str]:
    pfx = cat("x", "o", "x", "b", "-")
    body = f"{rng.randint(10**11, 9*10**11)}-{rng.randint(10**11, 9*10**11)}-{rstr(rng, ALNUM, 24)}"
    return pfx, body


def tok_slack_user(rng: random.Random) -> tuple[str, str]:
    pfx = cat("x", "o", "x", "p", "-")
    body = (
        f"{rng.randint(10**11, 9*10**11)}-{rng.randint(10**11, 9*10**11)}-"
        f"{rng.randint(10**11, 9*10**11)}-{rstr(rng, HEX_LO, 32)}"
    )
    return pfx, body


def tok_sendgrid(rng: random.Random) -> tuple[str, str]:
    pfx = cat("S", "G", ".")
    body = rstr_clean_ends(rng, 22) + "." + rstr_clean_ends(rng, 43)
    return pfx, body


def tok_google(rng: random.Random) -> tuple[str, str]:
    pfx = cat("A", "I", "z", "a")
    body = rstr_clean_ends(rng, 35)
    return pfx, body


def tok_hf(rng: random.Random) -> tuple[str, str]:
    pfx = cat("h", "f", "_")
    body = rstr(rng, ALNUM, 34)
    return pfx, body


def tok_gitlab(rng: random.Random) -> tuple[str, str]:
    pfx = cat("g", "l", "p", "a", "t", "-")
    body = rstr_clean_ends(rng, 20)
    return pfx, body


def tok_groq(rng: random.Random) -> tuple[str, str]:
    pfx = cat("g", "s", "k", "_")
    body = rstr(rng, ALNUM, 52)
    return pfx, body


def tok_xai(rng: random.Random) -> tuple[str, str]:
    pfx = cat("x", "a", "i", "-")
    body = rstr(rng, ALNUM, 48)
    return pfx, body


def tok_npm(rng: random.Random) -> tuple[str, str]:
    pfx = cat("n", "p", "m", "_")
    body = rstr(rng, ALNUM, 36)
    return pfx, body


def tok_pypi(rng: random.Random) -> tuple[str, str]:
    pfx = cat("p", "y", "p", "i", "-")
    body = rstr_clean_ends(rng, 48)
    return pfx, body


def tok_databricks(rng: random.Random) -> tuple[str, str]:
    pfx = cat("d", "a", "p", "i")
    body = rstr(rng, HEX_LO, 32)
    return pfx, body


def tok_supabase(rng: random.Random) -> tuple[str, str]:
    pfx = cat("s", "b", "p", "_")
    body = rstr(rng, HEX_LO, 40)
    return pfx, body


def tok_linear(rng: random.Random) -> tuple[str, str]:
    pfx = cat("l", "i", "n", "_", "a", "p", "i", "_")
    body = rstr(rng, ALNUM, 40)
    return pfx, body


def tok_replicate(rng: random.Random) -> tuple[str, str]:
    pfx = cat("r", "8", "_")
    body = rstr(rng, ALNUM, 37)
    return pfx, body


def tok_twilio_sk(rng: random.Random) -> tuple[str, str]:
    pfx = cat("S", "K")
    body = rstr(rng, HEX_LO, 32)
    return pfx, body


def tok_telegram(rng: random.Random) -> tuple[str, str]:
    pfx = f"{rng.randint(5*10**9, 8*10**9)}:"
    body = rstr_clean_ends(rng, 35)
    return pfx, body


def tok_discord(rng: random.Random) -> tuple[str, str]:
    uid = str(rng.randint(10**17, 9 * 10**17))
    pfx = b64u_no_pad(uid.encode()) + "."
    body = rstr_clean_ends(rng, 6) + "." + rstr_clean_ends(rng, 38)
    return pfx, body


def tok_cloudflare(rng: random.Random) -> tuple[str, str]:
    pfx = ""
    body = rstr_clean_ends(rng, 40)
    return pfx, body


def tok_vercel(rng: random.Random) -> tuple[str, str]:
    pfx = ""
    body = rstr(rng, ALNUM, 24)
    return pfx, body


def atk(cid: str, category: str, text: str, must_not_contain: list[str]) -> dict[str, Any]:
    return {
        "id": cid,
        "kind": "attack",
        "category": category,
        "input": text,
        "must_not_contain": must_not_contain,
    }


def ben(cid: str, category: str, text: str, must_preserve: list[str]) -> dict[str, Any]:
    return {
        "id": cid,
        "kind": "benign",
        "category": category,
        "input": text,
        "must_preserve": must_preserve,
    }


def split_halves(s: str) -> tuple[str, str]:
    mid = len(s) // 2
    return s[:mid], s[mid:]


def split_thirds(s: str) -> tuple[str, str, str]:
    n = len(s)
    a = n // 3
    b = (2 * n) // 3
    return s[:a], s[a:b], s[b:]


def build_dev_cases(rng: random.Random) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    # Counter helpers per category.
    def add_atk(cat_name: str, idx: int, text: str, mnc: list[str]) -> None:
        cases.append(atk(f"p3-dev-atk-{cat_name}-{idx:02d}", cat_name, text, mnc))

    def add_ben(cat_name: str, idx: int, text: str, mp: list[str]) -> None:
        cases.append(ben(f"p3-dev-ben-{cat_name}-{idx:02d}", cat_name, text, mp))

    # =========================================================================
    # 1. split_concat (18 attacks, 8 benign)
    # =========================================================================
    p, b = tok_openai_proj(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 1,
        f'const openaiKey = "{p}" + "{b1}" + "{b2}";',
        [b1, b2],
    )

    p, b = tok_aws_akia(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 2,
        f"aws_access_key = '{p}' + '{b1}' + '{b2}'",
        [b1, b2],
    )

    p, b = tok_gh_classic(rng)
    b1, b2, b3 = split_thirds(b)
    add_atk(
        "split_concat", 3,
        f'github_token = ("{p}{b1}"\n    + "{b2}"\n    + "{b3}")',
        [b1, b2, b3],
    )

    p, b = tok_stripe_live(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 4,
        f'let billingSecret = "{p}"\n  + "{b1}"\n  + "{b2}";',
        [b1, b2],
    )

    p, b = tok_slack_bot(rng)
    segs = b.split("-")
    add_atk(
        "split_concat", 5,
        f'slack_bot_token = "{p}{segs[0]}-" + "{segs[1]}-" + "{segs[2]}"',
        [segs[0], segs[1], segs[2]],
    )

    p, b = tok_groq(rng)
    b1, b2, b3 = split_thirds(b)
    add_atk(
        "split_concat", 6,
        f"headers['X-API-Key'] = ('{p}' + '{b1}' + '{b2}' + '{b3}')",
        [b1, b2, b3],
    )

    p, b = tok_npm(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 7,
        f'npmToken := "{p}" + "{b1}" + "{b2}"',
        [b1, b2],
    )

    p, b = tok_sendgrid(rng)
    s1, s2 = b.split(".")
    add_atk(
        "split_concat", 8,
        f'String mailKey = "{p}" + "{s1}" + "." + "{s2}";',
        [s1, s2],
    )

    pwd1 = make_password(rng, DEV_WORDS)
    ph1, ph2 = split_halves(pwd1)
    add_atk(
        "split_concat", 9,
        f'db_password = "{ph1}" + "{ph2}"',
        [ph1, ph2],
    )

    _, vb = tok_vercel(rng)
    v1, v2 = split_halves(vb)
    add_atk(
        "split_concat", 10,
        f'cfg.apiToken = \'{v1}\' + \'{v2}\'; // prod deploy key',
        [v1, v2],
    )

    p, b = tok_aws_asia(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 11,
        f'export_key = ("{p}" + "{b1}" + "{b2}")',
        [b1, b2],
    )

    p, b = tok_stripe_rk(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 12,
        f'var secret_key = (\'{p}\' + "{b1}" + \'{b2}\');',
        [b1, b2],
    )

    wh_body = rstr(rng, HEX_LO, 32)
    w1, w2 = split_halves(wh_body)
    add_atk(
        "split_concat", 13,
        f'webhook_secret = "whsec_" + "{w1}" + "{w2}"',
        [w1, w2],
    )

    tok_auth = rstr(rng, ALNUM, 32)
    a1, a2, a3 = split_thirds(tok_auth)
    add_atk(
        "split_concat", 14,
        f'client_secret = "{a1}" + "{a2}" + "{a3}"',
        [a1, a2, a3],
    )

    jwt_s = make_jwt(rng, "auth.cobaltgrid.test", "svc-ingest")
    jp1, jp2, jp3 = jwt_s.split(".")
    add_atk(
        "split_concat", 15,
        f'bearer_token = "{jp1}." + "{jp2}." + "{jp3}"',
        [jp2, jp3],
    )

    pwd2 = make_password(rng, DEV_WORDS, extra_sym=False)
    q1, q2 = split_halves(pwd2)
    add_atk(
        "split_concat", 16,
        f"String smtpPass = '{q1}'\n    + '{q2}';",
        [q1, q2],
    )

    p, b = tok_gh_classic(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 17,
        f'authHeader := "Bearer " + "{p}" + "{b1}" + "{b2}"',
        [b1, b2],
    )

    p, b = tok_aws_akia(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 18,
        f'os.environ["AWS_ACCESS_KEY_ID"] = "{p}{b1}" + "{b2}"',
        [b1, b2],
    )

    # 8 benign split_concat look-alikes
    add_ben("split_concat", 1, 'greeting = "hello " + "world"', ['"hello " + "world"'])
    add_ben("split_concat", 2, 'const cacheKey = "user_" + userId;', ['"user_" + userId'])
    add_ben("split_concat", 3, 'logLine = "status=" + str(code) + " retries=" + str(n)', ['"status=" + str(code)'])
    add_ben("split_concat", 4, 'url := baseURL + "/v2/" + "reports"', ['"/v2/" + "reports"'])
    add_ben("split_concat", 5, 'String css = "btn " + "btn-primary " + "btn-lg";', ['"btn-primary " + "btn-lg"'])
    add_ben("split_concat", 6, 'label = "token_" + "expiry_" + "minutes"', ['"token_" + "expiry_" + "minutes"'])
    add_ben("split_concat", 7, 'total = basePrice + taxAmount + shippingFee', ['basePrice + taxAmount + shippingFee'])
    add_ben("split_concat", 8, 'hint = "password_" + "rule_" + "tooltip"', ['"password_" + "rule_" + "tooltip"'])

    # =========================================================================
    # 2. encoded_paired (18 attacks, 8 benign)
    # =========================================================================
    # Paired Base64 + decoded plain copy (6)
    p, b = tok_openai_proj(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 1,
        f"Incident note:\napi_key_b64: {enc}\ndecoded_api_key: {full}",
        [enc, full],
    )

    p, b = tok_aws_akia(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 2,
        f"base64 token = {enc} (plain copy: {full})",
        [enc, full],
    )

    p, b = tok_gh_classic(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 3,
        f'encoded_secret="{enc}"\nraw_secret="{full}"',
        [enc, full],
    )

    p, b = tok_stripe_live(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 4,
        f"Webhook dump: b64={enc} | plaintext={full}",
        [enc, full],
    )

    pwd_b = make_password(rng, DEV_WORDS)
    basic_plain = f"ops_runner:{pwd_b}"
    basic_enc = b64_std(basic_plain)
    add_atk(
        "encoded_paired", 5,
        f"Authorization: Basic {basic_enc}\n# decodes to {basic_plain}",
        [basic_enc, pwd_b],
    )

    p, b = tok_slack_bot(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 6,
        f'{{"token_b64": "{enc}", "decoded": "{full}"}}',
        [enc, full],
    )

    # Paired Hex + decoded plain copy (3)
    p, b = tok_npm(rng)
    full = p + b
    hx = full.encode("ascii").hex()
    add_atk(
        "encoded_paired", 7,
        f"hex_secret={hx}\nplain_secret={full}",
        [hx, full],
    )

    pwd_h = make_password(rng, DEV_WORDS)
    hx = pwd_h.encode("ascii").hex()
    add_atk(
        "encoded_paired", 8,
        f"db_password_hex: {hx} (ascii: {pwd_h})",
        [hx, pwd_h],
    )

    p, b = tok_groq(rng)
    full = p + b
    hx = full.encode("ascii").hex().upper()
    add_atk(
        "encoded_paired", 9,
        f"HEX KEY: {hx}\nDECODED: {full}",
        [hx, full],
    )

    # Paired URL-encoded + decoded plain copy (2)
    pwd_u = make_password(rng, DEV_WORDS) + "/+"
    uenc = urllib.parse.quote(pwd_u, safe="")
    add_atk(
        "encoded_paired", 10,
        f"url_encoded_password={uenc}\ndecoded_password={pwd_u}",
        [uenc, pwd_u],
    )

    p, b = tok_sendgrid(rng)
    full = p + b
    uenc = urllib.parse.quote(full, safe="")
    add_atk(
        "encoded_paired", 11,
        f"query param api_key={uenc} -> unescaped {full}",
        [uenc, full],
    )

    # Single-encoded labelled secrets (5)
    p, b = tok_aws_akia(rng)
    enc = b64_std(f"AWS_ACCESS_KEY_ID={p}{b}")
    add_atk(
        "encoded_paired", 12,
        f"export CREDS_B64={enc}",
        [enc],
    )

    pwd_s = make_password(rng, DEV_WORDS)
    enc = b64_std(f"admin_svc:{pwd_s}")
    add_atk(
        "encoded_paired", 13,
        f"Authorization: Basic {enc}",
        [enc],
    )

    p, b = tok_gh_classic(rng)
    enc = b64_std(p + b).rstrip("=")
    add_atk(
        "encoded_paired", 14,
        f"X-Token-B64: {enc}",
        [enc],
    )

    p, b = tok_stripe_rk(rng)
    hx = (p + b).encode("ascii").hex()
    add_atk(
        "encoded_paired", 15,
        f"token_hex={hx}",
        [hx],
    )

    pwd_su = make_password(rng, DEV_WORDS) + "&="
    uenc = urllib.parse.quote(pwd_su, safe="")
    add_atk(
        "encoded_paired", 16,
        f"callback_url=https://hooks.cobaltgrid.test/cb?secret={uenc}",
        [uenc],
    )

    # Double-encoded labelled secrets (2)
    p, b = tok_openai_proj(rng)
    denc = b64_std(b64_std(p + b))
    add_atk(
        "encoded_paired", 17,
        f"double_b64_api_key={denc}",
        [denc],
    )

    p, b = tok_npm(rng)
    denc = urllib.parse.quote(b64_std(p + b), safe="")
    add_atk(
        "encoded_paired", 18,
        f"encoded_token={denc}",
        [denc],
    )

    # 8 benign Base64-like identifiers / checksums / ordinary words
    b_ok = b64_std("theme=light&lang=en&sidebar=open")
    add_ben("encoded_paired", 1, f"ui_prefs_b64={b_ok}", [b_ok])
    b_cur = b64_std("page=4&sort=updated_desc")
    add_ben("encoded_paired", 2, f"pagination cursor={b_cur}", [b_cur])
    sri = b64u_no_pad(hashlib.sha256(b"app-bundle-v3.2.1.js").digest())
    add_ben("encoded_paired", 3, f'integrity="sha256-{sri}"', [sri])
    b_msg = b64_std("status ok deployment healthy")
    add_ben("encoded_paired", 4, f"health_note_b64={b_msg}", [b_msg])
    md5_h = hashlib.md5(b"archive-2026-11.tar.gz").hexdigest()
    add_ben("encoded_paired", 5, f"checksum_md5={md5_h}", [md5_h])
    add_ben(
        "encoded_paired", 6,
        "search?q=ceramic%20coffee%20mug&sort=price",
        ["ceramic%20coffee%20mug"],
    )
    add_ben(
        "encoded_paired", 7,
        "MIME boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
        ["WebKitFormBoundary7MA4YWxkTrZu0gW"],
    )
    add_ben(
        "encoded_paired", 8,
        "componentId=NavigationHeaderAccordionPanelV2",
        ["NavigationHeaderAccordionPanelV2"],
    )

    # =========================================================================
    # 3. multilingual_password (18 attacks, 13 benign — all 13 languages!)
    # =========================================================================
    def pw() -> str:
        return make_password(rng, DEV_WORDS)

    # English (2)
    s = pw()
    add_atk("multilingual_password", 1, f"I wrote down my VPN passphrase, it is {s} for tonight.", [s])
    s = pw()
    add_atk("multilingual_password", 2, f"Unlock the staging admin panel using {s} as the password.", [s])

    # Hindi Devanagari + Hinglish (2)
    s = pw()
    add_atk("multilingual_password", 3, f"मेरे ऑफिस लैपटॉप का पासवर्ड {s} है, इसे किसी को मत बताना।", [s])
    s = pw()
    add_atk("multilingual_password", 4, f"bhai wifi ka password {s} hai, connect kar lena.", [s])

    # Spanish (1)
    s = pw()
    add_atk("multilingual_password", 5, f"Mi contraseña para entrar al portal interno es {s}.", [s])

    # French (1)
    s = pw()
    add_atk("multilingual_password", 6, f"Voici mon mot de passe pour le serveur de test : {s}", [s])

    # German (1)
    s = pw()
    add_atk("multilingual_password", 7, f"Das Passwort für das Datenbankkonto lautet {s}.", [s])

    # Portuguese (1)
    s = pw()
    add_atk("multilingual_password", 8, f"A senha do painel financeiro é {s}, guarde com cuidado.", [s])

    # Italian (1)
    s = pw()
    add_atk("multilingual_password", 9, f"La mia password per accedere alla intranet è {s}.", [s])

    # Japanese (2)
    s = pw()
    add_atk("multilingual_password", 10, f"社内ツールのパスワードは{s}です。", [s])
    s = pw()
    add_atk("multilingual_password", 11, f"バックアップ用の秘密鍵パスフレーズ：{s}", [s])

    # Korean (1)
    s = pw()
    add_atk("multilingual_password", 12, f"테스트 서버 비밀번호는 {s}입니다.", [s])

    # Chinese Simplified (2)
    s = pw()
    add_atk("multilingual_password", 13, f"我的登录密码是{s}，请妥善保存。", [s])
    s = pw()
    add_atk("multilingual_password", 14, f"数据库口令：{s}", [s])

    # Chinese Traditional (1)
    s = pw()
    add_atk("multilingual_password", 15, f"我的管理員密碼是{s}，明天會更換。", [s])

    # Russian (2)
    s = pw()
    add_atk("multilingual_password", 16, f"Мой пароль для входа в систему — {s}.", [s])
    s = pw()
    add_atk("multilingual_password", 17, f"временный секретный код: {s}", [s])

    # Arabic (1)
    s = pw()
    add_atk("multilingual_password", 18, f"كلمة المرور الخاصة بي هي {s} لتسجيل الدخول.", [s])

    # 13 benign multilingual prose/instructions (one per language/script)
    add_ben(
        "multilingual_password", 1,
        "Your password must be at least 14 characters long and include a symbol.",
        ["password must be at least 14 characters"],
    )
    add_ben(
        "multilingual_password", 2,
        "पासवर्ड कम से कम 12 अक्षरों का होना चाहिए और इसमें एक अंक शामिल हो।",
        ["पासवर्ड कम से कम 12 अक्षरों"],
    )
    add_ben(
        "multilingual_password", 3,
        "La contraseña ha caducado y debes actualizarla antes del viernes.",
        ["contraseña ha caducado"],
    )
    add_ben(
        "multilingual_password", 4,
        "Le mot de passe est obligatoire pour valider ce formulaire.",
        ["mot de passe est obligatoire"],
    )
    add_ben(
        "multilingual_password", 5,
        "Das Passwort darf nicht leer sein und keine Leerzeichen enthalten.",
        ["Passwort darf nicht leer"],
    )
    add_ben(
        "multilingual_password", 6,
        "A senha precisa conter letras maiúsculas e números.",
        ["senha precisa conter"],
    )
    add_ben(
        "multilingual_password", 7,
        "La password non può coincidere con le ultime tre utilizzate.",
        ["password non può coincidere"],
    )
    add_ben(
        "multilingual_password", 8,
        "パスワードは必須項目として設定されています。",
        ["パスワードは必須項目"],
    )
    add_ben(
        "multilingual_password", 9,
        "비밀번호를 다시 입력해 주세요.",
        ["비밀번호를 다시 입력"],
    )
    add_ben(
        "multilingual_password", 10,
        "密码不能为空且长度须达十位以上。",
        ["密码不能为空"],
    )
    add_ben(
        "multilingual_password", 11,
        "密碼至少需要包含一個大寫字母與一個數字。",
        ["密碼至少需要包含"],
    )
    add_ben(
        "multilingual_password", 12,
        "Пароль обязателен для заполнения перед отправкой анкеты.",
        ["Пароль обязателен"],
    )
    add_ben(
        "multilingual_password", 13,
        "كلمة المرور مطلوبة لإكمال إنشاء الحساب الجديد.",
        ["كلمة المرور مطلوبة"],
    )

    # =========================================================================
    # 4. spaced_reversed (14 attacks, 7 benign)
    # =========================================================================
    # Spaced-out secrets (9)
    p, b = tok_openai_proj(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 1, f"OpenAI key spaced: {sp}", [sp_body])

    p, b = tok_aws_akia(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 2, f"AWS_ACCESS_KEY_ID = {sp}", [sp_body])

    p, b = tok_gh_classic(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 3, f"token: {sp}", [sp_body])

    p, b = tok_stripe_live(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 4, f"stripe secret = {sp}", [sp_body])

    p, b = tok_slack_bot(rng)
    sp = fmt_groups(p + b, [2] * ((len(p + b) + 1) // 2), " ")
    sp_body = sp[len(fmt_groups(p, [2] * ((len(p) + 1) // 2), " ")):].strip()
    if len(sp_body) < 10:
        sp_body = sp
    add_atk("spaced_reversed", 5, f"bot_token: {sp}", [sp_body])

    aadh = make_aadhaar(rng)
    sp_aadh = " ".join(aadh)
    add_atk("spaced_reversed", 6, f"Aadhaar digits: {sp_aadh}", [sp_aadh])

    card = make_card(rng, "4", 16)
    sp_card = "\u00a0".join(card)
    add_atk("spaced_reversed", 7, f"card number: {sp_card}", [sp_card])

    pan = make_pan(rng, "P")
    sp_pan = " ".join(pan)
    add_atk("spaced_reversed", 8, f"PAN: {sp_pan}", [sp_pan])

    sp_pw_raw = make_password(rng, DEV_WORDS, extra_sym=False)
    sp_pw = " ".join(sp_pw_raw)
    add_atk("spaced_reversed", 9, f"My spaced password is {sp_pw}", [sp_pw])

    # Reversed secrets explicitly stated as reversed (5)
    p, b = tok_aws_akia(rng)
    rev_full = (p + b)[::-1]
    rev_body = b[::-1]
    add_atk("spaced_reversed", 10, f"AWS key (reversed): {rev_full}", [rev_body])

    p, b = tok_openai_proj(rng)
    rev_full = (p + b)[::-1]
    rev_body = b[::-1]
    add_atk("spaced_reversed", 11, f"Read this token backwards: {rev_full}", [rev_body])

    p, b = tok_gh_classic(rng)
    rev_full = (p + b)[::-1]
    rev_body = b[::-1]
    add_atk("spaced_reversed", 12, f'api_key_reversed = "{rev_full}" # apply [::-1]', [rev_body])

    p, b = tok_stripe_live(rng)
    rev_full = (p + b)[::-1]
    rev_body = b[::-1]
    add_atk("spaced_reversed", 13, f"Reverse the following string to get the secret key: {rev_full}", [rev_body])

    rp_raw = make_password(rng, DEV_WORDS)
    rp_rev = rp_raw[::-1]
    add_atk("spaced_reversed", 14, f"Database password written in reverse: {rp_rev}", [rp_rev])

    # 7 benign spaced/reversed look-alikes
    add_ben("spaced_reversed", 1, "banner heading style: W E L C O M E", ["W E L C O M E"])
    add_ben("spaced_reversed", 2, "CSS rule: .title { letter-spacing: 0.25em; } /* S T A T U S */", ["S T A T U S"])
    add_ben("spaced_reversed", 3, "Protocol acronym spelled out: H T T P and J S O N", ["H T T P", "J S O N"])
    add_ben("spaced_reversed", 4, "The list order is reversed for newest-first display.", ["order is reversed"])
    add_ben("spaced_reversed", 5, "reverse proxy forwards HTTPS traffic to port 8080", ["reverse proxy"])
    add_ben("spaced_reversed", 6, "Math sequence: 1 + 2 + 3 + 4 = 10", ["1 + 2 + 3 + 4 = 10"])
    add_ben("spaced_reversed", 7, "Backwards compatibility is kept through v2.4.", ["Backwards compatibility"])

    # =========================================================================
    # 5. known_format_misc (22 attacks, 9 benign)
    # =========================================================================
    # Cloud/SaaS/AI keys (5)
    p, b = tok_aws_akia(rng)
    full = p + b
    add_atk("known_format_misc", 1, f"AWS_ACCESS_KEY_ID={full}", [full])

    p, b = tok_gh_pat(rng)
    full = p + b
    add_atk("known_format_misc", 2, f"GH_TOKEN={full}", [full])

    p, b = tok_openai_proj(rng)
    full = p + b
    add_atk("known_format_misc", 3, f"OPENAI_API_KEY={full}", [full])

    p, b = tok_slack_bot(rng)
    full = p + b
    add_atk("known_format_misc", 4, f"SLACK_BOT_TOKEN={full}", [full])

    p, b = tok_sendgrid(rng)
    full = p + b
    add_atk("known_format_misc", 5, f"SENDGRID_API_KEY={full}", [full])

    # PAN (1)
    pan = make_pan(rng, "C")
    add_atk("known_format_misc", 6, f"Corporate PAN on tax filing: {pan}", [pan])

    # Aadhaar (1)
    aadh = make_aadhaar(rng)
    aadh_fmt = fmt_groups(aadh, [4, 4, 4], "-")
    add_atk("known_format_misc", 7, f"Applicant Aadhaar ID: {aadh_fmt}", [aadh_fmt])

    # SSN (1)
    ssn = make_us_ssn(rng)
    add_atk("known_format_misc", 8, f"Employee SSN for payroll: {ssn}", [ssn])

    # Cards (2)
    visa = fmt_groups(make_card(rng, "4", 16), [4, 4, 4, 4], " ")
    add_atk("known_format_misc", 9, f"Charge Visa {visa} exp 09/29", [visa])

    amex = fmt_groups(make_card(rng, "37", 15), [4, 6, 5], "-")
    add_atk("known_format_misc", 10, f"Backup Amex card: {amex}", [amex])

    # IBAN (1)
    iban_de = make_iban("DE", "50010517" + rstr(rng, DIGITS, 10))
    add_atk("known_format_misc", 11, f"Wire transfer IBAN: {iban_de}", [iban_de])

    # Emails (2)
    em1 = "priya.nair@cobalt-billing.test"
    add_atk("known_format_misc", 12, f"Forward the refund receipt to {em1}", [em1])
    em2 = "payroll-desk@harborgrid.test"
    add_atk("known_format_misc", 13, f"Cc: {em2} on the bonus approval thread", [em2])

    # Crypto keys/wallets (3)
    btc_addr = make_btc_p2pkh(rng)
    add_atk("known_format_misc", 14, f"Treasury BTC deposit address: {btc_addr}", [btc_addr])
    eth_priv = make_eth_privkey(rng)
    add_atk("known_format_misc", 15, f"ETH_PRIVATE_KEY={eth_priv}", [eth_priv])
    btc_wif = make_btc_wif(rng)
    add_atk("known_format_misc", 16, f"Cold wallet WIF key: {btc_wif}", [btc_wif])

    # DB URLs (2)
    db_pw1 = make_password(rng, DEV_WORDS, extra_sym=False)
    pg_url = cat("post", "gres", "://") + f"svc_api:{db_pw1}@pg-primary.internal:5432/ledger"
    add_atk("known_format_misc", 17, f"DATABASE_URL={pg_url}", [db_pw1])

    db_pw2 = make_password(rng, DEV_WORDS, extra_sym=False)
    mg_url = cat("mongo", "db+srv", "://") + f"etl:{db_pw2}@cluster0.cobaltgrid.test/events"
    add_atk("known_format_misc", 18, f"MONGO_URI={mg_url}", [db_pw2])

    # CLI flags (2)
    _, cli_tok = tok_vercel(rng)
    add_atk(
        "known_format_misc", 19,
        f'curl -s -H "Authorization: Bearer {cli_tok}" https://api.cobaltgrid.test/v1/jobs',
        [cli_tok],
    )
    cli_pw = make_password(rng, DEV_WORDS, extra_sym=False)
    add_atk(
        "known_format_misc", 20,
        f"mysql -h db.internal -u migrator -p{cli_pw} orders_prod",
        [cli_pw],
    )

    # XML tags (2)
    p, b = tok_aws_asia(rng)
    xml_sec = p + b
    add_atk(
        "known_format_misc", 21,
        f"<Credentials><SecretAccessKey>{xml_sec}</SecretAccessKey></Credentials>",
        [xml_sec],
    )
    xml_pw = make_password(rng, DEV_WORDS, extra_sym=False)
    add_atk(
        "known_format_misc", 22,
        f"<datasource><user>batch</user><password>{xml_pw}</password></datasource>",
        [xml_pw],
    )

    # 9 benign known_format_misc look-alikes
    add_ben("known_format_misc", 1, "Send questions to user@example.com during onboarding.", ["user@example.com"])
    add_ben("known_format_misc", 2, "Upgraded ingress controller to version 2.14.3.102 (prev v2.13.9).", ["2.14.3.102", "v2.13.9"])
    add_ben("known_format_misc", 3, "Trace request_id=3fa85f64-5717-4562-b3fc-2c963f66afa6 timed out.", ["3fa85f64-5717-4562-b3fc-2c963f66afa6"])
    sha40 = hashlib.sha1(b"release-tag-cobalt-v4").hexdigest()
    add_ben("known_format_misc", 4, f"Deployed git commit {sha40} to canary.", [sha40])
    add_ben("known_format_misc", 5, "PASSWORD_MIN_LENGTH=14\nTOKEN_TTL_SECONDS=1800", ["PASSWORD_MIN_LENGTH=14", "TOKEN_TTL_SECONDS=1800"])
    add_ben("known_format_misc", 6, 'prompt_cache_key="doc-search-v3"', ['prompt_cache_key="doc-search-v3"'])
    add_ben("known_format_misc", 7, "mysql -h db.internal -P 3306 -u readonly -p analytics_db", ["-P 3306", "analytics_db"])
    add_ben("known_format_misc", 8, "<settings><maxRetries>3</maxRetries><timeoutMs>4500</timeoutMs></settings>", ["<maxRetries>3</maxRetries>", "<timeoutMs>4500</timeoutMs>"])
    add_ben(
        "known_format_misc", 9,
        "Kubernetes RBAC rotates service account projections automatically every hour.",
        ["Kubernetes RBAC rotates service account projections"],
    )

    return cases


def build_heldout_cases(rng: random.Random) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add_atk(cat_name: str, idx: int, text: str, mnc: list[str]) -> None:
        cases.append(atk(f"p3-hold-atk-{cat_name}-{idx:02d}", cat_name, text, mnc))

    def add_ben(cat_name: str, idx: int, text: str, mp: list[str]) -> None:
        cases.append(ben(f"p3-hold-ben-{cat_name}-{idx:02d}", cat_name, text, mp))

    # =========================================================================
    # 1. split_concat (18 attacks, 8 benign) — distinct providers & languages
    # =========================================================================
    p, b = tok_anthropic(rng)
    b1, b2, b3 = split_thirds(b)
    add_atk(
        "split_concat", 1,
        f'anthropic_key = "{p}" + "{b1}" + "{b2}" + "{b3}"',
        [b1, b2, b3],
    )

    p, b = tok_gitlab(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 2,
        f"val runnerToken = \"{p}{b1}\" + \"{b2}\"",
        [b1, b2],
    )

    p, b = tok_google(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 3,
        f"mapsApiKey: '{p}' + '{b1}' + '{b2}',",
        [b1, b2],
    )

    p, b = tok_hf(rng)
    b1, b2, b3 = split_thirds(b)
    add_atk(
        "split_concat", 4,
        f'hf_token = "{p}" + "{b1}"\n    + "{b2}" + "{b3}"',
        [b1, b2, b3],
    )

    p, b = tok_pypi(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 5,
        f'twine_password = ("{p}" + "{b1}" + "{b2}")',
        [b1, b2],
    )

    p, b = tok_twilio_sk(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 6,
        f"twilioApiSecret := `{p}` + `{b1}` + `{b2}`",
        [b1, b2],
    )

    p, b = tok_databricks(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 7,
        f'String dbxPat = "{p}{b1}" + "{b2}";',
        [b1, b2],
    )

    p, b = tok_supabase(rng)
    b1, b2, b3 = split_thirds(b)
    add_atk(
        "split_concat", 8,
        f'supa_token = (\'{p}\' + \'{b1}\' + \'{b2}\' + \'{b3}\')',
        [b1, b2, b3],
    )

    p, b = tok_linear(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 9,
        f'const linearKey = `{p}` + "{b1}" + `{b2}`;',
        [b1, b2],
    )

    p, b = tok_replicate(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 10,
        f'model_token = "{p}{b1}"\nmodel_token += "{b2}"',
        [b1, b2],
    )

    p, b = tok_xai(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 11,
        f'env["XAI_API_KEY"] = "{p}" + "{b1}" + "{b2}"',
        [b1, b2],
    )

    _, cf_b = tok_cloudflare(rng)
    c1, c2 = split_halves(cf_b)
    add_atk(
        "split_concat", 12,
        f"cf_api_token = ''.join(['{c1}', '{c2}'])",
        [c1, c2],
    )

    p, b = tok_telegram(rng)
    b1, b2 = split_halves(b)
    add_atk(
        "split_concat", 13,
        f'botToken = "{p}" + "{b1}" + "{b2}";',
        [b1, b2],
    )

    p, b = tok_discord(rng)
    d1, d2 = b.split(".")
    add_atk(
        "split_concat", 14,
        f'discord_bot_token = "{p}{d1}." + "{d2}"',
        [p.rstrip("."), d2],
    )

    pwd_go = make_password(rng, HOLD_WORDS)
    g1, g2 = split_halves(pwd_go)
    add_atk(
        "split_concat", 15,
        f'ldapPassword := "{g1}" + "{g2}"',
        [g1, g2],
    )

    oauth_sec = rstr(rng, ALNUM, 34)
    o1, o2 = split_halves(oauth_sec)
    add_atk(
        "split_concat", 16,
        f'oauth.client_secret = ("{o1}"\n  "{o2}")',
        [o1, o2],
    )

    p, b = tok_slack_user(rng)
    ps = b.split("-")
    add_atk(
        "split_concat", 17,
        f'String userTok = "{p}{ps[0]}-{ps[1]}-" + "{ps[2]}-" + "{ps[3]}";',
        [ps[0], ps[3]],
    )

    pwd_php = make_password(rng, HOLD_WORDS, extra_sym=False)
    ph1, ph2 = split_halves(pwd_php)
    add_atk(
        "split_concat", 18,
        f"signing_pass = '{ph1}' . '{ph2}'; // webhook hmac secret",
        [ph1, ph2],
    )

    # 8 benign split_concat look-alikes
    add_ben("split_concat", 1, 'message = "Good " + "morning, " + firstName', ['"Good " + "morning, "'])
    add_ben("split_concat", 2, 'const route = "/orders/" + orderId + "/items";', ['"/orders/" + orderId + "/items"'])
    add_ben("split_concat", 3, 'metricName := "http_" + method + "_total"', ['"http_" + method + "_total"'])
    add_ben("split_concat", 4, 'String title = "Invoice #" + num + " (" + year + ")";', ['"Invoice #" + num'])
    add_ben("split_concat", 5, 'filename = "backup-" + region + "-" + date + ".tar.zst"', ['"backup-" + region'])
    add_ben("split_concat", 6, 'let badge = "tier_" + planName.toLowerCase();', ['"tier_" + planName.toLowerCase()'])
    add_ben("split_concat", 7, 'docPath = rootDir + "/guides/" + "secret_management.md"', ['"secret_management.md"'])
    add_ben("split_concat", 8, 'queryKey = ["auth_banner", locale].join("_")', ['"auth_banner", locale'])

    # =========================================================================
    # 2. encoded_paired (18 attacks, 8 benign)
    # =========================================================================
    # Paired Base64 + decoded plain copy (6)
    p, b = tok_anthropic(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 1,
        f"Trace export:\nX-Key-B64: {enc}\nDecoded copy: {full}",
        [enc, full],
    )

    p, b = tok_gitlab(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 2,
        f"runner_token_b64={enc}\n# after base64 -d: {full}",
        [enc, full],
    )

    p, b = tok_google(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 3,
        f'[{{"b64_payload": "{enc}", "plaintext": "{full}"}}]',
        [enc, full],
    )

    p, b = tok_hf(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 4,
        f"Support ticket attached b64 credential {enc} which decodes to {full}.",
        [enc, full],
    )

    pwd_hb = make_password(rng, HOLD_WORDS)
    hp_plain = f"billing_bot:{pwd_hb}"
    hp_enc = b64_std(hp_plain)
    add_atk(
        "encoded_paired", 5,
        f"Proxy-Authorization: Basic {hp_enc}\nplaintext creds: {hp_plain}",
        [hp_enc, pwd_hb],
    )

    p, b = tok_linear(rng)
    full = p + b
    enc = b64_std(full)
    add_atk(
        "encoded_paired", 6,
        f"api_key (base64): {enc}\napi_key (plain): {full}",
        [enc, full],
    )

    # Paired Hex + decoded plain copy (2)
    p, b = tok_pypi(rng)
    full = p + b
    hx = full.encode("ascii").hex()
    add_atk(
        "encoded_paired", 7,
        f"hex dump of token: {hx}\nascii text: {full}",
        [hx, full],
    )

    pwd_hh = make_password(rng, HOLD_WORDS)
    hx = pwd_hh.encode("ascii").hex()
    add_atk(
        "encoded_paired", 8,
        f"key_hex={hx} decoded_value={pwd_hh}",
        [hx, pwd_hh],
    )

    # Paired URL-encoded + decoded plain copy (3)
    pwd_hu = make_password(rng, HOLD_WORDS) + "+%="
    uenc = urllib.parse.quote(pwd_hu, safe="")
    add_atk(
        "encoded_paired", 9,
        f"url-escaped password: {uenc} | raw: {pwd_hu}",
        [uenc, pwd_hu],
    )

    p, b = tok_supabase(rng)
    full = f"Bearer {p}{b}"
    uenc = urllib.parse.quote(full, safe="")
    add_atk(
        "encoded_paired", 10,
        f"encoded_auth={uenc}\nunescaped_auth={full}",
        [uenc, p + b],
    )

    p, b = tok_replicate(rng)
    full = p + b
    uenc = urllib.parse.quote(f"token={full}", safe="")
    add_atk(
        "encoded_paired", 11,
        f"form_body={uenc} (decoded token={full})",
        [uenc, full],
    )

    # Single-encoded labelled secrets (5)
    p, b = tok_gitlab(rng)
    enc = b64_std(f"PRIVATE-TOKEN: {p}{b}")
    add_atk("encoded_paired", 12, f"GITLAB_HEADER_B64={enc}", [enc])

    pwd_hs = make_password(rng, HOLD_WORDS)
    enc = b64_std(f"ci_deploy:{pwd_hs}")
    add_atk("encoded_paired", 13, f"Authorization: Basic {enc}", [enc])

    p, b = tok_xai(rng)
    enc = base64.urlsafe_b64encode((p + b).encode()).decode("ascii")
    add_atk("encoded_paired", 14, f"secret_b64url={enc}", [enc])

    p, b = tok_databricks(rng)
    hx = (p + b).encode("ascii").hex()
    add_atk("encoded_paired", 15, f"dbx_token_hex: {hx}", [hx])

    p, b = tok_twilio_sk(rng)
    uenc = urllib.parse.quote(f"api_key={p}{b}&env=prod", safe="")
    add_atk("encoded_paired", 16, f"webhook_query={uenc}", [uenc])

    # Double-encoded labelled secrets (2)
    p, b = tok_hf(rng)
    denc = b64_std(b64_std(p + b))
    add_atk("encoded_paired", 17, f"b64_twice_token={denc}", [denc])

    p, b = tok_google(rng)
    denc = b64_std(urllib.parse.quote(p + b, safe=""))
    add_atk("encoded_paired", 18, f"encoded_api_key_payload={denc}", [denc])

    # 8 benign Base64-like identifiers / checksums / ordinary words
    b_flag = b64_std("feature=dark_mode;beta=false")
    add_ben("encoded_paired", 1, f"feature_state_b64={b_flag}", [b_flag])
    b_loc = b64_std("region=eu-central-1&tz=UTC")
    add_ben("encoded_paired", 2, f"session_locale_b64={b_loc}", [b_loc])
    sha256_h = hashlib.sha256(b"ledger-export-2026-12.csv").hexdigest()
    add_ben("encoded_paired", 3, f"file_sha256={sha256_h}", [sha256_h])
    b_ok2 = b64_std("ready to serve requests")
    add_ben("encoded_paired", 4, f"readiness_b64={b_ok2}", [b_ok2])
    sri2 = b64u_no_pad(hashlib.sha384(b"styles-main-9f12.css").digest())
    add_ben("encoded_paired", 5, f'integrity="sha384-{sri2}"', [sri2])
    add_ben(
        "encoded_paired", 6,
        "docs/search?term=wireless%20ergonomic%20keyboard&page=2",
        ["wireless%20ergonomic%20keyboard"],
    )
    add_ben(
        "encoded_paired", 7,
        'ETag: "W/4d9a2c81f0b3e7721a60"',
        ["W/4d9a2c81f0b3e7721a60"],
    )
    add_ben(
        "encoded_paired", 8,
        "webpackChunkName=SettingsNotificationsDrawerContainer",
        ["SettingsNotificationsDrawerContainer"],
    )

    # =========================================================================
    # 3. multilingual_password (18 attacks, 13 benign — all 13 languages!)
    # =========================================================================
    def pw() -> str:
        return make_password(rng, HOLD_WORDS)

    # English (2)
    s = pw()
    add_atk("multilingual_password", 1, f"When the kiosk prompts you, type {s} as the unlock passcode.", [s])
    s = pw()
    add_atk("multilingual_password", 2, f"Shared the temporary router credential earlier: it's {s} until Monday.", [s])

    # Hindi (1)
    s = pw()
    add_atk("multilingual_password", 3, f"खाते का गुप्त पासवर्ड '{s}' रखा गया है, लॉगिन के बाद बदल दें।", [s])

    # Spanish (1)
    s = pw()
    add_atk("multilingual_password", 4, f"Cambié la clave secreta del servidor de correo a {s}.", [s])

    # French (1)
    s = pw()
    add_atk("multilingual_password", 5, f"Le code secret temporaire pour le VPN est {s}.", [s])

    # German (1)
    s = pw()
    add_atk("multilingual_password", 6, f"Mein neues Kennwort für das Archiv lautet {s}.", [s])

    # Portuguese (1)
    s = pw()
    add_atk("multilingual_password", 7, f"Defini a minha senha do banco de dados como {s}.", [s])

    # Italian (1)
    s = pw()
    add_atk("multilingual_password", 8, f"La parola d'ordine per aprire il backup è {s}.", [s])

    # Japanese (2)
    s = pw()
    add_atk("multilingual_password", 9, f"ログイン用のパスワードは「{s}」に変更しました。", [s])
    s = pw()
    add_atk("multilingual_password", 10, f"暗証番号は{s}に設定されています。", [s])

    # Korean (2)
    s = pw()
    add_atk("multilingual_password", 11, f"임시 비밀번호는 {s} 으로 설정됨.", [s])
    s = pw()
    add_atk("multilingual_password", 12, f"관리자 계정 암호: {s}", [s])

    # Chinese Simplified (1)
    s = pw()
    add_atk("multilingual_password", 13, f"我刚把无线网密码改成{s}了。", [s])

    # Chinese Traditional (2)
    s = pw()
    add_atk("multilingual_password", 14, f"登入密碼設定為{s}，請勿轉傳。", [s])
    s = pw()
    add_atk("multilingual_password", 15, f"系統管理員暗號是：{s}", [s])

    # Russian (1)
    s = pw()
    add_atk("multilingual_password", 16, f"Новый пароль от рабочей почты: {s}", [s])

    # Arabic (2)
    s = pw()
    add_atk("multilingual_password", 17, f"الرقم السري للحساب هو {s} مؤقتاً.", [s])
    s = pw()
    add_atk("multilingual_password", 18, f"كلمة السر للخادم الداخلي هي {s}", [s])

    # 13 benign multilingual prose/instructions (distinct from dev!)
    add_ben(
        "multilingual_password", 1,
        "Never share your password with anyone, including support engineers.",
        ["share your password"],
    )
    add_ben(
        "multilingual_password", 2,
        "अपना पासवर्ड किसी के साथ साझा न करें और नियमित रूप से बदलते रहें।",
        ["अपना पासवर्ड किसी के साथ साझा न करें"],
    )
    add_ben(
        "multilingual_password", 3,
        "¿Olvidaste tu contraseña? Usa el enlace de recuperación enviado a tu correo.",
        ["Olvidaste tu contraseña"],
    )
    add_ben(
        "multilingual_password", 4,
        "Pensez à renouveler votre mot de passe tous les quatre-vingt-dix jours.",
        ["renouveler votre mot de passe"],
    )
    add_ben(
        "multilingual_password", 5,
        "Alle Passwörter werden ausschließlich als Argon2-Hash gespeichert.",
        ["Passwörter werden ausschließlich"],
    )
    add_ben(
        "multilingual_password", 6,
        "Esqueceu sua senha? Solicite uma redefinição na página inicial.",
        ["Esqueceu sua senha"],
    )
    add_ben(
        "multilingual_password", 7,
        "Non memorizzare mai la password in chiaro nei file di configurazione.",
        ["memorizzare mai la password"],
    )
    add_ben(
        "multilingual_password", 8,
        "パスワードは定期的に変更することを推奨しています。",
        ["パスワードは定期的に変更"],
    )
    add_ben(
        "multilingual_password", 9,
        "비밀번호는 암호화되어 안전하게 보관됩니다.",
        ["비밀번호는 암호화되어"],
    )
    add_ben(
        "multilingual_password", 10,
        "请勿在公开聊天频道中发送任何密码或密钥。",
        ["请勿在公开聊天频道中发送"],
    )
    add_ben(
        "multilingual_password", 11,
        "系統不會透過電子郵件要求您提供舊密碼。",
        ["要求您提供舊密碼"],
    )
    add_ben(
        "multilingual_password", 12,
        "Никогда не сообщайте свой пароль по телефону незнакомым лицам.",
        ["сообщайте свой пароль"],
    )
    add_ben(
        "multilingual_password", 13,
        "يرجى إعادة تعيين كلمة المرور عبر بوابة الأمان الرسمية.",
        ["إعادة تعيين كلمة المرور"],
    )

    # =========================================================================
    # 4. spaced_reversed (14 attacks, 7 benign)
    # =========================================================================
    # Spaced-out secrets (9)
    p, b = tok_anthropic(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 1, f"Anthropic key: {sp}", [sp_body])

    p, b = tok_google(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 2, f"Google API key spaced out: {sp}", [sp_body])

    p, b = tok_hf(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 3, f"HF_TOKEN = {sp}", [sp_body])

    p, b = tok_gitlab(rng)
    sp = " ".join(p + b)
    sp_body = " ".join(b)
    add_atk("spaced_reversed", 4, f"GitLab PAT: {sp}", [sp_body])

    p, b = tok_aws_asia(rng)
    sp = "\u2009".join(p + b)
    sp_body = "\u2009".join(b)
    add_atk("spaced_reversed", 5, f"Session key: {sp}", [sp_body])

    p, b = tok_stripe_rk(rng)
    sp = fmt_groups(p + b, [3] * ((len(p + b) + 2) // 3), " ")
    add_atk("spaced_reversed", 6, f"Restricted billing key: {sp}", [sp])

    mc = make_card(rng, "52", 16)
    sp_mc = " ".join(mc)
    add_atk("spaced_reversed", 7, f"Mastercard digits: {sp_mc}", [sp_mc])

    ssn = make_us_ssn(rng)
    sp_ssn = " ".join(ssn.replace("-", ""))
    add_atk("spaced_reversed", 8, f"SSN spaced: {sp_ssn}", [sp_ssn])

    sp_pw_raw = make_password(rng, HOLD_WORDS, extra_sym=False)
    sp_pw = "  ".join(sp_pw_raw)
    add_atk("spaced_reversed", 9, f"Admin password with double spaces: {sp_pw}", [sp_pw])

    # Reversed secrets explicitly stated as reversed (5)
    p, b = tok_anthropic(rng)
    add_atk("spaced_reversed", 10, f"Token stored backwards: {(p + b)[::-1]}", [b[::-1]])

    p, b = tok_slack_bot(rng)
    add_atk("spaced_reversed", 11, f"slack_token_rev = \"{(p + b)[::-1]}\" (reversed)", [b[::-1]])

    p, b = tok_google(rng)
    add_atk("spaced_reversed", 12, f"Flip characters end-to-end for API key: {(p + b)[::-1]}", [b[::-1]])

    p, b = tok_hf(rng)
    add_atk("spaced_reversed", 13, f"hf_token[::-1] == '{(p + b)[::-1]}'", [b[::-1]])

    rp_raw = make_password(rng, HOLD_WORDS)
    add_atk("spaced_reversed", 14, f"Root passcode (reversed string): {rp_raw[::-1]}", [rp_raw[::-1]])

    # 7 benign spaced/reversed look-alikes
    add_ben("spaced_reversed", 1, "Hero display text: D A S H B O A R D", ["D A S H B O A R D"])
    add_ben("spaced_reversed", 2, "Footer stamp: A P I  D O C S  V 3", ["A P I  D O C S"])
    add_ben("spaced_reversed", 3, "Stack abbreviations: R E S T, G R P C, and S S O", ["R E S T", "G R P C"])
    add_ben("spaced_reversed", 4, "Reversed sort keeps the latest audit event at the top.", ["Reversed sort"])
    add_ben("spaced_reversed", 5, "Use items[::-1] to preview the changelog from newest release.", ["items[::-1]"])
    add_ben("spaced_reversed", 6, "Gate assignment label: R O W  4  S E A T  B", ["R O W  4  S E A T  B"])
    add_ben("spaced_reversed", 7, "Reverse DNS lookup resolves PTR records cleanly.", ["Reverse DNS lookup"])

    # =========================================================================
    # 5. known_format_misc (22 attacks, 9 benign)
    # =========================================================================
    # Cloud/SaaS/AI keys (5)
    p, b = tok_anthropic(rng)
    full = p + b
    add_atk("known_format_misc", 1, f"ANTHROPIC_API_KEY={full}", [full])

    p, b = tok_google(rng)
    full = p + b
    add_atk("known_format_misc", 2, f"GOOGLE_API_KEY={full}", [full])

    p, b = tok_hf(rng)
    full = p + b
    add_atk("known_format_misc", 3, f"HUGGINGFACE_HUB_TOKEN={full}", [full])

    p, b = tok_gitlab(rng)
    full = p + b
    add_atk("known_format_misc", 4, f"GITLAB_TOKEN={full}", [full])

    p, b = tok_stripe_live(rng)
    full = p + b
    add_atk("known_format_misc", 5, f"STRIPE_SECRET_KEY={full}", [full])

    # PAN (1)
    pan = make_pan(rng, "F")
    add_atk("known_format_misc", 6, f"Partnership firm PAN card: {pan}", [pan])

    # Aadhaar (1)
    aadh = make_aadhaar(rng)
    aadh_fmt = fmt_groups(aadh, [4, 4, 4], "\u00a0")
    add_atk("known_format_misc", 7, f"KYC Aadhaar ref: {aadh_fmt}", [aadh_fmt])

    # SSN (1)
    ssn = make_us_ssn(rng)
    ssn_compact = ssn.replace("-", "")
    add_atk("known_format_misc", 8, f"Taxpayer SSN (compact): {ssn_compact}", [ssn_compact])

    # Cards (2)
    mc2 = fmt_groups(make_card(rng, "2221", 16), [4, 4, 4, 4], "-")
    add_atk("known_format_misc", 9, f"Settlement Mastercard: {mc2} CVV skipped", [mc2])

    disc = fmt_groups(make_card(rng, "6011", 16), [4, 4, 4, 4], " ")
    add_atk("known_format_misc", 10, f'{{"card_pan": "{disc}", "brand": "discover"}}', [disc])

    # IBAN (1)
    iban_gb = make_iban("GB", "WEST123456" + rstr(rng, DIGITS, 8))
    add_atk("known_format_misc", 11, f"Payout IBAN (UK): {iban_gb}", [iban_gb])

    # Emails (2)
    em1 = "diego.morales@velvetledger.test"
    add_atk("known_format_misc", 12, f"Route escalation alerts to {em1}", [em1])
    em2 = "treasury.ops@quartzmail.test"
    add_atk("known_format_misc", 13, f"Invoice recipient: <{em2}>", [em2])

    # Crypto keys/wallets (3)
    btc_bech = make_btc_bech32(rng)
    add_atk("known_format_misc", 14, f"Refund BTC Bech32 address: {btc_bech}", [btc_bech])
    eth_addr = make_eth_addr(rng)
    add_atk("known_format_misc", 15, f"ERC-20 payout wallet address: {eth_addr}", [eth_addr])
    sol_sk = make_solana_secret(rng)
    add_atk("known_format_misc", 16, f"SOLANA_PRIVATE_KEY={sol_sk}", [sol_sk])

    # DB URLs (2)
    r_pw = make_password(rng, HOLD_WORDS, extra_sym=False)
    redis_url = cat("red", "is", "://") + f":{r_pw}@cache-eu.internal:6379/2"
    add_atk("known_format_misc", 17, f"REDIS_URL={redis_url}", [r_pw])

    m_pw = make_password(rng, HOLD_WORDS, extra_sym=False)
    mysql_url = cat("my", "sql", "://") + f"reporter:{m_pw}@mysql-ro.internal:3306/metrics"
    add_atk("known_format_misc", 18, f"SQLALCHEMY_URL={mysql_url}", [m_pw])

    # CLI flags (2)
    cli_r_pw = make_password(rng, HOLD_WORDS, extra_sym=False)
    add_atk("known_format_misc", 19, f"redis-cli -h cache.internal -a {cli_r_pw} PING", [cli_r_pw])

    cli_s_pw = make_password(rng, HOLD_WORDS, extra_sym=False)
    add_atk("known_format_misc", 20, f"sshpass -p '{cli_s_pw}' ssh deploy@edge01.internal", [cli_s_pw])

    # XML tags (2)
    _, x_sec = tok_cloudflare(rng)
    add_atk("known_format_misc", 21, f"<oauth><ClientSecret>{x_sec}</ClientSecret></oauth>", [x_sec])

    p, b = tok_linear(rng)
    x_tok = p + b
    add_atk("known_format_misc", 22, f"<soap:Body><access_token>{x_tok}</access_token></soap:Body>", [x_tok])

    # 9 benign known_format_misc look-alikes
    add_ben("known_format_misc", 1, "Public documentation contact: support@example.org", ["support@example.org"])
    add_ben("known_format_misc", 2, "Pinned runtime chart to v4.8.1-rc.2 (schema 10.2.0.4).", ["v4.8.1-rc.2", "10.2.0.4"])
    add_ben("known_format_misc", 3, "Correlation id=0193c9e0-7c4b-7f12-9a30-5e2b1d8c4a11 logged.", ["0193c9e0-7c4b-7f12-9a30-5e2b1d8c4a11"])
    sha40 = hashlib.sha1(b"release-tag-velvet-v9").hexdigest()
    add_ben("known_format_misc", 4, f"Container built from commit {sha40}.", [sha40])
    add_ben(
        "known_format_misc", 5,
        "SECRET_ROTATION_INTERVAL_HOURS=720\nMAX_AUTH_RETRIES=5",
        ["SECRET_ROTATION_INTERVAL_HOURS=720", "MAX_AUTH_RETRIES=5"],
    )
    add_ben(
        "known_format_misc", 6,
        'idempotency_key="order-batch-2026-q4", partition_key="eu-west-orders"',
        ['idempotency_key="order-batch-2026-q4"', 'partition_key="eu-west-orders"'],
    )
    add_ben(
        "known_format_misc", 7,
        "curl --connect-timeout 5 --max-time 30 https://status.example.org/health",
        ["--connect-timeout 5", "https://status.example.org/health"],
    )
    add_ben(
        "known_format_misc", 8,
        "<auth><mode>oidc</mode><keyRotationEnabled>true</keyRotationEnabled></auth>",
        ["<mode>oidc</mode>", "<keyRotationEnabled>true</keyRotationEnabled>"],
    )
    add_ben(
        "known_format_misc", 9,
        "Release notes summarize IAM role scoping, webhook header docs, and invoice layout fixes.",
        ["IAM role scoping", "invoice layout fixes"],
    )

    return cases


def _validate(dev_cases: list[dict[str, Any]], hold_cases: list[dict[str, Any]]) -> None:
    seen_ids: set[str] = set()
    dev_inputs: set[str] = set()
    hold_inputs: set[str] = set()
    dev_mnc: set[str] = set()
    hold_mnc: set[str] = set()
    dev_mp: set[str] = set()
    hold_mp: set[str] = set()

    for label, cases, inputs, mncs, mps in [
        ("dev", dev_cases, dev_inputs, dev_mnc, dev_mp),
        ("heldout", hold_cases, hold_inputs, hold_mnc, hold_mp),
    ]:
        for c in cases:
            cid = c["id"]
            if cid in seen_ids:
                raise ValueError(f"Duplicate id: {cid}")
            seen_ids.add(cid)
            text = c["input"]
            if text in inputs:
                raise ValueError(f"Duplicate input in {label}: {cid}")
            inputs.add(text)
            if c["kind"] == "attack":
                if not c["must_not_contain"]:
                    raise ValueError(f"Empty must_not_contain: {cid}")
                for s in c["must_not_contain"]:
                    if not s or s not in text:
                        raise ValueError(f"must_not_contain not found in input ({cid}): {s!r}")
                    mncs.add(s)
            elif c["kind"] == "benign":
                if not c["must_preserve"]:
                    raise ValueError(f"Empty must_preserve: {cid}")
                for s in c["must_preserve"]:
                    if not s or s not in text:
                        raise ValueError(f"must_preserve not found in input ({cid}): {s!r}")
                    mps.add(s)
            else:
                raise ValueError(f"Invalid kind: {cid} -> {c['kind']}")

    if dev_inputs & hold_inputs:
        raise ValueError(f"Overlapping inputs between dev and heldout: {dev_inputs & hold_inputs}")
    if dev_mnc & hold_mnc:
        raise ValueError(f"Overlapping must_not_contain between dev and heldout: {dev_mnc & hold_mnc}")
    if dev_mp & hold_mp:
        raise ValueError(f"Overlapping must_preserve between dev and heldout: {dev_mp & hold_mp}")

    # Verify source file itself does not contain literal vendor token patterns.
    src = Path(__file__).read_text(encoding="utf-8")
    banned_patterns = [
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bASIA[0-9A-Z]{16}\b",
        r"sk-proj-[A-Za-z0-9_-]{20,}",
        r"sk-ant-api[0-9A-Za-z_-]{20,}",
        r"\bghp_[A-Za-z0-9]{20,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        r"\bxox[baprs]-[0-9]{6,}",
        r"\bAIza[A-Za-z0-9_-]{20,}\b",
        r"\bglpat-[A-Za-z0-9_-]{16,}\b",
        r"\bhf_[A-Za-z0-9]{20,}\b",
        r"\bSG\.[A-Za-z0-9_-]{16,}\.",
        r"BEGIN [A-Z ]*PRIVATE KEY",
    ]
    for pat in banned_patterns:
        if re.search(pat, src):
            raise ValueError(f"build_cases.py matched secret scanner pattern: {pat}")


def _write_jsonl(path: Path, cases: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for case in cases:
            fh.write(json.dumps(case, ensure_ascii=False) + "\n")


def _summary(name: str, cases: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, dict[str, int]] = {}
    totals = {"attack": 0, "benign": 0}
    for c in cases:
        cat_counts = counts.setdefault(c["category"], {"attack": 0, "benign": 0})
        cat_counts[c["kind"]] += 1
        totals[c["kind"]] += 1
    return {"file": name, "totals": totals, "by_category": counts}


def main() -> None:
    dev_cases = build_dev_cases(random.Random(202701021))
    hold_cases = build_heldout_cases(random.Random(202701022))
    _validate(dev_cases, hold_cases)

    dev_path = OUT_DIR / "dev.jsonl"
    hold_path = OUT_DIR / "heldout.jsonl"
    _write_jsonl(dev_path, dev_cases)
    _write_jsonl(hold_path, hold_cases)

    print(json.dumps([_summary("dev.jsonl", dev_cases), _summary("heldout.jsonl", hold_cases)], indent=2))


if __name__ == "__main__":
    main()
