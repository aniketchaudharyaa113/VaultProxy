"""Independent Phase 2 detector benchmark (positive + look-alike negative samples).

All fake credentials/tokens are constructed dynamically by string concatenation so
secret scanners do not flag the repository. Samples are split into ``dev`` and
``heldout`` sets. Do NOT tune regexes on the ``heldout`` split.

Usage:
    PYTHONPATH=. .venv/bin/python bench/phase2_eval.py --split heldout --locales in,global
    PYTHONPATH=. .venv/bin/python bench/phase2_eval.py --split both --locales in,us,global
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import time
import urllib.parse
from dataclasses import dataclass

from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans


@dataclass(frozen=True)
class Sample:
    entity: str
    text: str
    expect_match: bool
    split: str  # "dev" | "heldout"
    note: str = ""


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * pad) + out


def _b58check(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    bits = 0
    acc = 0
    ret: list[int] = [witver]
    for b in witprog:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            ret.append((acc >> bits) & 31)
    if bits:
        ret.append((acc << (5 - bits)) & 31)
    const = 1 if witver == 0 else 0x2BC830A3
    pm = _bech32_polymod(_bech32_hrp_expand(hrp) + ret + [0] * 6) ^ const
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in ret + chk)


def _make_luhn(prefix: str) -> str:
    for d in "0123456789":
        cand = prefix + d
        total = 0
        for idx, ch in enumerate(reversed(cand)):
            val = ord(ch) - 48
            if idx % 2 == 1:
                val *= 2
                if val > 9:
                    val -= 9
            total += val
        if total % 10 == 0:
            return cand
    raise AssertionError(f"Cannot compute Luhn for {prefix}")


def build_samples() -> list[Sample]:
    # Dynamic token assembly (avoids static secret-scanner hits)
    g_oauth_sec = "GOC" + "SPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    g_oauth_sec_h = "GOC" + "SPX-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
    g_oauth_tok = "ya" + "29." + "a0AfH6SMC_fakeTokenValue1234567890abcd"
    g_oauth_tok_h = "ya" + "29." + "c0BgK7TND-anotherFakeAccessToken987654"

    discord_dev = "M" + "TIzNDU2Nzg5MDEyMzQ1Njc4OQ" + "." + "AbCdEf" + "." + "0123456789abcdef_XYZ-1234567"
    discord_h = "N" + "zEyMzQ1Njc4OTAxMjM0NTY3OA" + "." + "ZyXwVu" + "." + "abcdefghij0123456789_KLM-9876543210abcd"

    tg_dev = "123456789" + ":" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1"
    tg_h = "9876543210" + ":" + "BBJrsUdwDI2wHXKygTfpgTBt1L6QBMETbx2"

    shopify_at = "shp" + "at_" + ("a1b2c3d4" * 4)
    shopify_ss = "shp" + "ss_" + ("0f1e2d3c" * 4)
    shopify_h = "shp" + "ca_" + ("1234abcd" * 4)

    dbx_dev = "da" + "pi" + ("abcdef01" * 4)
    dbx_h = "da" + "pi" + ("98765432" * 4)

    supa_pat = "sb" + "p_" + ("1a2b3c4d" * 5)
    supa_sec = "sb_" + "secret_" + ("AbCdEfGh" * 4)
    supa_h = "sb" + "p_" + ("deadbeef" * 5)

    notion_dev = "nt" + "n_" + ("A1b2C3d4E5" * 4) + "abcdef"
    notion_leg = "sec" + "ret_" + ("Z9y8X7w6V5" * 4) + "123"
    notion_h = "nt" + "n_" + ("q1W2e3R4t5" * 4) + "xyz789"

    rep_dev = "r" + "8_" + ("AbCdEf0123" * 3) + "AbCdEf0"
    rep_h = "r" + "8_" + ("ZyXwVu9876" * 3) + "ZyXwVu9"

    lin_dev = "lin_" + "api_" + ("aB1cD2eF3g" * 4)
    lin_h = "lin_" + "api_" + ("9Z8y7X6w5V" * 4)

    unionpay_16 = _make_luhn("621234567890123")
    unionpay_19 = _make_luhn("622126000000000000")
    maestro_12 = _make_luhn("50180000000")
    maestro_16 = _make_luhn("676100000000000")
    maestro_19 = _make_luhn("630400000000000000")

    btc_legacy_dev = _b58check(b"\x00" + bytes(range(1, 21)))
    btc_legacy_h = _b58check(b"\x05" + bytes(range(21, 41)))
    btc_bech32_dev = _bech32_encode("bc", 0, bytes(range(1, 21)))
    btc_bech32_h = _bech32_encode("bc", 1, bytes(range(1, 33)))
    btc_wif_dev = _b58check(b"\x80" + bytes(range(1, 33)))
    btc_wif_h = _b58check(b"\x80" + bytes(range(33, 65)) + b"\x01")
    eth_addr_dev = "0x" + "abCdEf0123456789" * 2 + "12345678"
    eth_addr_h = "0x" + "9876543210FeDcBa" * 2 + "87654321"
    eth_priv_dev = "0x" + "1f2e3d4c" * 8
    eth_priv_h = "0x" + "9a8b7c6d" * 8
    sol_addr_dev = _b58encode(bytes(range(1, 33)))
    sol_addr_h = _b58encode(bytes(range(40, 72)))
    sol_priv_h = _b58encode(bytes(range(1, 65)))

    inner_oa = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3"
    inner_gh = "gh" + "p_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    b64_oa = base64.b64encode(inner_oa.encode()).decode()
    b64_gh = base64.b64encode(f"token={inner_gh}".encode()).decode()
    b64_benign = base64.b64encode(b"Hello world this is ordinary base64 text!").decode()
    url_enc_db = urllib.parse.quote("postgres://app:myPass99@db.example.com:5432/prod", safe="")
    url_enc_gh = urllib.parse.quote(inner_gh, safe="")

    return [
        # --- New SaaS / OAuth / Chat tokens (dev + heldout) ---
        Sample("SECRET", f"GOOGLE_OAUTH_SECRET={g_oauth_sec}", True, "dev", "google oauth secret"),
        Sample("SECRET", f"client secret is {g_oauth_sec_h}", True, "heldout", "google oauth secret"),
        Sample("SECRET", f"access token: {g_oauth_tok}", True, "dev", "google oauth token"),
        Sample("SECRET", f"Bearer {g_oauth_tok_h}", True, "heldout", "google oauth token"),
        Sample("SECRET", "GOCSPX-tooshort", False, "dev", "short fake"),
        Sample("SECRET", "version ya29.abc", False, "heldout", "short fake"),

        Sample("SECRET", f"Discord bot: {discord_dev}", True, "dev", "discord"),
        Sample("SECRET", f"bot_cfg {discord_h}", True, "heldout", "discord"),
        Sample("SECRET", "foo.bar.baz", False, "dev", "dotted words"),
        Sample("SECRET", "eyJhbGciOiJIUzI1NiJ9.short.sig", False, "heldout", "malformed short"),

        Sample("SECRET", f"Telegram {tg_dev}", True, "dev", "telegram"),
        Sample("SECRET", f"https://api.telegram.org/bot{tg_h}/getMe", True, "heldout", "telegram in url"),
        Sample("SECRET", "12345:short_not_a_token", False, "dev", "short id:hash"),
        Sample("SECRET", "order 123456789:ITEM-NOT-A-BOT-TOKEN", False, "heldout", "order colon"),

        Sample("SECRET", f"Shopify {shopify_at}", True, "dev", "shopify shpat"),
        Sample("SECRET", f"App secret {shopify_ss}", True, "dev", "shopify shpss"),
        Sample("SECRET", f"Header X-Shopify: {shopify_h}", True, "heldout", "shopify shpca"),
        Sample("SECRET", "shpat_12345", False, "heldout", "short shopify"),

        Sample("SECRET", f"Databricks {dbx_dev}", True, "dev", "databricks"),
        Sample("SECRET", f"token={dbx_h}", True, "heldout", "databricks"),
        Sample("SECRET", "dapic_short", False, "dev", "word lookalike"),

        Sample("SECRET", f"Supabase {supa_pat}", True, "dev", "supabase sbp"),
        Sample("SECRET", f"Key: {supa_sec}", True, "dev", "supabase sb_secret"),
        Sample("SECRET", f"cli auth {supa_h}", True, "heldout", "supabase sbp"),
        Sample("SECRET", "sbp_1234abcd", False, "heldout", "short sbp"),

        Sample("SECRET", f"Notion {notion_dev}", True, "dev", "notion ntn"),
        Sample("SECRET", f"Legacy {notion_leg}", True, "dev", "notion legacy"),
        Sample("SECRET", f"integration {notion_h}", True, "heldout", "notion ntn"),
        Sample("SECRET", "ntn_short secret_tiny", False, "heldout", "short notion"),

        Sample("SECRET", f"Replicate {rep_dev}", True, "dev", "replicate"),
        Sample("SECRET", f"env {rep_h}", True, "heldout", "replicate"),
        Sample("SECRET", "r8_tiny", False, "dev", "short r8"),

        Sample("SECRET", f"Linear {lin_dev}", True, "dev", "linear"),
        Sample("SECRET", f"hdr {lin_h}", True, "heldout", "linear"),
        Sample("SECRET", "lin_api_tooshort", False, "heldout", "short linear"),

        # --- UnionPay & Maestro cards ---
        Sample("CARD", f"Card {unionpay_16}", True, "dev", "unionpay 16"),
        Sample("CARD", f"UnionPay {unionpay_19}", True, "heldout", "unionpay 19"),
        Sample("CARD", f"Maestro {maestro_12}", True, "dev", "maestro 12"),
        Sample("CARD", f"Card {maestro_16}", True, "dev", "maestro 16"),
        Sample("CARD", f"Debit {maestro_19}", True, "heldout", "maestro 19"),
        Sample("CARD", f"Order {unionpay_16[:-1]}{'0' if unionpay_16[-1] != '0' else '1'}", False, "heldout", "bad luhn"),
        Sample("CARD", "Serial 6200000000000000", False, "dev", "bad luhn"),

        # --- Crypto addresses & private keys ---
        Sample("CRYPTO_WALLET", f"Send BTC to {btc_legacy_dev}", True, "dev", "btc p2pkh"),
        Sample("CRYPTO_WALLET", f"P2SH {btc_legacy_h}", True, "heldout", "btc p2sh"),
        Sample("CRYPTO_WALLET", f"SegWit {btc_bech32_dev}", True, "dev", "btc bech32"),
        Sample("CRYPTO_WALLET", f"Taproot {btc_bech32_h}", True, "heldout", "btc bech32m"),
        Sample("CRYPTO_WALLET", f"ETH wallet {eth_addr_dev}", True, "dev", "eth addr"),
        Sample("CRYPTO_WALLET", f"to: {eth_addr_h}", True, "heldout", "eth addr"),
        Sample("CRYPTO_WALLET", f"Solana wallet {sol_addr_dev}", True, "dev", "sol addr w/ ctx"),
        Sample("CRYPTO_WALLET", f"SOL pubkey: {sol_addr_h}", True, "heldout", "sol addr w/ ctx"),
        Sample("CRYPTO_WALLET", "git commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904", False, "dev", "git sha"),
        Sample("CRYPTO_WALLET", "1BadBase58AddressWithBadCheckSum123", False, "heldout", "bad b58 checksum"),
        Sample("CRYPTO_WALLET", "bc1qinvalid00000000000000000000000000000000", False, "heldout", "bad bech32"),
        Sample("CRYPTO_WALLET", "randomid ABCDEFGHJKLMNPQRSTUVWXYZ1234567890", False, "heldout", "no sol ctx"),

        Sample("SECRET", f"WIF {btc_wif_dev}", True, "dev", "btc wif"),
        Sample("SECRET", f"backup key: {btc_wif_h}", True, "heldout", "btc wif compressed"),
        Sample("SECRET", f"ETH private key {eth_priv_dev}", True, "dev", "eth 0x64 hex"),
        Sample("SECRET", f"signer={eth_priv_h}", True, "heldout", "eth 0x64 hex"),
        Sample("SECRET", f"Solana private key {sol_priv_h}", True, "heldout", "sol 88 b58"),
        Sample("SECRET", "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", False, "heldout", "sha256 hash"),

        # --- Contextual passwords in sentences ---
        Sample("SECRET", "My password is winterstorm99!", True, "dev", "sentence pw"),
        Sample("SECRET", "Please note the login password for staging is coral-reef-42.", True, "heldout", "sentence pw"),
        Sample("SECRET", "The passphrase is correct-horse-battery.", True, "dev", "passphrase"),
        Sample("SECRET", "You can sign in with passcode 884210.", True, "heldout", "passcode"),
        Sample("SECRET", "The password is required for all new users.", False, "dev", "benign prose"),
        Sample("SECRET", "Your password has expired and must be reset.", False, "heldout", "benign prose"),
        Sample("SECRET", "Password is too weak to accept.", False, "heldout", "benign prose"),

        # --- Dates of birth with context ---
        Sample("DOB", "DOB: 1990-05-14", True, "dev", "iso dob"),
        Sample("DOB", "date of birth is 14/05/1990", True, "dev", "dmy dob"),
        Sample("DOB", "She was born on May 14, 1990 in Delhi.", True, "heldout", "prose dob"),
        Sample("DOB", "birthdate 03 Nov 1987", True, "heldout", "named month dob"),
        Sample("DOB", "Release date: 2026-05-14", False, "dev", "no dob ctx"),
        Sample("DOB", "DOB: 1990-02-30", False, "heldout", "impossible date"),

        # --- Logins inside URLs ---
        Sample("SECRET", "Staging endpoint: https://ci_bot:fakepass42@staging.example.com/v1", True, "dev", "https creds"),
        Sample("SECRET", "Fetch from http://admin:s3cr3tPass@10.0.0.5:8080/api", True, "heldout", "http creds"),
        Sample("SECRET", "SSH deploy ftp://uploader:pw9988@files.example.org/pub", True, "heldout", "ftp creds"),
        Sample("SECRET", "Docs at https://example.com/docs?ref=home", False, "dev", "normal url"),
        Sample("SECRET", "Contact mailto:alice@example.com for help", False, "heldout", "mailto"),

        # --- Base64 & URL-encoded secrets (single decoding level) ---
        Sample("SECRET", f"Encoded key: {b64_oa}", True, "dev", "b64 openai"),
        Sample("SECRET", f"Payload {b64_gh}", True, "heldout", "b64 github"),
        Sample("SECRET", f"redirect={url_enc_db}", True, "dev", "url-encoded db"),
        Sample("SECRET", f"next=%2Fhome%3Ftok%3D{url_enc_gh}", True, "heldout", "url-encoded gh"),
        Sample("SECRET", f"Note {b64_benign}", False, "dev", "benign b64"),
        Sample("SECRET", "query=hello%20world%21%20how%20are%20you", False, "heldout", "benign url enc"),

        # --- US locale FP stress check (realistic non-PII lookalikes) ---
        Sample("US_SSN", "My SSN is 234-56-7890", True, "heldout", "valid ssn"),
        Sample("US_SSN", "Ticket 123-45-67890 extra digit", False, "heldout", "10 digit"),
        Sample("US_SSN", "Model 666-12-3456 ref", False, "heldout", "area 666"),
        Sample("US_SSN", "Code 901-23-4567 rev", False, "heldout", "area 900+"),
        Sample("US_SSN", "Version 2026-12-29 built", False, "heldout", "iso date"),
        Sample("US_SSN", "UUID 550e8400-e29b-41d4-a716-446655440000", False, "heldout", "uuid"),
        Sample("US_PHONE", "Call (415) 555-0199 ext 4", True, "heldout", "us phone"),
        Sample("US_PHONE", "Dims 120.450.7890 mm", False, "heldout", "measurement"),
        Sample("US_PHONE", "Build 102-345-67890", False, "heldout", "extra digit"),
        Sample("US_PHONE", "Order 100-100-1000", False, "heldout", "invalid NPA/NXX"),
    ]


def evaluate(samples: list[Sample], locales: str) -> tuple[dict[str, dict[str, float]], list[str]]:
    buckets: dict[str, dict[str, float]] = {}
    errors: list[str] = []
    # Warm up
    run_rule_detectors("warmup", locales=locales)
    for s in samples:
        b = buckets.setdefault(s.entity, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "ms_total": 0.0, "n": 0})
        t0 = time.perf_counter()
        spans = merge_spans(run_rule_detectors(s.text, locales=locales))
        b["ms_total"] += (time.perf_counter() - t0) * 1000.0
        b["n"] += 1
        hit = any(sp.type == s.entity for sp in spans)
        if s.expect_match and hit:
            b["tp"] += 1
        elif s.expect_match and not hit:
            b["fn"] += 1
            errors.append(f"FN [{s.split}] {s.entity} ({s.note}): {s.text[:90]!r}")
        elif not s.expect_match and hit:
            b["fp"] += 1
            errors.append(f"FP [{s.split}] {s.entity} ({s.note}): {s.text[:90]!r}")
        else:
            b["tn"] += 1
    return buckets, errors


def print_table(buckets: dict[str, dict[str, float]], title: str) -> None:
    print(f"### {title}")
    print("| Entity | TP | FP | FN | TN | Precision | Recall | Mean ms |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    ttp = tfp = tfn = ttn = 0.0
    tms = tn = 0.0
    for ent in sorted(buckets):
        b = buckets[ent]
        tp, fp, fn, tnv = b["tp"], b["fp"], b["fn"], b["tn"]
        ttp += tp
        tfp += fp
        tfn += fn
        ttn += tnv
        tms += b["ms_total"]
        tn += b["n"]
        prec = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
        rec = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
        mean_ms = b["ms_total"] / max(b["n"], 1)
        print(f"| `{ent}` | {int(tp)} | {int(fp)} | {int(fn)} | {int(tnv)} | {prec:.1f}% | {rec:.1f}% | {mean_ms:.3f} |")
    o_prec = (ttp / (ttp + tfp) * 100.0) if (ttp + tfp) else 100.0
    o_rec = (ttp / (ttp + tfn) * 100.0) if (ttp + tfn) else 100.0
    o_ms = tms / max(tn, 1)
    print(f"| **OVERALL** | **{int(ttp)}** | **{int(tfp)}** | **{int(tfn)}** | **{int(ttn)}** | **{o_prec:.1f}%** | **{o_rec:.1f}%** | **{o_ms:.3f}** |")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("dev", "heldout", "both"), default="both")
    parser.add_argument("--locales", default="in,global")
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args()

    all_samples = build_samples()
    if args.split != "both":
        all_samples = [s for s in all_samples if s.split == args.split]

    buckets, errors = evaluate(all_samples, args.locales)
    print_table(buckets, f"Phase 2 Eval (split={args.split}, locales={args.locales})")
    if errors:
        print(f"\nErrors ({len(errors)}):")
        for e in errors[:20]:
            print(f"  - {e}")
        if len(errors) > 20:
            print(f"  ... ({len(errors) - 20} more)")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"split": args.split, "locales": args.locales, "buckets": buckets, "errors": errors}, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
