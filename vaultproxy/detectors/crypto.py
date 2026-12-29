"""Cryptocurrency wallet address and private key detectors (checksum-validated).

Official format references:
- Bitcoin Legacy (P2PKH/P2SH) & WIF: Base58Check (double-SHA256, 4-byte checksum)
  https://en.bitcoin.it/wiki/Base58Check_encoding
- Bitcoin SegWit (Bech32 / BIP-173) & Taproot (Bech32m / BIP-350):
  https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
  https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
- Ethereum/EVM: 20-byte address (0x + 40 hex) and 32-byte private key (0x + 64 hex)
- Solana: Ed25519 public key (Base58, 32 bytes) and keypair (Base58, 64 bytes), context-gated
"""

from __future__ import annotations

import hashlib
import re

from vaultproxy.detectors import Span
from vaultproxy.detectors.base import has_context_word

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {ch: idx for idx, ch in enumerate(_BECH32_CHARSET)}

BTC_LEGACY_RE = re.compile(
    r"(?<![A-Za-z0-9])[13][1-9A-HJ-NP-Za-km-z]{25,33}(?![A-Za-z0-9])"
)
BTC_BECH32_RE = re.compile(
    r"(?<![A-Za-z0-9])bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,59}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
BTC_WIF_RE = re.compile(
    r"(?<![A-Za-z0-9])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])"
)
ETH_ADDRESS_RE = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![A-Za-z0-9])")
ETH_PRIVKEY_0X_RE = re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{64}(?![A-Za-z0-9])")
BARE_HEX64_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{64}(?![A-Za-z0-9])")
SOL_ADDR_RE = re.compile(
    r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{32,44}(?![A-Za-z0-9])"
)
SOL_PRIV_RE = re.compile(
    r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{86,88}(?![A-Za-z0-9])"
)

_SOL_ADDR_CTX = ("solana", "sol", "wallet", "pubkey", "public key", "address")
_SOL_PRIV_CTX = ("solana", "sol", "private key", "privkey", "keypair", "secret key")
_HEX_PRIV_CTX = ("private key", "privkey", "eth key", "wallet key", "signer key", "signing key")


def _b58decode(s: str) -> bytes | None:
    num = 0
    for ch in s:
        val = _B58_MAP.get(ch)
        if val is None:
            return None
        num = num * 58 + val
    byte_len = (num.bit_length() + 7) // 8
    decoded = num.to_bytes(byte_len, "big") if byte_len > 0 else b""
    pad = len(s) - len(s.lstrip("1"))
    return (b"\x00" * pad) + decoded


def _b58check_decode(s: str) -> bytes | None:
    raw = _b58decode(s)
    if raw is None or len(raw) < 5:
        return None
    payload, chk = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if chk != expected:
        return None
    return payload


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _validate_btc_bech32(raw: str) -> bool:
    if raw != raw.lower() and raw != raw.upper():
        return False
    s = raw.lower()
    if not s.startswith("bc1"):
        return False
    data_part = s[3:]
    data: list[int] = []
    for ch in data_part:
        val = _BECH32_MAP.get(ch)
        if val is None:
            return False
        data.append(val)
    if len(data) < 7:
        return False
    witver = data[0]
    if witver > 16:
        return False
    expected_const = 1 if witver == 0 else 0x2BC830A3
    hrp_exp = [ord("b") >> 5, ord("c") >> 5, 0, ord("b") & 31, ord("c") & 31]
    return _bech32_polymod(hrp_exp + data) == expected_const


def detect_crypto_wallets(text: str) -> list[Span]:
    """Detect Bitcoin, Ethereum, and context-gated Solana wallet addresses."""
    spans: list[Span] = []
    low = text.lower()

    if "1" in text or "3" in text:
        for m in BTC_LEGACY_RE.finditer(text):
            payload = _b58check_decode(m.group(0))
            if payload is not None and len(payload) == 21 and payload[0] in (0x00, 0x05):
                spans.append(Span(m.start(), m.end(), "CRYPTO_WALLET", "rule", 1.0))

    if "bc1" in low:
        for m in BTC_BECH32_RE.finditer(text):
            if _validate_btc_bech32(m.group(0)):
                spans.append(Span(m.start(), m.end(), "CRYPTO_WALLET", "rule", 1.0))

    if "0x" in text:
        for m in ETH_ADDRESS_RE.finditer(text):
            spans.append(Span(m.start(), m.end(), "CRYPTO_WALLET", "rule", 0.95))

    if any(cue in low for cue in _SOL_ADDR_CTX):
        for m in SOL_ADDR_RE.finditer(text):
            if not has_context_word(text, m.start(), m.end(), _SOL_ADDR_CTX, (32, 16)):
                continue
            raw = _b58decode(m.group(0))
            if raw is not None and len(raw) == 32:
                spans.append(Span(m.start(), m.end(), "CRYPTO_WALLET", "rule", 0.9))

    return spans


def detect_crypto_private_keys(text: str) -> list[Span]:
    """Detect Bitcoin WIF, Ethereum 0x/contextual 64-hex, and contextual Solana private keys."""
    spans: list[Span] = []
    low = text.lower()

    if "5" in text or "K" in text or "L" in text:
        for m in BTC_WIF_RE.finditer(text):
            payload = _b58check_decode(m.group(0))
            if (
                payload is not None
                and payload[0] == 0x80
                and (len(payload) == 33 or (len(payload) == 34 and payload[-1] == 0x01))
            ):
                spans.append(Span(m.start(), m.end(), "SECRET", "rule", 1.0))

    if "0x" in text:
        for m in ETH_PRIVKEY_0X_RE.finditer(text):
            spans.append(Span(m.start(), m.end(), "SECRET", "rule", 0.95))

    if any(cue in low for cue in _HEX_PRIV_CTX):
        for m in BARE_HEX64_RE.finditer(text):
            if has_context_word(text, m.start(), m.end(), _HEX_PRIV_CTX, (32, 16)):
                spans.append(Span(m.start(), m.end(), "SECRET", "rule", 0.9))

    if any(cue in low for cue in _SOL_PRIV_CTX):
        for m in SOL_PRIV_RE.finditer(text):
            if not has_context_word(text, m.start(), m.end(), _SOL_PRIV_CTX, (32, 16)):
                continue
            raw = _b58decode(m.group(0))
            if raw is not None and len(raw) == 64:
                spans.append(Span(m.start(), m.end(), "SECRET", "rule", 0.95))

    return spans
