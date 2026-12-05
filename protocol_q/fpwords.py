"""Fingerprints people can say: the same SHA-256 as 25 words or a QR code.

These are display and input forms only. Every form decodes to the full 32-byte digest before
anything is compared, and the stored value is still that digest as 64 hex digits.

Words
  The BIP-39 English list (2048 words, MIT, bitcoin/bips bip-0039/english.txt), unchanged.
  The digest followed by 8 zero bits is cut into 24 groups of 11 bits, most significant first;
  each group picks a word. Word 25 is a checksum: the sum over GF(2^11) (modulus x^11 + x^2 + 1)
  of alpha^(i+1) * w_i for the 24 data words. Every weight is a distinct non-zero element, and the
  checksum word itself has weight 1, which no data weight equals. So one wrong word anywhere, or
  two different words trading places anywhere, always changes the sum. This is not a BIP-39
  mnemonic and these words are not a seed.

QR
  The payload is PROTOCOL-Q:FP:SHA256: and the 64 uppercase hex digits, all in the QR
  alphanumeric set. Drawing the code needs the optional segno package; reading the payload back
  needs nothing.
"""
from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import Path

WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
DIGEST_BYTES = 32
DATA_WORDS = 24          # 24 * 11 = 264 bits: the 256-bit digest and 8 zero bits
WORD_COUNT = DATA_WORDS + 1
PAD_BITS = DATA_WORDS * 11 - DIGEST_BYTES * 8
FIELD_BITS = 11
MODULUS = 0x805          # x^11 + x^2 + 1, primitive over GF(2)
QR_PREFIX = "PROTOCOL-Q:FP:SHA256:"
SEPARATORS = re.compile(r"[\s,/\-]+")


class FingerprintFormError(ValueError):
    """Words or a QR payload that do not decode to exactly one 32-byte fingerprint."""


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    data = (Path(__file__).with_name("bip39-english.txt").read_bytes()).replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != WORDLIST_SHA256:
        raise RuntimeError("The bundled BIP-39 word list does not match its published SHA-256")
    words = tuple(data.decode("ascii").split("\n")[:-1])
    if len(words) != 2048 or len(set(words)) != 2048:
        raise RuntimeError("The bundled BIP-39 word list is not 2048 distinct words")
    return words


@lru_cache(maxsize=1)
def _index() -> dict[str, int]:
    return {word: i for i, word in enumerate(wordlist())}


def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & (1 << FIELD_BITS):
            a ^= MODULUS
    return result


@lru_cache(maxsize=1)
def _weights() -> tuple[int, ...]:
    weights, power = [], 1
    for _ in range(DATA_WORDS):
        power = _mul(power, 2)          # alpha = x, so weights are alpha^1 .. alpha^24
        weights.append(power)
    return tuple(weights)


def _checksum(indices) -> int:
    total = 0
    for weight, value in zip(_weights(), indices):
        total ^= _mul(weight, value)
    return total


def _digest_bytes(digest) -> bytes:
    if isinstance(digest, str):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise FingerprintFormError("A fingerprint digest is 64 hex digits")
        digest = bytes.fromhex(digest)
    if len(digest) != DIGEST_BYTES:
        raise FingerprintFormError("A fingerprint digest is exactly 32 bytes")
    return bytes(digest)


def to_words(digest) -> list[str]:
    """The 25 words for a 32-byte digest (bytes or 64 hex digits)."""
    value = int.from_bytes(_digest_bytes(digest), "big") << PAD_BITS
    indices = [(value >> (FIELD_BITS * (DATA_WORDS - 1 - i))) & 0x7FF for i in range(DATA_WORDS)]
    words = wordlist()
    return [words[i] for i in indices] + [words[_checksum(indices)]]


def format_words(words: list[str]) -> str:
    """Five groups of five, so a reader can keep their place: 'w w w w w / w w w w w / ...'."""
    return " / ".join(" ".join(words[i:i + 5]) for i in range(0, len(words), 5))


def from_words(text: str) -> bytes:
    """Decode 25 words to the 32-byte digest, or refuse. Never corrects or guesses a word."""
    tokens = [t for t in SEPARATORS.split(text.strip().lower()) if t]
    if len(tokens) != WORD_COUNT:
        raise FingerprintFormError(f"A word fingerprint is {WORD_COUNT} words; got {len(tokens)}")
    index = _index()
    unknown = [f"{n} ({t!r})" for n, t in enumerate(tokens, 1) if t not in index]
    if unknown:
        raise FingerprintFormError("Not on the word list: word " + ", word ".join(unknown)
                                   + ". Ask the other person to read it again.")
    indices = [index[t] for t in tokens]
    if _checksum(indices[:DATA_WORDS]) != indices[DATA_WORDS]:
        raise FingerprintFormError("The words do not check out: one was misheard or two were "
                                   "swapped. Read them again together.")
    value = 0
    for i in indices[:DATA_WORDS]:
        value = (value << FIELD_BITS) | i
    if value & ((1 << PAD_BITS) - 1):
        raise FingerprintFormError("These words are not a Protocol-Q fingerprint")
    digest = (value >> PAD_BITS).to_bytes(DIGEST_BYTES, "big")
    assert len(digest) == DIGEST_BYTES
    return digest


def qr_payload(digest) -> str:
    return QR_PREFIX + _digest_bytes(digest).hex().upper()


def from_qr_payload(text: str) -> bytes:
    text = text.strip()
    if not text.upper().startswith(QR_PREFIX):
        raise FingerprintFormError("Not a Protocol-Q fingerprint QR payload")
    rest = text[len(QR_PREFIX):]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", rest):
        raise FingerprintFormError("A fingerprint QR payload carries exactly 64 hex digits")
    digest = bytes.fromhex(rest)
    assert len(digest) == DIGEST_BYTES
    return digest


def parse(text: str) -> bytes:
    """Any accepted form to the 32-byte digest. The form is chosen by shape, never by fallback."""
    if not isinstance(text, str) or not text.strip():
        raise FingerprintFormError("A fingerprint is 64 hex digits, 25 words, or a QR payload")
    hexed = re.sub(r"[\s:]", "", text)
    if re.fullmatch(r"[0-9a-fA-F]{64}", hexed):
        digest = bytes.fromhex(hexed)
    elif text.strip().upper().startswith(QR_PREFIX):
        digest = from_qr_payload(text)
    elif re.fullmatch(r"[0-9a-fA-F\s:]+", text):
        raise FingerprintFormError("A fingerprint is 64 hex digits (spaces and colons are ignored)")
    else:
        digest = from_words(text)
    if len(digest) != DIGEST_BYTES:
        raise FingerprintFormError("A fingerprint must decode to exactly 32 bytes")
    return digest


def terminal_qr(digest) -> str:
    """The QR code as text: two modules per character cell, dark on a forced light background."""
    try:
        import segno
    except ImportError as exc:
        raise FingerprintFormError('Printing a QR code needs the qr extra: '
                                   'pip install "aether-protocol-q[qr]"') from exc
    code = segno.make(qr_payload(digest), error="m", micro=False)
    rows = [list(row) for row in code.matrix_iter(scale=1, border=4)]
    if len(rows) % 2:
        rows.append([0] * len(rows[0]))
    glyph = {(0, 0): " ", (1, 0): "▀", (0, 1): "▄", (1, 1): "█"}
    lines = []
    for top, bottom in zip(rows[0::2], rows[1::2]):
        cells = "".join(glyph[(bool(a), bool(b))] for a, b in zip(top, bottom))
        lines.append("\x1b[30;107m" + cells + "\x1b[0m")
    return "\n".join(lines)
