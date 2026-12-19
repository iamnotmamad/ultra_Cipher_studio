"""Read-only compatibility layer for Ultra Cipher 1.x payloads.

The 1.x document encryption was a five-layer byte-permutation cipher seeded
from 32-bit hashes — NOT AES, despite the UI claiming otherwise. v2.0 encrypts
all new text with AES-256-GCM, but must still *decrypt* old payloads:

* text / single-file : five-layer cipher over ``len-prefix || data``, then the
  whole blob encoded as a big integer in a ~1.1M-char printable alphabet.
* file v1 (``ULTRA_CIPHER_CHUNKED_v1``) : same alphabet encoding, per chunk.
* file v2 (``ULTRA_CIPHER_CHUNKED_v2``) : five-layer cipher per chunk, base64.

Bug preserved-for-compat vs fixed: in 1.x the optional password was appended
after the 1000-char master key and the seed derivation only ever sliced the
first 1000 chars, so the password silently had no effect. ``derive_seeds``
replicates that exactly (otherwise old ciphertexts become unreadable);
``derive_seeds_mixed`` (password actually mixed in) is tried as a fallback.
"""

from __future__ import annotations

import hashlib
import random
import threading

from .config import MASTER_KEY_LENGTH
from .errors import InvalidKeyError, LegacyFormatError

_charset_lock = threading.Lock()
CHAR_SET: list[str] | None = None
BASE = 0
CHAR_TO_INDEX: dict[str, int] = {}


def init_charset() -> list[str]:
    global CHAR_SET, BASE, CHAR_TO_INDEX
    if CHAR_SET is not None:
        return CHAR_SET
    with _charset_lock:
        if CHAR_SET is not None:
            return CHAR_SET
        chars = [
            chr(cp)
            for cp in range(0x110000)
            if not (0xD800 <= cp <= 0xDFFF) and chr(cp).isprintable()
        ]
        CHAR_SET = chars
        BASE = len(chars)
        CHAR_TO_INDEX = {c: i for i, c in enumerate(chars)}
        return CHAR_SET


def _seed(chunk: str) -> int:
    return int.from_bytes(hashlib.sha256(chunk.encode("utf-8", "ignore")).digest()[:4], "big")


def derive_seeds(master_key: str) -> list[int]:
    """Exact 1.x derivation (password had no effect — see module docstring)."""
    if len(master_key) != MASTER_KEY_LENGTH:
        raise InvalidKeyError(
            f"Legacy payloads require a {MASTER_KEY_LENGTH}-character master key."
        )
    return [_seed(master_key[i * 200 : (i + 1) * 200].ljust(200, "0")) for i in range(5)]


def derive_seeds_mixed(master_key: str, password: str) -> list[int]:
    """Fallback derivation that actually mixes the password into every seed."""
    if len(master_key) != MASTER_KEY_LENGTH:
        raise InvalidKeyError(
            f"Legacy payloads require a {MASTER_KEY_LENGTH}-character master key."
        )
    combined = master_key + password
    return [_seed(combined[i * 200 : (i + 1) * 200].ljust(200, "0")) for i in range(5)]


def _permutation(seed: int) -> tuple[list[int], list[int]]:
    rng = random.Random(seed)
    perm = list(range(256))
    rng.shuffle(perm)
    inv = [0] * 256
    for i, p in enumerate(perm):
        inv[p] = i
    return perm, inv


def five_layer_encrypt(data: bytes, seeds: list[int]) -> bytes:
    for seed in seeds:
        perm, _ = _permutation(seed)
        data = bytes(perm[b] for b in data)
    return data


def five_layer_decrypt(data: bytes, seeds: list[int]) -> bytes:
    for seed in reversed(seeds):
        _, inv = _permutation(seed)
        data = bytes(inv[b] for b in data)
    return data


def bytes_to_char_string(data: bytes) -> str:
    init_charset()
    if not data:
        return ""
    num = int.from_bytes(data, "big")
    digits = []
    while num > 0:
        num, rem = divmod(num, BASE)
        digits.append(CHAR_SET[rem])
    return "".join(reversed(digits))


def char_string_to_bytes(encoded: str) -> bytes:
    init_charset()
    num = 0
    for char in encoded:
        idx = CHAR_TO_INDEX.get(char)
        if idx is None:
            raise LegacyFormatError(f"Invalid character in legacy ciphertext: {char!r}")
        num = num * BASE + idx
    return num.to_bytes((num.bit_length() + 7) // 8, "big")


# --- 1.x "encrypt_full" pair (length-prefixed) --------------------------------

def encrypt_bytes(data: bytes, master_key: str, password: str = "") -> bytes:
    """Kept for interop/tests only; new encryption uses AES-GCM (see crypto.py)."""
    seeds = derive_seeds_mixed(master_key, password) if password else derive_seeds(master_key)
    return five_layer_encrypt(len(data).to_bytes(4, "big") + data, seeds)


def _strip_length_prefix(data: bytes) -> bytes:
    if len(data) < 4:
        raise LegacyFormatError("Corrupted legacy data (too short).")
    length = int.from_bytes(data[:4], "big")
    if len(data) - 4 < length:
        raise LegacyFormatError("Corrupted legacy data (truncated).")
    return data[4 : 4 + length]


def decrypt_bytes(data: bytes, master_key: str, password: str = "") -> bytes:
    candidates = [derive_seeds(master_key)]
    if password:
        candidates.append(derive_seeds_mixed(master_key, password))
    last_exc: Exception | None = None
    for seeds in candidates:
        try:
            return _strip_length_prefix(five_layer_decrypt(data, seeds))
        except LegacyFormatError as exc:  # wrong candidate → try next
            last_exc = exc
    raise LegacyFormatError("Legacy decryption failed (wrong key or corrupted data).") from last_exc


def decrypt_text(cipher_text: str, master_key: str, password: str = "") -> str:
    try:
        return decrypt_bytes(char_string_to_bytes(cipher_text.strip()), master_key, password).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LegacyFormatError("Legacy decryption produced invalid UTF-8 (wrong key?).") from exc


def decrypt_chunk(data: bytes, master_key: str, password: str = "") -> bytes:
    """v2 file chunks: no length prefix (1.x chunked writer didn't add one)."""
    seeds = derive_seeds(master_key)
    out = five_layer_decrypt(data, seeds)
    if password:
        try:
            out = five_layer_decrypt(data, derive_seeds_mixed(master_key, password))
        except Exception:
            pass
    return out
