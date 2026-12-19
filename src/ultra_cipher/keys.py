"""Master-key generation and analysis (CSPRNG only — never `random`)."""

from __future__ import annotations

import math
import secrets

from . import legacy
from .config import MASTER_KEY_LENGTH
from .errors import InvalidKeyError

CHARSETS = ("ascii", "latin", "all")


def _pool(charset: str) -> list[str]:
    if charset == "ascii":
        return [chr(i) for i in range(32, 127)]
    if charset == "latin":
        return [chr(i) for i in range(32, 127)] + [
            chr(i) for i in range(0xA0, 0x24F) if chr(i).isprintable()
        ]
    if charset == "all":
        return legacy.init_charset()
    raise InvalidKeyError(f"Unknown charset {charset!r}; choose from {', '.join(CHARSETS)}.")


def generate_master_key(charset: str = "ascii", length: int = MASTER_KEY_LENGTH) -> str:
    """Generate a key with `secrets` (1.x used `random.choices` — predictable!).

    Default ``ascii`` keeps keys portable across terminals/files; ``all``
    reproduces the original full-Unicode format for legacy payloads.
    """
    if length < 16:
        raise InvalidKeyError("Key length must be at least 16 characters.")
    pool = _pool(charset)
    return "".join(secrets.choice(pool) for _ in range(length))


def entropy_bits(data: str) -> float:
    """Shannon entropy of the sample, in bits (length × bits-per-char)."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    n = len(data)
    per_char = -sum((c / n) * math.log2(c / n) for c in freq.values())
    return per_char * n


def strength_label(data: str) -> str:
    bits = entropy_bits(data)
    if bits < 128:
        return "weak"
    if bits < 256:
        return "moderate"
    if bits < 512:
        return "strong"
    return "excellent"
