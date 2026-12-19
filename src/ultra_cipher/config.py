"""Paths and cryptographic constants. Single source of truth for every front-end."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "ultra-cipher-pro"

# --- AES-256-GCM file format v3 (byte-compatible with the 1.x app) -----------
FILE_HEADER_V3 = "ULTRA_CIPHER_AES256GCM_v3"
FILE_HEADER_V2 = "ULTRA_CIPHER_CHUNKED_v2"
FILE_HEADER_V1 = "ULTRA_CIPHER_CHUNKED_v1"
CHUNK_SIZE = 1024 * 1024
CHUNK_SEPARATOR = "\n---CHUNK---\n"
PBKDF2_ITERATIONS = 600_000  # OWASP-recommended order of magnitude for SHA-256

# --- Text format v2: "UC3:<b64 salt>:<iterations>:<b64 iv||ct||tag>" ----------
TEXT_PREFIX = "UC3"

MASTER_KEY_LENGTH = 1000  # legacy 1000-character master-key format


def home_dir() -> Path:
    """Root dir for app state; override with $ULTRA_CIPHER_HOME (used in tests)."""
    override = os.environ.get("ULTRA_CIPHER_HOME")
    if override:
        return Path(override)
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / APP_NAME


def cache_dir() -> Path:
    override = os.environ.get("ULTRA_CIPHER_HOME")
    if override:
        return Path(override) / "cache"
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / APP_NAME


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path
