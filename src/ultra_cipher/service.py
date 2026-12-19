"""Facade used by *every* front-end (GUI, TUI, CLI, API) — one crypto path."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from . import crypto, keys
from .config import PBKDF2_ITERATIONS

ProgressCb = Callable[[float], None]


class CipherService:
    def __init__(self, *, iterations: int = PBKDF2_ITERATIONS):
        self.iterations = iterations

    # text ---------------------------------------------------------------------
    def encrypt_text(self, plain: str, key: str, password: str = "") -> str:
        return crypto.encrypt_text(plain, key, password, iterations=self.iterations)

    def decrypt_text(self, cipher: str, key: str, password: str = "") -> str:
        return crypto.decrypt_text(cipher, key, password)

    # files --------------------------------------------------------------------
    def encrypt_file(self, in_path, out_path, key: str, password: str = "",
                     progress_cb: ProgressCb | None = None) -> Path:
        return crypto.encrypt_file(in_path, out_path, key, password,
                                   progress_cb=progress_cb, iterations=self.iterations)

    def decrypt_file(self, in_path, out_path, key: str, password: str = "",
                     progress_cb: ProgressCb | None = None) -> Path:
        return crypto.decrypt_file(in_path, out_path, key, password, progress_cb=progress_cb)

    def batch(self, in_paths, out_dir, key: str, password: str = "", *,
              mode: str = "encrypt", progress_cb: ProgressCb | None = None) -> list[Path]:
        if mode not in ("encrypt", "decrypt"):
            raise ValueError("mode must be 'encrypt' or 'decrypt'")
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        results: list[Path] = []
        total = max(len(in_paths), 1)
        for i, src in enumerate(in_paths):
            src = Path(src)
            name = src.name + ".enc" if mode == "encrypt" else (
                src.name[:-4] if src.name.lower().endswith(".enc") else src.name + ".dec")
            fn = self.encrypt_file if mode == "encrypt" else self.decrypt_file
            results.append(fn(src, out_dir / name, key, password))
            if progress_cb:
                progress_cb((i + 1) / total)
        return results

    # keys ---------------------------------------------------------------------
    @staticmethod
    def generate_key(charset: str = "ascii", length: int = 1000) -> str:
        return keys.generate_master_key(charset, length)

    @staticmethod
    def key_info(key: str) -> dict:
        return {"length": len(key), "entropy_bits": round(keys.entropy_bits(key), 1),
                "strength": keys.strength_label(key),
                "legacy_compatible": len(key) == 1000}
