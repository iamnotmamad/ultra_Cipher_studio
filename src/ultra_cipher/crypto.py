"""AES-256-GCM cryptography: text envelopes and truly-streaming file format.

File format v3 (compatible with 1.x)::

    ULTRA_CIPHER_AES256GCM_v3
    <base64 salt>
    <pbkdf2 iterations>
    <base64 iv||ciphertext||tag>---CHUNK---<base64 ...>---CHUNK--- ...

Text format v2.0::

    UC3:<base64 salt>:<iterations>:<base64 iv||ciphertext||tag>

Key material is ``(master_key + password)`` run through PBKDF2-HMAC-SHA256 —
identical to 1.x file encryption, so v3 files cross-decrypt with 1.x.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import legacy
from .config import (
    CHUNK_SEPARATOR,
    CHUNK_SIZE,
    FILE_HEADER_V1,
    FILE_HEADER_V2,
    FILE_HEADER_V3,
    PBKDF2_ITERATIONS,
    TEXT_PREFIX,
)
from .errors import DecryptionError, InvalidKeyError, LegacyFormatError

ProgressCb = Callable[[float], None]
_SALT_LEN, _IV_LEN, _TAG_LEN, _KEY_LEN = 16, 12, 16, 32


def _derive(material: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=_KEY_LEN, salt=salt, iterations=iterations
    ).derive(material.encode("utf-8"))


def _material(key: str, password: str) -> str:
    if not key:
        raise InvalidKeyError("A key (master key or passphrase) is required.")
    return key + password


def _encrypt_packet(data: bytes, key_bytes: bytes) -> bytes:
    iv = secrets.token_bytes(_IV_LEN)
    enc = Cipher(algorithms.AES(key_bytes), modes.GCM(iv)).encryptor()
    return iv + enc.update(data) + enc.finalize() + enc.tag


def _decrypt_packet(packet: bytes, key_bytes: bytes) -> bytes:
    if len(packet) < _IV_LEN + _TAG_LEN:
        raise DecryptionError("Ciphertext packet is too short (corrupted).")
    iv, ct, tag = packet[:_IV_LEN], packet[_IV_LEN:-_TAG_LEN], packet[-_TAG_LEN:]
    dec = Cipher(algorithms.AES(key_bytes), modes.GCM(iv, tag)).decryptor()
    try:
        return dec.update(ct) + dec.finalize()
    except InvalidTag as exc:
        raise DecryptionError("Decryption failed: wrong key/password or corrupted data.") from exc


# --- Text ---------------------------------------------------------------------

def encrypt_text(plain: str, key: str, password: str = "", *, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(_SALT_LEN)
    packet = _encrypt_packet(plain.encode("utf-8"), _derive(_material(key, password), salt, iterations))
    return ":".join([
        TEXT_PREFIX,
        base64.b64encode(salt).decode(),
        str(iterations),
        base64.b64encode(packet).decode(),
    ])


def is_aes_text(value: str) -> bool:
    return value.strip().startswith(TEXT_PREFIX + ":")


def decrypt_text(cipher: str, key: str, password: str = "") -> str:
    """Decrypt an AES text envelope, falling back to the 1.x legacy cipher."""
    cipher = cipher.strip()
    if not _material(key, password):
        raise InvalidKeyError("A key (master key or passphrase) is required.")
    if is_aes_text(cipher):
        try:
            _, salt_b64, iters, packet_b64 = cipher.split(":", 3)
            salt = base64.b64decode(salt_b64, validate=True)
            packet = base64.b64decode(packet_b64, validate=True)
            key_bytes = _derive(key + password, salt, int(iters))
        except (ValueError, TypeError) as exc:
            raise DecryptionError("Malformed AES ciphertext envelope.") from exc
        return _decrypt_packet(packet, key_bytes).decode("utf-8")
    return legacy.decrypt_text(cipher, key, password)


# --- Files (streaming) --------------------------------------------------------

def encrypt_file(in_path, out_path, key: str, password: str = "", *,
                 progress_cb: ProgressCb | None = None,
                 iterations: int = PBKDF2_ITERATIONS) -> Path:
    in_path, out_path = Path(in_path), Path(out_path)
    material = _material(key, password)
    salt = secrets.token_bytes(_SALT_LEN)
    key_bytes = _derive(material, salt, iterations)
    size = in_path.stat().st_size
    done = 0
    with open(in_path, "rb") as fin, open(out_path, "w", encoding="utf-8") as fout:
        fout.write(FILE_HEADER_V3 + "\n")
        fout.write(base64.b64encode(salt).decode() + "\n")
        fout.write(str(iterations) + "\n")
        while chunk := fin.read(CHUNK_SIZE):
            fout.write(base64.b64encode(_encrypt_packet(chunk, key_bytes)).decode())
            fout.write(CHUNK_SEPARATOR)
            done += len(chunk)
            if progress_cb:
                progress_cb(done / size if size else 1.0)
    if progress_cb:
        progress_cb(1.0)  # empty files: no chunks, still report completion
    return out_path


def _chunk_lines(lines: Iterable[str]) -> Iterator[str]:
    """Yield chunk payloads from a ---CHUNK--- separated stream, line by line."""
    for line in lines:
        line = line.strip()
        if line and line != "---CHUNK---":
            yield line


def decrypt_file(in_path, out_path, key: str, password: str = "",
                 progress_cb: ProgressCb | None = None) -> Path:
    """Auto-detect v3 (AES), v2/v1 (legacy chunked), or legacy single-blob files."""
    in_path, out_path = Path(in_path), Path(out_path)
    _material(key, password)
    with open(in_path, "r", encoding="utf-8") as fin:
        header = fin.readline().strip()
        if header == FILE_HEADER_V3:
            try:
                salt = base64.b64decode(fin.readline().strip(), validate=True)
                iterations = int(fin.readline().strip())
                if not salt or iterations < 1:
                    raise ValueError("bad salt/iterations")
                key_bytes = _derive(key + password, salt, iterations)
            except ValueError as exc:
                raise DecryptionError("Malformed v3 file header (corrupted .enc file).") from exc
            size = max(in_path.stat().st_size, 1)
            consumed = 0
            with open(out_path, "wb") as fout:
                for line in _chunk_lines(fin):  # streamed, never whole-file in RAM
                    try:
                        packet = base64.b64decode(line, validate=True)
                    except ValueError as exc:
                        raise DecryptionError("Malformed v3 chunk (corrupted .enc file).") from exc
                    fout.write(_decrypt_packet(packet, key_bytes))
                    consumed += len(line) + len(CHUNK_SEPARATOR)
                    if progress_cb:
                        progress_cb(min(consumed / size, 1.0))
            if progress_cb:
                progress_cb(1.0)
            return out_path
        if header == FILE_HEADER_V2:
            _decrypt_legacy_chunks(fin, out_path, key, password, progress_cb, encoding="b64")
            return out_path
        if header == FILE_HEADER_V1:
            _decrypt_legacy_chunks(fin, out_path, key, password, progress_cb, encoding="chars")
            return out_path
    # Legacy single blob: re-read whole file (that format is inherently whole-blob).
    text = in_path.read_text(encoding="utf-8")
    data = legacy.decrypt_bytes(legacy.char_string_to_bytes(text.strip()), key, password)
    out_path.write_bytes(data)
    if progress_cb:
        progress_cb(1.0)
    return out_path


def _decrypt_legacy_chunks(fin, out_path, key, password, progress_cb, *, encoding: str) -> None:
    with open(out_path, "wb") as fout:
        for line in _chunk_lines(fin):
            if encoding == "b64":
                try:
                    raw = base64.b64decode(line, validate=True)
                except ValueError as exc:
                    raise DecryptionError("Malformed legacy chunk (corrupted .enc file).") from exc
            else:
                raw = legacy.char_string_to_bytes(line)
            fout.write(legacy.decrypt_chunk(raw, key, password))
            if progress_cb:
                progress_cb(0.5)  # exact share unknown without a pre-pass; completion = 1.0
    if progress_cb:
        progress_cb(1.0)
