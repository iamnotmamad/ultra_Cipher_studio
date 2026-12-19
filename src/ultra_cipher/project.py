"""`.ucp` project files: documents + optionally password-encrypted master key.

1.x bug fixed: saving with a loaded key but an empty password silently stored
*no key at all* (the project then opened unlocked and keyless). v2.0 refuses
to store a plaintext key — saving with a key requires a project password.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .config import PBKDF2_ITERATIONS
from .errors import DecryptionError, ProjectError

_KEY_PREFIX = "UCKEY1:"  # UCKEY1:<b64 iterations(4B)||salt||iv||ct||tag>


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Document:
    name: str
    input_text: str = ""
    output_text: str = ""
    locked: bool = False

    def to_dict(self) -> dict:
        return {"name": self.name, "input_text": self.input_text,
                "output_text": self.output_text, "locked": self.locked}

    @classmethod
    def from_dict(cls, data: dict) -> "Document":
        return cls(name=data.get("name", "Untitled"), input_text=data.get("input_text", ""),
                   output_text=data.get("output_text", ""), locked=bool(data.get("locked", False)))


@dataclass
class Project:
    name: str = "Untitled"
    path: str | None = None
    password_hint: str = ""
    documents: list[Document] = field(default_factory=list)
    created: str = field(default_factory=_now)
    modified: str = field(default_factory=_now)
    encrypted_master_key: str | None = None
    master_key: str | None = field(default=None, repr=False)  # in-memory only, never serialized

    def to_dict(self) -> dict:
        self.modified = _now()
        return {
            "format": 2, "name": self.name, "path": self.path,
            "encrypted_master_key": self.encrypted_master_key,
            "password_hint": self.password_hint,
            "documents": [d.to_dict() for d in self.documents],
            "created": self.created, "modified": self.modified,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Project":
        return cls(
            name=data.get("name", "Untitled"), path=data.get("path"),
            password_hint=data.get("password_hint", ""),
            documents=[Document.from_dict(d) for d in data.get("documents", [])],
            created=data.get("created", _now()), modified=data.get("modified", _now()),
            encrypted_master_key=data.get("encrypted_master_key"),
        )

    # -- persistence -----------------------------------------------------------
    def save(self, path, *, master_password: str | None = None) -> Path:
        path = Path(path)
        if self.master_key:
            if not master_password:
                raise ProjectError(
                    "Refusing to save a master key without a project password "
                    "(v2.0 never stores keys in plaintext). Set a password, or "
                    "unload the key before saving."
                )
            self.encrypted_master_key = encrypt_project_key(self.master_key, master_password)
        else:
            self.encrypted_master_key = None
        self.path = str(path)
        _atomic_write_json(path, self.to_dict())
        return path

    @classmethod
    def load(cls, path, master_password: str | None = None) -> "Project":
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProjectError(f"Cannot read project file {path}: {exc}") from exc
        project = cls.from_dict(data)
        project.path = str(path)
        if project.encrypted_master_key:
            if not master_password:
                raise ProjectError("This project has an encrypted master key; a password is required.")
            try:
                project.master_key = decrypt_project_key(project.encrypted_master_key, master_password)
            except DecryptionError as exc:
                raise ProjectError(f"Could not unlock project key (wrong password?): {exc}") from exc
        return project


def encrypt_project_key(plain_key: str, master_password: str, *,
                        iterations: int = PBKDF2_ITERATIONS) -> str:
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(
        master_password.encode("utf-8"))
    enc = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    ct = enc.update(plain_key.encode("utf-8")) + enc.finalize()
    packet = iterations.to_bytes(4, "big") + salt + iv + ct + enc.tag
    return _KEY_PREFIX + base64.b64encode(packet).decode()


def decrypt_project_key(encrypted: str, master_password: str) -> str:
    """Accepts the v2 ``UCKEY1:`` format and the 1.x bare-base64 format."""
    try:
        packet = base64.b64decode(encrypted.removeprefix(_KEY_PREFIX), validate=True)
        if encrypted.startswith(_KEY_PREFIX):
            iterations = int.from_bytes(packet[:4], "big")
            salt, iv, ct, tag = packet[4:20], packet[20:32], packet[32:-16], packet[-16:]
        else:  # 1.x: salt16 || iv12 || ct || tag, fixed iterations
            iterations, salt, iv, ct, tag = PBKDF2_ITERATIONS, packet[:16], packet[16:28], packet[28:-16], packet[-16:]
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(
            master_password.encode("utf-8"))
        dec = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
        return (dec.update(ct) + dec.finalize()).decode("utf-8")
    except (InvalidTag, ValueError, IndexError) as exc:
        raise DecryptionError("wrong project password or corrupted key packet") from exc


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
