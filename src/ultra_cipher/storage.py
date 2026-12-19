"""On-disk app state: settings, recent projects, crash-recovery snapshots.

Decoupled from any UI toolkit (1.x tangled this into the Tk window). Recovery
snapshots are written atomically with 0600 permissions and are *kept* after a
clean exit for explicit clearing — 1.x deleted them via atexit, which defeated
recovery after a crash. Callers pass plain data in/out.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .config import cache_dir, ensure_private_dir, home_dir


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, payload: Any) -> None:
    ensure_private_dir(path.parent)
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


class SettingsStore:
    def __init__(self, path: Path | None = None):
        self.path = path or home_dir() / "settings.json"

    def load(self) -> dict:
        return _read_json(self.path, {})

    def save(self, settings: dict) -> None:
        _write_json(self.path, settings)


class RecentProjects:
    MAX = 10

    def __init__(self, path: Path | None = None):
        self.path = path or home_dir() / "recent_projects.json"

    def list(self) -> list[str]:
        items = _read_json(self.path, [])
        return [p for p in items if Path(p).exists()] if isinstance(items, list) else []

    def add(self, path: str | Path) -> list[str]:
        items = self.list()
        s = str(path)
        if s in items:
            items.remove(s)
        items.insert(0, s)
        items = items[: self.MAX]
        _write_json(self.path, items)
        return items

    def remove(self, path: str | Path) -> list[str]:
        items = [p for p in self.list() if p != str(path)]
        _write_json(self.path, items)
        return items


class RecoveryStore:
    """Autosave snapshots offered for restore on next launch."""

    def __init__(self, path: Path | None = None):
        self.path = path or cache_dir() / "recovery.json"

    def save(self, payload: dict) -> None:
        _write_json(self.path, payload)

    def load(self) -> dict | None:
        data = _read_json(self.path, None)
        return data if isinstance(data, dict) else None

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)

    @property
    def exists(self) -> bool:
        return self.path.exists()
