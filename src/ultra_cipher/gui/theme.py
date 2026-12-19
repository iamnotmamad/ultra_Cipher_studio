"""Vazirmatn font loading, SVG icons, and the dark Qt stylesheet."""

from __future__ import annotations

import glob
import os
from pathlib import Path

FONT_FAMILY = "Vazirmatn"
ICON_DIR = Path(__file__).parent / "icons"

_FONT_GLOBS = [
    str(Path(__file__).resolve().parents[3] / "assets" / "fonts" / "Vazirmatn*.ttf"),
    os.path.expanduser("~/.local/share/fonts/**/Vazirmatn*.ttf"),
    "/usr/share/fonts/**/Vazirmatn-Regular.ttf",
    "/usr/share/fonts/**/Vazirmatn-Bold.ttf",
    "/usr/share/fonts/**/Vazirmatn-Medium.ttf",
    "/usr/share/fonts/**/Vazirmatn-SemiBold.ttf",
]


def load_vazirmatn(qapp) -> bool:
    """Register Vazirmatn with Qt if present anywhere standard; never fatal."""
    from PySide6.QtGui import QFontDatabase

    loaded = False
    seen: set[str] = set()
    for pattern in _FONT_GLOBS:
        for path in sorted(glob.glob(pattern, recursive=True)):
            if path in seen or "FD" in Path(path).name or "RD" in Path(path).name or "NL" in Path(path).name:
                continue
            seen.add(path)
            if QFontDatabase.addApplicationFont(path) >= 0:
                loaded = True
    families = QFontDatabase().families()
    return loaded or FONT_FAMILY in families


def icon(name: str):
    """QIcon from a bundled SVG (empty icon if the file is ever missing)."""
    from PySide6.QtGui import QIcon

    path = ICON_DIR / f"{name}.svg"
    return QIcon(str(path)) if path.exists() else QIcon()


STYLESHEET = """
* { font-family: "Vazirmatn"; font-size: 13px; color: #dbe7f3; }
QMainWindow, QWidget { background: #10151d; }
QWidget#card { background: #171e2a; border: 1px solid #263247; border-radius: 12px; }
QPushButton {
    background: #1f2a3d; border: 1px solid #30435f; border-radius: 8px;
    padding: 7px 14px;
}
QPushButton:hover { background: #293a55; }
QPushButton:disabled { color: #5f7089; background: #141b28; }
QPushButton#encrypt { background: #14532d; border-color: #166534; color: #dcfce7; }
QPushButton#encrypt:hover { background: #166534; }
QPushButton#decrypt { background: #4c1d95; border-color: #5b21b6; color: #ede9fe; }
QPushButton#decrypt:hover { background: #5b21b6; }
QPushButton#danger { background: #450a0a; border-color: #7f1d1d; color: #fee2e2; }
QPlainTextEdit, QLineEdit, QTextEdit {
    background: #0b0f16; border: 1px solid #263247; border-radius: 10px;
    padding: 8px; selection-background-color: #1d4ed8;
}
QListWidget { background: transparent; border: none; outline: none; }
QListWidget::item { padding: 8px 10px; border-radius: 8px; }
QListWidget::item:selected { background: #1d4ed8; color: white; }
QListWidget::item:hover { background: #22304a; }
QMenuBar { background: #131a26; }
QMenuBar::item:selected { background: #1d4ed8; }
QMenu { background: #171e2a; border: 1px solid #263247; padding: 4px; }
QMenu::item:selected { background: #1d4ed8; }
QStatusBar { background: #131a26; border-top: 1px solid #263247; }
QProgressBar { border: 1px solid #263247; border-radius: 6px; text-align: center; background: #0b0f16; height: 14px; }
QProgressBar::chunk { background: #2563eb; border-radius: 5px; }
QSplitter::handle { background: #263247; }
QDialog { background: #10151d; }
QLabel#title { font-size: 17px; font-weight: 700; color: #f0f6ff; }
QLabel#muted { color: #7d90a8; }
QComboBox { background: #1f2a3d; border: 1px solid #30435f; border-radius: 8px; padding: 6px 10px; }
"""
