"""GUI entry point: `ultra-cipher gui`, `python -m ultra_cipher.gui`, or `python app.py`."""

from __future__ import annotations

import sys


def run_gui() -> int:
    try:
        from PySide6.QtGui import QFont
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print("PySide6 is not installed. Run: pip install 'ultra-cipher-pro[gui]'")
        return 1

    from .main_window import MainWindow
    from .theme import FONT_FAMILY, STYLESHEET, load_vazirmatn

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Ultra Cipher Pro")
    app.setOrganizationName("Ultra Cipher Pro")
    load_vazirmatn(app)  # registers Vazirmatn when available on this system
    app.setFont(QFont(FONT_FAMILY, 11))
    app.setStyleSheet(STYLESHEET)

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run_gui())
