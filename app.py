#!/usr/bin/env python3
"""Backwards-compatible launcher: `python app.py` opens the (new Qt) GUI.

The 1.x monolith now lives as the modular `ultra_cipher` package under `src/`.
Install everything with:  pip install .
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ultra_cipher.gui.app import run_gui  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_gui())
