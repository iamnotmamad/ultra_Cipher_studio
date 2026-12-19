"""`python -m ultra_cipher` == the CLI (no args prints help)."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
