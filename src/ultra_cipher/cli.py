"""Command-line interface: ``ultra-cipher <command>`` (also `python -m ultra_cipher`).

Secrets are resolved in this order: ``--key-file`` > ``$ULTRA_CIPHER_KEY`` >
``--key`` (discouraged: visible in shell history) > interactive prompt.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import __version__, security
from .errors import UltraCipherError
from .keys import CHARSETS
from .service import CipherService


def _add_secret_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--key", help="Master key/passphrase (prefer --key-file or $ULTRA_CIPHER_KEY)")
    p.add_argument("--key-file", help="File containing the master key")
    p.add_argument("--password", default="", help="Optional extra password (or $ULTRA_CIPHER_PASSWORD)")
    p.add_argument("--iterations", type=int, default=600_000, help="PBKDF2 iterations (encrypt only)")


def _resolve_key(args) -> str:
    key = ""
    if getattr(args, "key_file", None):
        key = Path(args.key_file).read_text(encoding="utf-8").strip()
    elif os.environ.get("ULTRA_CIPHER_KEY"):
        key = os.environ["ULTRA_CIPHER_KEY"]
    elif getattr(args, "key", None):
        key = args.key
    elif sys.stdin.isatty():
        key = getpass.getpass("Master key/passphrase: ")
    if not key:
        raise UltraCipherError("No key supplied. Use --key-file, $ULTRA_CIPHER_KEY, or --key.")
    return key


def _password(args) -> str:
    return getattr(args, "password", "") or os.environ.get("ULTRA_CIPHER_PASSWORD", "")


def _read_text(args) -> str:
    if getattr(args, "text", None) and args.text != "-":
        return args.text
    if getattr(args, "input", None):
        return Path(args.input).read_text(encoding="utf-8")
    return sys.stdin.read()


def _write_text(args, content: str) -> None:
    if getattr(args, "out", None):
        Path(args.out).write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content + ("\n" if not content.endswith("\n") else ""))


def _progress(fraction: float) -> None:
    if sys.stderr.isatty():
        bar = "#" * int(fraction * 40)
        print(f"\r[{bar:<40}] {fraction:6.1%}", end="", file=sys.stderr, flush=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ultra-cipher", description="Ultra Cipher Pro — AES-256-GCM encryption studio")
    p.add_argument("--version", action="version", version=f"ultra-cipher-pro {__version__}")
    sub = p.add_subparsers(dest="command")

    k = sub.add_parser("keygen", help="Generate a master key")
    k.add_argument("--charset", choices=CHARSETS, default="ascii")
    k.add_argument("--length", type=int, default=1000)
    k.add_argument("--out", help="Write key to file (0600) instead of stdout")
    k.add_argument("--force", action="store_true", help="Overwrite --out if it exists")

    for name, help_text in [("encrypt-text", "Encrypt text (AES-256-GCM)"),
                            ("decrypt-text", "Decrypt text (AES or legacy 1.x)")]:
        c = sub.add_parser(name, help=help_text)
        c.add_argument("--text", help="Text to process ('-' or omitted = stdin)")
        c.add_argument("--input", help="Input file (alternative to --text)")
        c.add_argument("--out", help="Output file (default: stdout)")
        _add_secret_args(c)

    for name, help_text in [("encrypt-file", "Encrypt a file (streaming, .enc)"),
                            ("decrypt-file", "Decrypt a file (v3/v2/v1/legacy auto-detect)")]:
        c = sub.add_parser(name, help=help_text)
        c.add_argument("input")
        c.add_argument("-o", "--out", help="Output file")
        _add_secret_args(c)

    b = sub.add_parser("batch", help="Encrypt/decrypt many files into a directory")
    b.add_argument("inputs", nargs="+")
    b.add_argument("--out-dir", required=True)
    b.add_argument("--mode", choices=["encrypt", "decrypt"], default="encrypt")
    _add_secret_args(b)

    s = sub.add_parser("security-check", help="Advisory local security check")
    s.add_argument("--json", action="store_true")

    sub.add_parser("serve", help="Run the REST API (needs: pip install '.[api]')")
    serve_p = sub.choices["serve"]
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)

    sub.add_parser("gui", help="Launch the desktop GUI (needs: pip install '.[gui]')")
    sub.add_parser("tui", help="Launch the terminal UI (needs: pip install '.[tui]')")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cmd = getattr(args, "command", None)
    if not cmd:
        build_parser().print_help()
        return 2
    try:
        return _dispatch(args)
    except UltraCipherError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename or exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _dispatch(args) -> int:
    cmd = args.command
    if cmd == "gui":
        from .gui.app import run_gui
        return run_gui()
    if cmd == "tui":
        from .tui import run_tui
        return run_tui()
    if cmd == "serve":
        from .api import run_server
        run_server(args.host, args.port)
        return 0
    if cmd == "security-check":
        findings = security.run_security_check()
        if args.json:
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        else:
            for f in findings:
                print(f"[{f.severity.upper()}] {f.message}")
        return 1 if any(f.severity == "warning" for f in findings) else 0

    service = CipherService(iterations=getattr(args, "iterations", 600_000))

    if cmd == "keygen":
        key = service.generate_key(args.charset, args.length)
        if args.out:
            out = Path(args.out)
            if out.exists() and not args.force:
                raise UltraCipherError(f"{out} exists (use --force to overwrite)")
            out.write_text(key, encoding="utf-8")
            try:
                out.chmod(0o600)
            except OSError:
                pass
            print(f"Master key written to {out} ({service.key_info(key)['strength']})", file=sys.stderr)
        else:
            print(key)
        return 0

    key = _resolve_key(args)
    password = _password(args)

    if cmd == "encrypt-text":
        _write_text(args, service.encrypt_text(_read_text(args), key, password))
    elif cmd == "decrypt-text":
        _write_text(args, service.decrypt_text(_read_text(args), key, password))
    elif cmd in ("encrypt-file", "decrypt-file"):
        fn = service.encrypt_file if cmd == "encrypt-file" else service.decrypt_file
        out = args.out or (args.input + ".enc" if cmd == "encrypt-file"
                           else args.input[:-4] if args.input.lower().endswith(".enc") else args.input + ".dec")
        fn(args.input, out, key, password, progress_cb=_progress)
        print(f"\nWrote {out}", file=sys.stderr)
    elif cmd == "batch":
        results = service.batch(args.inputs, args.out_dir, key, password,
                                mode=args.mode, progress_cb=_progress)
        for r in results:
            print(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
