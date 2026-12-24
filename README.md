# 🔐 Ultra Cipher Pro 2.0

<div align="center">

### Professional encryption studio — Desktop GUI · Terminal UI · CLI · REST API

AES-256-GCM text & file encryption with secure key management, encrypted
projects (`.ucp`), crash recovery, and full backward compatibility with 1.x.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-success)
![GUI](https://img.shields.io/badge/GUI-PySide6%20(Qt)-orange)

🇮🇷 **Persian docs:** [README.fa.md](README.fa.md)

</div>

---

## ✨ What's new in 2.0

| 1.x (single 1,728-line `app.py`) | 2.0 (modular package) |
|---|---|
| CustomTkinter monolith | **PySide6/Qt GUI** with **Vazirmatn** font + SVG icons |
| Text "encryption" was a weak byte-permutation (≠ AES as claimed) | **Real AES-256-GCM everywhere**, legacy decrypt kept for old data |
| Master keys from `random` (predictable) | CSPRNG (`secrets`) key generation |
| GUI only | **GUI + TUI + CLI + REST API** on one shared core |
| Plaintext recovery cache, deleted on exit | Atomic `0600` recovery snapshots, kept until you clear them |
| Saving a project without a password silently dropped the key | Refuses to store keys in plaintext — password required |

## 🎬 Demos

### CLI

![CLI demo](assets/demo/cli.gif)

### TUI

![TUI demo](assets/demo/tui.gif)

### GUI

![GUI demo](assets/demo/gui.gif)

## 🚀 Quick start

```bash
pip install .                # core + CLI only
pip install ".[gui]"         # + desktop GUI (PySide6)
pip install ".[tui]"         # + terminal UI (Textual)
pip install ".[api]"         # + REST API (FastAPI/uvicorn)
pip install ".[all]"         # everything

ultra-cipher gui             # desktop app (Qt, Vazirmatn font)
ultra-cipher tui             # terminal app
ultra-cipher serve           # REST API on http://127.0.0.1:8000
python app.py                # legacy launcher (same GUI)
```

Or from a clone, without installing:

```bash
pip install -r requirements.txt   # GUI + core
python app.py
```

## 🖥 CLI examples

```bash
# Generate a 1000-char master key (CSPRNG), stored with 0600 permissions
ultra-cipher keygen --charset ascii --out my.key

# Text (key from file/env preferred over --key on the command line)
ultra-cipher encrypt-text --text "hello 🔐" --key-file my.key --out ct.txt
ULTRA_CIPHER_KEY="$(cat my.key)" ultra-cipher decrypt-text --input ct.txt

# Files (streaming, 1 MiB chunks — large files never load fully into RAM)
ultra-cipher encrypt-file report.pdf --key-file my.key        # → report.pdf.enc
ultra-cipher decrypt-file report.pdf.enc --key-file my.key    # → report.pdf

# Batch + security check
ultra-cipher batch a.txt b.png --out-dir out/ --mode encrypt --key-file my.key
ultra-cipher security-check --json
```

Exit codes: `0` success, `1` crypto/IO error, `2` usage error.

## 🌐 REST API

```bash
ULTRA_CIPHER_API_TOKEN=change-me ultra-cipher serve --port 8000

curl -X POST localhost:8000/v1/text/encrypt -H 'X-API-Key: change-me' \
  -H 'Content-Type: application/json' \
  -d '{"text":"hello","key":"my-passphrase"}'
# → {"result":"UC3:<salt>:<iterations>:<ciphertext>"}

curl -X POST localhost:8000/v1/text/decrypt -H 'X-API-Key: change-me' \
  -H 'Content-Type: application/json' -d '{"text":"UC3:…","key":"my-passphrase"}'
```

Endpoints: `GET /health`, `POST /v1/text/encrypt|decrypt`,
`POST /v1/files/encrypt|decrypt` (base64, size-limited), `POST /v1/keys/generate`.
The server is stateless — keys/plaintext are never stored or logged.
Set `ULTRA_CIPHER_API_TOKEN` to require the `X-API-Key` header.

## 🛡 Security design

- **AES-256-GCM** (authenticated encryption) + **PBKDF2-HMAC-SHA256** (600k iterations), random 16-byte salt & 12-byte IV per payload/chunk.
- File format v3 is byte-compatible with 1.x `.enc` files in both directions.
- **Legacy decryption only:** 1.x text/file v1/v2 payloads (five-layer permutation) still decrypt automatically — new encryption is always AES. Note the 1.x optional *password* had no effect on legacy seeds; 2.0 preserves that for compatibility and also tries a password-mixed derivation.
- Project (`.ucp`) master keys are wrapped with AES-GCM under a project password (incl. support for 1.x-wrapped keys). Plaintext keys are never written to disk.
- Recovery snapshots & settings: atomic writes, `0600` files, `0700` dirs under `$XDG_DATA_HOME/ultra-cipher-pro` / `$XDG_CACHE_HOME/ultra-cipher-pro` (override: `ULTRA_CIPHER_HOME`).
- Advisory security check (debugger/psutil process scan) warns but never blocks you — it no longer flags legitimate dev tools.

## 📂 Architecture

```
app.py                     legacy launcher → Qt GUI
pyproject.toml             packaging + extras + console scripts
src/ultra_cipher/
  config.py  errors.py     constants, paths, typed errors
  crypto.py                AES-GCM text envelopes + streaming files
  legacy.py                read-only 1.x compatibility (v1/v2/single/text)
  keys.py                  CSPRNG master keys, entropy
  project.py               .ucp projects, encrypted key wrapping
  storage.py               settings / recent / recovery (UI-independent)
  security.py              advisory local security check
  service.py               CipherService — the one facade all UIs share
  cli.py  api.py  tui.py   CLI (argparse) · REST (FastAPI) · TUI (Textual)
  gui/  app.py  theme.py  main_window.py  icons/*.svg
                           PySide6 GUI, Vazirmatn, SVG icon set
tests/                     crypto · legacy · project · CLI · API · TUI
assets/                    screenshots, demo GIFs (demo/), icons
```

Design rule: **front-ends are thin.** GUI/TUI/CLI/API all call `CipherService`;
no crypto logic lives in any UI code.

## 🔤 Font & icons

The GUI uses **Vazirmatn** (SIL OFL) — loaded automatically from
`assets/fonts/`, `~/.local/share/fonts/`, or `/usr/share/fonts/vazirmatn/`
when present, falling back gracefully otherwise. Drop TTFs into
`assets/fonts/` to bundle the font with your copy. Icons are bundled SVGs
in `src/ultra_cipher/gui/icons/`.

## 🧪 Development

```bash
pip install -e ".[all,dev]"
python -m pytest            # 21 tests: crypto, legacy interop, projects, CLI, API, TUI
QT_QPA_PLATFORM=offscreen python -m ultra_cipher.gui.app   # headless GUI smoke test
```

## 📸 Screenshots

<p align="center"><img src="assets/screenshots/gui.png" width="900"></p>
<p align="center"><img src="assets/image1.png" width="900"></p>

## ❤️ Contributing & license

Issues and PRs welcome. Released under the **MIT License** (see `LICENSE`).

<div align="center">

**Security is a right, not a privilege.**

</div>


---

## 🔗 Persia Bot — Find us everywhere · پرشیا بات رو همه‌جا پیدا کنین

- **GitHub:** [@iamnotmamad](https://github.com/iamnotmamad)
- **Telegram channel · کانال تلگرام:** [@persiabot_org](https://t.me/persiabot_org)
- **Instagram · اینستاگرام:** [@persia.bot.official](https://www.instagram.com/persia.bot.official/)
- **Twitter/X · توییتر:** [@persiabot](https://x.com/persiabot)
- **YouTube · یوتیوب:** [@persiabot](https://youtube.com/@persiabot)
- **Hugging Face:** [@mamadmm](https://huggingface.co/mamadmm)
- **Simorgh on Cafe Bazaar · سیمرغ در کافه‌بازار:** [org.persia.simorgh.lab](https://cafebazaar.ir/app/org.persia.simorgh.lab)
- **Simorgh on Myket · سیمرغ در مایکت:** [org.persia.simorgh.lab](https://myket.ir/app/org.persia.simorgh.lab)
