"""Terminal UI (Textual): `ultra-cipher tui`. Same CipherService as GUI/CLI/API."""

from __future__ import annotations


def _app_class():
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal
    from textual.widgets import Button, Footer, Header, Input, Static, TextArea

    from .errors import UltraCipherError
    from .service import CipherService

    service = CipherService()

    class UltraCipherTui(App):
        TITLE = "Ultra Cipher Pro"
        CSS = """
        Screen { layout: vertical; }
        #row { height: 3; }
        #key { width: 1fr; }
        TextArea { height: 1fr; border: round $primary; }
        #status { height: 1; padding: 0 1; background: $primary; color: $text; }
        """
        BINDINGS = [
            Binding("ctrl+e", "encrypt", "Encrypt", show=True, priority=True),
            Binding("ctrl+d", "decrypt", "Decrypt", show=True, priority=True),
            Binding("ctrl+q", "quit", "Quit", show=True),
        ]

        def compose(self) -> ComposeResult:
            yield Header()
            yield TextArea(id="input", placeholder="Input (paste text here)…")
            yield TextArea(id="output", placeholder="Output…", read_only=True)
            with Horizontal(id="row"):
                yield Input(id="key", password=True, placeholder="Master key / passphrase")
                yield Button("Encrypt", id="enc", variant="success")
                yield Button("Decrypt", id="dec", variant="primary")
                yield Button("Generate Key", id="genkey")
            yield Static("Ready — Ctrl+E encrypt · Ctrl+D decrypt · Ctrl+Q quit", id="status")
            yield Footer()

        def _key(self) -> str:
            return self.query_one("#key", Input).value.strip()

        def _run(self, mode: str) -> None:
            status = self.query_one("#status")
            try:
                key = self._key()
                if not key:
                    raise UltraCipherError("Enter a master key / passphrase first.")
                src = self.query_one("#input", TextArea).text
                fn = service.encrypt_text if mode == "encrypt" else service.decrypt_text
                self.query_one("#output", TextArea).text = fn(src, key)
                status.update(f"✅ {mode.capitalize()}ion complete")
            except UltraCipherError as exc:
                status.update(f"⚠️ {exc}")

        def action_encrypt(self) -> None:
            self._run("encrypt")

        def action_decrypt(self) -> None:
            self._run("decrypt")

        def on_button_pressed(self, event: Button.Pressed) -> None:
            if event.button.id in ("enc", "dec"):
                self._run("encrypt" if event.button.id == "enc" else "decrypt")
            elif event.button.id == "genkey":
                self.query_one("#key", Input).value = service.generate_key()
                self.query_one("#status").update("🎲 Generated a 1000-char ASCII master key (copy it somewhere safe!)")

    return UltraCipherTui


def create_app():
    """Public factory (used by tests / embedding)."""
    return _app_class()()


def run_tui() -> int:  # pragma: no cover - interactive
    try:
        app = create_app()
    except ImportError:
        print("Textual is not installed. Run: pip install 'ultra-cipher-pro[tui]'")
        return 1
    app.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run_tui())
