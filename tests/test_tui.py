"""TUI pilot test (skipped when textual is not installed)."""

import asyncio
import unittest


class TuiTests(unittest.TestCase):
    def test_pilot_encrypt_decrypt(self):
        try:
            import textual  # noqa: F401
            from ultra_cipher.tui import create_app
        except ImportError:
            self.skipTest("textual not installed (pip install '.[tui]')")

        async def run():
            from textual.widgets import Input, TextArea
            app = create_app()
            async with app.run_test() as pilot:
                app.query_one("#key", Input).value = "tui-test-passphrase"
                app.query_one("#input", TextArea).text = "hello tui سلام"
                await pilot.click("#enc")  # button path (Ctrl+E binding also exists)
                await pilot.pause(2.0)  # PBKDF2 at production iterations
                out = app.query_one("#output", TextArea).text
                assert out.startswith("UC3:"), out[:50]
                app.query_one("#input", TextArea).text = out
                await pilot.click("#dec")
                await pilot.pause(2.0)
                assert app.query_one("#output", TextArea).text == "hello tui سلام"

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
