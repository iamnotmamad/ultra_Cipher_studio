"""Core crypto + legacy-compat tests (fast: low PBKDF2 iterations)."""

import base64
import tempfile
import unittest
from pathlib import Path

from ultra_cipher import legacy
from ultra_cipher.crypto import decrypt_file, encrypt_file
from ultra_cipher.errors import DecryptionError
from ultra_cipher.keys import generate_master_key
from ultra_cipher.service import CipherService

FAST = CipherService(iterations=1_000)
KEY = "correct horse battery staple"


class TextTests(unittest.TestCase):
    def test_roundtrip_unicode(self):
        ct = FAST.encrypt_text("hello 🔐 سلام دنیا", KEY)
        self.assertTrue(ct.startswith("UC3:"))
        self.assertEqual(FAST.decrypt_text(ct, KEY), "hello 🔐 سلام دنیا")

    def test_wrong_key_fails(self):
        ct = FAST.encrypt_text("secret", KEY)
        with self.assertRaises(Exception):
            FAST.decrypt_text(ct, "wrong")

    def test_password_matters(self):
        ct = FAST.encrypt_text("secret", KEY, password="pw1")
        with self.assertRaises(Exception):
            FAST.decrypt_text(ct, KEY, password="pw2")
        self.assertEqual(FAST.decrypt_text(ct, KEY, password="pw1"), "secret")

    def test_empty_text(self):
        self.assertEqual(FAST.decrypt_text(FAST.encrypt_text("", KEY), KEY), "")


class FileTests(unittest.TestCase):
    def _roundtrip(self, data: bytes):
        with tempfile.TemporaryDirectory() as td:
            src, enc, dec = Path(td) / "a.bin", Path(td) / "a.enc", Path(td) / "a.out"
            src.write_bytes(data)
            progress = []
            FAST.encrypt_file(src, enc, KEY, progress_cb=lambda f: progress.append(f))
            self.assertEqual(progress[-1], 1.0)
            first = enc.read_text(encoding="utf-8").splitlines()[0]
            self.assertEqual(first, "ULTRA_CIPHER_AES256GCM_v3")  # 1.x-compatible header
            FAST.decrypt_file(enc, dec, KEY)
            self.assertEqual(dec.read_bytes(), data)

    def test_binary_and_empty(self):
        self._roundtrip(bytes(range(256)) * 10)
        self._roundtrip(b"")  # 1.x crashed here (division by zero)

    def test_wrong_key_file(self):
        with tempfile.TemporaryDirectory() as td:
            src, enc = Path(td) / "a", Path(td) / "a.enc"
            src.write_bytes(b"data")
            FAST.encrypt_file(src, enc, KEY)
            with self.assertRaises(Exception):
                FAST.decrypt_file(enc, Path(td) / "x", "nope")

    def test_corrupt_v3_header_is_typed_error(self):
        # Corrupt .enc must raise DecryptionError (CLI exit 1), not a raw
        # binascii/ValueError traceback.
        with tempfile.TemporaryDirectory() as td:
            for name, body in [
                ("bad-salt.enc", "ULTRA_CIPHER_AES256GCM_v3\n!!!not-base64!!!\n1000\n"),
                ("bad-iters.enc", "ULTRA_CIPHER_AES256GCM_v3\naGVsbG8=\nnot-a-number\n"),
                ("truncated.enc", "ULTRA_CIPHER_AES256GCM_v3\n"),
            ]:
                src = Path(td) / name
                src.write_text(body, encoding="utf-8")
                with self.assertRaises(DecryptionError):
                    FAST.decrypt_file(src, Path(td) / "out", KEY)


class LegacyCompatTests(unittest.TestCase):
    """Payloads in 1.x formats must still decrypt."""

    @classmethod
    def setUpClass(cls):
        cls.master = generate_master_key("ascii", 1000)

    def test_legacy_text_roundtrip_and_service_decrypt(self):
        seeds = legacy.derive_seeds(self.master)
        data = "legacy hello سلام".encode("utf-8")
        ct_bytes = legacy.five_layer_encrypt(len(data).to_bytes(4, "big") + data, seeds)
        ct = legacy.bytes_to_char_string(ct_bytes)
        self.assertEqual(legacy.decrypt_text(ct, self.master), "legacy hello سلام")
        self.assertEqual(FAST.decrypt_text(ct, self.master), "legacy hello سلام")

    def test_legacy_v2_file(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "v2.enc"
            chunk = legacy.five_layer_encrypt(b"chunk-data-123", legacy.derive_seeds(self.master))
            src.write_text("ULTRA_CIPHER_CHUNKED_v2\n" + base64.b64encode(chunk).decode() + "\n---CHUNK---\n",
                           encoding="utf-8")
            out = Path(td) / "out"
            decrypt_file(src, out, self.master)
            self.assertEqual(out.read_bytes(), b"chunk-data-123")

    def test_legacy_v1_file(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "v1.enc"
            chunk = legacy.five_layer_encrypt(b"v1-data", legacy.derive_seeds(self.master))
            src.write_text("ULTRA_CIPHER_CHUNKED_v1\n" + legacy.bytes_to_char_string(chunk) + "\n---CHUNK---\n",
                           encoding="utf-8")
            out = Path(td) / "out"
            decrypt_file(src, out, self.master)
            self.assertEqual(out.read_bytes(), b"v1-data")

    def test_keygen_uses_secure_patterns(self):
        k = generate_master_key("ascii", 1000)
        self.assertEqual(len(k), 1000)
        self.assertTrue(all(32 <= ord(c) < 127 for c in k))
        with self.assertRaises(Exception):
            generate_master_key("bogus")
        with self.assertRaises(Exception):
            generate_master_key("ascii", 4)  # too short


if __name__ == "__main__":
    unittest.main()
