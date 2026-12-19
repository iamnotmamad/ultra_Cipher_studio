"""Project files, storage, CLI, and API tests."""

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ultra_cipher import cli
from ultra_cipher.errors import ProjectError
from ultra_cipher.project import Document, Project
from ultra_cipher.storage import RecentProjects, RecoveryStore


class ProjectTests(unittest.TestCase):
    def test_save_load_with_encrypted_key(self):
        with tempfile.TemporaryDirectory() as td:
            p = Project(name="demo")
            p.master_key = "K" * 1000
            p.documents = [Document("Doc", "in", "out")]
            path = Path(td) / "demo.ucp"
            p.save(path, master_password="pw123")
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("K" * 100, raw)  # key never stored in plaintext
            loaded = Project.load(path, master_password="pw123")
            self.assertEqual(loaded.master_key, "K" * 1000)
            self.assertEqual(loaded.documents[0].input_text, "in")

    def test_save_with_key_without_password_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p = Project(name="demo")
            p.master_key = "K" * 1000
            with self.assertRaises(ProjectError):
                p.save(Path(td) / "x.ucp")  # 1.x silently dropped the key here

    def test_wrong_project_password(self):
        with tempfile.TemporaryDirectory() as td:
            p = Project(name="demo")
            p.master_key = "K" * 1000
            path = Path(td) / "x.ucp"
            p.save(path, master_password="right")
            with self.assertRaises(ProjectError):
                Project.load(path, master_password="wrong")

    def test_storage_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            rec = RecoveryStore(home / "recovery.json")
            rec.save({"name": "x"})
            self.assertEqual(rec.load(), {"name": "x"})
            rec.clear()
            self.assertIsNone(rec.load())
            recent = RecentProjects(home / "recent.json")
            f = home / "a.ucp"; f.write_text("{}")
            recent.add(str(f))
            self.assertEqual(recent.list(), [str(f)])


class CliTests(unittest.TestCase):
    def test_keygen_and_text_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            keyfile = Path(td) / "k.key"
            self.assertEqual(cli.main(["keygen", "--out", str(keyfile)]), 0)
            self.assertEqual(len(keyfile.read_text().strip()), 1000)
            enc = Path(td) / "ct.txt"
            self.assertEqual(cli.main(["encrypt-text", "--text", "hello cli",
                                       "--key-file", str(keyfile), "--out", str(enc),
                                       "--iterations", "1000"]), 0)
            with mock.patch.dict(os.environ, {"ULTRA_CIPHER_KEY": keyfile.read_text().strip()}):
                self.assertEqual(cli.main(["decrypt-text", "--input", str(enc)]), 0)

    def test_missing_key_is_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(cli.main(["encrypt-text", "--text", "x"]), 1)  # no key, no tty

    def test_file_roundtrip_via_cli(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "f.txt"; src.write_text("file body سلام", encoding="utf-8")
            enc, dec = Path(td) / "f.enc", Path(td) / "f.out"
            env = {"ULTRA_CIPHER_KEY": "cli-secret-key"}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(cli.main(["encrypt-file", str(src), "-o", str(enc), "--iterations", "1000"]), 0)
                self.assertEqual(cli.main(["decrypt-file", str(enc), "-o", str(dec)]), 0)
            self.assertEqual(dec.read_text(encoding="utf-8"), "file body سلام")


class ApiTests(unittest.TestCase):
    def setUp(self):
        try:
            from fastapi.testclient import TestClient
            from ultra_cipher.api import create_app
        except ImportError:
            self.skipTest("fastapi not installed (pip install '.[api]')")
        self.client = TestClient(create_app())
        self.key = os.environ.get("ULTRA_CIPHER_TEST_KEY", "api-secret-key")

    def test_health_and_text_flow(self):
        self.assertEqual(self.client.get("/health").json()["status"], "ok")
        r = self.client.post("/v1/text/encrypt", json={"text": "api سلام", "key": self.key})
        self.assertEqual(r.status_code, 200)
        ct = r.json()["result"]
        r2 = self.client.post("/v1/text/decrypt", json={"text": ct, "key": self.key})
        self.assertEqual(r2.json()["result"], "api سلام")
        bad = self.client.post("/v1/text/decrypt", json={"text": ct, "key": "wrong"})
        self.assertEqual(bad.status_code, 400)

    def test_file_flow_and_auth(self):
        payload = {"filename": "a.txt", "content_b64": base64.b64encode("file-api".encode()).decode(), "key": self.key}
        r = self.client.post("/v1/files/encrypt", json=payload)
        self.assertEqual(r.status_code, 200)
        back = self.client.post("/v1/files/decrypt",
                                json={"filename": r.json()["filename"], "content_b64": r.json()["content_b64"], "key": self.key})
        self.assertEqual(base64.b64decode(back.json()["content_b64"]).decode(), "file-api")

    def test_token_auth(self):
        from fastapi.testclient import TestClient
        from ultra_cipher.api import create_app
        with mock.patch.dict(os.environ, {"ULTRA_CIPHER_API_TOKEN": "s3cret"}):
            client = TestClient(create_app())
            body = {"text": "x", "key": self.key}
            self.assertEqual(client.post("/v1/text/encrypt", json=body).status_code, 401)
            self.assertEqual(client.post("/v1/text/encrypt", json=body, headers={"X-API-Key": "s3cret"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
