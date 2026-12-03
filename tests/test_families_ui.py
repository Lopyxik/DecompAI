import hashlib
import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from decompai.cli import MAX_BYTES
from decompai.ui import LocalServer

CONTROL = (Path(__file__).resolve().parents[1] / "examples" / "empty.exe").read_bytes()
class UploadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"DECOMPAI_DB_CONFIG": ""})
        env.start()
        self.addCleanup(env.stop)
        self.server = LocalServer(0, Path(tmp.name))
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_upload_and_download(self):
        filename = "Образец.exe"
        headers = {"X-File-Name": quote(filename), "Content-Type": "application/octet-stream"}
        status, data = self.request("POST", "/api/analyze", CONTROL, headers)
        self.assertEqual(status, 200)
        report = json.loads(data)
        self.assertEqual(report["filename"], filename)
        self.assertEqual(report["sha256"], hashlib.sha256(CONTROL).hexdigest())
        self.assertEqual(list(self.server.out.iterdir()), [self.server.out / report["run_id"]])
        root = "/reports/" + report["run_id"] + "/"
        self.assertEqual(json.loads(self.request("GET", root + "report.json")[1]), report)
        self.assertIn(filename.encode(), self.request("GET", root + "findings.txt")[1])
        self.assertEqual(self.request("GET", root + "upload.bin")[0], 404)

    def test_unexpected_analyzer_failure_returns_json(self):
        headers = {"X-File-Name": "file.exe", "Content-Type": "application/octet-stream"}
        with patch("decompai.ui.analyze", side_effect=RuntimeError("boom")):
            status, data = self.request("POST", "/api/analyze", b"MZ", headers)
        self.assertEqual(status, 500)
        self.assertIn("ошибка", json.loads(data)["error"].lower())
        self.assertEqual(list(self.server.out.iterdir()), [])

    def test_upload_rejections_and_catalog(self):
        headers = {"X-File-Name": "file.exe", "Content-Type": "application/octet-stream"}
        for extra, status in [({"Content-Length": str(MAX_BYTES + 1)}, 413),
                              ({"X-Analysis-Mode": "execute"}, 400),
                              ({"X-Sandbox": "1"}, 400),
                              ({"X-Sandbox": "bogus"}, 400),
                              ({"X-Analysis-Profile": "bogus"}, 400), ({"Origin": "https://example.net"}, 403)]:
            with self.subTest(extra=extra):
                self.assertEqual(self.request("POST", "/api/analyze", b"", dict(headers, **extra))[0], status)
        self.assertEqual(list(self.server.out.iterdir()), [])
        self.assertEqual(self.request("GET", "/api/catalog")[0], 404)

    def test_sandbox_readiness_and_assets(self):
        status, data = self.request("GET", "/api/sandbox")
        self.assertEqual(status, 200)
        info = json.loads(data)
        self.assertIsInstance(info["ready"], bool)
        self.assertIn("version", info["speakeasy"])
        run_id = "a" * 32
        folder = self.server.out / "sandbox" / run_id
        folder.mkdir(parents=True)
        (folder / "events.jsonl").write_text('{"seq":1}\n', encoding="utf-8")
        status, data = self.request("GET", f"/sandbox/{run_id}/events.jsonl")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"seq": 1})
        self.assertEqual(self.request("GET", f"/sandbox/{run_id}/missing.txt")[0], 404)
        self.assertEqual(self.request("GET", f"/sandbox/{run_id}/../../README.md")[0], 404)
