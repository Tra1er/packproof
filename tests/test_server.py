import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from http.server import ThreadingHTTPServer

from packproof.server import AppState, Handler


class PackProofServerTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.state = AppState()
        self.server.token = "test-token"
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.server.state.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path, body=None, token=True, headers=None):
        request_headers = {"X-PackProof-Token": "test-token"} if token else {}
        request_headers.update(headers or {})
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            request_headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.url + path, data=data, headers=request_headers)
        return urllib.request.urlopen(request, timeout=10)

    def test_static_assets_and_api_auth(self):
        for path in ("/", "/app.js", "/style.css"):
            with self.request(path, token=False) as response:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/api/status", token=False)
        self.assertEqual(caught.exception.code, 403)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/", headers={"Host": "evil.example"})
        self.assertEqual(caught.exception.code, 403)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/api/scan", {"folder": "/tmp", "required_files": []}, headers={"Origin": "https://example.invalid"})
        self.assertEqual(caught.exception.code, 403)

    def test_scan_and_package_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "assets").mkdir()
            (root / "index.html").write_text("hello", encoding="utf-8")
            (root / "assets" / "logo.svg").write_text("<svg/>", encoding="utf-8")
            (root / ".env").write_text("SECRET=1", encoding="utf-8")
            with self.request("/api/scan", {"folder": str(root), "required_files": ["index.html", "missing.txt"]}) as response:
                self.assertEqual(response.status, 202)
            state = None
            for _ in range(200):
                with self.request("/api/status") as response:
                    state = json.load(response)
                if state["scan"]["state"] != "running":
                    break
                time.sleep(0.02)
            self.assertEqual(state["scan"]["state"], "done")
            self.assertEqual(state["scan"]["report"]["counts"]["files"], 3)
            with self.request("/api/plan", {"options": {"exclude_sensitive": True}, "exclude_patterns": []}) as response:
                plan = json.load(response)
            self.assertEqual(plan["included_count"], 2)
            self.assertEqual(plan["excluded_count"], 1)
            with self.request("/api/package", {"project": "Test delivery", "notes": "Review these files.", "options": {"exclude_sensitive": True}}) as response:
                self.assertEqual(response.status, 202)
            for _ in range(300):
                with self.request("/api/status") as response:
                    state = json.load(response)
                if state["package"]["state"] != "running":
                    break
                time.sleep(0.02)
            self.assertEqual(state["package"]["state"], "done", state["package"])
            download_id = state["package"]["download_id"]
            with self.request(f"/api/download/{download_id}") as response:
                archive_bytes = response.read()
            self.assertTrue(archive_bytes.startswith(b"PK"))

    def test_invalid_scan_payload(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.request("/api/scan", {"folder": "relative/path", "required_files": []})
        self.assertEqual(caught.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
