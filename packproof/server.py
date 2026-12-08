from __future__ import annotations

import json
import mimetypes
import secrets
import shutil
import tempfile
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import __version__
from .core import build_package, export_inventory, package_plan, scan_folder

WEB = Path(__file__).parent / "web"
MAX_BODY = 2 * 1024 * 1024


class AppState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.scan_status: dict = {"state": "idle"}
        self.package_status: dict = {"state": "idle"}
        self.report: dict | None = None
        self.temp = tempfile.TemporaryDirectory(prefix="packproof-")
        self.downloads: dict[str, Path] = {}

    def start_scan(self, folder: str, required: list[str]) -> bool:
        with self.lock:
            if self.scan_status.get("state") == "running" or self.package_status.get("state") == "running":
                return False
            self.cancel = threading.Event()
            self.report = None
            for old_path in self.downloads.values():
                old_path.unlink(missing_ok=True)
            self.downloads.clear()
            self.package_status = {"state": "idle"}
            self.scan_status = {"state": "running", "progress": {"phase": "starting"}}

        def progress(data: dict) -> None:
            with self.lock:
                self.scan_status["progress"] = data

        def worker() -> None:
            try:
                result = scan_folder(folder, required, self.cancel, progress)
                with self.lock:
                    self.report = result
                    self.scan_status = {"state": "done", "report": result}
            except Exception as exc:
                with self.lock:
                    self.scan_status = {"state": "error", "message": str(exc)}

        threading.Thread(target=worker, name="packproof-scan", daemon=True).start()
        return True

    def start_package(self, project: str, notes: str, options: dict, patterns: list[str]) -> bool:
        with self.lock:
            if self.scan_status.get("state") == "running" or self.package_status.get("state") == "running":
                return False
            if not self.report or self.scan_status.get("state") != "done" or self.report.get("cancelled"):
                return False
            for old_path in self.downloads.values():
                old_path.unlink(missing_ok=True)
            self.downloads.clear()
            report = self.report
            self.package_status = {"state": "running", "progress": {"phase": "starting"}}

        def progress(data: dict) -> None:
            with self.lock:
                self.package_status["progress"] = data

        def worker() -> None:
            path = Path(self.temp.name) / f"{uuid.uuid4().hex}.zip"
            try:
                result = build_package(report, path, project, notes, options, patterns, progress)
                download_id = uuid.uuid4().hex
                with self.lock:
                    self.downloads[download_id] = path
                    self.package_status = {"state": "done", "result": {k: v for k, v in result.items() if k != "path"}, "download_id": download_id}
            except Exception as exc:
                path.unlink(missing_ok=True)
                with self.lock:
                    self.package_status = {"state": "error", "message": str(exc)}

        threading.Thread(target=worker, name="packproof-package", daemon=True).start()
        return True

    def close(self) -> None:
        self.cancel.set()
        with self.lock:
            for path in self.downloads.values():
                path.unlink(missing_ok=True)
            self.downloads.clear()
        self.temp.cleanup()


class Handler(BaseHTTPRequestHandler):
    server: "PackProofServer"

    def log_message(self, *_args) -> None:
        return

    def _send(self, status: int, body: bytes | str | dict | list, content_type: str = "application/json; charset=utf-8", extra: dict | None = None) -> None:
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _valid_host(self) -> bool:
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def _authorized(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-PackProof-Token", ""), self.server.token)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Invalid request size.")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object.")
        return data

    def do_GET(self) -> None:
        if not self._valid_host():
            return self._send(403, {"error": "Invalid local host."})
        path = urlsplit(self.path).path
        assets = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
        }
        if path in assets:
            filename, content_type = assets[path]
            return self._send(200, (WEB / filename).read_bytes(), content_type)
        if not self._authorized():
            return self._send(403, {"error": "Missing local session token."})
        if path == "/api/info":
            return self._send(200, {"version": __version__, "python": "3.10+", "max_files": 200000})
        if path == "/api/status":
            with self.server.state.lock:
                return self._send(200, {"scan": self.server.state.scan_status, "package": self.server.state.package_status})
        if path.startswith("/api/download/"):
            download_id = path.rsplit("/", 1)[-1]
            with self.server.state.lock:
                file_path = self.server.state.downloads.pop(download_id, None)
            if not file_path or not file_path.is_file():
                return self._send(404, {"error": "This download has expired. Build the package again."})
            try:
                size = file_path.stat().st_size
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", 'attachment; filename="packproof-delivery.zip"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                with file_path.open("rb") as handle:
                    shutil.copyfileobj(handle, self.wfile, length=1024 * 1024)
            finally:
                file_path.unlink(missing_ok=True)
            return
        self._send(404, {"error": "Not found."})

    def do_POST(self) -> None:
        origin = self.headers.get("Origin")
        expected_origin = f"http://127.0.0.1:{self.server.server_port}"
        if not self._valid_host() or not self._authorized() or origin not in (None, expected_origin):
            return self._send(403, {"error": "Invalid local session."})
        path = urlsplit(self.path).path
        try:
            data = self._read_json()
            if path == "/api/scan":
                folder = data.get("folder")
                required = data.get("required_files", [])
                if not isinstance(folder, str) or not folder.strip() or len(folder) > 4096:
                    raise ValueError("Enter an absolute folder path.")
                if not isinstance(required, list) or len(required) > 200 or not all(isinstance(x, str) and len(x) <= 1024 for x in required):
                    raise ValueError("Required files must be a list of up to 200 relative paths.")
                if not Path(folder).expanduser().is_absolute():
                    raise ValueError("Use an absolute folder path.")
                if not self.server.state.start_scan(folder, required):
                    return self._send(409, {"error": "A scan or package operation is already running."})
                return self._send(202, {"ok": True})
            if path == "/api/cancel":
                self.server.state.cancel.set()
                return self._send(200, {"ok": True})
            if path == "/api/plan":
                options = data.get("options", {})
                patterns = data.get("exclude_patterns", [])
                with self.server.state.lock:
                    report = self.server.state.report
                    scan_done = self.server.state.scan_status.get("state") == "done"
                if not report or not scan_done or report.get("cancelled"):
                    return self._send(409, {"error": "Run a complete inspection before previewing a package."})
                if not isinstance(options, dict) or not all(isinstance(v, bool) for v in options.values()):
                    raise ValueError("Package options must be boolean values.")
                if not isinstance(patterns, list) or len(patterns) > 100 or not all(isinstance(x, str) and len(x) <= 200 for x in patterns):
                    raise ValueError("Exclusion rules must be a list of up to 100 patterns.")
                plan = package_plan(report, options, patterns)
                return self._send(200, {
                    "included_count": len(plan["included"]),
                    "included_bytes": plan["included_bytes"],
                    "excluded_count": len(plan["excluded"]),
                    "excluded_bytes": plan["excluded_bytes"],
                    "excluded_sample": plan["excluded"][:30],
                    "rules": plan["rules"],
                })
            if path == "/api/package":
                project = data.get("project", "Delivery")
                notes = data.get("notes", "")
                options = data.get("options", {})
                patterns = data.get("exclude_patterns", [])
                if not isinstance(project, str) or len(project) > 160 or not isinstance(notes, str) or len(notes) > 20000:
                    raise ValueError("Project name or notes are too long.")
                if not isinstance(options, dict) or not all(isinstance(v, bool) for v in options.values()):
                    raise ValueError("Package options must be boolean values.")
                if not isinstance(patterns, list) or len(patterns) > 100 or not all(isinstance(x, str) and len(x) <= 200 for x in patterns):
                    raise ValueError("Exclusion rules must be a list of up to 100 patterns.")
                if not self.server.state.start_package(project, notes, options, patterns):
                    return self._send(409, {"error": "Run a successful scan first, and wait for other operations to finish."})
                return self._send(202, {"ok": True})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            return self._send(400, {"error": str(exc)})
        self._send(404, {"error": "Not found."})


class PackProofServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def run_ui(no_browser: bool = False) -> int:
    server = PackProofServer(("127.0.0.1", 0), Handler)
    server.token = secrets.token_urlsafe(32)
    server.state = AppState()
    url = f"http://127.0.0.1:{server.server_port}/#{server.token}"
    print(f"PackProof {__version__}\nOpen: {url}\nLocal only. Keep this window open; Ctrl+C to stop.", flush=True)
    if not no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.state.close()
        server.server_close()
    return 0
