"""Tiny read-only HTTP server: GET / (the page) and GET /api/state (JSON). Stdlib only, 127.0.0.1 only."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dashboard.state import build_state

HOST, PORT = "127.0.0.1", 8765
PAGE = Path(__file__).with_name("index.html")


def make_handler(db_path: Path, config: dict):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            route = self.path.split("?", 1)[0]
            if route in ("/", "/index.html"):
                self._send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            elif route == "/api/state":
                body = json.dumps(build_state(db_path, config), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain")

        def _no(self) -> None:
            self._send(405, b"read-only dashboard", "text/plain")

        do_POST = do_PUT = do_DELETE = do_PATCH = _no  # noqa: N815

        def log_message(self, *args) -> None:  # keep the console quiet
            pass

    return Handler


def make_server(db_path: Path, config: dict, port: int = PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((HOST, port), make_handler(Path(db_path), config))
