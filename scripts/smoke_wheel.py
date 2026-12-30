"""Checks an installed camoureq wheel: a session opens and its transport library loads and carries a
request. The release workflow runs it with the wheel's own interpreter, outside the source tree."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import camoureq


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
with camoureq.Session() as s:
    status = s.get(f"http://127.0.0.1:{server.server_port}/").status_code
    print(f"camoureq {camoureq.__version__} at {camoureq.__file__}: {s.browser}, GET {status}")
if status != 204:
    raise SystemExit(f"expected 204 from the local server, got {status}")
