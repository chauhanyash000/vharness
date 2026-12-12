"""Tiny JSON-over-HTTP helpers shared by the two web processes (stdlib only)."""
from __future__ import annotations

import json
import urllib.request
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Dict, Optional, Tuple

MAX_BODY = 2 * 1024 * 1024


class JsonHandler(BaseHTTPRequestHandler):
    """Subclasses set `routes`: {(METHOD, path): fn(handler, query, body) -> (status, payload)}."""
    routes: Dict[Tuple[str, str], Callable] = {}
    server_version = "vharness"
    cors_origin: Optional[str] = None  # set by the web app only; the harness stays same-origin/loopback

    def _cors(self) -> None:
        if self.cors_origin and self.headers.get("Origin") == self.cors_origin:
            self.send_header("Access-Control-Allow-Origin", self.cors_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, status: int, payload: Any, ctype: str = "application/json") -> None:
        data = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, method: str) -> None:
        path, _, qs = self.path.partition("?")
        query = dict(p.split("=", 1) for p in qs.split("&") if "=" in p)
        fn = self.routes.get((method, path))
        if fn is None:
            return self._send(404, {"error": "not found"})
        body: Dict[str, Any] = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"error": "invalid json"})
        try:
            status, payload = fn(self, query, body)
        except KeyError as e:  # unknown session / run id: not found, not a server fault
            return self._send(404, {"error": "not found: %s" % str(e).strip("'\"")[:80]})
        except Exception as e:  # never leak a traceback to the client
            return self._send(500, {"error": "%s: %s" % (type(e).__name__, str(e)[:200])})
        if isinstance(payload, tuple):  # (bytes, content-type)
            return self._send(status, payload[0], payload[1])
        self._send(status, payload)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_OPTIONS(self):  # CORS preflight
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()


def post_json(url: str, payload: Dict[str, Any], timeout: int = 60) -> Dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def get_json(url: str, timeout: int = 30) -> Dict[str, Any]:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)
