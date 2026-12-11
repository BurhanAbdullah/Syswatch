"""Legacy SYSWATCH telemetry collector (development only).

Security fix (audit finding SW-2026-005): this collector previously bound
0.0.0.0:9000 with no authentication, trusted Content-Length blindly (crash
on a missing/invalid header), accepted unbounded request bodies and kept
every event in an unbounded in-memory list (remote memory exhaustion).

It now binds loopback only, refuses non-loopback addresses, bounds the
request body and retained history, validates the JSON shape, and never
echoes untrusted input to the terminal.
"""
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os

MAX_BODY_BYTES = 16 * 1024
MAX_EVENTS = 1000
ALLOWED_FIELDS = {"cpu", "memory", "connections"}

events = deque(maxlen=MAX_EVENTS)


def validate_event(payload):
    if not isinstance(payload, dict) or not payload or set(payload) - ALLOWED_FIELDS:
        raise ValueError("unexpected telemetry shape")
    clean = {}
    for key, value in payload.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10**7:
            raise ValueError("telemetry values must be bounded numbers")
        clean[key] = value
    return clean


class Handler(BaseHTTPRequestHandler):

    def _reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        if self.path != "/telemetry":
            return self._reply(404)
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(411)
        if length < 0 or length > MAX_BODY_BYTES:
            return self._reply(413)
        try:
            event = validate_event(json.loads(self.rfile.read(length).decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            return self._reply(400)
        events.append(event)
        return self._reply(200)

    def do_GET(self):
        if self.path == "/events":
            return self._reply(200, json.dumps(list(events)).encode())
        return self._reply(404)

    def log_message(self, fmt, *args):
        pass


def bind_address():
    host = os.environ.get("SYSWATCH_COLLECTOR_HOST", "127.0.0.1")
    if not ipaddress.ip_address(host.strip("[]")).is_loopback:
        raise SystemExit("SYSWATCH collector: refusing non-loopback bind; it has no authentication or TLS")
    return host, 9000


if __name__ == "__main__":
    address = bind_address()
    print("SYSWATCH legacy telemetry collector on http://%s:%d (loopback only)" % address)
    HTTPServer(address, Handler).serve_forever()
