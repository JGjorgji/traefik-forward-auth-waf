"""Instrumented origin. Persists receipts BEFORE responding; never authorizes requests."""
import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
import posixpath

LOCK = threading.Lock()
AUDIT = "/audit/requests.jsonl"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_request(self):
        length = int(self.headers.get("Content-Length", "0"))
        # Bound this synthetic backend, including requests that escape the WAF.
        if length > 65536 or self.headers.get("Transfer-Encoding"):
            self.send_error(413)
            return
        body = self.rfile.read(length)
        record = {
            "id": self.headers.get("X-Harness-ID", ""),
            "method": self.command,
            "target": self.path,
            "normalized_path": posixpath.normpath(unquote(urlsplit(self.path).path)),
            "host": self.headers.get("Host"),
            "headers": list(self.headers.raw_items()),
            "body_sha256": hashlib.sha256(body).hexdigest(),
        }
        with LOCK:
            with open(AUDIT, "a", encoding="utf-8") as out:
                out.write(json.dumps(record) + "\n")
                out.flush()
                os.fsync(out.fileno())
        payload = json.dumps(record).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Harness-Origin", "reached")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_TRACE = handle_request

    def log_message(self, *_):
        pass


os.makedirs("/audit", exist_ok=True)
with open(AUDIT, "a", encoding="utf-8"):
    pass
ThreadingHTTPServer(("0.0.0.0", 8000), Origin).serve_forever()
