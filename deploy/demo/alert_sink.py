"""Webhook receiver for the demo: checks the signature, prints each alert
with its root-cause hint, and counts them at GET /count."""
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = b"demo-webhook-secret-for-this-demo-only"
received = {"ok": 0, "bad_signature": 0}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        want = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, self.headers.get("X-Edge-Twin-Signature", "")):
            received["bad_signature"] += 1
            self.send_response(401)
            self.end_headers()
            return
        n = json.loads(body)
        received["ok"] += 1
        line = f"[{n['gateway']}] {n['title']}: {n['detail']}"
        rc = n.get("root_cause")
        if rc and rc["index"] < n["alert"]["index"]:
            line += f" | began {rc['lead_ms'] / 1000:.1f} s earlier at #{rc['index']}: {rc['summary']}"
        if n.get("repeats"):
            line += f" | +{n['repeats']} repeats"
        print(line, flush=True)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        out = json.dumps(received).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
