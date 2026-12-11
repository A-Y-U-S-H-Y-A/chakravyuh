#!/usr/bin/env python3
"""Chakravyuh external plugin example.

Zero dependencies: Python 3 standard library only.

Chakravyuh POSTs a JSON request description to /check and expects
{"action": "allow"|"block", "reason": "..."}.

Run standalone:
    PORT=18099 python3 python_plugin.py
Then point a descriptor at it (see external.json).
"""

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BLOCKED_PATH = re.compile(r"(^/admin(?:/|$)|/\.git/|/wp-config\.php$)", re.I)
BLOCKED_BODY = ("ex:serializable", "JndiLookup", "cmd.exe /c")


def verdict(req):
    path = req.get("path") or ""
    if BLOCKED_PATH.search(path):
        return "block", "sensitive path"

    ua = "; ".join(req.get("headers", {}).get("User-Agent", []))
    if "sqlmap" in ua.lower() or "nikto" in ua.lower():
        return "block", "scanner user-agent"

    body_file = req.get("body_file") or ""
    if body_file:
        try:
            with open(body_file, "rb") as fh:
                body = fh.read(2 * 1024 * 1024).decode("utf-8", "replace")
            for marker in BLOCKED_BODY:
                if marker.lower() in body.lower():
                    return "block", "body marker: " + marker
        except OSError:
            # Never fail the site because of a plugin-side error.
            return "allow", "body unreadable"

    return "allow", ""


class Handler(BaseHTTPRequestHandler):
    server_version = "chakravyuh-example/1.0"

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length) or b"{}")
            action, reason = verdict(req)
            out = json.dumps({"action": action, "reason": reason}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        except Exception as exc:  # noqa: BLE001 - plugin must stay alive
            out = json.dumps({"action": "allow", "reason": "error: %s" % exc}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18099"))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
