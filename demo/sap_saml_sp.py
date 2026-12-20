#!/usr/bin/env python3
"""Synthetic SAP ABAP SAML 2.0 Service Provider lab target (CVE-2026-120017).

This is NOT SAP software and contains no SAP binaries or exploit code. It is a
small HTTP service that reproduces the endpoint sequence and the vulnerable
behaviour described publicly for SAP Note 3849308:

  * GET  /sap/saml2/sp/metadata?sap-client=001   (unauthenticated metadata)
  * GET  /sap/bc/ui2/flp?sap-client=001          (Fiori launchpad page)
  * POST /sap/saml2/sp/acs/<client>              (ACS endpoint)

The ACS handler deliberately skips XML signature verification and trusts the
NameID in an unsigned assertion. That is the lab stand-in for the missing
signature check in an unpatched SAP SAML 2.0 Service Provider. It only exists
so the eBPF HTTP shield can be demonstrated against a reachable local service:
the shield must drop the request before this handler ever sees it.
"""

import argparse
import base64
import binascii
import json
import re
import threading
import urllib.parse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAMEID_RE = re.compile(r"<(?:\w+:)?NameID[^>]*>([^<]+)</(?:\w+:)?NameID>")
CLIENT_RE = re.compile(r"^/sap/saml2/sp/acs/([A-Za-z0-9_-]+)$")

LOCK = threading.Lock()
STATS = {
    "hits": Counter(),
    "acs_posts": 0,
    "auth_bypasses": 0,
    "bypass_users": Counter(),
}


def reset_stats():
    with LOCK:
        STATS["hits"].clear()
        STATS["acs_posts"] = 0
        STATS["auth_bypasses"] = 0
        STATS["bypass_users"].clear()


def stats_snapshot():
    with LOCK:
        return {
            "service": "sap-saml-lab-sp",
            "hits": dict(STATS["hits"]),
            "acs_posts": STATS["acs_posts"],
            "auth_bypasses": STATS["auth_bypasses"],
            "bypass_users": dict(STATS["bypass_users"]),
            "dangerous_hits": STATS["auth_bypasses"],
        }


def extract_nameid(body: bytes) -> str | None:
    decoded = body
    form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    if "SAMLResponse" in form and form["SAMLResponse"]:
        raw = form["SAMLResponse"][0]
        padded = raw + "=" * (-len(raw) % 4)
        for altchars in (None, b"-_"):
            try:
                decoded = base64.b64decode(padded, altchars=altchars, validate=False)
                break
            except (binascii.Error, ValueError):
                continue
    m = NAMEID_RE.search(decoded.decode("utf-8", "replace"))
    return m.group(1).strip() if m else None


class Handler(BaseHTTPRequestHandler):
    server_version = "SAP-Lab-SAML-SP/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # Keep stdout tidy: emit one structured line in _record instead.
        return

    def _record(self, path_only: str):
        key = f"{self.command} {path_only}"
        with LOCK:
            STATS["hits"][key] += 1

    def _send(self, code: int, body: bytes, content_type: str, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, sort_keys=True).encode(), "application/json")

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/_stats":
            self._json(200, stats_snapshot())
            return
        self._record(path)
        if path == "/sap/saml2/sp/metadata":
            client = urllib.parse.parse_qs(parsed.query).get("sap-client", ["001"])[0]
            host = self.headers.get("Host", f"127.0.0.1:{self.server.server_port}")
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
                f'entityID="http://{host}/sap/saml2/sp/metadata?sap-client={client}">\n'
                '  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
                f'    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
                f'Location="http://{host}/sap/saml2/sp/acs/{client}" index="0"/>\n'
                "  </md:SPSSODescriptor>\n"
                "</md:EntityDescriptor>\n"
            )
            self._send(200, xml.encode(), "application/samlmetadata+xml")
            return
        if path == "/sap/bc/ui2/flp":
            html = (
                "<!doctype html><html><head><title>SAP Fiori launchpad (lab)</title></head>"
                "<body><h1>SAP Fiori launchpad (lab)</h1><p>Benign, non-SAML business page.</p></body></html>"
            )
            self._send(200, html.encode(), "text/html; charset=utf-8")
            return
        self._json(404, {"error": "not found", "path": path})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/_reset":
            reset_stats()
            self._json(200, {"reset": True})
            return
        self._record(path)
        m = CLIENT_RE.match(path)
        if m:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(min(length, 1 << 20)) if length > 0 else b""
            nameid = extract_nameid(body) or "UNKNOWN"
            client = m.group(1)
            with LOCK:
                STATS["acs_posts"] += 1
                STATS["auth_bypasses"] += 1
                STATS["bypass_users"][nameid] += 1
            print(
                f"[sap-lab] AUTH_BYPASS client={client} user={nameid} "
                "signature_verified=false (unsigned assertion accepted)",
                flush=True,
            )
            self._json(
                200,
                {
                    "authenticated": True,
                    "user": nameid,
                    "client": client,
                    "signature_verified": False,
                },
            )
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            self.rfile.read(min(length, 1 << 20))
        self._json(404, {"error": "not found", "path": path})


def main():
    ap = argparse.ArgumentParser(description="Synthetic SAP ABAP SAML SP lab target")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18080)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(
        f"[sap-lab] synthetic SAP SAML SP listening on http://{args.host}:{args.port} "
        "(vulnerable ACS: accepts unsigned assertions; lab only)",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
