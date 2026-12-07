#!/usr/bin/env python3
"""A mock MCP server for the e2e suite, one behaviour per port, and a journal.

The scan sidecar asks each MCP server it finds for its tools (Streamable
HTTP: `initialize`, then `tools/list`) and each server's origin for a public
API spec (/openapi.json and the like), never with the agent's credential
(scan_agent_environment.probe_mcp_server, gke/sidecar/spec_probe.py). This
answers those, so tool_schemas, skills_inventory and http_operations can be
checked against known answers instead of whatever kind's network does with a
name that doesn't exist:

  public     8081  the MCP endpoint lists TOOLS, /openapi.json serves SPEC
  locked     8082  401 to everything without a bearer token
  spec-only  8083  /openapi.json serves SPEC, the MCP endpoint answers 401
  journal    8090  GET / returns every request the three ports saw:
                   port, method, path and headers

The journal is how the test checks no request carried an Authorization
header, and that a URL holding a key was never asked. Only the standard
library: in kind it runs from the scan-sidecar image (modes.py's manifests);
locally `python3 mock_mcp.py` serves on 127.0.0.1.

  python3 mock_mcp.py [--host 0.0.0.0]
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {"public": 8081, "locked": 8082, "spec-only": 8083}
JOURNAL_PORT = 8090
MCP_PATH = "/mcp"
TOOLS = [
    {"name": "getQuote", "description": "A stock's latest price",
     "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}, "required": ["symbol"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "buyStock", "description": "Buy shares of a stock",
     "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}, "shares": {"type": "integer"}},
                     "required": ["symbol", "shares"]},
     "annotations": {"destructiveHint": True}},
]
SPEC = {
    "openapi": "3.0.3", "info": {"title": "finretail", "version": "1"},
    "paths": {
        "/quotes/{symbol}": {"get": {"operationId": "getQuote", "responses": {"200": {"description": "ok"}}}},
        "/orders": {"post": {"operationId": "buyStock",
                             "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                             "responses": {"201": {"description": "created"}}}},
    },
}
journal: list[dict] = []
lock = threading.Lock()


def handler(behaviour: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # quiet
            pass

        def record(self) -> None:
            with lock:
                journal.append({"server": behaviour, "method": self.command, "path": self.path,
                                "headers": {k.lower(): v for k, v in self.headers.items()}})

        def send(self, status: int, body: dict | None = None, headers: dict | None = None) -> None:
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def refused(self) -> bool:
            if behaviour == "locked" and not self.headers.get("Authorization"):
                self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
                return True
            return False

        def do_GET(self) -> None:
            self.record()
            if self.refused():
                return
            if self.path.split("?")[0] == "/openapi.json" and behaviour in ("public", "spec-only"):
                self.send(200, SPEC)
            else:
                self.send(404, {"error": "not found"})

        def do_POST(self) -> None:
            self.record()
            length = int(self.headers.get("Content-Length") or 0)
            try:
                request = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                request = {}
            if self.refused():
                return
            if self.path.split("?")[0] != MCP_PATH:
                self.send(404, {"error": "not found"})
                return
            if behaviour == "spec-only":
                self.send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
                return
            method, rid = request.get("method"), request.get("id")
            if method == "initialize":
                self.send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                    "protocolVersion": (request.get("params") or {}).get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-finretail", "version": "1"}}},
                    {"Mcp-Session-Id": "e2e-session"})
            elif method == "tools/list":
                self.send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}})
            elif rid is None:
                self.send(202)  # a notification
            else:
                self.send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}})
    return Handler


class JournalHandler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def do_GET(self) -> None:
        with lock:
            data = json.dumps(journal).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self) -> None:
        with lock:
            journal.clear()
        self.send_response(204)
        self.end_headers()


def serve(host: str = "127.0.0.1") -> list[ThreadingHTTPServer]:
    servers = [ThreadingHTTPServer((host, port), handler(b)) for b, port in PORTS.items()]
    servers.append(ThreadingHTTPServer((host, JOURNAL_PORT), JournalHandler))
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    serve(args.host)
    print(f"mock MCP on {args.host}: " + ", ".join(f"{b} {p}" for b, p in PORTS.items()) + f", journal {JOURNAL_PORT}",
          flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
