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
  external   8443  as public, over https, for the MCP servers outside the
                   cluster (RC-611): EXTERNAL_HOSTS, which CoreDNS resolves
                   to this pod (up.sh), under a certificate from a CA only
                   the agents' NODE_EXTRA_CA_CERTS names (--tls-dir)
  proxy      3128  an HTTP proxy: CONNECT to an EXTERNAL_HOSTS name on 443,
                   piped through (TLS stays end to end); nothing else
  registry   5443  a registry over https, its own CA's certificate, serving
                   mock_image.py's image by digest, for gke-scan to read
  journal    8090  GET / returns every request the ports saw: port, method,
                   path, headers and the client's address

The journal is how the test checks no request carried an Authorization
header, and that a URL holding a key was never asked. Only the standard
library: in kind it runs from the scan-sidecar image (modes.py's manifests);
locally `python3 mock_mcp.py` serves on 127.0.0.1.

  python3 mock_mcp.py [--host 0.0.0.0] [--tls-dir DIR]

Without --tls-dir only the plain ports and the proxy serve. DIR holds mcp.crt
and mcp.key (EXTERNAL_HOSTS), and registry.crt and registry.key (REGISTRY).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import select
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_image  # noqa: E402

PORTS = {"public": 8081, "locked": 8082, "spec-only": 8083}
TLS_PORT = 8443
PROXY_PORT = 3128
REGISTRY_PORT = 5443
JOURNAL_PORT = 8090
# The names the external MCP servers go by (modes.py), outside the cluster's:
# not a Service name, *.svc or *.cluster.local.
EXTERNAL_DOMAIN = "e2e-external.test"
EXTERNAL_HOSTS = {case: f"{case}-mcp.{EXTERNAL_DOMAIN}" for case in ("plain", "listed", "proxied")}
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
                                "headers": {k.lower(): v for k, v in self.headers.items()},
                                "client": self.client_address[0]})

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
            if self.path.split("?")[0] == "/openapi.json" and behaviour in ("public", "spec-only", "external"):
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


class ProxyHandler(BaseHTTPRequestHandler):
    """CONNECT to an external name on 443, piped through; anything else 403,
    so this is never an open proxy."""

    def log_message(self, *args) -> None:
        pass

    def do_CONNECT(self) -> None:
        host, _, port = self.path.rpartition(":")
        with lock:
            journal.append({"server": "proxy", "method": "CONNECT", "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "client": self.client_address[0]})
        if host not in EXTERNAL_HOSTS.values() or port != "443":
            self.send_error(403)
            return
        try:
            upstream = socket.create_connection((host, 443), timeout=10)
        except OSError:
            self.send_error(502)
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        conns = [self.connection, upstream]
        try:
            while True:
                ready, _, _ = select.select(conns, [], [], 30)
                if not ready:
                    break
                for conn in ready:
                    data = conn.recv(65536)
                    if not data:
                        return
                    (upstream if conn is self.connection else self.connection).sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()

    def do_GET(self) -> None:
        self.send_error(403)

    do_POST = do_GET


class RegistryHandler(BaseHTTPRequestHandler):
    """The distribution API's reads, for mock_image.py's one image: its
    manifest and blobs by digest, anonymously."""

    def log_message(self, *args) -> None:
        pass

    def do_GET(self) -> None:
        with lock:
            journal.append({"server": "registry", "method": "GET", "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "client": self.client_address[0]})
        _, blobs = mock_image.build()
        prefix = f"/v2/{mock_image.REPOSITORY}/"
        path = self.path.split("?")[0]
        kind, _, digest = path[len(prefix):].partition("/") if path.startswith(prefix) else ("", "", "")
        if path == "/v2/":
            media_type, data = "application/json", b"{}"
        elif kind in ("manifests", "blobs") and digest in blobs:
            media_type, data = blobs[digest]
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", media_type)
        if path != "/v2/":
            # Of the bytes served, not the path asked: the header never
            # echoes the request.
            self.send_header("Docker-Content-Digest", "sha256:" + hashlib.sha256(data).hexdigest())
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TLSServer(ThreadingHTTPServer):
    """https, the handshake in the request's own thread, so a slow client
    holds up nothing else."""

    def __init__(self, address, handler, cert: Path, key: Path) -> None:
        super().__init__(address, handler)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)

    def get_request(self):
        sock, address = super().get_request()
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def finish_request(self, request, client_address) -> None:
        try:
            request.settimeout(10)
            request.do_handshake()
            request.settimeout(None)
        except (OSError, ssl.SSLError):
            return
        super().finish_request(request, client_address)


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


def serve(host: str = "127.0.0.1", tls_dir: Path | None = None) -> list[ThreadingHTTPServer]:
    servers = [ThreadingHTTPServer((host, port), handler(b)) for b, port in PORTS.items()]
    servers.append(ThreadingHTTPServer((host, PROXY_PORT), ProxyHandler))
    if tls_dir is not None:
        servers.append(TLSServer((host, TLS_PORT), handler("external"), tls_dir / "mcp.crt", tls_dir / "mcp.key"))
        servers.append(TLSServer((host, REGISTRY_PORT), RegistryHandler,
                                 tls_dir / "registry.crt", tls_dir / "registry.key"))
    servers.append(ThreadingHTTPServer((host, JOURNAL_PORT), JournalHandler))
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--tls-dir", type=Path)
    args = parser.parse_args()
    serve(args.host, args.tls_dir)
    tls = f", external {TLS_PORT}, registry {REGISTRY_PORT}" if args.tls_dir else ""
    print(f"mock MCP on {args.host}: " + ", ".join(f"{b} {p}" for b, p in PORTS.items())
          + f", proxy {PROXY_PORT}{tls}, journal {JOURNAL_PORT}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
