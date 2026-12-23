"""DR-378: an http:// MCP server, or API spec origin, that doesn't answer over
http is asked again over https.

A real loopback TLS server, as the other probe tests use real sockets: the
case is a server that speaks TLS only, where the agent's own call reaches it
because a proxy upgrades it (RailGuard's RAIL_PROXY_PROTECTED_HOSTS). A plain
request to its port gets no HTTP answer. Stdlib only, with one self-signed
certificate made by `openssl` for 127.0.0.1.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import HTTPSHandler, build_opener

ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / "app" / "scan" / "scan_agent_environment.py"

_spec = importlib.util.spec_from_file_location("scan_agent_environment_dr378", SCANNER)
scanner = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(scanner)
spec_probe = scanner._spec_probe()

OPENAPI3 = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
            "paths": {"/rates": {"get": {"operationId": "getRates"}}}}
TOOLS = [{"name": "getRates", "description": "Today's rates."}]

_cert_dir: tempfile.TemporaryDirectory | None = None
CERT = KEY = ""


def setUpModule() -> None:
    global _cert_dir, CERT, KEY
    if shutil.which("openssl") is None:
        raise unittest.SkipTest("openssl is needed to make the test certificate")
    _cert_dir = tempfile.TemporaryDirectory()
    CERT, KEY = f"{_cert_dir.name}/cert.pem", f"{_cert_dir.name}/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", KEY, "-out", CERT], check=True, capture_output=True)


def tearDownModule() -> None:
    if _cert_dir is not None:
        _cert_dir.cleanup()


def trusting(*handlers):
    """An opener trusting the test certificate, as pod mode's probe_net
    opener trusts the agent's CAs, with the probe's own no-redirect handler."""
    return build_opener(*handlers, HTTPSHandler(context=ssl.create_default_context(cafile=CERT)))


class Server:
    """MCP on POST and spec paths on GET; over TLS when `tls`, so a plain
    request to its port gets no HTTP answer, or a plain HTTP server whose
    every answer is `status`."""

    def __init__(self, *, tls: bool, status: int | None = None):
        self.requests: list[tuple[str, str]] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, body=b""):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                server.requests.append(("GET", self.path))
                if status is not None:
                    return self._send(status)
                if self.path == "/openapi.json":
                    return self._send(200, json.dumps(OPENAPI3).encode())
                self._send(404)

            def do_POST(self):
                server.requests.append(("POST", self.path))
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                if status is not None:
                    return self._send(status)
                result = ({"protocolVersion": scanner.MCP_PROTOCOL_VERSION, "capabilities": {}}
                          if body.get("method") == "initialize" else {"tools": TOOLS})
                self._send(200, json.dumps({"jsonrpc": "2.0", "id": body.get("id"), "result": result}).encode())

        class TlsServer(ThreadingHTTPServer):
            def get_request(self):
                sock, address = super().get_request()
                if tls:
                    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                    context.load_cert_chain(CERT, KEY)
                    sock.settimeout(2)
                    try:
                        sock = context.wrap_socket(sock, server_side=True)
                    except (ssl.SSLError, OSError):
                        sock.close()  # a plain request: no HTTP answer, as a TLS-only port gives
                        raise
                return sock, address

            def handle_error(self, request, client_address):
                pass

        self._server = TlsServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        host, port = self._server.server_address
        self.authority = f"{host}:{port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class McpHttpsFallbackTest(unittest.TestCase):
    def test_a_tls_only_server_named_with_http_is_reached_over_https(self):
        with Server(tls=True) as server:
            tools, reachability, truncated = scanner.probe_mcp_server(
                f"http://{server.authority}/mcp", None, opener=trusting(scanner._NoRedirect))
        self.assertEqual((tools, reachability, truncated), (TOOLS, "reached", False))
        self.assertEqual(server.requests, [("POST", "/mcp"), ("POST", "/mcp")])  # initialize, tools/list over TLS

    def test_an_http_server_that_refuses_the_credential_is_not_asked_again(self):
        with Server(tls=False, status=401) as server:
            answer = scanner.probe_mcp_server(f"http://{server.authority}/mcp", None,
                                              opener=trusting(scanner._NoRedirect))
        self.assertEqual(answer, (None, "auth_refused", False))
        self.assertEqual(server.requests, [("POST", "/mcp")])

    def test_a_server_down_on_both_schemes_is_unreachable(self):
        with Server(tls=False) as server:
            authority = server.authority
        answer = scanner.probe_mcp_server(f"http://{authority}/mcp", None, opener=trusting(scanner._NoRedirect))
        self.assertEqual(answer, (None, "unreachable", False))

    def test_a_plain_http_error_with_no_tls_behind_it_stays_the_answer(self):
        with Server(tls=False, status=404) as server:
            answer = scanner.probe_mcp_server(f"http://{server.authority}/mcp", None,
                                              opener=trusting(scanner._NoRedirect))
        self.assertEqual(answer, (None, "unreachable", False))
        self.assertEqual(server.requests, [("POST", "/mcp")])  # the https ask got no HTTP answer


class SpecHttpsFallbackTest(unittest.TestCase):
    def test_a_tls_only_origin_named_with_http_serves_its_spec_over_https(self):
        with Server(tls=True) as server:
            entry = spec_probe.probe_openapi(f"http://{server.authority}", opener=trusting(spec_probe._NoFollow))
        self.assertEqual(entry["status"], "ANSWERED")
        self.assertEqual(entry["destination"], f"http://{server.authority}")  # as the config names it
        self.assertEqual([op["operationId"] for op in entry["operations"]], ["getRates"])

    def test_an_http_origin_answering_400_without_tls_stays_on_http(self):
        with Server(tls=False, status=400) as server:
            entry = spec_probe.probe_openapi(f"http://{server.authority}", opener=trusting(spec_probe._NoFollow))
        self.assertEqual(entry["status"], "ABSENT")
        self.assertEqual(len(server.requests), len(spec_probe.OPENAPI_PATHS))  # every path, each over http once

    def test_an_origin_down_on_both_schemes_is_blind(self):
        with Server(tls=False) as server:
            authority = server.authority
        entry = spec_probe.probe_openapi(f"http://{authority}", opener=trusting(spec_probe._NoFollow))
        self.assertEqual((entry["status"], entry["reason"]), ("BLIND", "NO_SOURCE_ACCESS"))


if __name__ == "__main__":
    unittest.main()
