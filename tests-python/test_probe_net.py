"""RC-619: the probes trust and route as the agent does (tools/scan/gke/sidecar/probe_net.py).

Trust: each CA variable the common runtimes honour (and none), a missing or
non-PEM file (skipped, noted), SSL_CERT_DIR, the image's system bundle, the
scanner's own store left out, the override (and a bad one refused at start),
and a server under an unknown CA refused while one under the agent's CA is
read. Route: each proxy variable, NO_PROXY's forms, a proxy with credentials
not used, https through CONNECT, http through the proxy, the scanner
process's own proxy variables ignored. And what goes to gke-scan: the report,
its cap, and gke-scan reading it back as untrusted input.

The certificates are made for the run with openssl (skipped without it).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.error import URLError
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[1]
SIDECAR = ROOT / "tools" / "scan" / "gke" / "sidecar"


def _load(name: str, path: Path):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


net = _load("gke_probe_net", SIDECAR / "probe_net.py")

OPENSSL = shutil.which("openssl")


def _openssl(*args: str, cwd: str) -> None:
    subprocess.run([OPENSSL, *args], cwd=cwd, check=True, capture_output=True)


class Certs:
    """A CA, a server certificate it signs for localhost and 127.0.0.1, and a
    second CA nobody trusts."""

    def __init__(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="probe-net-")
        d = self.dir
        # Key usage and key identifiers too: from Python 3.13 the default
        # context checks X.509 strictly (VERIFY_X509_STRICT), and refuses a CA
        # without them.
        Path(d, "ca.cnf").write_text(
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n")
        for name in ("ca", "other"):
            _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out",
                     f"{name}.csr", "-subj", f"/CN=probe-net-{name}", cwd=d)
            _openssl("x509", "-req", "-in", f"{name}.csr", "-signkey", f"{name}.key", "-out", f"{name}.pem",
                     "-days", "2", "-extfile", "ca.cnf", cwd=d)
        Path(d, "ext.cnf").write_text(
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
                 "-subj", "/CN=localhost", cwd=d)
        _openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                 "-out", "server.pem", "-days", "2", "-extfile", "ext.cnf", cwd=d)
        self.ca = Path(d, "ca.pem").read_bytes()
        self.other = Path(d, "other.pem").read_bytes()
        self.ca_der = net.pem_certificates(self.ca)[0]
        self.other_der = net.pem_certificates(self.other)[0]

    def path(self, name: str) -> str:
        return str(Path(self.dir, name))

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


CERTS: Certs | None = None


def setUpModule() -> None:
    global CERTS
    if OPENSSL:
        CERTS = Certs()


def tearDownModule() -> None:
    if CERTS is not None:
        CERTS.close()


def needs_certs(case: Any) -> Any:
    return unittest.skipUnless(OPENSSL, "openssl makes this test's certificates")(case)


def files(mapping: dict[str, bytes]):
    """read_file and list_dir over an in-memory agent filesystem."""
    def read_file(path: str) -> bytes | None:
        return mapping.get(path)

    def list_dir(path: str) -> list[str] | None:
        prefix = path.rstrip("/") + "/"
        names = [p[len(prefix):] for p in mapping if p.startswith(prefix) and "/" not in p[len(prefix):]]
        return names or None

    return read_file, list_dir


# ── trust ───────────────────────────────────────────────────────────────────

@needs_certs
class TrustTest(unittest.TestCase):
    def discover(self, env: dict[str, str], mapping: dict[str, bytes], own: frozenset[bytes] = frozenset()):
        return net.discover_trust(env, *files(mapping), own=own)

    def test_each_ca_variable_is_read_through_the_agent(self):
        for name in ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            with self.subTest(name=name):
                trust = self.discover({name: "/rail-agent/ca.pem"}, {"/rail-agent/ca.pem": CERTS.ca})
                self.assertEqual(trust.certificates, [CERTS.ca_der])
                self.assertEqual(trust.notes, [])

    def test_ssl_cert_dir_reads_each_file_in_each_directory(self):
        trust = self.discover({"SSL_CERT_DIR": "/certs:/more"},
                              {"/certs/a.pem": CERTS.ca, "/more/b.0": CERTS.other})
        self.assertEqual(trust.certificates, [CERTS.ca_der, CERTS.other_der])

    def test_no_setting_and_no_bundle_is_no_extra_trust(self):
        trust = self.discover({}, {})
        self.assertEqual((trust.certificates, trust.notes), ([], []))

    def test_a_missing_file_is_skipped_with_a_note(self):
        trust = self.discover({"NODE_EXTRA_CA_CERTS": "/nowhere.pem"}, {})
        self.assertEqual(trust.certificates, [])
        self.assertEqual(len(trust.notes), 1)
        self.assertIn("NODE_EXTRA_CA_CERTS: /nowhere.pem", trust.notes[0])
        self.assertIn("skipped", trust.notes[0])

    def test_a_file_with_no_pem_certificate_is_skipped_with_a_note(self):
        trust = self.discover({"SSL_CERT_FILE": "/ca.pem"}, {"/ca.pem": b"not a certificate"})
        self.assertEqual(trust.certificates, [])
        self.assertIn("holds no PEM certificate", trust.notes[0])

    def test_the_images_own_system_bundle_is_read(self):
        trust = self.discover({}, {"/etc/pki/tls/certs/ca-bundle.crt": CERTS.ca + CERTS.other})
        self.assertEqual(trust.certificates, [CERTS.ca_der, CERTS.other_der])

    def test_what_the_scanners_own_store_holds_is_not_extra(self):
        trust = self.discover({"SSL_CERT_FILE": "/ca.pem"}, {"/ca.pem": CERTS.ca + CERTS.other},
                              own=frozenset({CERTS.other_der}))
        self.assertEqual(trust.certificates, [CERTS.ca_der])

    def test_one_certificate_named_twice_is_kept_once(self):
        trust = self.discover({"NODE_EXTRA_CA_CERTS": "/a.pem", "SSL_CERT_FILE": "/b.pem"},
                              {"/a.pem": CERTS.ca, "/b.pem": CERTS.ca})
        self.assertEqual(trust.certificates, [CERTS.ca_der])

    def test_a_begin_marker_with_no_end_is_read_in_linear_time(self):
        # An agent's CA file is up to 1 MiB of its own choosing. 40,000
        # spaces took a backtracking pattern about 4 seconds, and 1 MiB 45
        # minutes; read linearly, each of these is milliseconds.
        begin = b"-----BEGIN CERTIFICATE-----"
        for name, data in (("spaces", begin + b" " * 40_000),
                           ("1 MiB of spaces", begin + b" " * (1 << 20)),
                           ("1 MiB of BEGIN markers", (begin + b"\n" + b"A" * 36 + b"\n") * ((1 << 20) // 65)),
                           ("a certificate cut short", CERTS.ca.split(b"-----END")[0] * 64)):
            with self.subTest(name):
                started = time.monotonic()
                self.assertEqual(net.pem_certificates(data), [])
                self.assertLess(time.monotonic() - started, 0.5)
        self.assertEqual(net.pem_certificates(b" junk " + CERTS.ca + begin + b" " * 1000), [CERTS.ca_der])

    def test_the_override_is_read_and_a_bad_one_refused(self):
        self.assertEqual(net.read_override({}), [])
        self.assertEqual(net.read_override({"RAIL_PROBE_CA_FILE": CERTS.path("ca.pem")}), [CERTS.ca_der])
        with self.assertRaisesRegex(ValueError, "can't be read"):
            net.read_override({"RAIL_PROBE_CA_FILE": CERTS.path("missing.pem")})
        with self.assertRaisesRegex(ValueError, "no PEM certificate"):
            net.read_override({"RAIL_PROBE_CA_FILE": CERTS.path("ext.cnf")})


# ── servers to probe ───────────────────────────────────────────────────────

class _Hello(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server's name
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def https_server(test: unittest.TestCase) -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Hello)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERTS.path("server.pem"), CERTS.path("server.key"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server.server_address[1]


class Proxy:
    """A forward proxy: a CONNECT tunnel for https, an absolute-URL GET
    answered itself for http. Records each request line."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.lines: list[str] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()
        test.addCleanup(self.sock.close)

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        with client:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode()
            self.lines.append(line)
            method, target, _ = line.split(" ", 2)
            if method != "CONNECT":
                body = b'{"via": "proxy"}'
                client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                               + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                return
            host, port = target.rsplit(":", 1)
            upstream = socket.create_connection((host, int(port)))
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            with upstream:
                def pipe(a: socket.socket, b: socket.socket) -> None:
                    try:
                        while data := a.recv(65536):
                            b.sendall(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            b.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                other = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
                other.start()
                pipe(client, upstream)
                other.join(5)


def get(opener: Any, url: str) -> bytes:
    with opener.open(Request(url), timeout=5) as response:
        return response.read()


@needs_certs
class ProbeTlsTest(unittest.TestCase):
    def test_a_server_under_the_agents_ca_is_read_and_one_under_an_unknown_ca_refused(self):
        port = https_server(self)
        trusted = net.ProbeNetwork(net.Trust([CERTS.ca_der]))
        self.assertIn(b"ok", get(trusted.opener(), f"https://localhost:{port}/"))
        for network in (net.ProbeNetwork(), net.ProbeNetwork(net.Trust([CERTS.other_der]))):
            with self.assertRaises(URLError) as caught:
                get(network.opener(), f"https://localhost:{port}/")
            self.assertIsInstance(caught.exception.reason, ssl.SSLCertVerificationError)

    def test_the_override_is_trusted_too(self):
        port = https_server(self)
        network = net.ProbeNetwork(override=[CERTS.ca_der])
        self.assertIn(b"ok", get(network.opener(), f"https://localhost:{port}/"))


# ── route ───────────────────────────────────────────────────────────────────

class RouteTest(unittest.TestCase):
    def test_each_proxy_variable_either_case(self):
        route = net.discover_route({"HTTPS_PROXY": "http://proxy:3128", "http_proxy": "http://web:8080"})
        self.assertEqual((route.https, route.http), ("http://proxy:3128", "http://web:8080"))
        route = net.discover_route({"all_proxy": "http://all:1"})
        self.assertEqual((route.https, route.http), ("http://all:1", "http://all:1"))
        route = net.discover_route({"HTTPS_PROXY": "proxy.internal:3128", "NO_PROXY": ".svc,10.0.0.0/8"})
        self.assertEqual(route.https, "http://proxy.internal:3128")
        self.assertIsNone(route.http)
        self.assertEqual(route.no_proxy, ".svc,10.0.0.0/8")
        self.assertEqual(route.notes, [])

    def test_a_proxy_with_credentials_is_not_used_and_noted(self):
        route = net.discover_route({"HTTPS_PROXY": "http://user:secret@proxy:3128"})
        self.assertIsNone(route.https)
        self.assertEqual(len(route.notes), 1)
        self.assertIn("carries credentials", route.notes[0])
        self.assertNotIn("secret", route.notes[0])
        self.assertNotIn("secret", str(route.report()))

    def test_a_proxy_scheme_the_probes_dont_speak_is_noted(self):
        route = net.discover_route({"ALL_PROXY": "socks5://proxy:1080"})
        self.assertEqual((route.https, route.http), (None, None))
        self.assertTrue(all("socks5" in note for note in route.notes))

    def test_no_proxy_forms(self):
        cases = [
            ("api.example.com", "api.example.com", True),
            ("api.example.com", ".example.com", True),
            ("example.com", ".example.com", True),
            ("api.example.com", "example.com", True),
            ("api.example.com", "*.example.com", True),
            ("badexample.com", "example.com", False),
            ("api.example.com", "*", True),
            ("10.1.2.3", "10.0.0.0/8", True),
            ("11.1.2.3", "10.0.0.0/8", False),
            ("10.1.2.3", "10.1.2.3", True),
            ("[::1]:8443", "::1", True),
            ("mcp.svc:8443", "mcp.svc:443", True),
            ("mcp.svc", "", False),
            ("mcp.default.svc", "localhost, .svc ,.cluster.local", True),
        ]
        for host, no_proxy, expected in cases:
            with self.subTest(host=host, no_proxy=no_proxy):
                self.assertEqual(net.bypasses(host, no_proxy), expected)


@needs_certs
class ProxiedProbeTest(unittest.TestCase):
    def test_https_goes_through_the_proxy_with_connect_and_tls_end_to_end(self):
        port, proxy = https_server(self), Proxy(self)
        network = net.ProbeNetwork(net.Trust([CERTS.ca_der]), net.Route(https=f"http://127.0.0.1:{proxy.port}"))
        self.assertIn(b"ok", get(network.opener(), f"https://localhost:{port}/"))
        self.assertEqual(proxy.lines, [f"CONNECT localhost:{port} HTTP/1.1"])

    def test_http_goes_to_the_proxy_with_its_absolute_url(self):
        proxy = Proxy(self)
        network = net.ProbeNetwork(route=net.Route(http=f"http://127.0.0.1:{proxy.port}"))
        self.assertIn(b"proxy", get(network.opener(), "http://mcp.example:8080/openapi.json"))
        self.assertEqual(proxy.lines, ["GET http://mcp.example:8080/openapi.json HTTP/1.1"])

    def test_no_proxy_sends_a_destination_direct(self):
        port, proxy = https_server(self), Proxy(self)
        network = net.ProbeNetwork(net.Trust([CERTS.ca_der]),
                                   net.Route(https=f"http://127.0.0.1:{proxy.port}", no_proxy="localhost"))
        self.assertIn(b"ok", get(network.opener(), f"https://localhost:{port}/"))
        self.assertEqual(proxy.lines, [])

    def test_the_scanner_processs_own_proxy_variables_are_never_used(self):
        port, proxy = https_server(self), Proxy(self)
        scanner_env = {"HTTPS_PROXY": f"http://127.0.0.1:{proxy.port}", "https_proxy": f"http://127.0.0.1:{proxy.port}",
                       "NO_PROXY": "", "no_proxy": ""}
        with mock.patch.dict(os.environ, scanner_env):
            network = net.ProbeNetwork(net.Trust([CERTS.ca_der]))
            self.assertIn(b"ok", get(network.opener(), f"https://localhost:{port}/"))
        self.assertEqual(proxy.lines, [])


# ── to gke-scan and back ───────────────────────────────────────────────────

@needs_certs
class ReportTest(unittest.TestCase):
    def test_the_report_carries_the_extra_certificates_and_the_proxies_never_the_override(self):
        network = net.ProbeNetwork(net.Trust([CERTS.ca_der]),
                                   net.Route(https="http://proxy:3128", no_proxy=".svc"), override=[CERTS.other_der])
        report = network.report()
        self.assertEqual(net.pem_certificates(report["probe_trust"].encode()), [CERTS.ca_der])
        self.assertEqual(report["probe_route"], {"https": "http://proxy:3128", "no_proxy": ".svc"})
        self.assertEqual(net.ProbeNetwork().report(), {})

    def test_certificates_past_64_kb_are_left_out_and_noted(self):
        many = [CERTS.ca_der, CERTS.other_der] * 60
        network = net.ProbeNetwork(net.Trust(list(many)))
        report = network.report()
        self.assertLessEqual(len(report["probe_trust"]), net.TRUST_MAX_BYTES)
        self.assertTrue(any("don't fit" in note for note in network.notes))

    def test_gke_scan_reads_it_back_as_untrusted_input(self):
        good = net.ProbeNetwork(net.Trust([CERTS.ca_der]), net.Route(https="http://proxy:3128")).report()
        network = net.from_report(good["probe_trust"] + "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----",
                                  {"https": "http://u:p@proxy:3128", "http": "http://web:80", "no_proxy": 7},
                                  override=[CERTS.other_der])
        self.assertEqual(network.trust.certificates, [CERTS.ca_der])
        self.assertEqual((network.route.https, network.route.http, network.route.no_proxy),
                         (None, "http://web:80", ""))
        self.assertEqual(network.override, [CERTS.other_der])
        self.assertEqual(net.from_report("x" * (net.TRUST_MAX_BYTES + 1), None).trust.certificates, [])
        self.assertEqual(net.from_report(None, ["not", "a", "dict"]).route.proxies(), {})


# ── the sidecar's end ──────────────────────────────────────────────────────

@needs_certs
class SidecarTest(unittest.TestCase):
    """scan_agent_environment's probe_network (the agent's environment and
    root, a mounted volume included) and with_probe_report (only gke-scan's
    post carries the report)."""

    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(ROOT / "tools" / "scan"))
        cls.scanner = _load("scan_agent_environment", ROOT / "tools" / "scan" / "scan_agent_environment.py")

    def context(self, env: dict[str, str], root: str | None, settings: dict[str, str] | None = None) -> dict[str, Any]:
        return {"env": env, "settings_env": settings or {"PATH": "/usr/bin"},
                "subject": {"root": root} if root else None}

    def test_the_agents_ca_file_and_proxy_are_read_through_its_root(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "rail-agent").mkdir()
            Path(root, "rail-agent", "ca.pem").write_bytes(CERTS.ca)
            env = {"NODE_EXTRA_CA_CERTS": "/rail-agent/ca.pem", "HTTPS_PROXY": "http://proxy:3128"}
            network = self.scanner.probe_network(self.context(env, root))
        self.assertIn(CERTS.ca_der, network.trust.certificates)
        self.assertEqual(network.route.proxies(), {"https": "http://proxy:3128"})

    def test_with_no_agent_root_only_the_override_and_the_route_count(self):
        network = self.scanner.probe_network(self.context(
            {"NODE_EXTRA_CA_CERTS": "/ca.pem"}, None, {"RAIL_PROBE_CA_FILE": CERTS.path("other.pem")}))
        self.assertEqual(network.trust.certificates, [])
        self.assertEqual(network.override, [CERTS.other_der])

    def test_the_agent_cant_set_the_override(self):
        network = self.scanner.probe_network(self.context({"RAIL_PROBE_CA_FILE": CERTS.path("other.pem")}, None))
        self.assertEqual(network.override, [])

    def test_an_unreadable_override_is_a_note_and_the_probes_go_on(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "ca.pem").write_bytes(CERTS.ca)
            network = self.scanner.probe_network(self.context(
                {"SSL_CERT_FILE": "/ca.pem"}, root, {"RAIL_PROBE_CA_FILE": CERTS.path("missing.pem")}))
        self.assertEqual(network.override, [])
        self.assertIn(CERTS.ca_der, network.trust.certificates)
        self.assertEqual(len(network.notes), 1)
        self.assertIn("RAIL_PROBE_CA_FILE", network.notes[0])
        self.assertIn("the probes go on without it", network.notes[0])

    def test_the_report_goes_beside_the_bundle_on_gke_scans_post_only(self):
        data = b'{"bundle_version": 1}'
        self.assertIs(self.scanner.with_probe_report(data, None), data)
        self.assertIs(self.scanner.with_probe_report(data, {}), data)
        merged = self.scanner.with_probe_report(data, {"probe_route": {"https": "http://proxy:3128"}})
        self.assertEqual(json.loads(merged), {"bundle_version": 1, "probe_route": {"https": "http://proxy:3128"}})


if __name__ == "__main__":
    unittest.main()
