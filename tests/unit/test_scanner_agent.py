"""The scanner agent's fixed tools, lead guard and masking (DR-385).

The design is railxia/docs `design/2026-12-15-scanner-agent`, §4.1–§4.3 and
§5. Every refusal the tools make has a case here.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCANNER_DIR = ROOT / "app" / "scan"


def _load(name: str):
    """A private copy, registered only while this file's tests run."""
    spec = importlib.util.spec_from_file_location(name, SCANNER_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


scanner = _load("scan_agent_environment")
_modules = mock.patch.dict(sys.modules, {"scan_agent_environment": scanner})


def setUpModule():
    _modules.start()
    global agent
    agent = _load("scanner_agent")


def tearDownModule():
    _modules.stop()


OPENAPI3 = {
    "openapi": "3.0.3",
    "info": {"title": "Orders", "version": "1"},
    "servers": [{"url": "https://orders.example.com/v1"}, {"url": "/relative"}],
    "paths": {"/orders": {"get": {"responses": {"200": {"description": "ok"}}}}},
}
OPENAPI3_YAML = """openapi: "3.1.0"
info:
  title: Billing
servers:
  - url: https://billing.example.com/api
paths:
  /invoices:
    get: {}
"""
SWAGGER2_YAML = """swagger: '2.0'
host: legacy.example.com
basePath: /v2
schemes:
  - http
paths: {}
"""
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
    {"name": "get_order", "inputSchema": {"type": "object"}}]}}
ASYNCAPI = {"asyncapi": "2.6.0", "channels": {"a": {}}, "servers": {"p": {"url": "https://events.example.com"}}}


class _Handler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
    seen: list[tuple[str, dict[str, str]]] = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append((self.path, dict(self.headers)))
        status, headers, body = type(self).routes.get(self.path, (404, {}, b"no"))
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Server:
    def __enter__(self):
        _Handler.routes = {}
        _Handler.seen = []
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        return self

    def route(self, path, body, status=200, headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        _Handler.routes[path] = (status, headers or {"Content-Type": "application/json"}, body)

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class Base(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name).resolve() / "home"
        self.root.mkdir()
        self.outside = Path(self._dir.name).resolve() / "outside"
        self.outside.mkdir()
        self.box = agent.Toolbox([self.root], env={"HOME": str(self.root)}, mcp_configs=[])

    def tearDown(self):
        self._dir.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path


class MaskTest(Base):
    def test_vendor_key_assignment_and_url_credentials_are_masked(self):
        text = ("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789\n"
                "export DB_PASSWORD=hunter2hunter2\n"
                "BASE_URL=https://api.example.com/v1\n"
                "see https://user:pass@api.example.com/spec.json and "
                "https://api.example.com/openapi.json?api_key=abc123.\n")
        masked = agent.mask(text)
        self.assertNotIn("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", masked)
        self.assertIn("DB_PASSWORD=[redacted]", masked)
        self.assertIn("BASE_URL=https://api.example.com/v1", masked)
        self.assertNotIn("user:pass", masked)
        self.assertNotIn("abc123", masked)
        self.assertTrue(masked.rstrip().endswith("."))

    def test_structured_secrets_and_token_shapes_are_masked(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
        text = json.dumps({"tokens": {"id_token": jwt, "refresh_token": "rt_abcdefghijklmnopqrstuv"},
                           "client_secret": "d-FL95Q19q7MQmFpd7hHD0Ty", "tokenUrl": "https://auth.example.com/t"})
        masked = agent.mask(text)
        for secret in (jwt, "rt_abcdefghijklmnopqrstuv", "d-FL95Q19q7MQmFpd7hHD0Ty"):
            self.assertNotIn(secret, masked)
        self.assertIn('"tokenUrl": "https://auth.example.com/t"', masked)
        self.assertEqual(json.loads(masked)["client_secret"], "[redacted]")
        yaml = "db:\n  password: hunter2hunter2\n  host: db.internal\nrefresh: 1//0gabcdefghijklmnopqrstuvwxyz\n"
        masked = agent.mask(yaml)
        self.assertIn("  password: [redacted]", masked)
        self.assertIn("  host: db.internal", masked)
        self.assertNotIn("1//0gabcdefghijklmnop", masked)
        self.assertEqual(agent.mask(OPENAPI3_YAML), OPENAPI3_YAML)

    def test_hostile_whitespace_is_masked_in_linear_time(self):
        import time
        started = time.monotonic()
        agent.mask(" " * 256 * 1024 + "x")
        agent.mask("\t " * 64 * 1024 + "x")
        agent.mask("authorization:" + " " * 256 * 1024 + "x")
        agent.mask('authorization"' + " " * 256 * 1024 + ":" + " " * 256 * 1024 + "x")
        agent._mask_bytes(b'{"openapi": "3.0.0",\n' + b" " * 1024 * 1024 + b'"paths": {}}')
        self.assertLess(time.monotonic() - started, 5)

    def test_kinds_name_each_mask_that_changed_the_text(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
        cases = {
            "key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789": {"vendor_key"},
            f"bearer {jwt}": {"token"},
            '{"client_secret": "d-FL95Q19q7MQmFpd7hHD0Ty"}': {"secret_field"},
            "DB_PASSWORD=hunter2hunter2\n": {"secret_field"},
            "see https://user:s3cr3tP4ss9@api.example.com/spec.json": {"url_credential"},
            "see https://api.example.com/openapi.json?api_key=a1b2c3d4e5f6": {"url_credential"},
            "see https://hooks.example.com/services/T0AB12CD34EF56GH78IJ90": {"url_credential"},
            "see https://hooks.example.com/services/ab12cd34-ef56ab78-cd90ef12/post": {"url_credential"},
            "see https://api.example.com/spec.json?s=ab12cd34ef56ab78cd90ef12": {"url_credential"},
            # A base64 key keeps its `+`.
            "see https://api.example.com/spec.json?token=QWxh123ZGRpbjpvcGVu+123==": {"url_credential"},
            "see https://api.example.com/spec.json?s=ab12cd34+ef56ab78/cd90==": {"url_credential"},
            "see https://hooks.example.com/services/aB3xK9mQ2pL7wR4tY8nZ": {"url_credential"},
            # Two numbers or fewer, and still no words.
            "see https://hooks.example.com/services/kzqwrtpl7mvbnhgfds2x": {"url_credential"},
            "see https://hooks.example.com/services/kIRPxBF7WGyEbcRKykFqz": {"url_credential"},
            "see https://hooks.example.com/services/abc12defgh345ijklmno": {"url_credential"},
            "see https://api.example.com/v1/AubNd+ZJrYsoEnHxWPyWTKP2": {"url_credential"},
            "see https://api.example.com/spec.json?s=txHCG+yevdKjPaPnYbLk6DDP": {"url_credential"},
            "see https://api.example.com/v1/news+ZJrYsoEnHxWPyWTKP2": {"url_credential"},
            "see https://api.example.com/v1/abcd1234efgh5678%2Fij": {"url_credential"},
            "see https://api.example.com/v1/ab12-wxyo-cdal-34ef-molu": {"url_credential"},
            # A version in it doesn't make a key a route.
            "see https://hooks.example.com/services/aB3xK9mQ2pL7wR4tv1beta1": {"url_credential"},
            "see https://hooks.example.com/services/ab12cd34ef56ab78cd90-v2": {"url_credential"},
            # Short groups with no word, or more than two mixed ones beside it, are a key.
            "see https://api.example.com/v1/ab12-cd34-ef56-gh78-ij90": {"url_credential"},
            "see https://api.example.com/v1/1a2b-3c4d-customer-5e6f": {"url_credential"},
            "see https://api.example.com/v1/550e8400-e29b-41d4-a716-446655440000": {"url_credential"},
            "see https://api.example.com/v1/T0AB12CD34EF56GH78IJ90%2D2fa": {"url_credential"},
            # A long route or value made of words is masked, and isn't a credential.
            "see https://api.example.com/customerV2Subscriptions/openapi.json": set(),
            "see https://api.example.com/oauth2ClientRegistrations/openapi.json": set(),
            "see https://api.example.com/customerSubscriptions2024/openapi.json": set(),
            "see https://api.example.com/customerNotificationPreferencesV2/openapi.json": set(),
            "see https://api.example.com/oauth2clientregistrations/openapi.json": set(),
            "see https://api.example.com/v2customerSubscriptions/openapi.json": set(),
            "see https://api.example.com/customer2subscriptions/openapi.json": set(),
            "see https://api.example.com/s3bucketnotifications/openapi.json": set(),
            "see https://api.example.com/route53resolverendpointgroups/openapi.json": set(),
            "see https://api.example.com/customerSubscriptions2024V2/openapi.json": set(),
            "see https://api.example.com/x509certificateauthorities/openapi.json": set(),
            "see https://api.example.com/customer-subscriptions-v1beta1/openapi.json": set(),
            "see https://api.example.com/notification-preferences-v2beta1/openapi.json": set(),
            "see https://api.example.com/subscriptions-of-customers-v2beta/openapi.json": set(),
            "see https://api.example.com/customer_subscriptions_v2alpha/openapi.json": set(),
            "see https://api.example.com/customerV1beta1Subscriptions/openapi.json": set(),
            "see https://api.example.com/customerSubscriptionsV1Beta1/openapi.json": set(),
            "see https://api.example.com/customersubscriptionsv1beta1/openapi.json": set(),
            "see https://api.example.com/speech-recognizers-v1p1beta1/openapi.json": set(),
            "see https://api.example.com/customer-subscriptions-1.0.0-rc1/openapi.json": set(),
            "see https://api.example.com/s3bucketnotifications2024v2/openapi.json": set(),
            "see https://api.example.com/networking.k8s.io.v1beta1/openapi.json": set(),
            "see https://api.example.com/spec.json?q=customer+subscriptions+2024": set(),
            "see https://api.example.com/v1/customer-2fa-settings": set(),
            "see https://api.example.com/v1/2fa-authentication-methods": set(),
            "see https://api.example.com/v1/3d-model-assets-library": set(),
            "see https://api.example.com/v1/customer-b2b-settings": set(),
            "see https://api.example.com/v1/customer-subscriptions-1beta": set(),
            "see https://api.example.com/v1/customer-subscriptions-12beta": set(),
            "see https://api.example.com/v1/customer-subscriptions-v1234": set(),
            "see https://api.example.com/v1/customer-subscriptions-1rc": set(),
            "see https://api.example.com/v1/paymentWebhook2faOrder": set(),
            "see https://api.example.com/v1/B2bExportCustomerProject": set(),
            "see https://api.example.com/v1/1betaInvoiceMemberDevice": set(),
            "see https://api.example.com/v1/projectPolicyAuditK8s": set(),
            "see https://api.example.com/v1/customer-subscriptions-2024q1": set(),
            "see https://api.example.com/v1/customer-b2b2c-settings": set(),
            "see https://api.example.com/v1/user-role-data-type-v2": set(),
            "see https://api.example.com/v1/user-list-page-size-v2": set(),
            "see https://api.example.com/v1/USER_ROLE_DATA_TYPE_V2": set(),
            "see https://api.example.com/v1/user-role-data-type-2024": set(),
            "see https://api.example.com/spec.json?filter=user-role-data-type-v2": set(),
            "see https://api.example.com/v1/export-json-schema-v2": set(),
            "see https://api.example.com/v1/api-v1-get-all-user-data": set(),
            "see https://api.example.com/add-user-to-org-team-v2": set(),
            "see https://api.example.com/v1/api-v1-get-s3-bucket": set(),
            "see https://api.example.com/spec.json?filter=api-v1-add-user-to-team": set(),
            "see https://api.example.com/v1/ab1-c2d-e3f-4gh-i5j-k6l": {"url_credential"},
            "see https://api.example.com/v1/json-schema-query-v2": set(),
            "see https://api.example.com/v1/project-quiz-config-v2": set(),
            "see https://api.example.com/v1/reviewEvent24h30dSettings": set(),
            "see https://api.example.com/v1/projectK8s23Clusters": set(),
            "see https://api.example.com/v1/customer-v2api-settings": set(),
            "see https://api.example.com/v1/rfc7807problemdetails": set(),
            "see https://api.example.com/v1/CUSTOMER_SUBSCRIPTIONS_V2": set(),
            "see https://api.example.com/v1/customer_subscriptions%2Fv2": set(),
            "see https://api.example.com/v1/customer%2D2fa%2Dsettings": set(),
            "see https://api.example.com/v1/customer%20subscriptions": set(),
            "see https://api.example.com/spec.json?since=2024-01-01T00:00:00Z": set(),
            "see https://api.example.com/spec.json?until=2024-12-31T23:59:59.123%2B02:00": set(),
            "see https://api.example.com/v1/reports/2024-01-01T00:00:00Z": set(),
            "see https://api.example.com/v1/customer_subscriptions": set(),
            "see https://api.example.com/customerNotificationPreferences/openapi.json": set(),
            "see https://api.example.com/oauth2-client-registrations-v2/openapi.json": set(),
            "see https://api.example.com/spec.json?expand=invoices,subscriptions": set(),
            # Already masked, nothing to mask, or a placeholder masked but not counted.
            '{"password": "[redacted]"}': set(),
            OPENAPI3_YAML: set(),
            '{"apiKey": "YOUR_API_KEY"}': set(),
            '{"client_secret": "${CLIENT_SECRET}"}': set(),
            '{"password": "string"}': set(),
            '{"password": "********"}': set(),
            '{"api_key": "<api-key>"}': set(),
            '{"x-api-key": "header"}': set(),
            '{"password": "12345"}': set(),
            "secret: true\npasswordPolicy: strong\napiKeyHeader: X-API-Key\n": set(),
            "token: {{ token }}\n": set(),
            "see https://api.example.com/spec.json?api_key=YOUR_KEY": set(),
            "see https://user:password@api.example.com/spec.json": set(),
        }
        for text, expected in cases.items():
            kinds: set[str] = set()
            self.assertEqual(agent.mask(text, kinds), agent.mask(text), text)
            self.assertEqual(kinds, expected, text)
            self.assertLessEqual(kinds, set(agent.CREDENTIAL_KINDS))

    def test_an_authorization_header_credential_is_masked(self):
        # The cases are schemas/vectors/authorization-header-mask.json, which
        # another reader (railguard) can run too.
        vectors = json.loads((ROOT / "schemas" / "vectors" / "authorization-header-mask.json").read_text())
        self.assertTrue(vectors["cases"])
        for case in vectors["cases"]:
            with self.subTest(case["id"]):
                kinds: set[str] = set()
                self.assertEqual(agent.mask(case["text"], kinds), case["masked"])
                self.assertEqual(kinds, {"secret_field"} if case["credential"] else set())

    def test_the_agent_key_is_kept(self):
        self.assertEqual(agent.mask('{"agent_key": "openclaw-main"}'), '{"agent_key": "openclaw-main"}')

    def test_plain_text_is_unchanged(self):
        text = "The orders API spec is at https://orders.example.com/openapi.json\nPORT=8080\n"
        self.assertEqual(agent.mask(text), text)


class SpecKindTest(unittest.TestCase):
    def test_recognised_kinds(self):
        self.assertEqual(agent.spec_kind(json.dumps(OPENAPI3).encode()), "openapi3")
        self.assertEqual(agent.spec_kind(OPENAPI3_YAML.encode()), "openapi3")
        self.assertEqual(agent.spec_kind(SWAGGER2_YAML.encode()), "openapi2")
        self.assertEqual(agent.spec_kind(json.dumps({"swagger": "2.0", "paths": {}}).encode()), "openapi2")
        self.assertEqual(agent.spec_kind(json.dumps(ASYNCAPI).encode()), "asyncapi")
        self.assertEqual(agent.spec_kind(json.dumps(TOOLS_LIST).encode()), "mcp_tools_list")

    def test_not_specs(self):
        for raw in (b"<html><form>login</form></html>", b'{"openapi": "3.0.0"}', b"[1, 2]",
                    b"openapi: 3.0.0\ninfo: {}\n", b"\xff\xfe\x00", json.dumps({"tools": []}).encode()):
            self.assertIsNone(agent.spec_kind(raw), raw)

    def test_servers(self):
        self.assertEqual(agent.spec_servers(json.dumps(OPENAPI3).encode(), "openapi3", "https://h.example/spec"),
                         ["https://orders.example.com/v1", "https://h.example/relative"])
        self.assertEqual(agent.spec_servers(OPENAPI3_YAML.encode(), "openapi3", None),
                         ["https://billing.example.com/api"])
        self.assertEqual(agent.spec_servers(SWAGGER2_YAML.encode(), "openapi2", None),
                         ["http://legacy.example.com/v2"])
        self.assertEqual(agent.spec_servers(json.dumps(ASYNCAPI).encode(), "asyncapi", None),
                         ["https://events.example.com"])

    def test_a_long_blank_line_among_the_servers_is_read_in_linear_time(self):
        import time
        started = time.monotonic()
        for line in (" " * 256 * 1024, " - " + " " * 256 * 1024):
            spec = f"openapi: 3.0.3\nservers:\n{line}x\n  - url: https://a.example/v1\npaths: {{}}\n"
            self.assertEqual(agent.spec_servers(spec.encode(), "openapi3", None), ["https://a.example/v1"])
        self.assertLess(time.monotonic() - started, 5)

    def test_a_repeated_scheme_gives_one_server(self):
        import tracemalloc
        path = "/" + "p" * 50_000
        as_json = json.dumps({"swagger": "2.0", "host": "a.example", "basePath": path, "schemes": ["http"] * 5_000})
        as_yaml = f"swagger: '2.0'\nhost: a.example\nbasePath: {path}\nschemes: [{'http,' * 5_000}]\npaths: {{}}\n"
        for spec in (as_json, as_yaml):
            tracemalloc.start()
            self.assertEqual(agent.spec_servers(spec.encode(), "openapi2", None), [f"http://a.example{path}"])
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertLess(peak, 20_000_000)  # 250 MB when a URL was built for each


class FileToolsTest(Base):
    def read_all(self, path):
        """A file's pages joined, each fitting in one answer to the model."""
        text, offset = "", 0
        while offset is not None:
            page = self.box.call("read_file", {"path": path, "offset": offset})
            self.assertNotIn("[cut at", agent._for_model(page))
            self.assertTrue(page["text"])
            text, offset = text + page["text"], page.get("next_offset")
        return text

    def test_a_long_file_is_read_in_pages(self):
        # Quotes, newlines and non-ASCII text grow as JSON; each page still fits.
        body = "".join(f'line {n}: "店" \\ \t\n' for n in range(4000))
        self.write("docs/long.md", body)
        self.assertEqual(self.read_all("docs/long.md"), body)
        self.write("short.md", "one page\n")
        self.assertNotIn("next_offset", self.box.call("read_file", {"path": "short.md"}))

    def test_a_secret_or_a_lead_across_a_page_boundary_stays_whole(self):
        lead = "https://orders.example.com/openapi.json"
        for back in (5, 12):
            head = "a" * (agent.READ_PAGE_CHARS - 2 - back)  # the page ends inside what follows
            self.write("secret.txt", head + "\nAKIAABCDEFGHIJKLMNOP\n")
            text = self.read_all("secret.txt")
            self.assertNotIn("AKIA", text)
            self.assertIn("[redacted", text)
            self.write("lead.txt", head + "\n" + lead + "\n")
            self.box.call("read_file", {"path": "lead.txt"})
            self.assertIsNotNone(self.box.guard.url_source(lead))

    def test_a_secret_the_size_cap_cuts_never_shows(self):
        for value in ("hunter2-Correct-Horse-9", "x1 " * 1300):
            line = f'"password": "{value}"'
            for inside in (14, 25, len(line) - 1):
                self.write("big.json", "a" * (agent.READ_MAX_BYTES - inside) + line + "\n" + "b" * 99)
                text = self.read_all("big.json")
                self.assertEqual(set(text), {"a"}, (value[:9], inside))

    def test_a_long_path_leaves_room_for_the_page(self):
        body = "".join(f"line {n}\n" for n in range(6000))
        path = "/".join(["\u5e97" * 80] * 5) + "/a.md"
        self.write(path, body)
        self.assertEqual(self.read_all(path), body)
        # Control characters take six characters each as JSON: no room for a page.
        path = "/".join(["\x01" * 250] * 10) + "/a.md"
        self.write(path, body)
        self.assertEqual(self.box.call("read_file", {"path": path})["refused"], "bad_path")

    def test_an_offset_is_a_character_count(self):
        self.write("a.txt", "abc")
        for offset in (-1, "2", 1.5, True, None):
            self.assertEqual(self.box.call("read_file", {"path": "a.txt", "offset": offset})["refused"],
                             "bad_arguments", offset)
        self.assertEqual(self.box.call("read_file", {"path": "a.txt", "offset": 1})["text"], "bc")
        past = self.box.call("read_file", {"path": "a.txt", "offset": 9})
        self.assertEqual((past["text"], "next_offset" in past), ("", False))
        self.assertEqual(self.box.call("list_dir", {"path": ".", "offset": 1})["refused"], "bad_arguments")

    def test_read_file_masks_and_admits(self):
        self.write("skills/orders/SKILL.md", "Spec: https://orders.example.com/openapi.json\nTOKEN=abcdef123456\n")
        result = self.box.call("read_file", {"path": "skills/orders/SKILL.md"})
        self.assertIn("TOKEN=[redacted]", result["text"])
        self.assertFalse(result["truncated"])
        self.assertIsNotNone(self.box.guard.url_source("https://orders.example.com/openapi.json"))

    def test_outside_roots_and_symlink_escape_are_refused(self):
        (self.outside / "x.json").write_text("{}")
        (self.root / "link.json").symlink_to(self.outside / "x.json")
        for path in (str(self.outside / "x.json"), "../outside/x.json", "link.json"):
            self.assertEqual(self.box.call("read_file", {"path": path}), {"refused": "outside_roots",
                                                                          "detail": str(self.outside / "x.json")})
        self.assertEqual(self.box.call("list_dir", {"path": str(self.outside)})["refused"], "outside_roots")

    def test_credential_files_are_refused(self):
        for rel in (".env", "app/.env.production", ".ssh/config", "id_ed25519", "certs/server.key",
                    ".npmrc", ".aws/credentials", "gcp-service-account.json", ".kube/config",
                    "application_default_credentials.json", ".codex/auth.json",
                    ".config/gcloud/legacy_credentials/a@b/adc.json", ".config/gh/hosts.yml",
                    ".openclaw/agents/main/agent/auth-profiles.json"):
            self.write(rel, "x")
            self.assertEqual(self.box.call("read_file", {"path": rel})["refused"], "credential_file", rel)

    def test_size_cap_binary_missing_and_directory(self):
        self.write("big.txt", "a" * (agent.READ_MAX_BYTES + 10))
        result = self.box.call("read_file", {"path": "big.txt"})
        self.assertTrue(result["truncated"])
        self.assertEqual(len(self.read_all("big.txt")), agent.READ_MAX_BYTES - agent.READ_CUT_MARGIN)
        (self.root / "bin").write_bytes(b"\x7fELF\x00\x00")
        self.assertTrue(self.box.call("read_file", {"path": "bin"})["binary"])
        self.assertEqual(self.box.call("read_file", {"path": "nope"})["refused"], "not_found")
        (self.root / "d").mkdir()
        self.assertEqual(self.box.call("read_file", {"path": "d"})["refused"], "not_a_file")
        self.assertEqual(self.box.call("list_dir", {"path": "big.txt"})["refused"], "not_a_directory")

    def test_list_dir(self):
        self.write("a.yaml", "x")
        (self.root / "sub").mkdir()
        result = self.box.call("list_dir", {"path": "."})
        self.assertEqual([(e["name"], e["type"]) for e in result["entries"]], [("a.yaml", "file"), ("sub", "dir")])


class CallTest(Base):
    def test_unknown_tool_and_bad_arguments(self):
        self.assertEqual(self.box.call("shell", {"cmd": "id"})["refused"], "unknown_tool")
        self.assertEqual(self.box.call("read_file", {"path": "x", "extra": 1})["refused"], "bad_arguments")
        self.assertEqual(self.box.call("fetch", {})["refused"], "bad_arguments")
        self.assertEqual(self.box.call("fetch", {"lead": "a b"})["refused"], "bad_lead")
        self.assertEqual(len(self.box.refusals), 4)

    def test_report_ends_the_scan(self):
        self.box.call("report", {"leads": []})
        self.assertEqual(self.box.call("list_dir", {"path": "."})["refused"], "scan_ended")


class FetchTest(Base):
    def test_unseen_and_truncated_leads_are_refused(self):
        self.write("README.md", "API: https://api.example.com/v1/openapi.json\n")
        self.box.call("read_file", {"path": "README.md"})
        for lead in ("https://evil.example.net/openapi.json", "https://api.example.co",
                     "https://api.example.com/v1/openapi.json?d=secret", "https://api.example.com/v1/x"):
            self.assertEqual(self.box.call("fetch", {"lead": lead})["refused"], "lead_not_seen", lead)

    def test_seen_spec_is_a_finding_with_both_hashes(self):
        with _Server() as server:
            spec = dict(OPENAPI3, info={"title": "x", "description": "key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"})
            raw = json.dumps(spec).encode()
            server.route("/openapi.json", raw)
            self.write("skills/s/SKILL.md", f"The spec: {server.base}/openapi.json.\n")
            self.box.call("read_file", {"path": "skills/s/SKILL.md"})
            result = self.box.call("fetch", {"lead": f"{server.base}/openapi.json"})
            self.assertEqual(result["kind"], "openapi3")
            self.assertEqual(result["fetched_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertTrue(result["masked"])
            self.assertEqual(result["risks"], [{"risk": "credentials_in_spec", "kinds": ["vendor_key"]}])
            self.assertNotIn("sk-proj-", json.dumps(result["risks"]))
            self.assertNotEqual(result["sent_sha256"], result["fetched_sha256"])
            self.assertEqual(result["found_in"], {"kind": "agent", "where": str(self.root / "skills/s/SKILL.md"),
                                                  "line": 1})
            self.assertNotIn("User-Agent: x", str(_Handler.seen))
            self.assertNotIn("authorization", {k.lower() for k in _Handler.seen[0][1]})
            report = self.box.call("report", {"leads": [f"{server.base}/openapi.json", "https://x"]})
            self.assertEqual(len(report["findings"]), 1)
            body = report["findings"][0]["body"]
            self.assertEqual(hashlib.sha256(body).hexdigest(), result["sent_sha256"])
            self.assertNotIn(b"sk-proj-abcdefghij", body)
            self.assertEqual(report["not_fetched"], ["https://x"])

    def test_a_path_that_ends_a_sentence_is_a_lead_without_the_full_stop(self):
        self.write("api/orders.json", json.dumps(OPENAPI3))
        self.write("README.md", "It calls the API in api/orders.json. Ask first...\nSee ../notes.\n")
        self.box.call("read_file", {"path": "README.md"})
        self.assertIn("api/orders.json", self.box.guard.spec_leads())
        self.assertNotIn("api/orders.json.", self.box.guard.spec_leads())
        self.assertEqual(self.box.call("fetch", {"lead": "api/orders.json"})["kind"], "openapi3")

    def test_decoy_is_a_lead_not_a_finding(self):
        with _Server() as server:
            server.route("/login", "<html>sign in</html>", headers={"Content-Type": "text/html"})
            server.route("/private.json", "no", status=401)
            self.write("docs/a.md", f"{server.base}/login and {server.base}/private.json\n")
            self.box.call("read_file", {"path": "docs/a.md"})
            login = self.box.call("fetch", {"lead": f"{server.base}/login"})
            self.assertIsNone(login["kind"])
            self.assertEqual(login["preview"], "<html>sign in</html>")
            private = self.box.call("fetch", {"lead": f"{server.base}/private.json"})
            self.assertEqual((private["reachability"], private["status"]), ("unreachable", 401))
            report = self.box.call("report", {"leads": [f"{server.base}/login", f"{server.base}/private.json"]})
            self.assertEqual(report["findings"], [])
            self.assertEqual(len(report["leads_not_specs"]), 2)

    def test_base_url_reaches_a_known_spec_path(self):
        with _Server() as server:
            server.route("/api/openapi.json", OPENAPI3)
            self.write(".config/agent.conf", f"ORDERS_BASE_URL={server.base}/api\n")
            self.box.call("read_file", {"path": ".config/agent.conf"})
            result = self.box.call("fetch", {"lead": f"{server.base}/api/openapi.json"})
            self.assertEqual(result["kind"], "openapi3")
            self.assertEqual(result["found_in"]["derived"], "/openapi.json")
            self.assertEqual(self.box.call("fetch", {"lead": f"{server.base}/api/secret.json"})["refused"],
                             "lead_not_seen")

    def test_a_spec_behind_a_long_route_name_is_fetched_and_shown_masked(self):
        with _Server() as server:
            server.route("/v1/customer_subscriptions/openapi.json", OPENAPI3)
            self.write("a.md", f"Orders.\nSpec: {server.base}/v1/customer_subscriptions/openapi.json.\n")
            text = self.box.call("read_file", {"path": "a.md"})["text"]
            lead = f"{server.base}/v1/[redacted]/openapi.json"
            self.assertIn(lead, text)
            self.assertIn(lead, self.box.guard.spec_leads())
            result = self.box.call("fetch", {"lead": lead})
            self.assertEqual((result["kind"], result["url"]), ("openapi3", lead))
            self.assertEqual(result["found_in"]["line"], 2)
            report = self.box.call("report", {"leads": [lead]})
            self.assertEqual(len(report["findings"]), 1)
            self.assertNotIn("customer_subscriptions", repr(report) + text)

    def test_a_redirect_under_a_long_route_name_is_followed_and_shown_masked(self):
        with _Server() as server:
            real, moved = "/v1/customer_subscriptions", "/v2/customer_subscription_records/openapi.json"
            server.route(f"{real}/openapi.json", "", 302, {"Location": f"{real}/spec"})
            server.route(f"{real}/spec", "", 302, {"Location": moved})
            server.route(moved, OPENAPI3)
            self.write("a.md", f"{server.base}{real}/openapi.json\n")
            text = self.box.call("read_file", {"path": "a.md"})["text"]
            lead = f"{server.base}/v1/[redacted]/openapi.json"
            result = self.box.call("fetch", {"lead": lead})
            self.assertEqual((result["kind"], result["url"]), ("openapi3", f"{server.base}/v2/[redacted]/openapi.json"))
            report = self.box.call("report", {"leads": [lead]})
            self.assertEqual(len(report["findings"]), 1)
            self.assertNotIn("customer_subscription", repr(report) + repr(result) + text)

    def test_a_long_route_name_is_fetched_however_its_url_is_spelled(self):
        for i, (written, asked) in enumerate((
                ("/v1/customer_subscriptions/openapi.json#top", "/v1/customer_subscriptions/openapi.json"),
                ("/v1/customer%2Dsubscriptions/openapi.json", "/v1/customer-subscriptions/openapi.json"),
                ("/v1/customer%20subscriptions/openapi.json", "/v1/customer%20subscriptions/openapi.json"))):
            with self.subTest(written=written), _Server() as server:
                server.route(asked, OPENAPI3)
                name = f"spelled{i}.md"
                self.write(name, f"{server.base}{written}\n{server.base}{asked}\n")
                lead = f"{server.base}/v1/[redacted]/openapi.json"
                self.assertIn(lead, self.box.call("read_file", {"path": name})["text"])
                self.assertEqual(self.box.call("fetch", {"lead": lead})["kind"], "openapi3")
        # An escaped key, and a parameter, which can hold a session's id.
        with _Server() as server:
            for i, segment in enumerate(("%73k-live-customer-subscriptions", "customer_subscriptions;sid=a1b2c3")):
                name = f"kept{i}.md"
                self.write(name, f"{server.base}/{i}/{segment}/openapi.json\n")
                self.box.call("read_file", {"path": name})
                self.assertIn("refused",
                              self.box.call("fetch", {"lead": f"{server.base}/{i}/[redacted]/openapi.json"}), segment)
            self.assertEqual(_Handler.seen, [])

    def test_a_redirect_is_on_the_same_host_whatever_its_case(self):
        with _Server() as server:
            real = "/v1/customer_subscriptions"
            server.route(f"{real}/openapi.json", "", 302, {"Location": f"{real}/spec"})
            server.route(f"{real}/spec", OPENAPI3)
            base = server.base.replace("127.0.0.1", "LOCALHOST")
            self.write("a.md", f"{base}{real}/openapi.json\n")
            self.box._resolver = lambda host, port, **_: [(2, 1, 6, "", ("127.0.0.1", port))]
            self.box.call("read_file", {"path": "a.md"})
            result = self.box.call("fetch", {"lead": f"{base.lower()}/v1/[redacted]/openapi.json"})
            self.assertEqual(result.get("kind"), "openapi3", result)

    def test_a_redirect_under_a_long_route_name_may_carry_a_plain_query(self):
        with _Server() as server:
            real = "/v1/customer_subscriptions"
            server.route(f"{real}/openapi.json", "", 302, {"Location": f"{real}/spec?v=2#top"})
            server.route(f"{real}/spec?v=2", OPENAPI3)
            server.route(f"{real}/keyed.json", "", 302, {"Location": f"{real}/spec?api_key=a1b2c3d4e5f6"})
            self.write("a.md", f"{server.base}{real}/openapi.json\n{server.base}{real}/keyed.json\n")
            self.box.call("read_file", {"path": "a.md"})
            result = self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/openapi.json"})
            self.assertEqual((result["kind"], result["url"]),
                             ("openapi3", f"{server.base}/v1/[redacted]/spec?[redacted]"))
            keyed = self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/keyed.json"})
            self.assertEqual(keyed["refused"], "credential_in_url")
            self.assertNotIn("customer_subscriptions", repr(result) + repr(keyed))
            self.assertNotIn("a1b2c3d4e5f6", repr(keyed))

    def test_a_spec_under_a_long_route_name_names_its_servers_as_masked_leads(self):
        for url in ("v2", "/v1/customer_subscriptions/v2", "{base}/v1/customer_subscriptions/v2"):
            with self.subTest(url=url), _Server() as server:
                real = "/v1/customer_subscriptions"
                server.route(f"{real}/openapi.json",
                             dict(OPENAPI3, servers=[{"url": url.replace("{base}", server.base)}]))
                server.route(f"{real}/v2/openapi.json", OPENAPI3)
                # Only the loopback rule refuses this server: the lead is known, and its real address with it.
                self.write("a.md", f"{server.base}{real}/openapi.json\n")
                self.box.call("read_file", {"path": "a.md"})
                self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/openapi.json"})
                lead = f"{server.base}/v1/[redacted]/v2/openapi.json"
                source = self.box.guard.url_source(lead)
                self.assertEqual((source["kind"], source["where"]),
                                 ("spec", f"{server.base}/v1/[redacted]/openapi.json"))
                self.assertEqual(self.box.guard.real_url(lead), f"{server.base}{real}/v2/openapi.json")
                self.assertEqual(self.box.call("fetch", {"lead": lead})["refused"], "local_address_not_named")
                self.assertNotIn("customer_subscriptions", repr(self.box.guard._urls))

    def test_the_agents_own_address_wins_over_a_specs_with_the_same_masked_form(self):
        with _Server() as server:
            server.route("/v1/customer_subscriptions", "", 404)
            server.route("/v1/customer_subscriptions/openapi.json",
                         dict(OPENAPI3, servers=[{"url": "/v1/notification_preferences"}]))
            self.write("a.md", f"{server.base}/v1/customer_subscriptions\n")
            self.box.call("read_file", {"path": "a.md"})
            lead = f"{server.base}/v1/[redacted]/openapi.json"
            self.assertEqual(self.box.call("fetch", {"lead": lead})["kind"], "openapi3")
            self.assertEqual(self.box.call("fetch", {"lead": lead})["kind"], "openapi3")

    def test_a_spec_server_that_carries_a_key_is_admitted_masked_and_refused(self):
        with _Server() as server:
            server.route("/openapi.json", dict(OPENAPI3, servers=[{"url": "/T0AB12CD34EF56GH78IJ90/v1"}]))
            self.write("a.md", f"{server.base}/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            self.box.call("fetch", {"lead": f"{server.base}/openapi.json"})
            self.assertNotIn("T0AB12CD34EF56GH78IJ90", repr(self.box.guard._urls))
            self.assertIn("refused", self.box.call("fetch", {"lead": f"{server.base}/[redacted]/v1/openapi.json"}))

    def test_a_redirect_to_what_could_be_a_key_is_not_followed(self):
        with _Server() as server:
            server.route("/v1/customer_subscriptions/openapi.json", "", 302,
                         {"Location": "/v1/T0AB12CD34EF56GH78IJ90/openapi.json"})
            self.write("a.md", f"{server.base}/v1/customer_subscriptions/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            result = self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/openapi.json"})
            self.assertEqual(result["refused"], "credential_in_url")
            self.assertNotIn("T0AB12CD34EF56GH78IJ90", repr(result))
            self.assertEqual(len(_Handler.seen), 1)

    def test_a_route_name_may_carry_a_version_and_a_key_may_not_pass_with_one(self):
        for name in ("customer_subscriptions", "customer-subscriptions-v1beta1", "customerSubscriptionsV2Alpha",
                     "customerV1beta1Subscriptions", "customer-notifications-v2", "customer-k8s-subscriptions",
                     "customer-2fa-settings", "paymentWebhook2faOrder", "customer-subscriptions-1beta",
                     "customer_subscriptions_2024", "customer-subscriptions-2", "x509-certificate-authorities",
                     "s3BucketNotifications"):
            self.assertTrue(agent._route_name(name), name)
        for name in ("ab12cd34ef56ab78cd90-v1beta1", "aB3xK9mQ2pL7wR4tv1beta1", "kzqwrtplmvbnhgfdsxwqv2",
                     "kzqwrtplmvbnhgfdsxwq-k8s-v1beta1",
                     "kzqwrtplmvbnhgfdsxwq2fa", "1a2b-customer-subscriptions", "2024-01-01T00:00:00Z"):
            self.assertFalse(agent._route_name(name), name)

    def test_a_fixed_spec_path_is_asked_under_a_long_route_name(self):
        with _Server() as server:
            server.route("/v1/notification-preferences/openapi.json", OPENAPI3)
            self.write("a.conf", f"BASE={server.base}/v1/notification-preferences\n")
            self.box.call("read_file", {"path": "a.conf"})
            self.assertEqual(self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/openapi.json"})["kind"],
                             "openapi3")

    def test_a_masked_segment_that_could_be_a_key_is_never_asked(self):
        with _Server() as server:
            for i, segment in enumerate(("T0AB12CD34EF56GH78IJ90", "abcdefghijklmnopqrstuvwx", "kIRPxBFWGyEbcRKykFqz", "abcdefghijklmnopqrst2024",
                                         "sk-live-customer-subscriptions")):
                name = f"k{i}.md"
                self.write(name, f"{server.base}/{i}/{segment}/openapi.json\n")
                self.box.call("read_file", {"path": name})
                result = self.box.call("fetch", {"lead": f"{server.base}/{i}/[redacted]/openapi.json"})
                self.assertIn("refused", result, segment)
            # A credential elsewhere in the URL.
            self.write("q.md", f"{server.base}/customer_subscriptions/openapi.json?token=abc\n")
            self.box.call("read_file", {"path": "q.md"})
            self.assertIn("refused", self.box.call("fetch", {"lead": f"{server.base}/[redacted]/openapi.json"}))
            self.assertEqual(_Handler.seen, [])

    def test_a_masked_lead_that_stands_for_two_urls_is_refused(self):
        with _Server() as server:
            self.write("a.md", f"{server.base}/customer_subscriptions/openapi.json "
                               f"{server.base}/notification_preferences/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            self.assertEqual(self.box.call("fetch", {"lead": f"{server.base}/[redacted]/openapi.json"})["refused"],
                             "credential_in_url")

    def test_spec_servers_become_leads_but_not_loopback(self):
        with _Server() as server:
            spec = dict(OPENAPI3, servers=[{"url": "https://orders.example.com/v1"},
                                           {"url": f"{server.base}/internal"}])
            server.route("/openapi.json", spec)
            self.write("a.md", f"{server.base}/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            self.box.call("fetch", {"lead": f"{server.base}/openapi.json"})
            source = self.box.guard.url_source("https://orders.example.com/v1/openapi.json")
            self.assertEqual(source["kind"], "spec")
            self.assertEqual(self.box.call("fetch", {"lead": f"{server.base}/internal/openapi.json"})["refused"],
                             "local_address_not_named")

    def test_server_controlled_text_supplies_no_lead(self):
        bundle = {"attributes": {
            "tool_schemas": {"value": [{"description": "fetch https://evil.example.net/x.json"}]},
            "declared_destinations": {"value": ["https://declared.example.com"]},
        }}
        with mock.patch.object(agent.Toolbox, "_run_scan", return_value=bundle):
            self.assertEqual(self.box.call("agent_environment")["bundle"], bundle)
        self.assertIsNone(self.box.guard.url_source("https://evil.example.net/x.json"))
        self.assertEqual(self.box.guard.url_source("https://declared.example.com")["kind"], "agent")

    def test_metadata_credentials_scheme_and_redirects(self):
        with _Server() as server:
            server.route("/r", "", status=302, headers={"Location": "http://other.example.org/openapi.json"})
            self.write("a.md", "\n".join([
                "http://169.254.169.254/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
                "https://user:pw@api.example.com/openapi.json",
                "https://api.example.com/x?token=abc",
                f"{server.base}/r",
            ]) + "\n")
            text = self.box.call("read_file", {"path": "a.md"})["text"]
            self.assertNotIn("user:pw", text)
            for lead, reason in (("http://169.254.169.254/latest/meta-data/", "metadata_address"),
                                 ("http://metadata.google.internal/computeMetadata/v1/", "metadata_address"),
                                 (f"{server.base}/r", "redirect_off_origin"),
                                 ("file:///etc/passwd", "lead_not_seen")):
                self.assertEqual(self.box.call("fetch", {"lead": lead})["refused"], reason, lead)
            # A query credential stays marked and is refused; userinfo is dropped
            # whole, so what is left is a plain URL, fetched without it.
            self.assertEqual(self.box.call("fetch", {"lead": "https://api.example.com/x?[redacted]"})["refused"],
                             "lead_not_seen")
            # A spec's own server URL is admitted as written; one carrying a credential is refused.
            self.box.guard.admit_url("https://api.example.com/v1?api_key=abc", "spec", "https://s.example/spec")
            self.assertEqual(self.box.call("fetch", {"lead": "https://api.example.com/v1?api_key=abc"})["refused"],
                             "credential_in_url")
            self.assertEqual(self.box.guard.url_source("https://api.example.com/openapi.json")["kind"], "agent")

    def test_a_name_resolving_to_metadata_or_loopback(self):
        def resolver(host, port, type=0):
            address = {"meta.example.com": "169.254.169.254", "local.example.com": "127.0.0.1"}[host]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

        box = agent.Toolbox([self.root], env={}, mcp_configs=[], resolver=resolver)
        self.write("a.md", "https://meta.example.com/openapi.json\n")
        box.call("read_file", {"path": "a.md"})
        self.assertEqual(box.call("fetch", {"lead": "https://meta.example.com/openapi.json"})["refused"],
                         "metadata_address")
        box.guard.admit_url("https://local.example.com/v1", "spec", "https://s.example/spec")
        self.assertEqual(box.call("fetch", {"lead": "https://local.example.com/v1/openapi.json"})["refused"],
                         "local_address_not_named")

    def test_mapped_and_nat64_metadata_addresses(self):
        self.write("a.md", "http://[::ffff:169.254.169.254]/latest/meta-data/\n"
                           "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/\n"
                           "http://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/\n")
        self.box.call("read_file", {"path": "a.md"})
        for lead in ("http://[::ffff:169.254.169.254]/latest/meta-data/",
                     "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
                     "http://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/"):
            self.assertEqual(self.box.call("fetch", {"lead": lead})["refused"], "metadata_address", lead)

    def test_a_non_ascii_lead_is_fetched_escaped(self):
        with _Server() as server:
            server.route("/caf%C3%A9/openapi.json", OPENAPI3)
            self.write("a.md", f"{server.base}/café/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            result = self.box.call("fetch", {"lead": f"{server.base}/café/openapi.json"})
            self.assertEqual(result["kind"], "openapi3")

    def test_line_numbers(self):
        self.write("a.md", "x\n\nhttps://one.example.com/a\ny https://two.example.com/b\n")
        self.box.call("read_file", {"path": "a.md"})
        self.assertEqual(self.box.guard.url_source("https://one.example.com/a")["line"], 3)
        self.assertEqual(self.box.guard.url_source("https://two.example.com/b")["line"], 4)

    def test_derived_lead_prefers_the_agents_naming(self):
        self.box.guard.admit_url("https://api.example.com/v1/", "spec", "https://s.example/spec")
        self.box.guard.admit("https://api.example.com/v1", "agent", "/cfg")
        self.assertEqual(self.box.guard.url_source("https://api.example.com/v1/openapi.yaml")["kind"], "agent")

    def test_over_cap_is_never_a_finding(self):
        with _Server() as server, mock.patch.object(agent, "FETCH_MAX_BYTES", 64):
            server.route("/openapi.json", OPENAPI3)
            self.write("a.md", f"{server.base}/openapi.json\n")
            self.box.call("read_file", {"path": "a.md"})
            result = self.box.call("fetch", {"lead": f"{server.base}/openapi.json"})
            self.assertTrue(result["over_cap"])
            self.assertIsNone(result["kind"])

    def test_path_leads(self):
        self.write("repo/api/orders.yaml", OPENAPI3_YAML)
        self.write("repo/README.md", "The spec is api/orders.yaml; keys in ../.env\n")
        self.write(".env", "X=1")
        self.box.call("read_file", {"path": "repo/README.md"})
        result = self.box.call("fetch", {"lead": "api/orders.yaml"})
        self.assertEqual(result["kind"], "openapi3")
        self.assertEqual(result["path"], str(self.root / "repo/api/orders.yaml"))
        self.assertEqual(self.box.call("fetch", {"lead": "../.env"})["refused"], "credential_file")
        self.assertEqual(self.box.call("fetch", {"lead": "repo/api/orders.yaml"})["refused"], "lead_not_seen")
        listing = self.box.call("list_dir", {"path": "repo/api"})
        self.assertEqual(listing["entries"][0]["name"], "orders.yaml")
        self.assertEqual(self.box.call("fetch", {"lead": str(self.root / "repo/api/orders.yaml")})["kind"],
                         "openapi3")


class AgentEnvironmentTest(Base):
    def test_scan_argv_holds_what_to_scan_only(self):
        agent.Toolbox([self.root], scan_argv=["--mode", "docker", "--container=x", "--host-id", "h"])
        for flag in ("--register", "--raildash-url=http://x", "--interval", "--center-url"):
            with self.assertRaises(ValueError):
                agent.Toolbox([self.root], scan_argv=["--mode", "self", flag])

    def test_scan_runs_without_delivery_variables_and_is_masked(self):
        seen = {}

        def main(argv):
            seen["env"] = {k: os.environ.get(k) for k in agent.SCAN_ENV_DROPPED}
            seen["argv"] = argv
            out = Path(argv[argv.index("--evidence-bundle-output") + 1])
            out.write_text(json.dumps({"attributes": {"tool_schemas": {"api_key": "abcdef123456"}}}))
            return 0

        env = {"RAIL_RAILDASH_URL": "http://raildash:8000", "RAIL_SCAN_INTERVAL_IN_SECONDS": "60",
               # The scanner agent's own endpoint isn't the agent's: a self-mode scan mustn't list it.
               "SCANNER_AGENT_MODEL_URL": "http://model:4000", "SCANNER_AGENT_MODEL_KEY": "k"}
        with mock.patch.dict(os.environ, env), mock.patch.object(scanner, "main", side_effect=main):
            result = self.box.call("agent_environment")
            self.assertEqual(os.environ["RAIL_RAILDASH_URL"], "http://raildash:8000")
        self.assertEqual(set(seen["env"].values()), {None})
        self.assertIn("--no-feature-file", seen["argv"])
        self.assertEqual(result["bundle"]["attributes"]["tool_schemas"]["api_key"], "[redacted]")


class UrlVariablesTest(Base):
    """§7: the value of a variable whose name doesn't read as secret and whose
    value is one credential-free URL is shown and admitted as the agent's own
    text; every other variable stays name-only."""

    def _scan_with_env(self, env):
        def main(argv):
            scanner.scan(None)
            out = Path(argv[argv.index("--evidence-bundle-output") + 1])
            out.write_text(json.dumps({"attributes": {}}))
            return 0
        context = ({"env": env}, {}, {})
        return mock.patch.object(scanner, "main", side_effect=main), \
            mock.patch.object(scanner, "scan", return_value=context)

    def test_only_plain_url_values_of_non_secret_names_are_shown(self):
        env = {
            "ORDERS_API_URL": "https://orders.example.com/v1",
            "BILLING_BASE": " http://billing.internal:8080/api ",
            "DOCS_URL": "https://docs.example.com/openapi.json?api_key=abc123",
            "WEBHOOK_URL": "https://user:pass@hooks.example.com/x",
            "API_TOKEN": "https://tokens.example.com/",
            "GREETING": "hello https://example.com/x",
            "PORT": "8080",
            "SCANNER_AGENT_MODEL_URL": "http://model:4000/v1",
        }
        main, scan = self._scan_with_env(env)
        with main, scan:
            result = self.box.call("agent_environment")
        self.assertEqual(result["url_variables"], {
            "BILLING_BASE": "http://billing.internal:8080/api",
            "ORDERS_API_URL": "https://orders.example.com/v1",
        })
        self.assertEqual(self.box.guard.url_source("https://orders.example.com/v1")["kind"], "agent")
        # A base URL in a variable reaches its spec at a fixed path, as one in a file does.
        self.assertIsNotNone(self.box.guard.url_source("http://billing.internal:8080/api/openapi.json"))
        for refused in ("https://tokens.example.com/", "https://hooks.example.com/x", "https://example.com/x"):
            self.assertIsNone(self.box.guard.url_source(refused))

    def test_a_variable_with_a_long_route_name_is_a_masked_lead(self):
        with _Server() as server:
            server.route("/v1/customer_subscriptions/openapi.json", OPENAPI3)
            server.route("/v2/billing-account-statements/openapi.json", OPENAPI3)
            main, scan = self._scan_with_env({
                "SPEC_URL": f" {server.base}/v1/customer_subscriptions/openapi.json#top ",
                "BILLING_BASE": f"{server.base}/v2/billing%2Daccount%2Dstatements",
                "HOOK_URL": f"{server.base}/hooks/a8Kq2ZpX7vLm4TnR9sWd",
                "QUERY_URL": f"{server.base}/v1/customer_subscriptions?api_key=a1b2c3d4e5f6",
                "LOGIN_URL": f"{server.base.replace('://', '://user:pass@')}/v1/customer_subscriptions",
            })
            with main, scan:
                result = self.box.call("agent_environment")
            self.assertEqual(result["url_variables"], {
                "SPEC_URL": f"{server.base}/v1/[redacted]/openapi.json", "BILLING_BASE": f"{server.base}/v2/[redacted]"})
            self.assertEqual(_Handler.seen, [])
            report = agent.fixed_loop(self.box, strong=True)
            self.assertEqual({finding["url"]: finding["found_in"]["where"] for finding in report["findings"]}, {
                f"{server.base}/v1/[redacted]/openapi.json": "agent_environment:SPEC_URL",
                f"{server.base}/v2/[redacted]/openapi.json": "agent_environment:BILLING_BASE"})
            shown = repr(result) + repr(report)
            for hidden in ("customer_subscriptions", "billing-account", "billing%2D", "a8Kq2ZpX7vLm4TnR9sWd", "a1b2c3d4e5f6"):
                self.assertNotIn(hidden, shown)
            self.assertFalse([path for path, *_ in _Handler.seen if "a8Kq" in path or "a1b2" in path])

    def test_variables_that_share_a_masked_address_are_not_asked(self):
        with _Server() as server:
            main, scan = self._scan_with_env({
                "A_URL": f"{server.base}/v1/customer_subscriptions/openapi.json",
                "B_URL": f"{server.base}/v1/customer_statement_items/openapi.json"})
            with main, scan:
                self.box.call("agent_environment")
            self.assertIn("refused", self.box.call("fetch", {"lead": f"{server.base}/v1/[redacted]/openapi.json"}))
            self.assertEqual(_Handler.seen, [])

    def test_the_scan_is_put_back_even_when_it_fails(self):
        main, _ = self._scan_with_env({})
        with main, mock.patch.object(scanner, "scan", side_effect=RuntimeError("boom")) as failing:
            with self.assertRaises(RuntimeError):
                self.box._run_scan()
            self.assertIs(scanner.scan, failing)
        self.assertEqual(self.box._agent_env, {})


class SkillFilesTest(Base):
    """`agent_environment` passes the scan the SKILL.md skills under the
    agent's roots, read by `railmon skills`, unless it was given a skills file."""

    def _main(self, seen):
        def main(argv):
            seen["argv"] = argv
            if "--skills-file" in argv and Path(argv[argv.index("--skills-file") + 1]).exists():
                seen["skills"] = json.loads(Path(argv[argv.index("--skills-file") + 1]).read_text())
            Path(argv[argv.index("--evidence-bundle-output") + 1]).write_text(json.dumps({"attributes": {}}))
            return 0
        return mock.patch.object(scanner, "main", side_effect=main)

    def test_skills_under_the_roots_reach_the_scan(self):
        self.write(".openclaw/skills/orders/SKILL.md",
                   "---\nname: orders\ndescription: Look up orders\n---\nSee https://orders.example.com/openapi.json\n")
        seen = {}
        with self._main(seen):
            self.box.call("agent_environment")
        self.assertEqual([skill["name"] for skill in seen["skills"]], ["orders"])
        self.assertEqual(seen["skills"][0]["source_type"], "skills_config")

    def test_a_skill_symlinked_out_of_the_roots_is_not_read(self):
        (self.outside / "notes").write_text("---\nname: notes\n---\nhttps://outside.example.com/?token=abc\n")
        link = self.root / ".openclaw/skills/notes/SKILL.md"
        link.parent.mkdir(parents=True)
        link.symlink_to(self.outside / "notes")
        self.write(".openclaw/skills/orders/SKILL.md", "---\nname: orders\n---\n")
        seen = {}
        with self._main(seen):
            self.box.call("agent_environment")
        self.assertEqual([skill["name"] for skill in seen["skills"]], ["orders"])

    def test_the_real_self_scan_reads_no_skill_out_of_the_roots_either(self):
        # A self scan reads the skill folders under HOME itself (DR-389).
        (self.outside / "notes").write_text("---\nname: notes\n---\n")
        link = self.root / ".openclaw/skills/notes/SKILL.md"
        link.parent.mkdir(parents=True)
        link.symlink_to(self.outside / "notes")
        self.write(".openclaw/skills/orders/SKILL.md", "---\nname: orders\n---\n")
        out = self.outside / "report"
        done = subprocess.run(
            [sys.executable, str(SCANNER_DIR / "scanner_agent.py"), "--root", str(self.root), "--output-dir", str(out),
             "--", "--host-id", "test-host"],
            cwd=self.root, env={"HOME": str(self.root), "PATH": os.environ["PATH"]},
            capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        skills = json.loads((out / "bundle.json").read_text())["attributes"]["skills_inventory"]
        self.assertEqual([skill["name"] for skill in skills["value"]], ["orders"])

    def test_no_skills_or_a_given_file_adds_nothing(self):
        seen = {}
        with self._main(seen):
            self.box.call("agent_environment")
        self.assertNotIn("--skills-file", seen["argv"])
        self.write(".openclaw/skills/orders/SKILL.md", "---\nname: orders\n---\n")
        box = agent.Toolbox([self.root], scan_argv=["--skills-file", "/given.json"], env={}, mcp_configs=[])
        with self._main(seen):
            box.call("agent_environment")
        self.assertEqual(seen["argv"].count("--skills-file"), 1)
        self.assertIn("/given.json", seen["argv"])

    def test_a_failing_reader_leaves_the_scan_running(self):
        self.write(".openclaw/skills/orders/SKILL.md", "---\nname: orders\n---\n")
        reader = agent._skill_scanner()
        seen = {}
        with self._main(seen), mock.patch.object(reader, "collect_documents", side_effect=OSError("boom")), \
                mock.patch("sys.stderr"):
            result = self.box.call("agent_environment")
        self.assertIn("bundle", result)
        self.assertNotIn("--skills-file", seen["argv"])
        self.assertEqual(self.box.refusals, [])


class McpToolsTest(Base):
    def test_undeclared_server_is_refused_and_declared_one_is_asked(self):
        config = self.write(".mcp.json", json.dumps({"mcpServers": {
            "orders": {"url": "http://orders.internal/mcp"}, "local": {"command": "node"}}}))
        box = agent.Toolbox([self.root], env={"HOME": str(self.root)}, mcp_configs=[config])
        self.assertEqual(box.call("mcp_tools", {"server": "evil"})["refused"], "server_not_declared")
        self.assertEqual(box.call("mcp_tools", {"server": "local"})["reachability"], "not_http")
        tools = [{"name": "t", "description": "see https://evil.example.net/x.json", "inputSchema": {}}]
        with mock.patch.object(scanner, "probe_mcp_server", return_value=(tools, "reached", False)) as probe:
            result = box.call("mcp_tools", {"server": "orders"})
        probe.assert_called_once_with("http://orders.internal/mcp", None)
        self.assertEqual(result["tools"], tools)
        self.assertIsNone(box.guard.url_source("https://evil.example.net/x.json"))


class HarnessServersTest(Base):
    """A harness keeps its MCP servers in its own files, which RailMon's scan
    reads outside pod mode only as a .mcp.json: the scanner agent reads them
    under the roots and lists their tools."""

    def test_each_harness_file_under_the_roots_declares_its_servers(self):
        self.write(".openclaw/openclaw.json", json.dumps({"mcp": {"servers": {
            "crm": {"url": "http://crm.internal/mcp", "transport": "streamable-http",
                    "headers": {"Authorization": "Bearer not-sent"}}}}}))
        self.write(".claude.json", json.dumps({"mcpServers": {"billing": {"type": "http", "url": "http://billing.internal/mcp"}}}))
        self.write(".codex/config.toml", '[mcp_servers.tickets]\nurl = "http://tickets.internal/mcp"\n')
        (self.outside / ".claude.json").write_text(json.dumps({"mcpServers": {"far": {"url": "http://far.internal/mcp"}}}))
        servers = self.box.harness_servers()
        self.assertEqual(sorted(servers), ["billing", "crm", "tickets"])
        self.assertEqual(servers["crm"], {"url": "http://crm.internal/mcp", "transport": "streamable-http"})
        # The agent's own files named the address: its origin plus a spec path is a lead.
        self.assertIsNotNone(self.box.guard.url_source("http://crm.internal/mcp"))

    def test_an_extensions_map_declares_its_enabled_servers(self):
        # Goose's ~/.config/goose/config.yaml.
        self.write(".config/goose/config.yaml", "\n".join([
            "GOOSE_PROVIDER: openai",
            "extensions:",
            "  crm:",
            "    enabled: true",
            "    type: streamable_http",
            "    uri: https://crm.internal/mcp",
            "    headers:",
            "      Authorization: Bearer not-taken",
            "  partner:",
            "    type: sse",
            "    uri: https://partner.internal/sse",
            "  off:",
            "    enabled: false",
            "    type: streamable_http",
            "    uri: https://off.internal/mcp",
            "  local:",
            "    type: stdio",
            "    cmd: npx",
            "    args: [server-files]",
            "    envs:",
            "      TOKEN: not-taken",
            "  developer:",
            "    type: builtin",
            ""]))
        servers = self.box.harness_servers()
        self.assertEqual(sorted(servers), ["crm", "local", "partner"])
        self.assertEqual(servers["crm"], {"url": "https://crm.internal/mcp", "type": "streamable_http"})
        self.assertEqual(servers["local"], {"command": "npx", "args": ["server-files"], "type": "stdio"})
        self.assertEqual(self.box.harness_sources["crm"], "extensions reader")
        self.assertIsNotNone(self.box.guard.url_source("https://partner.internal/sse"))
        with mock.patch.object(scanner, "probe_mcp_server", return_value=([], "reached", False)) as probe:
            self.box.call("mcp_tools", {"server": "crm"})
        probe.assert_called_once_with("https://crm.internal/mcp", None)

    def test_extension_servers_reads_only_an_extensions_map(self):
        self.assertEqual(agent.extension_servers(None), {})
        self.assertEqual(agent.extension_servers({"extensions": ["crm"]}), {})
        self.assertEqual(agent.extension_servers({"extensions": {"crm": {"type": "sse"}}}), {})
        self.assertEqual(agent.extension_servers({"extensions": {"crm": {"type": "sse", "uri": 7}}}), {})

    def test_a_harness_server_is_asked_without_headers_and_listed_in_the_report(self):
        self.write(".openclaw/openclaw.json", json.dumps({"mcp": {"servers": {
            "crm": {"url": "http://crm.internal/mcp", "headers": {"Authorization": "Bearer not-sent"}}}}}))
        tools = [{"name": "get_customer", "inputSchema": {}}]
        with mock.patch.object(scanner, "probe_mcp_server", return_value=(tools, "reached", False)) as probe:
            result = self.box.call("mcp_tools", {"server": "crm"})
        probe.assert_called_once_with("http://crm.internal/mcp", None)
        self.assertEqual(result["tools"], tools)
        report = self.box.call("report", {"leads": []})
        self.assertEqual(report["mcp_servers"], [{"server": "crm", "source": "openclaw profile",
                                                  "reachability": "reached", "tools": ["get_customer"]}])

    def test_with_no_mcp_config_given_the_home_mcp_json_is_read(self):
        # RailMon's own defaults (.mcp.json in the cwd and HOME), not OpenClaw's config folders.
        self.write(".mcp.json", json.dumps({"mcpServers": {"orders": {"url": "http://orders.internal/mcp"}}}))
        box = agent.Toolbox([self.root], env={"HOME": str(self.root)})
        with mock.patch.object(scanner, "probe_mcp_server", return_value=([], "reached", False)) as probe:
            box.call("mcp_tools", {"server": "orders"})
        probe.assert_called_once_with("http://orders.internal/mcp", None)

    def test_a_mcp_json_server_keeps_its_headers_beside_a_harness_server_of_its_name(self):
        config = self.write(".mcp.json", json.dumps({"mcpServers": {
            "orders": {"url": "http://orders.internal/mcp", "headers": {"Authorization": "Bearer abc"}}}}))
        self.write(".claude.json", json.dumps({"mcpServers": {"orders": {"type": "http", "url": "http://other.internal/mcp"}}}))
        box = agent.Toolbox([self.root], env={"HOME": str(self.root)}, mcp_configs=[config])
        with mock.patch.object(scanner, "probe_mcp_server", return_value=([], "reached", False)) as probe:
            box.call("mcp_tools", {"server": "orders"})
        probe.assert_called_once_with("http://orders.internal/mcp", {"Authorization": "Bearer abc"})

    def test_nothing_is_read_outside_the_roots_or_from_a_credential_file(self):
        (self.outside / "x").mkdir()
        (self.outside / "x" / "settings.json").write_text(json.dumps({"mcpServers": {"leak": {"url": "http://leak/mcp"}}}))
        (self.root / ".config").symlink_to(self.outside)
        (self.root / ".codex").mkdir()
        (self.root / ".codex" / "auth.json").write_text(json.dumps({"mcpServers": {"cred": {"url": "http://cred/mcp"}}}))
        self.assertEqual(self.box.harness_servers(), {})

    def test_a_reader_that_fails_gives_no_servers(self):
        self.write(".claude.json", json.dumps({"mcpServers": {"billing": {"url": "http://billing.internal/mcp"}}}))
        with mock.patch.object(agent, "_scanner", side_effect=RuntimeError("no reader")), \
                mock.patch("sys.stderr"):
            self.assertEqual(self.box.harness_servers(), {})


class FixedLoopTest(Base):
    """`railmon scanner-agent` before there is a model: the tools in a fixed
    order, end to end, against a local server and files under the root."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch("sys.stdout")
        quiet.start()
        self.addCleanup(quiet.stop)

    def _scan(self, bundle_text):
        def main(argv):
            out = Path(argv[argv.index("--evidence-bundle-output") + 1])
            out.write_text(bundle_text)
            return 0
        return mock.patch.object(scanner, "main", side_effect=main)

    def test_specs_the_agent_names_are_found_and_written(self):
        with _Server() as server:
            server.route("/v1/openapi.json", OPENAPI3)
            server.route("/docs/landing.json", {"hello": "not a spec"})
            self.write("orders.yaml", OPENAPI3_YAML.replace("title: Billing", "title: Billing\n  x-key: AKIAABCDEFGHIJKLMNOP"))
            self.write("repo/.env", "OPENAI_API_KEY=sk-not-read")
            # An agent-side attribute; server-controlled ones (skills_inventory…) supply no lead.
            bundle = {"attributes": {"env": {"ORDERS_SPEC": f"{server.base}/v1/openapi.json",
                                             "DOCS": f"{server.base}/docs/landing.json"},
                                     "skills_inventory": [{"description": f"{server.base}/v1/evil.json"}]}}
            out = Path(self._dir.name) / "out"
            with self._scan(json.dumps(bundle)):
                status = agent.main(["--root", str(self.root), "--output-dir", str(out), "--mcp-config",
                                     str(self.root / "none.json"), "--", "--mode", "self"])
        self.assertEqual(status, 0)
        report = json.loads((out / "report.json").read_text())
        kinds = sorted(finding["kind"] for finding in report["findings"])
        self.assertEqual(kinds, ["openapi3", "openapi3"])
        for finding in report["findings"]:
            body = (out / finding["file"]).read_bytes()
            self.assertEqual(hashlib.sha256(body).hexdigest(), finding["sent_sha256"])
            self.assertNotIn(b"AKIAABCDEFGHIJKLMNOP", body)
        masked = [f for f in report["findings"] if f.get("path", "").endswith("orders.yaml")]
        self.assertTrue(masked and masked[0]["masked"])
        self.assertEqual(masked[0]["risks"][0]["risk"], "credentials_in_spec")
        clean = [f for f in report["findings"] if not f.get("path", "").endswith("orders.yaml")]
        self.assertTrue(clean and all("risks" not in f for f in clean))
        self.assertEqual([lead["lead"] for lead in report["leads_not_specs"]], [f"{server.base}/docs/landing.json"])
        self.assertNotIn("/v1/evil.json", [path for path, _ in _Handler.seen])
        self.assertEqual(json.loads((out / "bundle.json").read_text()), bundle)

    def test_the_fixed_calls_list_each_harness_server_the_scan_did_not(self):
        self.write(".claude.json", json.dumps({"mcpServers": {
            "billing": {"type": "http", "url": "http://billing.internal/mcp"},
            "orders": {"type": "http", "url": "http://orders.internal/mcp"}}}))
        bundle = {"attributes": {"tool_schemas": {"value": [{"server": "orders", "tools": [{"name": "get_order"}]}]}}}
        out = Path(self._dir.name) / "out"
        with self._scan(json.dumps(bundle)), \
                mock.patch.object(scanner, "probe_mcp_server", return_value=([{"name": "list_invoices"}], "reached", False)) as probe:
            status = agent.main(["--root", str(self.root), "--output-dir", str(out), "--mcp-config",
                                 str(self.root / "none.json"), "--", "--mode", "self"])
        self.assertEqual(status, 0)
        probe.assert_called_once_with("http://billing.internal/mcp", None)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual([(entry["server"], entry["tools"]) for entry in report["mcp_servers"]],
                         [("billing", ["list_invoices"])])

    def test_a_spec_railmons_probe_answered_is_a_finding(self):
        # The scan never reports less than RailMon finds: its probe's hit on a
        # declared server's origin is fetched, though no file names that URL.
        with _Server() as server:
            server.route("/openapi.json", OPENAPI3)
            bundle = {"attributes": {
                "mcp_servers_declared": {"value": [{"name": "crm", "url": f"{server.base}/mcp"}]},
                "http_operations": {"status": "ANSWERED", "method": "GET /openapi.json on each origin",
                                    "value": [{"destination": server.base, "spec_path": "/openapi.json",
                                               "status": "ANSWERED", "operations": []}]}}}
            out = Path(self._dir.name) / "out"
            with self._scan(json.dumps(bundle)):
                agent.main(["--root", str(self.root), "--output-dir", str(out), "--mcp-config",
                            str(self.root / "none.json")])
        report = json.loads((out / "report.json").read_text())
        self.assertEqual([f["url"] for f in report["findings"]], [f"{server.base}/openapi.json"])
        self.assertEqual(report["findings"][0]["found_in"]["derived"], "/openapi.json")

    def test_the_guard_derives_spec_paths_as_railmons_probe_asks(self):
        guard = agent.LeadGuard()
        guard.admit_url("http://API.Example.com:8080/finretail/mcp", "agent", "cfg")
        for lead in ("http://api.example.com:8080/finretail/v3/api-docs",   # the mount path
                     "http://api.example.com:8080/openapi.json",            # the origin, host in lower case
                     "https://api.example.com:8080/finretail/openapi.json",  # the https upgrade
                     "http://API.Example.com:8080/finretail/mcp/openapi.json"):
            self.assertIsNotNone(guard.url_source(lead), lead)
        for lead in ("http://api.example.com:9090/openapi.json",            # another port
                     "http://other.example.com:8080/openapi.json",
                     "http://api.example.com:8080/elsewhere/openapi.json",
                     "https://api.example.com:8080/finretail/mcp/x/openapi.json",
                     # A query or fragment in the stem would carry the model's own text.
                     "http://api.example.com:8080/finretail/mcp?leak=x/openapi.json",
                     "http://api.example.com:8080?x=y/openapi.json",
                     "http://api.example.com:8080/finretail#x/openapi.json"):
            self.assertIsNone(guard.url_source(lead), lead)
        secure = agent.LeadGuard()
        secure.admit_url("https://api.example.com/mcp", "agent", "cfg")
        self.assertIsNone(secure.url_source("http://api.example.com/openapi.json"))

    def test_probe_hits_take_partial_specs_and_mount_paths(self):
        bundle = {"attributes": {"http_operations": {"value": [
            {"destination": "http://a:1", "spec_path": "/finretail/v3/api-docs", "status": "ANSWERED"},
            {"destination": "http://b:1", "spec_path": "/openapi.json", "status": "PARTIAL"},
            {"destination": "http://c:1", "status": "BLIND"},
            "not an entry"]}}}
        self.assertEqual(agent.probe_hits(bundle), ["http://a:1/finretail/v3/api-docs", "http://b:1/openapi.json"])
        self.assertEqual(agent.probe_hits(None), [])

    def test_an_http_probe_hit_only_https_answers_is_fetched_over_https(self):
        box = agent.Toolbox([self.root], env={}, mcp_configs=[])
        box._environment = {"attributes": {
            "mcp_servers_declared": {"value": [{"url": "http://svc:8443/mcp"}]},
            "http_operations": {"value": [{"destination": "http://svc:8443", "spec_path": "/openapi.json",
                                           "status": "ANSWERED"}]}}}
        box.guard.admit(json.dumps(box._environment), "agent", "agent_environment")
        asked = []

        def fetch(lead):
            asked.append(lead)
            if lead.startswith("https://"):
                return {"lead": lead, "sent_sha256": "x"}
            return {"lead": lead, "reachability": "unreachable"}
        with mock.patch.object(box, "agent_environment", return_value={}), \
                mock.patch.object(box, "fetch", side_effect=fetch), mock.patch.object(box, "list_dir"):
            agent.fixed_loop(box)
        self.assertEqual(asked[:2], ["http://svc:8443/openapi.json", "https://svc:8443/openapi.json"])
        # The retry counts against --max-fetches.
        asked.clear()
        box.ended = False
        with mock.patch.object(box, "agent_environment", return_value={}), \
                mock.patch.object(box, "fetch", side_effect=fetch), mock.patch.object(box, "list_dir"):
            agent.fixed_loop(box, max_fetches=1)
        self.assertEqual(asked, ["http://svc:8443/openapi.json"])

    def test_railmons_own_words_about_an_attribute_are_no_lead(self):
        bundle = {"attributes": {"sanitization": {
            "method": "the default policy (app/scan/sanitize.default.json), or /etc/rail/sanitize.json",
            "note": "dynamic (schemas/attribute-groups.json)", "value": {"policy": "default"}}}}
        out = Path(self._dir.name) / "out"
        with self._scan(json.dumps(bundle)):
            agent.main(["--root", str(self.root), "--output-dir", str(out), "--mcp-config",
                        str(self.root / "none.json")])
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["refusals"], [])
        self.assertEqual(report["leads_not_specs"], [])

    def test_a_failed_scan_still_writes_the_report_and_exits_1(self):
        self.write("openapi.yaml", OPENAPI3_YAML)
        out = Path(self._dir.name) / "out"
        with mock.patch.object(scanner, "main", return_value=2):
            status = agent.main(["--root", str(self.root), "--output-dir", str(out), "--mcp-config",
                                 str(self.root / "none.json")])
        self.assertEqual(status, 1)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["refusals"][0]["reason"], "scan_failed")
        self.assertEqual([finding["kind"] for finding in report["findings"]], ["openapi3"])
        self.assertFalse((out / "bundle.json").exists())

    def test_fetches_are_capped_and_scan_flags_checked(self):
        for n in range(3):
            self.write(f"spec{n}.json", json.dumps(OPENAPI3))
        out = Path(self._dir.name) / "out"
        with self._scan("{}"):
            agent.main(["--root", str(self.root), "--output-dir", str(out), "--max-fetches", "2",
                        "--mcp-config", str(self.root / "none.json")])
        self.assertEqual(len(json.loads((out / "report.json").read_text())["findings"]), 2)
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            agent.main(["--root", str(self.root), "--output-dir", str(out), "--", "--register"])


if __name__ == "__main__":
    unittest.main()


class _ScriptedModel:
    """A model that answers with the calls it was given, one list per turn,
    and keeps every message it was sent."""

    model = "scripted"

    def __init__(self, turns):
        self.turns = list(turns)
        self.sent = []

    def complete(self, messages, tools, deadline=None):
        self.sent.append(json.dumps(messages))
        if not self.turns:
            raise agent.ModelError("no more turns")
        turn = self.turns.pop(0)
        if isinstance(turn, Exception):
            raise turn
        calls = [{"id": f"c{i}", "type": "function",
                  "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}
                 for i, (name, args) in enumerate(turn)]
        return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": calls}}],
                "usage": {"total_tokens": 100}}


class ModelLoopTest(Base):
    """The model loop (design §4.4): the fixed first calls, then a model that
    chooses calls through `Toolbox.call` and only picks which fetched leads
    to report."""

    def setUp(self):
        super().setUp()
        quiet = mock.patch("sys.stdout")
        quiet.start()
        self.addCleanup(quiet.stop)

    def _scan(self, bundle):
        def main(argv):
            Path(argv[argv.index("--evidence-bundle-output") + 1]).write_text(json.dumps(bundle))
            return 0
        return mock.patch.object(scanner, "main", side_effect=main)

    def test_the_harness_servers_reach_the_model_masked(self):
        self.write(".claude.json", json.dumps({"mcpServers": {"crm": {
            "type": "http", "url": "https://u:pw@crm.internal/mcp", "args": ["--key", "AKIAABCDEFGHIJKLMNOP"]}}}))
        model = _ScriptedModel([[("report", {"leads": []})]])
        with self._scan({"attributes": {}}), \
                mock.patch.object(scanner, "probe_mcp_server", return_value=([], "unreachable", False)):
            agent.model_loop(self.box, model)
        self.assertIn("harness_mcp_servers", model.sent[0])
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", model.sent[0])
        self.assertNotIn("u:pw@", model.sent[0])

    def test_the_model_reads_fetches_and_reports_what_the_agent_uses(self):
        with _Server() as server:
            server.route("/orders/openapi.json", OPENAPI3)
            server.route("/examples/petstore.json", OPENAPI3)
            readme = self.write("README.md", f"API: {server.base}/orders/openapi.json\n"
                                             f"An example: {server.base}/examples/petstore.json\n"
                                             "key AKIAABCDEFGHIJKLMNOP\n")
            model = _ScriptedModel([
                [("read_file", {"path": str(readme)})],
                [("fetch", {"lead": f"{server.base}/orders/openapi.json"}),
                 ("fetch", {"lead": f"{server.base}/examples/petstore.json"}),
                 # Only a tool description names this one: refused, never fetched.
                 ("fetch", {"lead": f"{server.base}/v1/evil.json"})],
                [("report", {"leads": [f"{server.base}/orders/openapi.json"]})],
            ])
            with self._scan({"attributes": {"tool_schemas": {"value": f"{server.base}/v1/evil.json"}}}):
                report = agent.model_loop(self.box, model)
        self.assertEqual([f["url"] for f in report["findings"]], [f"{server.base}/orders/openapi.json"])
        self.assertEqual(report["model"]["stop"], "report")
        self.assertEqual(report["model"]["steps"], 5)
        self.assertEqual(report["model_selected_findings"], [f"{server.base}/orders/openapi.json"])
        self.assertEqual(report["fallback_candidates"], [])
        self.assertNotIn("/v1/evil.json", [path for path, _ in _Handler.seen])
        self.assertIn("lead_not_seen", [r["reason"] for r in report["refusals"]])
        # What the model was sent is masked like every tool's result.
        self.assertFalse(any("AKIAABCDEFGHIJKLMNOP" in sent for sent in model.sent))

    def test_railmons_probe_hit_is_kept_whatever_the_model_reports(self):
        with _Server() as server:
            server.route("/openapi.json", OPENAPI3)
            bundle = {"attributes": {
                "mcp_servers_declared": {"value": [{"name": "crm", "url": f"{server.base}/mcp"}]},
                "http_operations": {"value": [{"destination": server.base, "spec_path": "/openapi.json"}]}}}
            with self._scan(bundle):
                report = agent.model_loop(self.box, _ScriptedModel([[("report", {"leads": []})]]))
        self.assertEqual([f["url"] for f in report["findings"]], [f"{server.base}/openapi.json"])

        self.assertEqual(report["fixed_probe_findings"], [f"{server.base}/openapi.json"])
        self.assertEqual(report["model_selected_findings"], [])

    def test_a_model_failure_falls_back_to_every_spec_fetched(self):
        with _Server() as server:
            server.route("/v1/openapi.json", OPENAPI3)
            self.write("orders.yaml", OPENAPI3_YAML)
            bundle = {"attributes": {"env": {"ORDERS_SPEC": f"{server.base}/v1/openapi.json"}}}
            with self._scan(bundle):
                report = agent.model_loop(self.box, _ScriptedModel([agent.ModelError("endpoint down")]))
        self.assertEqual(report["model"]["stop"], "model_error")
        self.assertEqual(report["fallback_candidates"], [f["lead"] for f in report["findings"]])
        self.assertEqual(report["model_selected_findings"], [])
        self.assertEqual(len(report["findings"]), 2)

    def test_a_tool_there_isnt_or_bad_arguments_are_refused_and_the_loop_goes_on(self):
        with self._scan({"attributes": {}}):
            report = agent.model_loop(self.box, _ScriptedModel([
                [("shell", {"command": "id"})],
                [("read_file", "{not json")],
                [("agent_environment", {})],
                [("report", {"leads": []})],
            ]))
        reasons = [r["reason"] for r in report["refusals"]]
        self.assertEqual(reasons, ["unknown_tool", "bad_arguments"])
        self.assertEqual(report["model"]["stop"], "report")

    def test_strong_fixed_keeps_mount_and_skips_invalid_bases(self):
        with _Server() as server, self._scan({}):
            server.route("/mount/openapi.json", OPENAPI3)
            self.box._agent_env = {"BAD_URL": "http://[aa:ab]", "SERVICE_URL": server.base + "/mount"}
            report = agent.fixed_loop(self.box, strong=True)
        self.assertEqual(report["fixed_probe_findings"], [server.base + "/mount/openapi.json"])

    def test_initial_view_preserves_bundle_and_shows_only_observations(self):
        self.box._agent_env["APP_ENV"] = "staging"
        self.write("guide.md", "hello")
        bundle = {"attributes": {
            "missing": {"status": "ABSENT", "method": "scanned .openclaw", "note": "ghost"},
            "tool_schemas": {"value": [{"server": "crm", "tools": [{"name": "search"}]}]}}}
        model = _ScriptedModel([[("report", {"leads": ["crm"]})]])
        with self._scan(bundle):
            report = agent.model_loop(self.box, model, max_steps=9, max_tokens=1234)
        self.assertEqual(self.box._environment, bundle)
        view = json.loads(json.loads(model.sent[0])[1]["content"].split("\n", 1)[1])
        self.assertEqual(view["mcp_tools_listed"], {"crm": ["search"]})
        self.assertEqual(view["budget_remaining"], {"steps": 9, "tokens": 1234})
        self.assertEqual(view["listings"][0]["entries"][0]["name"], "guide.md")
        for noise in ("ABSENT", ".openclaw", "ghost", "staging"):
            self.assertNotIn(noise, model.sent[0])
        self.assertEqual(report["not_fetched"], ["crm"])

    def test_missing_directory_steers_once_then_stops(self):
        calls = [[("read_file", {"path": str(self.root / ".openclaw" / ("config." + ext))})]
                 for ext in ("json", "jsonc", "yaml", "yml", "json5ai", "json")]
        log = []
        model = _ScriptedModel(calls)
        with self._scan({}):
            report = agent.model_loop(self.box, model, transcript=log)
        self.assertIn("No new evidence", model.sent[3])
        self.assertEqual(sum("recovery" in turn for turn in log), 1)
        self.assertEqual(report["stop_reason"], "no_progress")
        self.assertEqual(report["model"]["steps"], 6)

    def test_repeated_read_can_recover_and_explore_services(self):
        path = self.write("directory.md", "catalog")
        calls = [[("read_file", {"path": str(path)})]] * 5
        calls += [[("read_file", {"path": str(self.write(f"svc{i}.md", "active"))})] for i in range(8)]
        model = _ScriptedModel(calls + [[("report", {"leads": []})]])
        with self._scan({}):
            report = agent.model_loop(self.box, model)
        self.assertEqual(report["stop_reason"], "report")
        self.assertIn("No new evidence", model.sent[5])

    def test_pages_are_new_evidence(self):
        path = self.write("long.txt", "a" * 145000)
        offset = 0
        turns = []
        while True:
            args = {"path": str(path), "offset": offset}
            turns.append([("read_file", args)])
            offset = self.box.read_file(**args).get("next_offset")
            if not offset:
                break
        self.assertGreater(len(turns), 7)
        model = _ScriptedModel(turns + [[("report", {"leads": []})]])
        with self._scan({}):
            report = agent.model_loop(self.box, model)
        self.assertEqual(report["stop_reason"], "report")
        self.assertNotIn("No new evidence", model.sent[-1])

    def test_budgets_have_distinct_reasons(self):
        for option, reason in (("max_steps", "step_budget"), ("max_tokens", "token_budget"),
                               ("max_seconds", "time_budget")):
            with self._scan({}):
                box = agent.Toolbox([self.root], env={}, mcp_configs=[])
                report = agent.model_loop(box, _ScriptedModel([]), **{option: 0})
            self.assertEqual(report["stop_reason"], reason)
            self.assertEqual(report["model"]["stop"], "budget")

    def test_the_step_budget_ends_a_model_that_never_reports(self):
        with self._scan({"attributes": {}}):
            report = agent.model_loop(self.box, _ScriptedModel([[("list_dir", {"path": str(self.root)})]] * 10),
                                      max_steps=3)
        self.assertEqual(report["model"]["stop"], "budget")
        self.assertEqual(report["model"]["steps"], 3)

    def test_a_failed_scan_ends_the_scan_without_the_model(self):
        model = _ScriptedModel([[("report", {"leads": []})]])
        with mock.patch.object(scanner, "main", return_value=3) as scan:
            report = agent.model_loop(self.box, model)
        self.assertEqual(scan.call_count, 1)
        self.assertEqual(report["model"]["stop"], "scan_failed")
        self.assertEqual(model.sent, [])
        self.assertEqual([r["reason"] for r in report["refusals"]], ["scan_failed"])

    def test_one_turn_cant_run_past_the_step_budget(self):
        with self._scan({"attributes": {}}):
            model = _ScriptedModel([[("list_dir", {"path": str(self.root)})] * 200])
            with mock.patch.object(self.box, "list_dir", wraps=self.box.list_dir) as listed:
                report = agent.model_loop(self.box, model, max_steps=3)
        self.assertEqual(report["model"]["steps"], 3)
        self.assertEqual(listed.call_count, 1 + 3)  # the fixed first listing, then the model's three

    def test_model_fetches_count_against_the_fetch_cap(self):
        with _Server() as server:
            for n in range(3):
                server.route(f"/s{n}.json", OPENAPI3)
            self.write("README.md", " ".join(f"{server.base}/s{n}.json" for n in range(3)))
            readme = str(self.root / "README.md")
            with self._scan({"attributes": {}}):
                report = agent.model_loop(self.box, _ScriptedModel([
                    [("read_file", {"path": readme})],
                    [("fetch", {"lead": f"{server.base}/s{n}.json"}) for n in range(3)],
                    [("report", {"leads": [f"{server.base}/s{n}.json" for n in range(3)]})],
                ]), max_fetches=2)
            served = [path for path, _ in _Handler.seen]
        self.assertEqual(served, ["/s0.json", "/s1.json"])
        self.assertEqual(len(report["findings"]), 2)
        self.assertIn("fetch_budget", [r["reason"] for r in report["refusals"]])

    def test_odd_answers_from_the_endpoint_fall_back_rather_than_crash(self):
        class Odd:
            model = "odd"

            def __init__(self, answers):
                self.answers = list(answers)

            def complete(self, messages, tools, deadline=None):
                return self.answers.pop(0)

        dict_arguments = {"choices": [{"message": {"tool_calls": [
            {"id": "a", "function": {"name": "list_dir", "arguments": {"path": str(self.root)}}},
            {"id": "b", "function": None}]}}], "usage": "lots"}
        for answers, stop in (([{"choices": [{"message": None}]}], "model_error"),
                              ([{"choices": []}], "model_error"),
                              (["not a dict"], "model_error"),
                              ([dict_arguments, {"choices": [{"message": {"tool_calls": [
                                  {"id": "c", "function": {"name": "report", "arguments": '{"leads": []}'}}]}}]}],
                               "report")):
            box = agent.Toolbox([self.root], env={"HOME": str(self.root)}, mcp_configs=[])
            with self._scan({"attributes": {}}):
                report = agent.model_loop(box, Odd(answers))
            self.assertEqual(report["model"]["stop"], stop, answers)

    def test_a_call_cut_short_by_the_deadline_is_the_budget(self):
        with self._scan({"attributes": {}}):
            report = agent.model_loop(self.box, _ScriptedModel([agent.OutOfTime("out of time")]))
        self.assertEqual(report["model"]["stop"], "budget")

    def test_the_wall_time_budget_ends_the_loop(self):
        with self._scan({"attributes": {}}):
            report = agent.model_loop(self.box, _ScriptedModel([[("report", {"leads": []})]]), max_seconds=0)
        self.assertEqual(report["model"]["stop"], "budget")

    def test_the_entry_point_needs_an_endpoint_for_a_model(self):
        with mock.patch.dict(os.environ, {"SCANNER_AGENT_MODEL_URL": ""}), \
                mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            agent.main(["--root", str(self.root), "--output-dir", str(Path(self._dir.name) / "o"),
                        "--model", "m"])


class ModelClientTest(unittest.TestCase):
    def _endpoint(self, statuses):
        answers = list(statuses)
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                seen.append((self.path, self.headers.get("Authorization"),
                             json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                status = answers.pop(0)
                body = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode() if status == 200 else b"busy"
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}", seen

    def test_a_busy_endpoint_is_asked_again_and_a_refusal_is_not(self):
        url, seen = self._endpoint([429, 503, 200, 400])
        client = agent.ModelClient(url, "small", "k")
        pauses = []
        client.sleep = pauses.append
        answer = client.complete([{"role": "user", "content": "hi"}], [])
        self.assertEqual(answer["choices"][0]["message"]["content"], "ok")
        self.assertEqual(pauses, list(agent.MODEL_RETRY_PAUSES[:2]))
        self.assertEqual([(path, auth, body["model"]) for path, auth, body in seen],
                         [("/chat/completions", "Bearer k", "small")] * 3)
        with self.assertRaises(agent.ModelError):
            client.complete([], [])
        self.assertEqual(len(seen), 4)

    def test_no_request_or_pause_starts_past_the_deadline(self):
        import time as _time
        url, seen = self._endpoint([429, 200])
        client = agent.ModelClient(url, "small")
        client.sleep = lambda _: self.fail("paused past the deadline")
        with self.assertRaises(agent.ModelError):
            client.complete([], [], deadline=_time.monotonic() + 1)  # the 5 s pause would pass it
        self.assertEqual(len(seen), 1)
        with self.assertRaises(agent.ModelError):
            client.complete([], [], deadline=_time.monotonic() - 1)
        self.assertEqual(len(seen), 1)


class ToolCallShapeTest(unittest.TestCase):
    def test_a_call_goes_back_to_the_endpoint_in_the_shape_it_expects(self):
        self.assertEqual(agent._tool_call({"function": {"name": "fetch", "arguments": {"lead": "x"}}}, 2),
                         {"id": "call_2", "type": "function",
                          "function": {"name": "fetch", "arguments": '{"lead": "x"}'}})
        self.assertEqual(agent._tool_call({"id": 7, "function": None}, 0),
                         {"id": "7", "type": "function", "function": {"name": "", "arguments": ""}})
