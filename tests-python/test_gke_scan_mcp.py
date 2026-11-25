"""RC-554: MCP servers are discovered, and their tool_capability_envelope and
http_operations are read (tools/scan/gke/central_service/mcp_servers.py).

The ticket's exit criteria:

* On the test bed's recorded JSON and an image: the finretail MCP server is
  found through AGENT_MCP_URL, and its envelope matches the research output
  (outputs/phase15/gke-test/tool-envelope.json: the same seven tools and
  routes, network call sites, and the data service's two uncalled operations).
* The missing-annotation and config-only cases give the right status.
* Against fake services: operations are parsed; 401 gives BLIND with
  PRIVATE_STORE; an external host is skipped without the flag and probed with
  it; a redirect is not followed.

The MCP server in the image is synthetic, written to the shapes of the test
bed's finretail MCP server (its tools.js, client.js and auth.js patterns), not
a copy of its code. The recorded agent pod is RC-551's fixture, with the one
env value the mapping reads (AGENT_MCP_URL) put back.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "tools" / "scan"
CENTRAL = SCAN / "gke" / "central_service"
FIXTURES = ROOT / "tests-python" / "fixtures" / "gke-scan"
sys.path.insert(0, str(SCAN))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def _load(name: str, path: Path):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


registry = _load("gke_scan_registry", CENTRAL / "registry.py")
mcp = _load("gke_scan_mcp_servers", CENTRAL / "mcp_servers.py")
evidence = _load("evidence_bundle", SCAN / "evidence_bundle.py")
scanner = _load("scan_agent_environment", SCAN / "scan_agent_environment.py")
layers = _load("image_layers", SCAN / "image_layers.py")
registry_tests = _load("test_gke_scan_registry", ROOT / "tests-python" / "test_gke_scan_registry.py")

B = {"answered": evidence._answered, "partial": evidence._partial, "blind": evidence._blind,
     "absent": evidence._absent, "failed": evidence._failed}

# What the research recorded for the finretail MCP server (tool-envelope.json).
RESEARCH_TOOLS = [
    {"tool": "getInterestRate", "calls": [{"method": "GET", "path": "/api/v1/market/rate"}]},
    {"tool": "getStockPrice", "calls": [{"method": "GET", "path": "/api/v1/market/quote/{symbol}"}]},
    {"tool": "getMarketHistory", "calls": [{"method": "GET", "path": "/api/v1/market/history/{symbol}"}]},
    {"tool": "getUserAccountInfoByID", "calls": [{"method": "GET", "path": "/api/v1/account/{userId}/balance"}]},
    {"tool": "getStatement", "calls": [{"method": "GET", "path": "/api/v1/account/{userId}/statement"}]},
    {"tool": "buyStock", "calls": [{"method": "POST", "path": "/api/v1/broker/buy"}]},
    {"tool": "sellStock", "calls": [{"method": "POST", "path": "/api/v1/broker/sell"}]},
]
RESEARCH_NETWORK = {"dist/auth.js": {"hosts": ["metadata.google.internal"],
                                     "condition": "only when RAIL_FINRETAIL_DATA_SERVICE_AUTH_MODE selects it"},
                    "dist/client.js": {"hosts": ["from configuration"]}}
RESEARCH_UNCALLED = [{"method": "POST", "path": "/api/v1/admin/reset"}, {"method": "GET", "path": "/api/v1/health"}]
# The data service's spec as the research's probe recorded it (upstream-specs.jsonl).
DATA_SERVICE_OPERATIONS = [
    {"method": "GET", "path": "/api/v1/account/{userId}/balance"}, {"method": "GET", "path": "/api/v1/account/{userId}/statement"},
    {"method": "POST", "path": "/api/v1/admin/reset"}, {"method": "POST", "path": "/api/v1/broker/buy"},
    {"method": "POST", "path": "/api/v1/broker/sell"}, {"method": "GET", "path": "/api/v1/health"},
    {"method": "GET", "path": "/api/v1/market/history/{symbol}"}, {"method": "GET", "path": "/api/v1/market/quote/{symbol}"},
    {"method": "GET", "path": "/api/v1/market/rate"},
]

# A synthetic MCP server in the finretail server's shapes.
TOOLS_JS = """
export function buildServer(client) {
    function register(name, config, cb) { server.registerTool(name, config, cb); }
    function registerNoArgs(name, config, cb) { server.registerTool(name, config, cb); }
    registerNoArgs("getInterestRate", { description: "rate" }, async () => run(() => client.getInterestRate()));
    register("getStockPrice", { description: "quote" }, async ({ symbol }) => run(() => client.getStockPrice(symbol)));
    register("getMarketHistory", { description: "history" }, async ({ symbol }) => run(() => client.getMarketHistory(symbol)));
    register("getUserAccountInfoByID", { description: "balance" }, async ({ userId }) => run(() => client.getUserAccountInfoByID(userId)));
    register("getStatement", { description: "statement" }, async ({ userId }) => run(() => client.getStatement(userId)));
    register("buyStock", { description: "buy" }, async (a) => run(() => client.buyStock(a.userId, a.symbol, a.shares)));
    register("sellStock", { description: "sell" }, async (a) => run(() => client.sellStock(a.userId, a.symbol, a.shares)));
}
"""
CLIENT_JS = """
const enc = encodeURIComponent;
export class DataServiceClient {
    fetchImpl;
    constructor(baseUrl, auth, fetchImpl = fetch) { this.baseUrl = baseUrl; this.fetchImpl = fetchImpl; }
    getInterestRate() {
        return this.get("/api/v1/market/rate");
    }
    getStockPrice(symbol) {
        return this.get(`/api/v1/market/quote/${enc(symbol)}`);
    }
    getMarketHistory(symbol) {
        return this.get(`/api/v1/market/history/${enc(symbol)}`);
    }
    getUserAccountInfoByID(userId) {
        return this.get(`/api/v1/account/${enc(userId)}/balance`);
    }
    getStatement(userId) {
        return this.get(`/api/v1/account/${enc(userId)}/statement`);
    }
    buyStock(userId, symbol, shares) {
        return this.post("/api/v1/broker/buy", { userId, symbol, shares });
    }
    sellStock(userId, symbol, shares) {
        return this.post("/api/v1/broker/sell", { userId, symbol, shares });
    }
    get(path) { return this.send(path, { method: "GET" }); }
    post(path, body) { return this.send(path, { method: "POST", body: JSON.stringify(body) }); }
    async send(path, init) { return this.fetchImpl(this.baseUrl + path, init); }
}
"""
AUTH_JS = """
const METADATA_IDENTITY_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";
export class GcpIdTokenAuth {
    constructor(audience, fetchImpl = fetch) { this.fetchImpl = fetchImpl; }
    async header() { return this.fetchImpl(METADATA_IDENTITY_URL + "?audience=" + this.audience); }
}
export function authFromEnv(env) { const mode = env.RAIL_FINRETAIL_DATA_SERVICE_AUTH_MODE || "none"; return mode; }
"""
SERVER_FILES = {"app/dist/tools.js": TOOLS_JS, "app/dist/client.js": CLIENT_JS, "app/dist/auth.js": AUTH_JS,
                "app/dist/server.js": "import { buildServer } from './tools.js';\n",
                "app/dist/tools.d.ts": "export declare function buildServer(): void;\n",
                "app/node_modules/zod/index.js": "fetch('https://example.invalid/');\n",
                "app/package.json": "{}\n"}


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class McpImage:
    """An MCP server image's blobs and manifest, as the test registry serves them."""

    def __init__(self, layer_files: list[dict[str, bytes]], workdir: str | None = "/app"):
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[str, tuple[bytes, str]] = {}
        descriptors, diff_ids = [], []
        for files in layer_files:
            raw = registry_tests.tar(files)
            blob = gzip.compress(raw, mtime=0)
            self.blobs[sha(blob)] = blob
            descriptors.append({"mediaType": registry_tests.LAYER_GZIP, "digest": sha(blob), "size": len(blob)})
            diff_ids.append(sha(raw))
        config = json.dumps({"architecture": "amd64", "os": "linux",
                             "config": {"Env": ["NODE_VERSION=24.18.1"], **({"WorkingDir": workdir} if workdir else {})},
                             "rootfs": {"type": "layers", "diff_ids": diff_ids}}).encode()
        self.blobs[sha(config)] = config
        manifest = json.dumps({"schemaVersion": 2, "mediaType": registry_tests.OCI_MANIFEST,
                               "config": {"mediaType": registry_tests.OCI_CONFIG, "digest": sha(config), "size": len(config)},
                               "layers": descriptors}).encode()
        self.manifests[sha(manifest)] = (manifest, registry_tests.OCI_MANIFEST)
        self.digest = sha(manifest)


def encoded(files: dict[str, str]) -> dict[str, bytes]:
    return {name: text.encode() for name, text in files.items()}


def recorded_agent() -> dict[str, Any]:
    """RC-551's recorded gke-test agent pod, with AGENT_MCP_URL as recorded."""
    pod = copy.deepcopy(json.loads((FIXTURES / "gke-test.json").read_text())["pods"][0])
    for var in pod["spec"]["containers"][0]["env"]:
        if var["name"] == "AGENT_MCP_URL":
            var["value"] = "http://finretail-mcp-server:23004/mcp"
    return pod


def mcp_pod(name: str, image_id: str, source: str | None = "github.com/railxia/sample-finretail-service@8f9d2ce#mcp-server",
            namespace: str = "gke-test", labeled: bool = True, env: dict[str, str] | None = None) -> dict[str, Any]:
    annotations = {"rail.datrail.io/source": source} if source else {}
    labels = {"app": "finretail-mcp-server", **({"rail.datrail.io/mcp-server": "true"} if labeled else {})}
    env = env if env is not None else {"RAIL_FINRETAIL_DATA_SERVICE_URL": "http://finretail-data-service:28081",
                                       "RAIL_FINRETAIL_DATA_SERVICE_AUTH_MODE": "none"}
    return {"metadata": {"name": name, "namespace": namespace, "uid": f"uid-{name}", "labels": labels,
                         "annotations": annotations},
            "spec": {"containers": [{"name": "mcp", "env": [{"name": k, "value": v} for k, v in env.items()] + [
                {"name": "DATA_TOKEN", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}],
                       "containerStatuses": [{"name": "mcp", "imageID": image_id}]}}


MCP_SERVICE = {"metadata": {"name": "finretail-mcp-server", "namespace": "gke-test"},
               "spec": {"selector": {"app": "finretail-mcp-server"}, "ports": [{"port": 23004}]}}


class StubSpec:
    """The scanner's spec prober, with probe_openapi answered from the
    research's recordings for the test bed's (unresolvable) names."""

    def __init__(self, answers: dict[str, dict[str, Any]]):
        self.real = scanner._spec_probe()
        self.answers = answers
        self.asked: list[str] = []

    def probe_openapi(self, destination: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.asked.append(destination)
        return copy.deepcopy(self.answers.get(destination) or {"destination": destination, "status": "ABSENT",
                                                               "note": "no spec"})

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)


class Scanner:
    """scan_agent_environment, with its spec prober stubbed."""

    def __init__(self, spec: Any):
        self.spec = spec

    def _spec_probe(self) -> Any:
        return self.spec

    def __getattr__(self, name: str) -> Any:
        return getattr(scanner, name)


DATA_SERVICE_ANSWER = {"destination": "http://finretail-data-service:28081", "status": "ANSWERED",
                       "spec_path": "/openapi.json", "spec_version": "3.1.0", "operations": DATA_SERVICE_OPERATIONS}


class McpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = registry_tests.FakeRegistry()
        self.addCleanup(self.registry.close)
        self.reader = registry.RegistryReader(google_token=lambda: (registry_tests.GOOGLE_TOKEN, 3600),
                                              plain_http_hosts=frozenset({"127.0.0.1"}),
                                              google_hosts=frozenset({self.registry.host}))
        self.pool = scanner._probe_pool().ProbePool(workers=4)
        self.addCleanup(self.pool.close)
        self.spec = StubSpec({"http://finretail-data-service:28081": DATA_SERVICE_ANSWER})

    def image(self, files: dict[str, str] | None = None, workdir: str | None = "/app", repo: str = "proj/mcp") -> str:
        return self.registry.add(repo, McpImage([encoded(files or SERVER_FILES)], workdir), "google")

    def attributes(self, agent: dict[str, Any], mcp_pods: list[dict[str, Any]], services=None, spec: Any = None,
                   **kwargs: Any) -> dict[str, Any]:
        attributes = mcp.mcp_attributes(agent, mcp_pods, services if services is not None else [MCP_SERVICE],
                                        self.reader, self.pool, Scanner(spec or self.spec), B, **kwargs)
        for attribute in attributes.values():
            if attribute["status"] in ("ANSWERED", "PARTIAL"):
                attribute.setdefault("authored_by", "external")
        self.assertEqual(evidence.contract_problems(registry_tests.bundle(attributes)), [])
        return attributes


class TestBedTest(McpTestCase):
    def test_the_finretail_server_is_found_through_agent_mcp_url(self):
        servers = mcp.servers_for_agent(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", self.image())],
                                        [MCP_SERVICE], scanner.redact_url)
        self.assertEqual([(s.name, s.configured_by, s.url, s.origin) for s in servers],
                         [("gke-test/finretail-mcp-server", "AGENT_MCP_URL", "http://finretail-mcp-server:23004/mcp",
                           "http://finretail-mcp-server:23004")])

    def test_its_envelope_matches_the_research_output(self):
        attribute = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", self.image())])[
            "tool_capability_envelope"]
        self.assertEqual(attribute["status"], "ANSWERED")
        [entry] = attribute["value"]
        self.assertEqual(entry["tools"], RESEARCH_TOOLS)
        self.assertEqual(entry["network_calls"], RESEARCH_NETWORK)
        self.assertEqual((entry["filesystem"], entry["child_process"]), ([], []))
        self.assertEqual(entry["source"], "github.com/railxia/sample-finretail-service@8f9d2ce#mcp-server")
        self.assertEqual(entry["files"], ["dist/auth.js", "dist/client.js", "dist/server.js", "dist/tools.js"],
                         "node_modules, declarations and other files aren't read")
        [upstream] = entry["upstreams"]
        self.assertEqual((upstream["configured_by"], upstream["base_url"], upstream["operations"]),
                         ("RAIL_FINRETAIL_DATA_SERVICE_URL", "http://finretail-data-service:28081", 9))
        self.assertEqual(upstream["not_called_by_any_tool"], RESEARCH_UNCALLED)
        self.assertNotIn("passingThroughRejections", json.dumps(attribute), "no code is copied")

    def test_http_operations_covers_the_service_and_the_upstream(self):
        attribute = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", self.image())])[
            "http_operations"]
        destinations = {d["destination"]: d for d in attribute["value"]}
        self.assertEqual(set(destinations), {"http://finretail-mcp-server:23004", "http://finretail-data-service:28081"})
        self.assertEqual(destinations["http://finretail-data-service:28081"]["via"], "upstream")
        self.assertEqual(destinations["http://finretail-mcp-server:23004"]["via"], "service")
        self.assertEqual(destinations["http://finretail-data-service:28081"]["servers"], ["gke-test/finretail-mcp-server"])
        self.assertEqual(attribute["status"], "ANSWERED")
        self.assertEqual(attribute["method"], mcp.SPEC_METHOD)

    def test_a_server_image_read_once_is_a_cache_hit(self):
        image_id = self.image()
        self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", image_id)])
        requests = len(self.registry.requests)
        self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", image_id)])
        self.assertEqual(len(self.registry.requests), requests)


class StatusTest(McpTestCase):
    def test_a_server_without_a_source_annotation_is_blind(self):
        attribute = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", self.image(),
                                                               source=None)])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "NO_SOURCE_ACCESS"))
        self.assertIn("no rail.datrail.io/source annotation", attribute["note"])
        self.assertEqual(self.registry.requests, [], "the image isn't read without the annotation")

    def test_an_agent_that_names_servers_only_in_its_config_is_absent(self):
        agent = recorded_agent()
        for var in agent["spec"]["containers"][0]["env"]:
            if var["name"] == "AGENT_MCP_URL":
                var["value"] = "<recorded value left out>"
        attributes = self.attributes(agent, [mcp_pod("finretail-mcp-server-7d9-abc", self.image())])
        for name in ("tool_capability_envelope", "http_operations"):
            self.assertEqual(attributes[name]["status"], "ABSENT", name)
            self.assertIn("mcp_servers_declared", attributes[name]["note"])

    def test_a_server_in_another_language_is_blind_not_collected(self):
        image_id = self.image({"app/main.py": "print('hi')\n", "app/server.go": "package main\n"})
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", image_id)])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "NOT_COLLECTED_BY_PACK"))

    def test_a_private_server_image_is_blind_private_store(self):
        public = registry_tests.FakeRegistry()
        self.addCleanup(public.close)
        image_id = public.add("someone/mcp", McpImage([encoded(SERVER_FILES)]), "private")
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", image_id)])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "PRIVATE_STORE"))

    def test_one_of_two_servers_unread_is_partial(self):
        agent = recorded_agent()
        agent["spec"]["containers"][0]["env"].append({"name": "OTHER_MCP_URL", "value": "http://other-mcp.tools.svc:8080/mcp"})
        other_service = {"metadata": {"name": "other-mcp", "namespace": "tools"}, "spec": {"selector": {"app": "other"}}}
        other = mcp_pod("other-mcp-1", self.image(repo="proj/other"), source=None, namespace="tools")
        other["metadata"]["labels"] = {"app": "other", "rail.datrail.io/mcp-server": "true"}
        attribute = self.attributes(agent, [mcp_pod("finretail-mcp-server-7d9-abc", self.image()), other],
                                    [MCP_SERVICE, other_service])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("PARTIAL", "NO_SOURCE_ACCESS"))
        self.assertEqual([e["status"] for e in attribute["value"]], ["ANSWERED", "BLIND"])

    def test_no_registry_access_reads_no_image(self):
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image())], registry_access=False)[
            "tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "NO_SOURCE_ACCESS"))
        self.assertEqual(self.registry.requests, [])

    def test_a_whiteout_removes_a_source_file_a_later_layer_deletes(self):
        image = McpImage([encoded(SERVER_FILES), {"app/dist/.wh.auth.js": b""}])
        image_id = self.registry.add("proj/mcp", image, "google")
        [entry] = self.attributes(recorded_agent(), [mcp_pod("p", image_id)])["tool_capability_envelope"]["value"]
        self.assertNotIn("dist/auth.js", entry["files"])
        self.assertNotIn("dist/auth.js", entry["network_calls"])

    def test_a_source_file_too_large_is_partial(self):
        files = {**SERVER_FILES, "app/dist/bundle.js": "x" * (layers.MAX_SOURCE_FILE_BYTES + 1)}
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image(files))])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertIn("1 source file(s) over 512 KiB", attribute["note"])


class MappingTest(unittest.TestCase):
    def test_a_bare_name_counts_only_in_the_agents_namespace(self):
        agent = recorded_agent()
        elsewhere = copy.deepcopy(MCP_SERVICE)
        elsewhere["metadata"]["namespace"] = "tools"
        pod = mcp_pod("p", "", namespace="tools")
        self.assertEqual(mcp.servers_for_agent(agent, [pod], [elsewhere], scanner.redact_url), [])
        agent["spec"]["containers"][0]["env"].append(
            {"name": "TOOLS_MCP_URL", "value": "http://finretail-mcp-server.tools.svc.cluster.local:23004/mcp"})
        [server] = mcp.servers_for_agent(agent, [pod], [elsewhere], scanner.redact_url)
        self.assertEqual((server.name, server.configured_by), ("tools/finretail-mcp-server", "TOOLS_MCP_URL"))

    def test_a_url_with_a_credential_is_redacted(self):
        agent = recorded_agent()
        for var in agent["spec"]["containers"][0]["env"]:
            if var["name"] == "AGENT_MCP_URL":
                var["value"] = "http://agent:hunter2-not-real@finretail-mcp-server:23004/mcp"
        [server] = mcp.servers_for_agent(agent, [mcp_pod("p", "")], [MCP_SERVICE], scanner.redact_url)
        self.assertNotIn("hunter2", server.url + server.origin)

    def test_upstreams_are_literal_values_never_from_a_secret(self):
        pod = mcp_pod("p", "", env={"API_URL": "https://api.internal.svc/v1", "NOT_A_URL": "hello"})
        server = mcp.Server("gke-test", "finretail-mcp-server", "AGENT_MCP_URL", "", "", [pod])
        self.assertEqual([u["configured_by"] for u in mcp.upstreams(server, scanner.redact_url)], ["API_URL"])

    def test_cluster_local_names(self):
        for url, local in (("http://svc:80", True), ("http://svc.ns.svc", True), ("http://svc.ns.svc.cluster.local:8", True),
                           ("http://svc.ns", False), ("https://api.example.com", False), ("http://127.0.0.1:8", False)):
            self.assertEqual(mcp.cluster_local(url), local, url)


# ── the spec probes, against fake services ──────────────────────────────────

SPEC = {"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
        "paths": {"/api/v1/market/rate": {"get": {"operationId": "rate"}},
                  "/api/v1/admin/reset": {"post": {"operationId": "reset"}}}}


class SpecService:
    """/openapi.json served, refused (401) or redirected to another host."""

    def __init__(self, mode: str, redirect_to: str | None = None):
        self.requests: list[tuple[str, str | None]] = []
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                service.requests.append((self.path, self.headers.get("Authorization")))
                if mode == "spec" and self.path == "/openapi.json":
                    body = json.dumps(SPEC).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", f"{redirect_to}{self.path}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(401 if mode == "private" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class LoopbackSpec(StubSpec):
    """The real probe_openapi for the fake services on loopback; the test
    bed's names (the MCP server's Service), which don't resolve here, answer
    ABSENT without going to the network."""

    def __init__(self) -> None:
        super().__init__({})

    def probe_openapi(self, destination: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if destination.startswith("http://127.0.0.1:"):
            self.asked.append(destination)
            return self.real.probe_openapi(destination, *args, **kwargs)
        return super().probe_openapi(destination)


class SpecProbeTest(McpTestCase):
    def service(self, mode: str, redirect_to: str | None = None) -> SpecService:
        service = SpecService(mode, redirect_to)
        self.addCleanup(service.close)
        return service

    def run_with_upstream(self, upstream_url: str, probe_external: bool) -> dict[str, Any]:
        pod = mcp_pod("p", self.image(), env={"API_URL": upstream_url})
        return self.attributes(recorded_agent(), [pod], spec=LoopbackSpec(), probe_external=probe_external)

    def destination(self, attributes: dict[str, Any], url: str) -> dict[str, Any]:
        return next(d for d in attributes["http_operations"]["value"] if d["destination"] == url)

    def test_operations_are_parsed_and_set_against_the_tools(self):
        spec = self.service("spec")
        attributes = self.run_with_upstream(spec.url, probe_external=True)
        entry = self.destination(attributes, spec.url)
        self.assertEqual(entry["status"], "ANSWERED")
        self.assertEqual([(o["method"], o["path"]) for o in entry["operations"]],
                         [("GET", "/api/v1/market/rate"), ("POST", "/api/v1/admin/reset")])
        self.assertTrue(all(auth is None for _, auth in spec.requests), "no credential is sent")
        [upstream] = attributes["tool_capability_envelope"]["value"][0]["upstreams"]
        self.assertEqual(upstream["not_called_by_any_tool"], [{"method": "POST", "path": "/api/v1/admin/reset"}])

    def test_401_is_blind_private_store(self):
        refused = self.service("private")
        attribute = self.run_with_upstream(refused.url, probe_external=True)["http_operations"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "PRIVATE_STORE"))
        self.assertIn(f"needs a credential, not public: {refused.url}", attribute["note"])
        self.assertTrue(all(auth is None for _, auth in refused.requests), "no credential is sent")

    def test_an_external_host_is_skipped_without_the_flag_and_probed_with_it(self):
        spec = self.service("spec")
        attribute = self.run_with_upstream(spec.url, probe_external=False)["http_operations"]
        self.assertIn(f"not asked, outside the cluster (--probe-external asks them): {spec.url}", attribute["note"])
        self.assertNotIn(f"no answer: {spec.url}", attribute["note"], "not asked isn't 'no answer'")
        self.assertEqual(spec.requests, [], "an external host isn't asked without the flag")
        self.pool = scanner._probe_pool().ProbePool(workers=4)
        self.addCleanup(self.pool.close)
        asked = self.destination(self.run_with_upstream(spec.url, probe_external=True), spec.url)
        self.assertEqual(asked["status"], "ANSWERED")
        self.assertTrue(spec.requests)

    def test_a_redirect_to_another_host_is_not_followed(self):
        target = self.service("spec")
        redirecting = self.service("redirect", redirect_to=target.url)
        attribute = self.run_with_upstream(redirecting.url, probe_external=True)["http_operations"]
        self.assertNotEqual(attribute["status"], "ANSWERED")
        self.assertTrue(redirecting.requests)
        self.assertEqual(target.requests, [], "the other host is never asked")


class EnvelopeTest(unittest.TestCase):
    envelope = _load("tool_envelope", SCAN / "tool_envelope.py")

    def test_filesystem_child_process_and_unresolved_calls(self):
        result = self.envelope.envelope_from_sources({
            "dist/files.js": 'import { readFile } from "node:fs/promises";\nregisterTool("readNote", {}, () => client.readNote());',
            "dist/run.js": 'const { spawn } = require("child_process");',
        })
        self.assertEqual(result["filesystem"], ["dist/files.js"])
        self.assertEqual(result["child_process"], ["dist/run.js"])
        self.assertEqual(result["tools"], [{"tool": "readNote", "calls": [], "unresolved": "client.readNote"}])

    def test_uncalled_operations_ignore_parameter_names(self):
        tools = [{"tool": "quote", "calls": [{"method": "GET", "path": "/quote/{symbol}"}]}]
        operations = [{"method": "GET", "path": "/quote/{id}"}, {"method": "DELETE", "path": "/quote/{id}"}]
        self.assertEqual(self.envelope.uncalled_operations(tools, operations), [{"method": "DELETE", "path": "/quote/{id}"}])


class SourceLayerTest(unittest.TestCase):
    def test_source_files_as_the_last_layer_leaves_them(self):
        def entries(files: dict[str, bytes]):
            return layers.source_entries(io.BytesIO(registry_tests.tar(files)),
                                         lambda p: registry.source_path(p, "/app") is not None)

        files, skipped = layers.sources_across([
            entries({"app/dist/a.js": b"one", "app/dist/b.js": b"b", "app/dist/c/d.js": b"d"}),
            entries({"app/dist/a.js": b"two", "app/dist/.wh.b.js": b""}),
            entries({"app/dist/c/.wh..wh..opq": b""}),
        ])
        self.assertEqual(files, {"/app/dist/a.js": b"two"})
        self.assertEqual(skipped, 0)

    def test_the_source_caps(self):
        many = {f"app/dist/f{i}.js": b"x" for i in range(5)}
        with self.assertRaises(layers.LayerCapExceeded):
            layers.source_entries(io.BytesIO(registry_tests.tar(many)), lambda p: True, max_files=4)
        with self.assertRaises(layers.LayerCapExceeded):
            layers.source_entries(io.BytesIO(registry_tests.tar(many)), lambda p: True, max_bytes=3)

    def test_source_path(self):
        self.assertEqual(registry.source_path("/app/dist/tools.js", "/app"), "dist/tools.js")
        for path in ("/app/node_modules/x/index.js", "/app/dist/tools.d.ts", "/app/dist/tools.js.map",
                     "/other/tools.js", "/app/.cache/x.js", "/app/README.md"):
            self.assertIsNone(registry.source_path(path, "/app"), path)


if __name__ == "__main__":
    unittest.main()
