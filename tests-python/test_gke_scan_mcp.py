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
import socket
import sys
import tarfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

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
        # gke-scan asks the bare upstream in the server's namespace (ask_origin).
        self.spec = StubSpec({"http://finretail-data-service.gke-test.svc:28081": DATA_SERVICE_ANSWER})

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


class PlatformTest(McpTestCase):
    def test_a_servers_image_is_read_for_its_pods_architecture(self):
        asked: list[tuple[str, str]] = []
        real = self.reader

        class Recording:
            def read_sources(self, ref, summarize, os, arch):
                asked.append((os, arch))
                return real.read_sources(ref, summarize, os, arch)

        self.reader = Recording()
        server = mcp_pod("finretail-mcp-server-7d9-abc", self.image())
        server["spec"]["nodeSelector"] = {"kubernetes.io/arch": "arm64"}
        self.attributes(recorded_agent(), [server])
        self.assertEqual(asked, [("linux", "arm64")])


class ConcurrentReadTest(McpTestCase):
    """Builds run 4 at a time, and workloads share MCP server images: one
    thread reads an image's sources, the others wait for its answer."""

    def blocking_summarize(self):
        started, release, calls = threading.Event(), threading.Event(), []

        def summarize(files, workdir):
            calls.append(workdir)
            started.set()
            release.wait(30)
            return mcp._summarize(files, workdir)
        return summarize, started, release, calls

    def test_concurrent_reads_of_one_server_image_read_it_once(self):
        ref = registry.parse_image_id(self.image())
        summarize, started, release, calls = self.blocking_summarize()
        reports: list[Any] = []
        first = threading.Thread(target=lambda: reports.append(self.reader.read_sources(ref, summarize)))
        first.start()
        self.assertTrue(started.wait(30))
        others = [threading.Thread(target=lambda: reports.append(self.reader.read_sources(ref, summarize)))
                  for _ in range(3)]
        for thread in others:
            thread.start()
        time.sleep(0.2)  # the others reach the first read's Event and wait on it
        release.set()
        for thread in [first, *others]:
            thread.join(30)
        self.assertEqual(len(reports), 4)
        self.assertTrue(all(report is reports[0] for report in reports), "one read, one answer")
        self.assertEqual(len(calls), 1, "the sources were read and summarized once")
        self.assertEqual(self.reader.misses, 1)
        self.assertEqual(self.reader._reading, {})

    def test_a_thread_waits_for_anothers_read_only_so_long(self):
        ref = registry.parse_image_id(self.image())
        summarize, started, release, _ = self.blocking_summarize()
        first: list[Any] = []
        with mock.patch.object(registry, "WAIT_SECONDS", 0.3):
            reader = threading.Thread(target=lambda: first.append(self.reader.read_sources(ref, summarize)))
            reader.start()
            self.assertTrue(started.wait(30))
            began = time.monotonic()
            waited = self.reader.read_sources(ref, summarize)
            self.assertLess(time.monotonic() - began, 1.5)
            release.set()
            reader.join(30)
        self.assertEqual(waited.error.reason, "NO_SOURCE_ACCESS")
        self.assertIn("still running", waited.error.detail)
        self.assertIs(self.reader.read_sources(ref, summarize), first[0], "the first read's answer is what is cached")

    def test_a_sources_read_doesnt_wait_on_an_image_read_of_the_same_digest(self):
        ref = registry.parse_image_id(self.image())
        with self.reader._lock:
            self.reader._reading[(ref.api_host, ref.repository, ref.digest, "linux/amd64")] = threading.Event()
        with mock.patch.object(registry, "WAIT_SECONDS", 0.3):
            report = self.reader.read_sources(ref, mcp._summarize)
        self.assertIsNone(report.error)
        self.assertIsNotNone(report.summary)


class SourceRetryTest(McpTestCase):
    def test_a_source_read_past_a_layers_deadline_is_tried_again_after_retry_seconds(self):
        ref = registry.parse_image_id(self.image())
        now = [1_000.0]
        self.reader.clock = lambda: now[0]
        layer = self._layer_digest(ref)
        self.registry.drip.add(layer)
        with mock.patch.object(registry, "LAYER_TIMEOUT_SECONDS", 0.3):
            first = self.reader.read_sources(ref, mcp._summarize)
        self.assertEqual(first.error.reason, "SIZE_CAP_EXCEEDED")
        self.assertTrue(first.timed_out)
        self.registry.drip.discard(layer)
        self.assertIs(self.reader.read_sources(ref, mcp._summarize), first, "kept until it is due again")
        now[0] += registry.RETRY_SECONDS
        again = self.reader.read_sources(ref, mcp._summarize)
        self.assertIsNone(again.error)
        self.assertIsNotNone(again.summary)

    def test_a_source_read_past_its_size_caps_is_kept_until_it_leaves_the_cache(self):
        ref = registry.parse_image_id(self.image())
        now = [1_000.0]
        self.reader.clock = lambda: now[0]
        with mock.patch.object(registry, "LAYER_TIMEOUT_SECONDS", 120.0), \
                mock.patch.object(self.reader, "layer_budget", 1):
            first = self.reader.read_sources(ref, mcp._summarize)
        self.assertEqual(first.error.reason, "SIZE_CAP_EXCEEDED")
        self.assertFalse(first.timed_out)
        now[0] += registry.RETRY_SECONDS * 10
        self.assertIs(self.reader.read_sources(ref, mcp._summarize), first, "what the image is isn't read again")

    def _layer_digest(self, ref: Any) -> str:
        manifest, _ = self.reader.read_manifest(ref)
        return manifest["layers"][0]["digest"]


class EnvelopeBudgetTest(McpTestCase):
    def test_entries_past_the_envelope_budget_are_listed_by_name_only(self):
        big = {"server": "a/big", "configured_by": "AGENT_MCP_URL", "url": "http://big", "status": "ANSWERED",
               "tools": ["t" * 600]}
        small = {"server": "a/small", "configured_by": "AGENT_MCP_URL", "url": "http://small", "status": "ANSWERED",
                 "tools": ["t"]}
        kept = mcp._within_envelope_budget([small, big, small], limit=400)
        self.assertEqual(kept[0], small)
        self.assertEqual((kept[1]["status"], kept[1]["reason"]), ("BLIND", "SIZE_CAP_EXCEEDED"))
        self.assertNotIn("tools", kept[1])
        self.assertEqual(kept[1]["server"], "a/big")
        self.assertEqual(kept[2], small, "a later server that fits is still listed")

    def test_the_envelope_never_passes_its_budget_however_many_servers(self):
        entry = {"server": "x", "configured_by": "AGENT_MCP_URL", "url": "http://x", "status": "ANSWERED",
                 "tools": ["t" * 1000]}
        kept = mcp._within_envelope_budget([dict(entry, server=f"s{i}") for i in range(32)], limit=5000)
        self.assertLessEqual(sum(mcp._entry_bytes(e) for e in kept), 5000 + 32 * 300)
        self.assertLessEqual(sum(mcp._entry_bytes(e) for e in kept if e["status"] == "ANSWERED"), 5000)

    def test_a_server_past_the_budget_makes_the_envelope_blind_with_size_cap_exceeded(self):
        with mock.patch.object(mcp, "MAX_ENVELOPE_BYTES", 200):
            attribute = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", self.image())])[
                "tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "SIZE_CAP_EXCEEDED"))
        self.assertIn("finretail-mcp-server: its envelope", attribute["note"])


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
        self.assertNotIn("called_route_digests", json.dumps(attribute), "the match digests are never listed")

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

    def test_whiteouts_past_the_kept_names_cap_are_blind_size_cap(self):
        # The cap is the image's, so two layers that are each under it count
        # together. Past it the server is BLIND, not a gke-scan out of memory.
        long_dir = "app/" + "d" * 3800
        per_layer = layers.MAX_KEPT_BYTES // (len(long_dir) + 20 + layers.ENTRY_OVERHEAD) // 2 + 100
        whiteouts = [{f"{long_dir}/{layer}-{i}/.wh.x": b"" for i in range(per_layer)} for layer in range(2)]
        image_id = self.registry.add("proj/mcp", McpImage([encoded(SERVER_FILES), *whiteouts]), "google")
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", image_id)])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "SIZE_CAP_EXCEEDED"))
        self.assertIn("layer 2", attribute["value"][0]["note"] if attribute.get("value") else attribute["note"])

    def test_a_source_file_too_large_is_partial(self):
        files = {**SERVER_FILES, "app/dist/bundle.js": "x" * (layers.MAX_SOURCE_FILE_BYTES + 1)}
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image(files))])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertIn("1 source file(s) over 512 KiB", attribute["note"])

    def test_tools_past_the_cap_are_partial(self):
        extra = "".join(f'registerTool("extra{i}", {{}}, () => 1);\n' for i in range(mcp._envelope().MAX_TOOLS))
        files = {**SERVER_FILES, "app/dist/extra.js": extra}
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image(files))])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertIn("tool(s) past the first 512 aren't listed", attribute["note"])
        self.assertEqual(len(attribute["value"][0]["tools"]), mcp._envelope().MAX_TOOLS)

    def test_a_rollout_of_the_server_doesnt_change_the_agents_envelope(self):
        # An ANSWERED list is compared exactly (PR #158), so pod names, which
        # change on every rollout, would read as drift on an unchanged agent.
        image = self.image()
        before = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-7d9-abc", image)])
        after = self.attributes(recorded_agent(), [mcp_pod("finretail-mcp-server-5f4-xyz", image)])
        self.assertEqual(before["tool_capability_envelope"]["value"], after["tool_capability_envelope"]["value"])
        self.assertNotIn("7d9-abc", json.dumps(before["tool_capability_envelope"]))

    def test_a_credential_in_the_source_annotation_never_reaches_the_bundle(self):
        for source in ("https://user:pw123secret@github.com/org/repo@8f9d2ce#mcp-server",
                       "https://github.com/org/repo?token=pw123secret#mcp-server"):
            attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image(), source=source)])[
                "tool_capability_envelope"]
            [entry] = attribute["value"]
            self.assertNotIn("pw123secret", json.dumps(attribute), source)
            self.assertTrue(entry["source"].endswith("#mcp-server"), "the path in the repo is kept")
        long = "github.com/org/" + "p" * 2000 + "@8f9d2ce#mcp-server"
        [entry] = self.attributes(recorded_agent(), [mcp_pod("p", self.image(), source=long)])[
            "tool_capability_envelope"]["value"]
        self.assertEqual(len(entry["source"]), mcp.MAX_SOURCE_CHARS)

    def test_every_spelling_of_a_credential_in_the_source_is_dropped(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        for source, listed in (
                # a token in the fragment, with and without a scheme
                ("https://github.com/org/repo@8f9d2ce#access_token=opaque123",
                 "https://github.com/org/repo@8f9d2ce#[redacted]"),
                ("github.com/org/repo@abc#token=opaque123", "github.com/org/repo@abc#[redacted]"),
                # a `#` in the password, which urlsplit reads as the fragment
                ("https://user:pa#ssopaque123@github.com/org/repo", "https://github.com/org/repo"),
                # userinfo with no scheme, and a token as the user
                ("user:opaque123@github.com/org/repo", "github.com/org/repo"),
                ("https://opaque123@github.com/org/repo@8f9d2ce#mcp", "https://github.com/org/repo@8f9d2ce#mcp"),
                # a query with no scheme
                ("github.com/org/repo?token=opaque123#mcp", "github.com/org/repo#mcp"),
                # what the annotation is for survives: a full commit and a path
                (f"https://github.com/org/repo@{sha}#packages/mcp", f"https://github.com/org/repo@{sha}#packages/mcp"),
                ("github.com/railxia/sample-finretail-service@8f9d2ce#mcp-server",
                 "github.com/railxia/sample-finretail-service@8f9d2ce#mcp-server"),
                ("git@github.com:org/repo.git", "github.com:org/repo.git")):
            self.assertEqual(mcp.redact_source(source, scanner.redact_text), listed, source)
            self.assertNotIn("opaque123", mcp.redact_source(source, scanner.redact_text), source)

    def test_a_name_past_its_length_is_cut_and_partial(self):
        files = {**SERVER_FILES, "app/dist/long.js": 'registerTool("' + "t" * 1000 + '", {}, () => 1);\n'}
        attribute = self.attributes(recorded_agent(), [mcp_pod("p", self.image(files))])["tool_capability_envelope"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertIn("1 name(s), path(s) or host(s) were cut", attribute["note"])
        self.assertIn("t" * mcp._envelope().MAX_NAME_CHARS, [t["tool"] for t in attribute["value"][0]["tools"]])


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

    def test_a_malformed_url_in_the_env_is_skipped_not_raised(self):
        # urlsplit raises on a bad IPv6 host, and .port on a bad port: one
        # such value, in the agent's env or a server's, is not a URL.
        bad = {"BAD_V6": "http://[x", "BAD_HOST": "http://[notip]:80/", "BAD_PORT": "http://h:99999/"}
        agent = recorded_agent()
        agent["spec"]["containers"][0]["env"] += [{"name": k, "value": v} for k, v in bad.items()]
        pod = mcp_pod("p", "", env={**bad, "API_URL": "https://api.internal.svc/v1"})
        [server] = mcp.servers_for_agent(agent, [pod], [MCP_SERVICE], scanner.redact_url)
        self.assertEqual(server.configured_by, "AGENT_MCP_URL")
        self.assertEqual([u["configured_by"] for u in mcp.upstreams(server, scanner.redact_url)], ["API_URL"])

    def test_upstreams_are_literal_values_never_from_a_secret(self):
        pod = mcp_pod("p", "", env={"API_URL": "https://api.internal.svc/v1", "NOT_A_URL": "hello"})
        server = mcp.Server("gke-test", "finretail-mcp-server", "AGENT_MCP_URL", "", "", [pod])
        self.assertEqual([u["configured_by"] for u in mcp.upstreams(server, scanner.redact_url)], ["API_URL"])

    def test_cluster_local_names(self):
        for url, local in (("http://svc:80", True), ("http://svc.ns.svc", True), ("http://svc.ns.svc.cluster.local:8", True),
                           ("http://svc.ns", False), ("https://api.example.com", False), ("http://127.0.0.1:8", False)):
            self.assertEqual(mcp.cluster_local(url), local, url)

    def test_cluster_local_takes_only_the_suffix_and_never_an_address(self):
        # A name with .svc in the middle, localhost, and IP literals in any
        # spelling (decimal, hex, IPv6) are outside the cluster: probing them
        # without --probe-external would reach the metadata server or the internet.
        for url in ("http://a.svc.attacker.example", "http://evil.svc.cluster.local.attacker.example",
                    "http://localhost:8080", "http://LOCALHOST", "http://2852039166/", "http://0xa9fea9fe/",
                    "http://0x7f000001/", "http://[::ffff:a9fe:a9fe]/", "http://[fd00:ec2::254]/",
                    "http://169.254.169.254/", "http://-svc/", "http://svc_1/", "http://" + "a" * 64 + "/"):
            self.assertFalse(mcp.cluster_local(url), url)
        for url in ("http://finretail-mcp-server:23004/mcp", "http://svc.ns.svc.", "http://SVC.NS.SVC.CLUSTER.LOCAL"):
            self.assertTrue(mcp.cluster_local(url), url)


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
                    # A fixed target: the request's path never goes into a
                    # header (CodeQL py/http-response-splitting).
                    self.send_response(302)
                    self.send_header("Location", f"{redirect_to}/openapi.json")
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

    def test_a_server_named_as_name_dot_namespace_is_asked_at_its_svc_name(self):
        # `finretail-mcp-server.gke-test` matched a Service, but by its shape it
        # could be anywhere, so it is asked as `.svc`, which is cluster-local by
        # shape, and listed under the agent's spelling (the sidecar's, too).
        spec = self.service("spec")
        agent = recorded_agent()
        for var in agent["spec"]["containers"][0]["env"]:
            if var["name"] == "AGENT_MCP_URL":
                var["value"] = "http://finretail-mcp-server.gke-test:23004/mcp"
        pod = mcp_pod("p", self.image(), env={"API_URL": spec.url})
        svc = "http://finretail-mcp-server.gke-test.svc:23004"
        prober = StubSpec({svc: {**DATA_SERVICE_ANSWER, "destination": svc}})
        attribute = self.attributes(agent, [pod], spec=prober, probe_external=False)["http_operations"]
        self.assertEqual(prober.asked, [svc])
        server = self.destination({"http_operations": attribute}, "http://finretail-mcp-server.gke-test:23004")
        self.assertEqual((server["asked_as"], server["via"]), ("http://finretail-mcp-server.gke-test.svc:23004", "service"))
        self.assertIn(f"not asked, outside the cluster (--probe-external asks them): {spec.url}", attribute["note"])
        self.assertEqual(spec.requests, [], "the upstream outside the cluster still isn't asked")

    def test_bare_names_are_asked_in_the_namespace_they_were_written_in(self):
        # gke-scan runs in rail-system, where `finretail-mcp-server` is another
        # Service or none: the server's Service is asked as the .svc name it
        # matched, the server's bare upstream in the server's namespace.
        prober = StubSpec({"http://finretail-data-service.gke-test.svc:28081": DATA_SERVICE_ANSWER})
        attributes = self.attributes(recorded_agent(), [mcp_pod("p", self.image())], spec=prober)
        self.assertEqual(sorted(prober.asked), ["http://finretail-data-service.gke-test.svc:28081",
                                                "http://finretail-mcp-server.gke-test.svc:23004"])
        upstream = self.destination(attributes, "http://finretail-data-service:28081")
        self.assertEqual((upstream["asked_as"], upstream["status"]),
                         ("http://finretail-data-service.gke-test.svc:28081", "ANSWERED"))
        [entry] = attributes["tool_capability_envelope"]["value"]
        self.assertEqual(entry["upstreams"][0]["operations"], 9)

    def test_one_bare_upstream_name_in_two_namespaces_is_two_destinations(self):
        elsewhere = copy.deepcopy(MCP_SERVICE)
        elsewhere["metadata"]["namespace"] = "tools"
        agent = recorded_agent()
        agent["spec"]["containers"][0]["env"].append(
            {"name": "TOOLS_MCP_URL", "value": "http://finretail-mcp-server.tools.svc.cluster.local:23004/mcp"})
        pods = [mcp_pod("a", self.image(), env={"DB_URL": "http://db:5432"}),
                mcp_pod("b", self.image(), namespace="tools", env={"DB_URL": "http://db:5432"})]
        prober = StubSpec({})
        self.attributes(agent, pods, services=[MCP_SERVICE, elsewhere], spec=prober)
        self.assertIn("http://db.gke-test.svc:5432", prober.asked)
        self.assertIn("http://db.tools.svc:5432", prober.asked)
        self.assertNotIn("http://db:5432", prober.asked, "gke-scan never asks a bare name")

    def test_a_servers_mount_path_is_asked_as_the_sidecar_asks_it(self):
        # RC-512: a server behind a context path serves its spec there too.
        class Recording(StubSpec):
            def __init__(self) -> None:
                super().__init__({})
                self.mounts: dict[str, tuple[str, ...]] = {}

            def probe_openapi(self, destination: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
                self.mounts[destination] = tuple(args[1]) if len(args) > 1 else ()
                return super().probe_openapi(destination)

        for url, mounts in (("http://finretail-mcp-server:23004/finretail/mcp", ("/finretail",)),
                            ("http://finretail-mcp-server:23004/mcp", ()),
                            ("http://finretail-mcp-server:23004/sk-" + "a" * 40 + "/mcp", ())):
            agent = recorded_agent()
            for var in agent["spec"]["containers"][0]["env"]:
                if var["name"] == "AGENT_MCP_URL":
                    var["value"] = url
            prober = Recording()
            self.pool = scanner._probe_pool().ProbePool(workers=4)  # a pool keeps its answers: one per case
            self.addCleanup(self.pool.close)
            self.attributes(agent, [mcp_pod("p", self.image(), env={})], spec=prober)
            self.assertEqual(prober.mounts["http://finretail-mcp-server.gke-test.svc:23004"], mounts, url)

    def test_where_each_name_is_asked(self):
        for base, namespace, service, asked in (
                ("http://srv:80", "prod", "srv", "http://srv.prod.svc:80"),
                ("http://srv.prod", "prod", "srv", "http://srv.prod.svc"),
                ("http://srv.prod.svc.cluster.local:8", "prod", "srv", "http://srv.prod.svc.cluster.local:8"),
                ("http://db:5432", "prod", None, "http://db.prod.svc:5432"),
                ("http://metadata/", "prod", None, "http://metadata.prod.svc"),
                ("http://db.other.svc:5432", "prod", None, "http://db.other.svc:5432"),
                ("https://api.example.com", "prod", None, "https://api.example.com"),
                ("http://db.other:5432", "prod", None, "http://db.other:5432"),
                ("http://localhost:8080", "prod", None, "http://localhost:8080")):
            self.assertEqual(mcp.ask_origin(base, namespace, service), asked, base)
        # A bare `metadata` is never asked as written, so GKE's google.internal
        # search domain can't turn it into the metadata server.
        self.assertTrue(mcp.cluster_local(mcp.ask_origin("http://metadata/", "prod")))
        self.assertFalse(mcp.cluster_local("http://localhost:8080"))

    def test_a_name_dot_namespace_upstream_is_still_outside_the_cluster(self):
        # Only a server's own Service gets the .svc spelling: an upstream's name
        # matched no Service, so `api.example` is outside like `github.com`.
        pod = mcp_pod("p", self.image(), env={"API_URL": "http://finretail-data-service.gke-test:28081"})
        prober = StubSpec({})
        attribute = self.attributes(recorded_agent(), [pod], spec=prober, probe_external=False)["http_operations"]
        self.assertNotIn("http://finretail-data-service.gke-test:28081", prober.asked)
        self.assertNotIn("http://finretail-data-service.gke-test.svc:28081", prober.asked)
        self.assertIn("not asked, outside the cluster (--probe-external asks them): "
                      "http://finretail-data-service.gke-test:28081", attribute["note"])

    def test_a_redirect_to_another_host_is_not_followed(self):
        target = self.service("spec")
        redirecting = self.service("redirect", redirect_to=target.url)
        attribute = self.run_with_upstream(redirecting.url, probe_external=True)["http_operations"]
        self.assertNotEqual(attribute["status"], "ANSWERED")
        self.assertTrue(redirecting.requests)
        self.assertEqual(target.requests, [], "the other host is never asked")


def no_env_url(agent: dict[str, Any]) -> dict[str, Any]:
    """The agent with AGENT_MCP_URL left out, so its servers come from its report alone."""
    container = agent["spec"]["containers"][0]
    container["env"] = [var for var in container["env"] if var["name"] != "AGENT_MCP_URL"]
    return agent


class RecordingNetwork:
    """A probe network (probe_net.ProbeNetwork's shape) that records each opener it makes."""

    def __init__(self) -> None:
        self.real = scanner._gke("probe_net").ProbeNetwork()
        self.openers: list[Any] = []

    def opener(self, *handlers: Any) -> Any:
        made = self.real.opener(*handlers)
        self.openers.append(made)
        return made


class DeclaredServersTest(SpecProbeTest):
    """RC-619: gke-scan reads the servers the agent declares (its sidecar
    report's mcp_servers_declared), inside the cluster and out of it."""

    def test_a_declared_server_that_matches_a_service_is_found_without_an_env_url(self):
        declared = [{"name": "finretail", "url": "http://finretail-mcp-server:23004/mcp"}]
        attributes = self.attributes(no_env_url(recorded_agent()), [mcp_pod("p", self.image())], declared=declared)
        [entry] = attributes["tool_capability_envelope"]["value"]
        self.assertEqual((entry["server"], entry["configured_by"]),
                         ("gke-test/finretail-mcp-server", "mcp_servers_declared: finretail"))

    def test_an_external_server_is_asked_by_default_and_its_upstreams_only_with_the_flag(self):
        server, upstream = self.service("spec"), self.service("spec")
        declared = [{"name": "outside", "url": f"{server.url}/mcp"}]
        listings = {server.url: {"image": "r.example/x@sha256:" + "a" * 64, "source": None,
                                 "upstreams": [upstream.url]}}
        attributes = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(), declared=declared,
                                     listings=listings)
        asked = self.destination(attributes, server.url)
        self.assertEqual((asked["status"], asked["via"], asked["servers"]), ("ANSWERED", "external", [server.url]))
        self.assertTrue(server.requests)
        self.assertEqual(upstream.requests, [], "an outside server's upstream waits for --probe-external")
        self.assertIn(f"not asked, outside the cluster (--probe-external asks them): {upstream.url}",
                      attributes["http_operations"]["note"])

    def test_one_origin_declared_twice_is_one_server(self):
        server = self.service("spec")
        declared = [{"name": "a", "url": f"{server.url}/mcp"}, {"name": "b", "url": f"{server.url}/other"}]
        attributes = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(), declared=declared)
        self.assertEqual(attributes["tool_capability_envelope"]["status"], "BLIND")
        self.assertEqual(attributes["tool_capability_envelope"]["note"].count(server.url), 1)

    def test_an_unlisted_external_servers_envelope_is_blind_with_a_note(self):
        server = self.service("spec")
        declared = [{"name": "outside", "url": f"{server.url}/mcp"}]
        envelope = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(),
                                   declared=declared)["tool_capability_envelope"]
        self.assertEqual((envelope["status"], envelope["reason"]), ("BLIND", "NO_SOURCE_ACCESS"))
        self.assertIn(f"{server.url}: {mcp.EXTERNAL_NO_IMAGE_NOTE}", envelope["note"])

    def test_a_listed_external_servers_image_is_read_for_its_envelope(self):
        server = self.service("spec")
        declared = [{"name": "outside", "url": f"{server.url}/mcp"}]
        listings = mcp.parse_external_servers(json.dumps([{"url": server.url, "image": self.image(),
                                                           "source": "github.com/railxia/x@8f9d2ce#mcp-server"}]))
        envelope = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(), declared=declared,
                                   listings=listings)["tool_capability_envelope"]
        self.assertEqual(envelope["status"], "ANSWERED")
        [entry] = envelope["value"]
        self.assertEqual(entry["server"], server.url)
        self.assertEqual([t["tool"] for t in entry["tools"]], [t["tool"] for t in RESEARCH_TOOLS])

    def test_a_network_refusal_is_blind_and_names_spec_targets(self):
        with socket.socket() as sock:   # a port nothing listens on
            sock.bind(("127.0.0.1", 0))
            closed = f"http://127.0.0.1:{sock.getsockname()[1]}"
        declared = [{"name": "outside", "url": f"{closed}/mcp"}]
        attribute = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(),
                                    declared=declared)["http_operations"]
        self.assertEqual((attribute["status"], attribute["reason"]), ("BLIND", "NO_SOURCE_ACCESS"))
        self.assertIn(f"no answer: {closed}", attribute["note"])
        self.assertIn("networkPolicy.specTargets", attribute["note"])
        # Beside a server that answers, the attribute is PARTIAL and the entry says it.
        server = self.service("spec")
        self.pool = scanner._probe_pool().ProbePool(workers=4)
        self.addCleanup(self.pool.close)
        both = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(),
                               declared=declared + [{"name": "up", "url": f"{server.url}/mcp"}])
        self.assertEqual(both["http_operations"]["status"], "PARTIAL")
        self.assertIn("networkPolicy.specTargets", self.destination(both, closed)["note"])

    def test_the_agents_probe_network_carries_every_spec_probe(self):
        server = self.service("spec")
        network = RecordingNetwork()
        attributes = self.attributes(no_env_url(recorded_agent()), [], spec=LoopbackSpec(),
                                     declared=[{"name": "outside", "url": f"{server.url}/mcp"}], network=network)
        self.assertEqual(self.destination(attributes, server.url)["status"], "ANSWERED")
        self.assertEqual(len(network.openers), 1)

    def test_a_declared_value_that_isnt_a_list_of_servers_is_skipped(self):
        for declared in (None, {"finretail": {"url": "http://x"}}, ["http://x"], [{"url": 7}], [{"url": "ftp://x"}]):
            with self.subTest(declared=declared):
                self.assertEqual(mcp.declared_urls(declared), [])


class ExternalListingTest(unittest.TestCase):
    DIGEST = "r.example/proj/mcp@sha256:" + "b" * 64

    def test_entries_are_kept_by_origin(self):
        listings = mcp.parse_external_servers(json.dumps([
            {"url": "https://mcp.example.com/finretail/mcp", "image": self.DIGEST, "source": "github.com/a/b@1",
             "upstreams": ["https://api.example.com/v1"]}]))
        self.assertEqual(listings, {"https://mcp.example.com": {"image": self.DIGEST, "source": "github.com/a/b@1",
                                                                "upstreams": ["https://api.example.com/v1"]}})

    def test_a_malformed_file_or_entry_is_refused(self):
        bad = [
            ("{", "not JSON"),
            ("{}", "a list of entries"),
            ('["x"]', "an object"),
            (json.dumps([{"url": "https://a", "image": DIGEST_PLACEHOLDER, "extra": 1}]), "unknown key"),
            (json.dumps([{"url": "mcp.example.com", "image": DIGEST_PLACEHOLDER}]), "url is an http"),
            (json.dumps([{"url": "https://a", "image": "r.example/x:latest"}]), "by digest"),
            (json.dumps([{"url": "https://a", "image": DIGEST_PLACEHOLDER}] * 2), "listed twice"),
            (json.dumps([{"url": "https://a", "image": DIGEST_PLACEHOLDER, "source": ""}]), "source"),
            (json.dumps([{"url": "https://a", "image": DIGEST_PLACEHOLDER, "upstreams": ["x"]}]), "upstreams"),
        ]
        for text, message in bad:
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, message):
                    mcp.parse_external_servers(text.replace(DIGEST_PLACEHOLDER, self.DIGEST))


DIGEST_PLACEHOLDER = "<digest>"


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

    def test_a_tool_without_a_client_call_doesnt_take_the_next_ones(self):
        result = self.envelope.envelope_from_sources({"dist/tools.js": (
            'server.registerTool("ping", {}, async () => ({ content: [] }));\n'
            'server.registerTool("getQuote", {}, async () => client.getQuote());\n'
            'class Client {\n  async getQuote(s) {\n    return this.get(`/quote/${enc(s)}`);\n  }\n}\n')})
        self.assertEqual(result["tools"], [{"tool": "ping", "calls": []},
                                           {"tool": "getQuote", "calls": [{"method": "GET", "path": "/quote/{s}"}]}])

    def test_a_hostile_file_is_read_in_linear_time(self):
        # The text is the image's, so anyone who can run a pod can shape it;
        # `re` holds the GIL, so a pattern that backtracks quadratically would
        # stall all of gke-scan, not one worker. Each file is at the 512 KiB cap.
        size = layers.MAX_SOURCE_FILE_BYTES
        for name, unit in (("newlines", "\n"), ("blank lines", " \n"), ("registrations", 'registerTool("a",1)\n'),
                           ("open calls", "\na("), ("unclosed bodies", "\na() {"), ("returns", "\na() { return this.get("),
                           ("unclosed paths", "\na() { return this.get(`/x"), ("hosts", "http://a"),
                           ("auth words", "A" * 64 + "\n"), ("imports", "from ")):
            text = unit * (size // len(unit))
            started = time.monotonic()
            self.envelope.envelope_from_sources({"dist/a.js": text, "dist/b.js": text})
            self.assertLess(time.monotonic() - started, 3, name)

    def test_distinct_registrations_are_read_in_linear_time_and_capped(self):
        # Each registration a new name, at the 4 MiB image cap: a dedup that
        # scans the tools kept so far is quadratic in them.
        unit_count = layers.MAX_SOURCE_BYTES // len('registerTool("t000000",1)\n')
        text = "".join(f'registerTool("t{i:06d}",1)\n' for i in range(unit_count))
        started = time.monotonic()
        result = self.envelope.envelope_from_sources({"dist/a.js": text})
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(len(result["tools"]), self.envelope.MAX_TOOLS)
        self.assertEqual(result["tools"][0]["tool"], "t000000", "the first registrations are the ones kept")
        self.assertEqual(result["tools_over_cap"], unit_count - self.envelope.MAX_TOOLS)

    def test_a_hostile_image_cant_make_one_envelope_over_1_mib(self):
        # Counts alone don't bound the size: `\w+` and a host's labels have no
        # length, so one 512 KiB file can be one tool name. Every file here is
        # at the 512 KiB cap, with a name past the cap too.
        size = layers.MAX_SOURCE_FILE_BYTES
        long_name = "n" * 300
        files = {
            f"dist/{long_name}1.js": 'registerTool("' + "t" * (size - 32) + '", {}, () => 1);',
            f"dist/{long_name}2.js": 'registerTool("a", {}, () => client.' + "m" * (size - 64) + "());",
            f"dist/{long_name}3.js": "fetch(x);\nhttps://" + "h" * (size - 32) + ".example.com",
            f"dist/{long_name}4.js": "fetch(x);\n" + "\n".join(
                f"https://{'h' * 200}{i}.example.com" for i in range(size // 220)),
            f"dist/{long_name}5.js": "".join(f'registerTool("{"x" * 900}{i:04d}", {{}}, () => 1);\n'
                                             for i in range(size // 940)),
            f"dist/{long_name}6.js": 'import fs from "fs";\nrequire("child_process");\n' + "a" * (size - 64),
        }
        started = time.monotonic()
        result = self.envelope.envelope_from_sources(files)
        self.assertLess(time.monotonic() - started, 3)
        self.assertLess(len(json.dumps(result)), 1024 * 1024)
        self.assertTrue(all(len(t["tool"]) <= self.envelope.MAX_NAME_CHARS for t in result["tools"]))
        self.assertTrue(all(len(h) <= self.envelope.MAX_HOST_CHARS
                            for entry in result["network_calls"].values() for h in entry["hosts"]))
        self.assertLessEqual(sum(len(e["hosts"]) for e in result["network_calls"].values()), self.envelope.MAX_HOSTS)
        self.assertGreater(result["names_cut"], 0)

    def test_a_key_in_a_route_literal_never_reaches_the_envelope(self):
        # The route is the image's code, so a hardcoded key in it would go to
        # Rail Center as the call's path: the query is dropped and a
        # key-shaped segment is redacted, while the route stays matchable.
        result = self.envelope.envelope_from_sources({"dist/c.js": (
            'registerTool("a", {}, () => client.a());\nregisterTool("b", {}, () => client.b());\n'
            'class C {\n  a() {\n    return this.get("/v1/items?api_key=opaque1234567890");\n  }\n'
            '  b() {\n    return this.post(`/keys/abcd1234efgh5678ijkl9012/rotate#t=opaque1234567890`);\n  }\n}\n')})
        self.assertEqual([t["calls"] for t in result["tools"]],
                         [[{"method": "GET", "path": "/v1/items"}],
                          [{"method": "POST", "path": "/keys/[redacted]/rotate"}]])
        self.assertNotIn("opaque1234567890", json.dumps(result))
        self.assertEqual(self.envelope.uncalled_operations(result["tools"], [{"method": "GET", "path": "/v1/items"}]),
                         [], "a route without its query still matches the spec's operation")

    def test_a_route_is_redacted_by_the_rule_a_url_is(self):
        # DR-295: a letters-and-digits shape test lets all-alphabetic and
        # vendor-shaped keys through, so a route's segments go through the
        # shared asp_redaction rule; a `{parameter}` is a name and is kept.
        for path, listed in (
                ("/k/ghp_" + "a" * 36 + "/x", "/k/[redacted]/x"),
                ("/hooks/sk-live-abc12/x", "/hooks/[redacted]/x"),
                ("/v1/abcdefghijklmnopqrstuvwxyz/x", "/v1/[redacted]/x"),
                ("/k/AKIAIOSFODNN7EXAMPLE/x", "/k/[redacted]/x"),
                ("/x/[abc]/y", "/x/%5Babc%5D/y"),
                ("/api/v1/account/${enc(userAccountIdentifier)}/balance",
                 "/api/v1/account/{userAccountIdentifier}/balance"),
                ("/api/v1/market/quote/${enc(symbol)}", "/api/v1/market/quote/{symbol}"),
                ("/api/v1/broker/buy", "/api/v1/broker/buy")):
            self.assertEqual(self.envelope.route_path(path), listed, path)

    def test_a_long_route_segment_is_redacted_but_still_matches_its_operation(self):
        # A listed route's 20+ character segment is redacted, but what the
        # tool calls is matched on the route as written (as a digest), so a
        # long REST segment isn't reported as uncalled.
        result = self.envelope.envelope_from_sources({"dist/c.js": (
            'registerTool("balance", {}, () => client.balance());\n'
            'class C {\n  balance() {\n    return this.get(`/api/v1/account-balance-summary?x=1`);\n  }\n}\n')})
        self.assertEqual(result["tools"][0]["calls"], [{"method": "GET", "path": "/api/v1/[redacted]"}])
        operations = [{"method": "GET", "path": "/api/v1/account-balance-summary"},
                      {"method": "POST", "path": "/api/v1/account-balance-summary"}]
        self.assertEqual(self.envelope.uncalled_operations(result["tools"], operations, result["called_route_digests"]),
                         [{"method": "POST", "path": "/api/v1/account-balance-summary"}])
        self.assertNotIn("account-balance-summary", json.dumps(result), "the route as written is kept only as a digest")

    def test_hosts_are_capped_per_file(self):
        hosts = [f"https://h{i}.example.com" for i in range(self.envelope.MAX_HOSTS_PER_FILE + 5)]
        result = self.envelope.envelope_from_sources({"dist/c.js": "fetch(x);\n" + "\n".join(hosts)})
        self.assertEqual(len(result["network_calls"]["dist/c.js"]["hosts"]), self.envelope.MAX_HOSTS_PER_FILE)
        self.assertEqual(result["hosts_over_cap"], 5)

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

    def test_a_whiteout_removes_its_target_and_what_is_under_it_only(self):
        present = {p: b"" for p in ("/app/c", "/app/c/d.js", "/app/c-x.js", "/app/c0.js", "/app/cd.js", "/b/e.js")}
        files, _ = layers.sources_across([layers.SourceLayer((present, set(), set(), 0)),
                                          layers.SourceLayer(({}, {"/app/c"}, set(), 0))])
        self.assertEqual(sorted(files), ["/app/c-x.js", "/app/c0.js", "/app/cd.js", "/b/e.js"])
        files, _ = layers.sources_across([layers.SourceLayer((present, set(), set(), 0)),
                                          layers.SourceLayer(({"/b/f.js": b""}, set(), {"/"}, 0))])
        self.assertEqual(sorted(files), ["/b/f.js"], "an opaque root removes what came before, not the layer's own")

    def test_the_merge_grows_with_the_whiteouts_not_their_product_with_the_files(self):
        present = {f"/app/dist/f{i}.js": b"x" for i in range(layers.MAX_SOURCE_FILES)}
        whiteouts = {f"/app/other/{i}" for i in range(200_000)}
        started = time.monotonic()
        files, _ = layers.sources_across([layers.SourceLayer((present, set(), set(), 0)),
                                          layers.SourceLayer(({}, whiteouts, set(whiteouts), 0))])
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(len(files), layers.MAX_SOURCE_FILES)

    def test_whiteout_names_count_against_the_kept_names_cap(self):
        names = {f"app/dist/.wh.f{i}.js": b"" for i in range(5)}
        each = len("/app/dist/f0.js") + layers.ENTRY_OVERHEAD
        layer = layers.source_entries(io.BytesIO(registry_tests.tar(names)), lambda p: True, max_names=5 * each)
        self.assertEqual(layers.source_names_bytes(layer), 5 * each)
        with self.assertRaises(layers.LayerCapExceeded):
            layers.source_entries(io.BytesIO(registry_tests.tar(names)), lambda p: True, max_names=5 * each - 1)
        opaque = {f"app/d{i}/.wh..wh..opq": b"" for i in range(3)}
        with self.assertRaises(layers.LayerCapExceeded):
            layers.source_entries(io.BytesIO(registry_tests.tar(opaque)), lambda p: True, max_names=1)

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
