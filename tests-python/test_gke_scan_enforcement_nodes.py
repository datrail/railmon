"""RC-572: egress_containment checks enforcement on the agent pod's own node.

Against a fake Kubernetes API server on loopback, through gke-scan's real
KubeClient, holding the anetd or calico-node DaemonSet and its pods in
kube-system. The ticket's exit criteria:

* an agent pod on a node with a Ready enforcer pod is allow_list_enforced;
* on a node with no enforcer pod, open;
* on a node whose enforcer pod isn't Ready, or with the pod list refused,
  PARTIAL at open;
* replicas on a covered and an uncovered node give open;
* a node added after the interval's view was read isn't called open from
  that view: it is listed again on its own first.

And through the bundle builder (bundle.py) with the real EnforcementCheck,
whose view is read at most once per interval.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "tools" / "scan"
CENTRAL = SCAN / "gke" / "central_service"
sys.path.insert(0, str(SCAN))


def _load(name: str, path: Path):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


evidence = _load("evidence_bundle", SCAN / "evidence_bundle.py")
kube = _load("gke_scan_kube", CENTRAL / "kube.py")
fields = _load("gke_scan_pod_fields", CENTRAL / "pod_fields.py")
enforcement = _load("gke_scan_enforcement", CENTRAL / "enforcement.py")

B = {"answered": evidence._answered, "partial": evidence._partial, "blind": evidence._blind,
     "absent": evidence._absent}
DNS = {"to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
       "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]}
POLICY = {"metadata": {"name": "agent-egress", "namespace": "agents"},
          "spec": {"podSelector": {"matchLabels": {"app": "agent"}}, "policyTypes": ["Egress"], "egress": [DNS]}}


def daemonset(name: str, labels: dict[str, str]) -> dict[str, Any]:
    return {"metadata": {"name": name, "namespace": "kube-system", "uid": f"uid-ds-{name}"},
            "spec": {"selector": {"matchLabels": labels}},
            "status": {"desiredNumberScheduled": 1, "numberReady": 1}}


def enforcer_pod(ds: dict[str, Any], node: str, ready: bool = True, owned: bool = True) -> dict[str, Any]:
    name = ds["metadata"]["name"]
    return {"metadata": {"name": f"{name}-{node}", "namespace": "kube-system",
                         "labels": dict(ds["spec"]["selector"]["matchLabels"]),
                         "ownerReferences": [{"kind": "DaemonSet", "name": name, "uid": ds["metadata"]["uid"],
                                              "controller": True}] if owned else []},
            "spec": {"nodeName": node, "containers": [{"name": name, "env": [{"name": "SECRET", "value": "x"}]}]},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}


def agent(name: str, node: str | None) -> dict[str, Any]:
    return {"metadata": {"name": name, "namespace": "agents", "uid": f"uid-{name}",
                         "labels": {"app": "agent", "pod-template-hash": "abc123"}},
            "spec": {"containers": [{"name": "agent"}], **({"nodeName": node} if node else {})},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}}


ANETD = daemonset("anetd", {"k8s-app": "cilium"})
CALICO = daemonset("calico-node", {"k8s-app": "calico-node"})


class FakeAPI:
    """DaemonSets by name, and pods listed by label selector, in kube-system."""

    def __init__(self) -> None:
        self.daemonsets: dict[str, dict[str, Any]] = {}
        self.pods: list[dict[str, Any]] = []
        self.refuse_pods = False
        self.requests: list[tuple[str, dict[str, str]]] = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _json(self, code: int, body: Any) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                api.requests.append((parts.path, query))
                if parts.path.startswith("/apis/apps/v1/namespaces/kube-system/daemonsets/"):
                    found = api.daemonsets.get(parts.path.rsplit("/", 1)[1])
                    self._json(200, found) if found else self._json(404, {"kind": "Status", "code": 404})
                elif parts.path == "/api/v1/namespaces/kube-system/pods":
                    if api.refuse_pods:
                        self._json(403, {"kind": "Status", "code": 403, "message": "forbidden"})
                        return
                    wanted = dict(pair.split("=", 1) for pair in query.get("labelSelector", "").split(",") if pair)
                    on = dict(pair.split("=", 1) for pair in query.get("fieldSelector", "").split(",") if pair)
                    items = [p for p in api.pods
                             if all(p["metadata"]["labels"].get(k) == v for k, v in wanted.items())
                             and on.get("spec.nodeName", p["spec"]["nodeName"]) == p["spec"]["nodeName"]]
                    self._json(200, {"kind": "PodList", "metadata": {"resourceVersion": "9"}, "items": items})
                else:
                    self._json(404, {"kind": "Status", "code": 404})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        folder = tempfile.mkdtemp()
        token = Path(folder) / "token"
        token.write_text("gke-scan-token")
        self.client = kube.KubeClient(f"http://127.0.0.1:{self.server.server_address[1]}", str(token),
                                      str(Path(folder) / "ca.crt"), sleep=lambda seconds: None)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class NodeCase(unittest.TestCase):
    def setUp(self) -> None:
        self.api = FakeAPI()
        self.addCleanup(self.api.close)

    def egress(self, *pods: dict[str, Any]) -> dict[str, Any]:
        view = enforcement.node_view(self.api.client)
        attribute = fields.egress_containment_attribute(list(pods), [POLICY], view.for_node, B)
        bundle = {"bundle_version": 1, "bundle_id": "b", "host_id": "gke-test", "sandbox_name": "agents/agent",
                  "collected_at": "2026-12-01T10:00:00Z", "rule_pack_version": evidence.RULE_PACK_VERSION,
                  "inputs_attempted": {"runtime": {"attempted": False, "reason": "NO_SOURCE_ACCESS"},
                                       "image": {"attempted": False, "reason": "NO_SOURCE_ACCESS"},
                                       "manifest": {"attempted": True, "reached": True},
                                       "repo": {"attempted": False, "reason": "NOT_FIRST_PARTY"}},
                  "attestations": [],
                  "attributes": {"egress_containment": {**attribute, **(
                      {"authored_by": "platform"} if attribute["status"] in ("ANSWERED", "PARTIAL") else {})}}}
        evidence.verify_bundle(bundle)
        return attribute


class ExitCriteriaTest(NodeCase):
    def test_a_node_with_a_ready_enforcer_pod_is_allow_list_enforced(self):
        for ds in (ANETD, CALICO):
            with self.subTest(enforcer=ds["metadata"]["name"]):
                self.api.daemonsets = {ds["metadata"]["name"]: ds}
                self.api.pods = [enforcer_pod(ds, "node-a")]
                attribute = self.egress(agent("agent-1", "node-a"))
                self.assertEqual((attribute["status"], attribute["value"]["level"]),
                                 ("ANSWERED", "allow_list_enforced"))
                observed = attribute["value"]["observations"]["enforcement"]
                self.assertEqual((observed["enforced"], observed["by"]), (True, ds["metadata"]["name"]))
                self.assertIn("node-a", observed["detail"])

    def test_a_node_with_no_enforcer_pod_is_open(self):
        self.api.daemonsets = {"calico-node": CALICO}
        self.api.pods = [enforcer_pod(CALICO, "node-a")]  # a pool part way through enabling network policy
        attribute = self.egress(agent("agent-1", "node-b"))
        self.assertEqual((attribute["status"], attribute["value"]["level"], attribute["value"]["contained"]),
                         ("ANSWERED", "open", False))
        self.assertEqual(attribute["value"]["observations"]["enforcement"]["enforced"], False)
        self.assertIn("no calico-node pod on node node-b", attribute["value"]["reasons"][0])

    def test_a_node_whose_enforcer_pod_isnt_ready_is_partial_at_open(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a", ready=False)]
        attribute = self.egress(agent("agent-1", "node-a"))
        self.assertEqual((attribute["status"], attribute["reason"], attribute["value"]["level"]),
                         ("PARTIAL", "NO_SOURCE_ACCESS", "open"))
        self.assertIn("isn't Ready", attribute["note"])

    def test_the_pod_list_refused_is_partial_at_open(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a")]
        self.api.refuse_pods = True
        attribute = self.egress(agent("agent-1", "node-a"))
        self.assertEqual((attribute["status"], attribute["value"]["level"]), ("PARTIAL", "open"))
        self.assertIn("may not list pods in kube-system", attribute["note"])

    def test_replicas_on_a_covered_and_an_uncovered_node_give_open(self):
        self.api.daemonsets = {"calico-node": CALICO}
        self.api.pods = [enforcer_pod(CALICO, "node-a")]
        attribute = self.egress(agent("agent-1", "node-a"), agent("agent-2", "node-b"))
        self.assertEqual((attribute["status"], attribute["value"]["level"]), ("ANSWERED", "open"))
        self.assertIn("this is agent-2's, on node node-b, the least contained", attribute["note"])
        self.assertIn("agent-1 on node-a: allow_list_enforced", attribute["note"])


class NodeViewTest(NodeCase):
    def test_only_the_enforcers_own_pods_are_asked_for_and_counted(self):
        self.api.daemonsets = {"anetd": ANETD}
        stray = enforcer_pod(ANETD, "node-b", owned=False)  # the right labels, someone else's pod
        self.api.pods = [enforcer_pod(ANETD, "node-a"), stray]
        view = enforcement.node_view(self.api.client)
        self.assertEqual(sorted(view.nodes), ["node-a"])
        self.assertEqual(view.for_node("node-b")["enforced"], False)
        pod_lists = [q for path, q in self.api.requests if path.endswith("/kube-system/pods")]
        self.assertEqual(pod_lists, [{"labelSelector": "k8s-app=cilium"}])
        self.assertNotIn("SECRET", json.dumps([vars(p) for ps in view.nodes.values() for p in ps]))

    def test_no_enforcer_daemonset_at_all_is_not_enforced(self):
        attribute = self.egress(agent("agent-1", "node-a"))
        self.assertEqual((attribute["status"], attribute["value"]["level"]), ("ANSWERED", "open"))
        self.assertEqual([path for path, _ in self.api.requests if path.endswith("/pods")], [])

    def test_a_pod_not_on_a_node_yet_is_unknown(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a")]
        self.assertIsNone(enforcement.node_view(self.api.client).for_node(None)["enforced"])

    def test_anetd_is_preferred_where_both_run(self):
        self.api.daemonsets = {"anetd": ANETD, "calico-node": CALICO}
        self.api.pods = [enforcer_pod(CALICO, "node-a"), enforcer_pod(ANETD, "node-a")]
        self.assertEqual(enforcement.node_view(self.api.client).for_node("node-a")["by"], "anetd")

    def test_the_view_is_read_once_an_interval_and_a_failure_isnt_kept(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a")]
        now = [0.0]
        check = enforcement.EnforcementCheck(self.api.client, 3600, clock=lambda: now[0])
        self.api.refuse_pods = True
        self.assertIsNone(check.for_node("node-a")["enforced"])
        self.api.refuse_pods = False
        self.assertTrue(check.for_node("node-a")["enforced"], "a refused list is tried again")
        lists = len(self.api.requests)
        now[0] += 3599
        check.for_node("node-a")
        self.assertEqual(len(self.api.requests), lists, "kept for the interval")
        now[0] += 1
        check.for_node("node-a")
        self.assertGreater(len(self.api.requests), lists)

    def pod_lists(self) -> list[dict[str, str]]:
        return [q for path, q in self.api.requests if path.endswith("/kube-system/pods")]

    def test_a_node_added_after_the_view_was_read_is_listed_again_not_called_open(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a")]
        now = [0.0]
        check = enforcement.EnforcementCheck(self.api.client, 3600, clock=lambda: now[0])
        self.assertTrue(check.for_node("node-a")["enforced"])
        # The autoscaler adds node-b, and anetd starts there, inside the interval.
        self.api.pods.append(enforcer_pod(ANETD, "node-b"))
        now[0] += 60
        answer = check.for_node("node-b")
        self.assertEqual((answer["enforced"], answer["by"]), (True, "anetd"), answer)
        self.assertEqual(self.pod_lists()[-1], {"labelSelector": "k8s-app=cilium",
                                                "fieldSelector": "spec.nodeName=node-b"})
        lists = len(self.pod_lists())
        self.assertTrue(check.for_node("node-b")["enforced"])
        self.assertEqual(len(self.pod_lists()), lists, "what the node's own list found is kept")

    def test_a_node_with_none_is_open_after_its_own_list_and_listed_once_an_interval(self):
        self.api.daemonsets = {"calico-node": CALICO}
        self.api.pods = [enforcer_pod(CALICO, "node-a")]
        now = [0.0]
        check = enforcement.EnforcementCheck(self.api.client, 3600, clock=lambda: now[0])
        check.for_node("node-a")
        self.assertIs(check.for_node("node-b")["enforced"], False)
        self.assertEqual(self.pod_lists()[-1]["fieldSelector"], "spec.nodeName=node-b")
        lists = len(self.pod_lists())
        now[0] += 3599
        self.assertIs(check.for_node("node-b")["enforced"], False)
        self.assertEqual(len(self.pod_lists()), lists, "listed once an interval")

    def test_a_node_whose_own_list_is_refused_is_unknown_not_open(self):
        self.api.daemonsets = {"anetd": ANETD}
        self.api.pods = [enforcer_pod(ANETD, "node-a")]
        check = enforcement.EnforcementCheck(self.api.client, 3600, clock=lambda: 0.0)
        check.for_node("node-a")
        self.api.refuse_pods = True
        self.assertIsNone(check.for_node("node-b")["enforced"])
        self.api.refuse_pods = False
        self.api.pods.append(enforcer_pod(ANETD, "node-b"))
        self.assertTrue(check.for_node("node-b")["enforced"], "a refused list is tried again")


class BuilderTest(NodeCase):
    """The bundle builder takes each Ready pod's own node (bundle.py)."""

    def test_two_replicas_one_on_an_uncovered_node(self):
        bundle_mod = _load("gke_scan_bundle", CENTRAL / "bundle.py")
        reports_mod = _load("gke_scan_reports", CENTRAL / "reports.py")
        reader_mod = _load("gke_scan_cluster_reader", CENTRAL / "cluster_reader.py")
        scanner = _load("scan_agent_environment", SCAN / "scan_agent_environment.py")
        self.api.daemonsets = {"calico-node": CALICO}
        self.api.pods = [enforcer_pod(CALICO, "node-a")]
        pods = [agent("agent-abc123-aaaaa", "node-a"), agent("agent-abc123-bbbbb", "node-b")]
        for pod in pods:
            pod["metadata"]["creationTimestamp"] = "2026-12-01T09:00:00Z"
            pod["spec"]["containers"][0]["image"] = "registry.example.com/agent:1"
            pod["status"]["containerStatuses"] = [{"name": "agent",
                                                   "imageID": "registry.example.com/agent@sha256:" + "a" * 64}]
            pod["metadata"]["labels"]["rail.datrail.io/agent-type"] = "service"

        class Reader:
            def workload_pods(self, workload):
                return pods

            def objects(self, store):
                return {reader_mod.NETWORK_POLICIES: [POLICY],
                        reader_mod.NAMESPACES: [{"metadata": {"name": "agents"}}]}.get(store, [])

        check = enforcement.EnforcementCheck(self.api.client, 3600)
        builder = bundle_mod.BundleBuilder("gke-test", Reader(), reports_mod.ReportStore(3600), scanner,
                                           bundle_mod.Sources(enforcement=check), registry_access=False,
                                           register_without_sidecar=True)
        outcome = builder.build("agents/agent")
        self.assertEqual(outcome.action, "send", outcome.detail)
        attribute = outcome.bundle["attributes"]["egress_containment"]
        self.assertEqual((attribute["status"], attribute["value"]["level"]), ("ANSWERED", "open"))
        self.assertIn("agent-abc123-bbbbb", attribute["note"])
        lists = [q for path, q in self.api.requests if path.endswith("/kube-system/pods")]
        self.assertEqual(lists, [{"labelSelector": "k8s-app=calico-node"},
                                 {"labelSelector": "k8s-app=calico-node", "fieldSelector": "spec.nodeName=node-b"}],
                         "the interval's view, then node-b, which has no enforcer pod in it, on its own")
        builder.build("agents/agent")
        self.assertEqual(sum(1 for path, _ in self.api.requests if path.endswith("/kube-system/pods")), 2,
                         "kept for the interval: not one list per build or per replica")


if __name__ == "__main__":
    unittest.main()
