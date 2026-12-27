"""RC-555: gke-scan merges a workload's cluster view with one pod's sidecar
report into one verified v1 bundle (bundle.py), keeps sidecar reports
(reports.py), and builds on change and interval (scheduler.py).

The ticket's exit criteria, by test class:

* RolloutTest: a rollout reports the new revision only once it has a Ready
  pod with a report; a stuck rollout keeps the old revision with a note.
* InstanceTest: a pod without a sidecar shows has_sidecar false.
* MergeTest: each attribute comes from its source and the other's copy is
  ignored; http_operations from both is merged by destination, the newer
  kept for a shared one.
* ReplicaTest: with two replicas, the in-pod view is the newest report on
  the newest revision, a replica that differs adds a note naming it, and
  agent_instance names the chosen pod.
* SendTest: a workload with sidecar pods and no current report sends
  nothing; a labeled workload with no sidecar sends a cluster-only bundle
  only with --register-without-sidecar; an unlabeled one sends nothing.
* RecordedTest and InvalidTest: every recorded workload's bundle passes
  verify_bundle, and an invalid bundle is not sent.
* SchedulerTest, with a fake clock: a rollout burst gives one build; a
  sidecar report or a Service change rebuilds the workloads it affects;
  interval resends happen; scaling to zero, a sidecar silent for two
  intervals, or a stale API copy stops delivery.
* FirstBuildsTest: four first builds at once, in a fresh interpreter, each
  send, and a build loads no module on its own thread.
* ShutdownTest: after stop nothing starts, drain waits for a build in flight
  and counts one past the grace, and a build on its daemon thread doesn't
  hold the process open.

The sidecar's report is a real pod-mode bundle: the scanner runs once in pod
mode, against the test bed's recorded gke-test pod's downward API values,
and each test's reports are copies of it keyed to their pods.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCAN = ROOT / "app" / "scan"
CENTRAL = SCAN / "gke" / "central_service"
FIXTURES = ROOT / "tests" / "unit" / "fixtures" / "gke-scan"
CLUSTERS = ("gke-test", "gke-auto", "gke-sandbox")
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


scanner = _load("scan_agent_environment", SCAN / "scan_agent_environment.py")
evidence = _load("evidence_bundle", SCAN / "evidence_bundle.py")
bundle_mod = _load("gke_scan_bundle", CENTRAL / "bundle.py")
reports_mod = _load("gke_scan_reports", CENTRAL / "reports.py")
scheduler_mod = _load("gke_scan_scheduler", CENTRAL / "scheduler.py")
reader_mod = _load("gke_scan_cluster_reader", CENTRAL / "cluster_reader.py")
mcp = _load("gke_scan_mcp_servers", CENTRAL / "mcp_servers.py")
image_fields_mod = _load("gke_scan_image_fields", CENTRAL / "image_fields.py")
registry_mod = _load("gke_scan_registry", CENTRAL / "registry.py")

CLUSTER = "gke-test"
NAMESPACE = "agents"
WORKLOAD = f"{NAMESPACE}/agent"
OLD, NEW = "6d9f8c7b5", "7f8e9d0c1"
SIDECAR = {"name": "rail-scan", "image": "registry.example.com/railmon:1", "args": ["scan", "--mode", "pod"]}
REPORT_TEMPLATE: dict[str, Any] = {}


def setUpModule():
    """One real pod-mode scan, the report every test's reports copy."""
    tmp = Path(tempfile.mkdtemp())
    try:
        (tmp / "podinfo").mkdir()
        (tmp / "home").mkdir()
        (tmp / "config").mkdir()
        (tmp / "podinfo" / "labels").write_text(f'app="agent"\npod-template-hash="{OLD}"\n')
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("RAIL_", "GCE_", "POD_", "GIT_")) and key not in ("NODE_NAME", "USER", "LOGNAME")}
        env.update(HOME=str(tmp / "home"), RAIL_POD_INFO_DIR=str(tmp / "podinfo"), POD_NAME=f"agent-{OLD}-aaaaa",
                   POD_NAMESPACE=NAMESPACE, POD_UID=f"uid-agent-{OLD}-aaaaa", NODE_NAME="node-a",
                   RAIL_OWNER="support-platform", RAIL_AGENT_TYPE="service")
        proc = subprocess.run(
            [sys.executable, str(SCAN / "scan_agent_environment.py"), "--mode", "pod", "--config-path",
             str(tmp / "config"), "--feature-output", str(tmp / "features.json"), "--evidence-bundle-output",
             str(tmp / "bundle.json"), "--output", str(tmp / "payload.json"), "--host-id", CLUSTER],
            cwd=tmp, capture_output=True, text=True, env=env, timeout=120)
        assert proc.returncode == 0, proc.stderr
        REPORT_TEMPLATE.update(json.loads((tmp / "bundle.json").read_text()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── the cluster's objects ───────────────────────────────────────────────────

def make_pod(name: str, revision: str = OLD, created: str = "2026-11-30T10:00:00Z", ready: bool = True,
             sidecar: bool = True, labels: dict[str, str] | None = None, digest: str = "a" * 64,
             node: str | None = "node-a", namespace: str = NAMESPACE) -> dict[str, Any]:
    containers = [{"name": "agent", "image": "registry.example.com/agent:1",
                   "ports": [{"containerPort": 8080, "protocol": "TCP"}]}]
    if sidecar:
        containers.append(dict(SIDECAR))
    return {
        "metadata": {"name": name, "namespace": namespace, "uid": f"uid-{name}", "creationTimestamp": created,
                     "labels": {"app": "agent", "pod-template-hash": revision, "rail.datrail.io/scan": "true",
                                **(labels or {})}},
        "spec": {"containers": containers, **({"nodeName": node} if node else {})},
        "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                   "containerStatuses": [{"name": c["name"], "imageID": f"registry.example.com/agent@sha256:{digest}"}
                                         for c in containers]},
    }


def namespace_obj(owner: str | None = "team-a") -> dict[str, Any]:
    return {"metadata": {"name": NAMESPACE, "labels": {"rail.datrail.io/owner": owner} if owner else {}}}


SERVICE = {"metadata": {"name": "agent-gateway", "namespace": NAMESPACE},
           "spec": {"type": "ClusterIP", "selector": {"app": "agent"}, "ports": [{"port": 8080, "targetPort": 8080}]}}


class FakeReader:
    """The cluster reader's reads: pods keyed by their app label."""

    def __init__(self, pods: list[dict[str, Any]], services=(SERVICE,), policies=(), claims=(),
                 namespaces=None, mcp_servers=()):
        self.pods = list(pods)
        self.stores = {reader_mod.SERVICES: list(services), reader_mod.NETWORK_POLICIES: list(policies),
                       reader_mod.CLAIMS: list(claims), reader_mod.MCP_SERVERS: list(mcp_servers),
                       reader_mod.NAMESPACES: list(namespaces if namespaces is not None else [namespace_obj()])}
        self.age: float | None = 0.0

    def workload_of(self, pod):
        return f"{pod['metadata']['namespace']}/{pod['metadata']['labels']['app']}"

    def workload_pods(self, workload):
        return [p for p in self.pods if self.workload_of(p) == workload]

    def objects(self, store):
        return self.pods if store == reader_mod.AGENT_PODS else list(self.stores[store])

    def copy_age(self, namespace):
        return self.age


class Enforced:
    def current(self):
        return {"enforced": True, "by": "anetd", "detail": "GKE Dataplane V2: DaemonSet anetd in kube-system"}


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def report_for(pod: dict[str, Any], change=None) -> dict[str, Any]:
    """The template report, keyed to `pod` as its sidecar would key it."""
    report = copy.deepcopy(REPORT_TEMPLATE)
    report["sandbox_name"] = WORKLOAD
    meta = pod["metadata"]
    report["attributes"]["agent_instance"]["value"] = {"pod": {"name": meta["name"], "uid": meta["uid"],
                                                               "node": pod["spec"].get("nodeName", "node-a")}}
    if change:
        change(report["attributes"])
    return report


class BuildCase(unittest.TestCase):
    sidecar_interval = 3600

    def setUp(self):
        self.clock = Clock()
        self.changes: list[set[str]] = []
        self.store = reports_mod.ReportStore(self.sidecar_interval, clock=self.clock, on_change=self.changes.append)

    def builder(self, reader: FakeReader, register_without_sidecar: bool = False, **kw: Any):
        sources = bundle_mod.Sources(enforcement=Enforced())
        return bundle_mod.BundleBuilder(CLUSTER, reader, self.store, scanner, sources, registry_access=False,
                                        register_without_sidecar=register_without_sidecar, clock=self.clock, **kw)

    def report(self, pod: dict[str, Any], change=None, at: float | None = None):
        if at is not None:
            saved, self.clock.now = self.clock.now, at
        kept = self.store.put(pod["metadata"]["uid"], NAMESPACE, pod["metadata"]["name"], WORKLOAD,
                              report_for(pod, change))
        if at is not None:
            self.clock.now = saved
        return kept

    def build(self, reader: FakeReader, **kw: Any):
        outcome = self.builder(reader, **kw).build(WORKLOAD)
        if outcome.action == "send":
            evidence.verify_bundle(outcome.bundle)
            self.assertEqual(json.loads(outcome.data), outcome.bundle)
        return outcome

    def attrs(self, outcome) -> dict[str, Any]:
        return outcome.bundle["attributes"]


# ── the exit criteria ───────────────────────────────────────────────────────

class RolloutTest(BuildCase):
    def test_the_new_revision_is_reported_only_once_it_has_a_ready_pod_with_a_report(self):
        old = make_pod(f"agent-{OLD}-aaaaa", OLD, "2026-11-30T09:00:00Z")
        new = make_pod(f"agent-{NEW}-bbbbb", NEW, "2026-11-30T10:00:00Z", digest="b" * 64, ready=False)
        self.report(old)
        reader = FakeReader([old, new])
        outcome = self.build(reader)
        self.assertEqual(outcome.action, "send")
        self.assertEqual(self.attrs(outcome)["image_digest"]["value"], "sha256:" + "a" * 64)
        self.assertEqual(self.attrs(outcome)["agent_instance"]["value"]["in_pod_view_from"], old["metadata"]["name"])

        # Ready, but no report yet: still the old revision.
        reader.pods[1] = new = make_pod(f"agent-{NEW}-bbbbb", NEW, "2026-11-30T10:00:00Z", digest="b" * 64)
        self.assertEqual(self.attrs(self.build(reader))["image_digest"]["value"], "sha256:" + "a" * 64)

        self.report(new)
        outcome = self.build(reader)
        self.assertEqual(self.attrs(outcome)["image_digest"]["value"], "sha256:" + "b" * 64)
        self.assertNotIn("newer revision", self.attrs(outcome)["image_digest"].get("note", ""))
        self.assertEqual(self.attrs(outcome)["agent_instance"]["value"]["in_pod_view_from"], new["metadata"]["name"])

    def test_a_stuck_rollout_keeps_the_old_revision_with_a_note(self):
        old = make_pod(f"agent-{OLD}-aaaaa", OLD, "2026-11-30T09:00:00Z")
        stuck = make_pod(f"agent-{NEW}-bbbbb", NEW, "2026-11-30T10:00:00Z", digest="b" * 64, ready=False)
        self.report(old)
        self.report(stuck)  # a report, but the pod never got Ready
        image = self.attrs(self.build(FakeReader([old, stuck])))["image_digest"]
        self.assertEqual(image["value"], "sha256:" + "a" * 64)
        self.assertIn(f"so this is revision {OLD}'s", image["note"])
        self.assertIn(f"revision {NEW}: agent-{NEW}-bbbbb", image["note"])


class InstanceTest(BuildCase):
    def test_a_pod_without_a_sidecar_shows_has_sidecar_false(self):
        with_sidecar = make_pod(f"agent-{OLD}-aaaaa")
        without = make_pod(f"agent-{OLD}-ccccc", sidecar=False, node="node-b")
        self.report(with_sidecar)
        outcome = self.build(FakeReader([with_sidecar, without]))
        value = self.attrs(outcome)["agent_instance"]["value"]
        self.assertEqual({p["name"]: p["has_sidecar"] for p in value["pods"]},
                         {with_sidecar["metadata"]["name"]: True, without["metadata"]["name"]: False})
        listed = next(p for p in value["pods"] if p["name"] == without["metadata"]["name"])
        self.assertEqual(listed, {"name": without["metadata"]["name"], "uid": without["metadata"]["uid"],
                                  "node": "node-b", "revision": OLD, "ready": True, "has_sidecar": False})
        self.assertEqual((outcome.pods, outcome.no_sidecar), (2, 1))
        self.assertEqual(self.attrs(outcome)["agent_instance"]["authored_by"], "platform")


class MergeTest(BuildCase):
    def test_each_attribute_comes_from_its_source_and_the_others_copy_is_ignored(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")

        def lying(attributes):
            # The report's own copy of a cluster field, and a cluster field
            # the sidecar doesn't collect: neither is used.
            attributes["image_digest"] = evidence._answered("sha256:" + "f" * 64, "observed", authored_by="subject")
            attributes["declared_ports"] = evidence._answered([{"port": 1, "protocol": "TCP"}], "declared",
                                                              authored_by="subject")
            attributes["harness_identity"] = evidence._answered("openclaw/2026.11.1", "declared",
                                                                authored_by="subject", method="the harness's package")

        self.report(pod, lying)
        outcome = self.build(FakeReader([pod]))
        attributes = self.attrs(outcome)
        self.assertEqual(attributes["image_digest"]["value"], "sha256:" + "a" * 64)
        self.assertEqual(attributes["image_digest"]["authored_by"], "platform")
        self.assertEqual(attributes["declared_ports"]["value"], [{"port": 8080, "protocol": "TCP"}])
        self.assertEqual(attributes["services_exposing_agent"]["value"][0]["name"], "agent-gateway")
        self.assertEqual(attributes["sandbox_network_policy"]["status"], "ANSWERED")
        self.assertEqual(attributes["egress_containment"]["status"], "ANSWERED")
        # In-pod attributes are the report's, as it sent them.
        self.assertEqual(attributes["harness_identity"]["value"], "openclaw/2026.11.1")
        for name in ("agent_type", "deployment", "skills_inventory", "tool_schemas", "container_identity"):
            self.assertEqual(attributes[name], REPORT_TEMPLATE["attributes"][name], name)
        # The envelope is gke-scan's.
        self.assertEqual(outcome.bundle["host_id"], CLUSTER)
        self.assertEqual(outcome.bundle["sandbox_name"], WORKLOAD)
        self.assertNotEqual(outcome.bundle["bundle_id"], REPORT_TEMPLATE["bundle_id"])
        self.assertEqual(outcome.bundle["rule_pack_version"], evidence.RULE_PACK_VERSION)
        # DR-366: the URL redaction rule gke-scan's own values passed.
        self.assertEqual(outcome.bundle["redaction_version"], scanner._asp_redaction.REDACTION_VERSION)
        self.assertEqual(outcome.bundle["inputs_attempted"]["runtime"], REPORT_TEMPLATE["inputs_attempted"]["runtime"])
        self.assertEqual(outcome.bundle["inputs_attempted"]["image"],
                         {"attempted": False, "reason": "NO_SOURCE_ACCESS"}, "--no-registry-access")
        # Every gke-scan field with a value is authored by the platform, or externally.
        for name in bundle_mod.CLUSTER_ATTRIBUTES:
            attribute = attributes[name]
            if attribute["status"] in ("ANSWERED", "PARTIAL"):
                self.assertEqual(attribute["authored_by"],
                                 "external" if name in ("http_operations", "tool_capability_envelope") else "platform",
                                 name)
            else:
                self.assertNotIn("authored_by", attribute, name)

    def test_the_sidecars_sanitization_statement_is_merged_as_it_sent_it(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod)
        statement = self.attrs(self.build(FakeReader([pod])))["sanitization"]
        self.assertEqual(statement, REPORT_TEMPLATE["attributes"]["sanitization"])
        self.assertEqual(statement["value"]["mode"], "policy")

    def test_a_report_with_no_statement_is_merged_saying_what_it_passed_is_not_known(self):
        # A sidecar whose RailMon writes no statement, under a gke-scan that
        # puts its own pack on the bundle: the bundle still has the attribute.
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod, lambda attributes: attributes.pop("sanitization"))
        outcome = self.build(FakeReader([pod]))
        statement = self.attrs(outcome)["sanitization"]
        self.assertEqual((statement["status"], statement["reason"], statement["value"]),
                         ("BLIND", "NOT_COLLECTED_BY_PACK", None))
        self.assertEqual(statement["note"], bundle_mod.NO_STATEMENT_NOTE)
        self.assertEqual(outcome.bundle["rule_pack_version"], evidence.RULE_PACK_VERSION)

    def test_owner_and_framework_identity_are_the_reports_unless_it_has_none(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod)
        attributes = self.attrs(self.build(FakeReader([pod])))
        self.assertEqual(attributes["owner"], REPORT_TEMPLATE["attributes"]["owner"])
        self.assertEqual(attributes["owner"]["value"]["owner"], "support-platform")

        def no_owner(attributes):
            attributes["owner"] = evidence._blind("NO_SOURCE_ACCESS", "declared", note="no RAIL_OWNER")

        self.report(pod, no_owner)
        owner = self.attrs(self.build(FakeReader([pod])))["owner"]
        self.assertEqual(owner["value"], {"owner": "team-a", "source": "namespace label"})
        self.assertEqual(owner["authored_by"], "platform")
        self.assertIn("from gke-scan: the sidecar had none (BLIND, NO_SOURCE_ACCESS)", owner["note"])

        # Neither has one: the report's stays, with its own reason.
        self.report(pod, no_owner)
        owner = self.attrs(self.build(FakeReader([pod], namespaces=[namespace_obj(None)])))["owner"]
        self.assertEqual(owner["status"], "BLIND")
        self.assertEqual(owner["note"], "no RAIL_OWNER")

    def test_http_operations_from_both_are_merged_by_destination_the_newer_kept_for_a_shared_one(self):
        spec = scanner._spec_probe()
        b = bundle_mod.builders()

        def entry(destination, status="ANSWERED", ops=("GET /a",), **extra):
            item = {"destination": destination, "status": status, **extra}
            if status in ("ANSWERED", "PARTIAL"):
                item.update(spec_path="/openapi.json", operations=[
                    {"method": op.split()[0], "path": op.split()[1]} for op in ops])
            return item

        sidecar = evidence._answered([entry("http://mcp.agents.svc:8080", ops=("GET /old",)),
                                      entry("https://api.example.com", ops=("GET /ext",))],
                                     "declared", authored_by="external")
        cluster = evidence._answered([entry("http://mcp.agents.svc:8080", ops=("GET /new",)),
                                      entry("http://data.agents.svc:9090", ops=("POST /rows",))],
                                     "declared", authored_by="external")
        merged = bundle_mod.merge_http_operations(sidecar, 100.0, cluster, 200.0, 1, spec, b)
        by = {e["destination"]: e for e in merged["value"]}
        self.assertEqual(sorted(by), ["http://data.agents.svc:9090", "http://mcp.agents.svc:8080",
                                      "https://api.example.com"])
        self.assertEqual(by["http://mcp.agents.svc:8080"]["operations"], [{"method": "GET", "path": "/new"}])
        self.assertEqual((merged["status"], merged["tier"], merged["authored_by"]),
                         ("ANSWERED", "interrogated", "external"))
        self.assertEqual(merged["method"], bundle_mod.HTTP_OPERATIONS_METHOD)

        # The sidecar's is newer here: its operations win.
        merged = bundle_mod.merge_http_operations(sidecar, 300.0, cluster, 200.0, 1, spec, b)
        self.assertEqual({e["destination"]: e for e in merged["value"]}["http://mcp.agents.svc:8080"]["operations"],
                         [{"method": "GET", "path": "/old"}])

        # A newer one that got no answer doesn't replace one that served a
        # spec: the merged status is the better of the two.
        cluster = evidence._blind("NO_SOURCE_ACCESS", "declared")
        cluster["value"] = [entry("http://mcp.agents.svc:8080", "BLIND", reason="NO_SOURCE_ACCESS", note="no answer")]
        merged = bundle_mod.merge_http_operations(sidecar, 100.0, cluster, 200.0, 1, spec, b)
        shared = {e["destination"]: e for e in merged["value"]}["http://mcp.agents.svc:8080"]
        self.assertEqual((shared["status"], shared["operations"]), ("ANSWERED", [{"method": "GET", "path": "/old"}]))
        self.assertEqual(merged["status"], "ANSWERED")

        # Neither has a destination: the better answer of the two.
        absent = evidence._absent("x", "declared", note=mcp.NO_SERVER_NOTE)
        blind = evidence._blind("NOT_COLLECTED_BY_PACK", "declared")
        merged = bundle_mod.merge_http_operations(blind, 100.0, absent, 200.0, 0, spec, b)
        self.assertEqual((merged["status"], merged["note"]), ("ABSENT", mcp.NO_SERVER_NOTE))

        # Unless the sidecar's BLIND names a gap: a server it found that
        # needs a credential, or didn't answer, isn't made ABSENT by
        # gke-scan finding none in the cluster (the kind suite's mcp-locked
        # and mcp-unreachable), whichever is newer.
        for reason, note in (("PRIVATE_STORE", "needs a credential, not public: http://mcp-locked:8080"),
                             ("NO_SOURCE_ACCESS", "no answer: http://mcp-nowhere:8080")):
            gap = evidence._blind(reason, "declared", note=note)
            for sidecar_at in (100.0, 300.0):
                merged = bundle_mod.merge_http_operations(gap, sidecar_at, absent, 200.0, 0, spec, b)
                self.assertEqual((merged["status"], merged["reason"], merged["note"]), ("BLIND", reason, note))
                self.assertEqual((merged["tier"], merged["method"]),
                                 ("interrogated", bundle_mod.HTTP_OPERATIONS_METHOD))

    def test_a_skipped_external_destination_the_sidecar_answered_is_the_sidecars(self):
        spec = scanner._spec_probe()
        b = bundle_mod.builders()
        skipped = {"destination": "https://api.example.com", "status": "BLIND", "reason": "NOT_COLLECTED_BY_PACK",
                   "note": "outside the cluster: asked only with --probe-external"}
        cluster = evidence._blind("NOT_COLLECTED_BY_PACK", "declared")
        cluster["value"] = [skipped]
        sidecar = evidence._answered([{"destination": "https://api.example.com", "status": "ANSWERED",
                                       "spec_path": "/openapi.json", "operations": [{"method": "GET", "path": "/x"}]}],
                                     "declared", authored_by="external")
        merged = bundle_mod.merge_http_operations(sidecar, 100.0, cluster, 200.0, 1, spec, b)
        self.assertEqual(merged["status"], "ANSWERED")
        self.assertNotIn("not asked", merged.get("note", ""))


class ReplicaTest(BuildCase):
    def test_the_newest_report_on_the_newest_revision_and_a_differing_replica_is_named(self):
        first = make_pod(f"agent-{NEW}-aaaaa", NEW, "2026-11-30T10:00:00Z")
        second = make_pod(f"agent-{NEW}-bbbbb", NEW, "2026-11-30T10:00:05Z", node="node-b")
        older_revision = make_pod(f"agent-{OLD}-zzzzz", OLD, "2026-11-30T08:00:00Z")
        self.report(older_revision, at=self.clock.now)  # newest of all, but on the old revision
        self.report(second, at=self.clock.now - 60,
                    change=lambda a: a.__setitem__("harness_identity", evidence._answered(
                        "openclaw/2026.10.8", "declared", authored_by="subject")))
        self.report(first, at=self.clock.now - 30,
                    change=lambda a: a.__setitem__("harness_identity", evidence._answered(
                        "openclaw/2026.11.1", "declared", authored_by="subject")))
        attributes = self.attrs(self.build(FakeReader([first, second, older_revision])))
        instance = attributes["agent_instance"]["value"]
        self.assertEqual(instance["in_pod_view_from"], first["metadata"]["name"])
        self.assertEqual(instance["pod"], {"name": first["metadata"]["name"], "uid": first["metadata"]["uid"],
                                           "node": "node-a"})
        self.assertEqual(attributes["harness_identity"]["value"], "openclaw/2026.11.1")
        self.assertIn(f"differs on {second['metadata']['name']} of this revision "
                      f"(this is {first['metadata']['name']}'s)", attributes["harness_identity"]["note"])
        # Only the attribute that differs carries the note; agent_instance,
        # which names each pod, is never compared.
        noted = [name for name, a in attributes.items() if "differs on" in (a.get("note") or "")]
        self.assertEqual(noted, ["harness_identity"])

    def test_per_pod_values_and_collection_times_are_not_differences(self):
        a = make_pod(f"agent-{OLD}-aaaaa")
        b = make_pod(f"agent-{OLD}-bbbbb", node="node-b")

        def own_names(pod):
            def change(attributes):
                attributes["container_identity"] = evidence._answered(
                    {"hostname": pod["metadata"]["name"], "uid": pod["metadata"]["uid"]}, "declared",
                    authored_by="platform", note=f"collected at {pod['metadata']['name']}")
            return change

        self.report(a, own_names(a), at=self.clock.now - 10)
        self.report(b, own_names(b), at=self.clock.now - 20)
        attributes = self.attrs(self.build(FakeReader([a, b])))
        self.assertFalse([n for n, x in attributes.items() if "differs on" in (x.get("note") or "")])

    def test_a_tie_goes_to_the_pod_name_first_in_order(self):
        b = make_pod(f"agent-{OLD}-bbbbb")
        a = make_pod(f"agent-{OLD}-aaaaa")
        self.report(b)
        self.report(a)
        attributes = self.attrs(self.build(FakeReader([b, a])))
        self.assertEqual(attributes["agent_instance"]["value"]["in_pod_view_from"], a["metadata"]["name"])


class SendTest(BuildCase):
    def test_sidecar_pods_and_no_current_report_send_nothing(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.assertEqual(self.build(FakeReader([pod])).action, "hold")
        # A report two sidecar intervals old isn't current.
        self.report(pod, at=self.clock.now - 2 * self.sidecar_interval)
        self.assertEqual(self.build(FakeReader([pod])).action, "hold")
        self.report(pod)
        self.assertEqual(self.build(FakeReader([pod])).action, "send")

    def test_a_labeled_workload_with_no_sidecar_sends_a_cluster_only_bundle_only_with_the_flag(self):
        pod = make_pod(f"agent-{OLD}-aaaaa", sidecar=False, labels={"rail.datrail.io/agent-type": "service"})
        reader = FakeReader([pod])
        outcome = self.build(reader)
        self.assertEqual(outcome.action, "skip")
        self.assertIn("--register-without-sidecar", outcome.detail)

        outcome = self.build(reader, register_without_sidecar=True)
        self.assertEqual((outcome.action, outcome.detail), ("send", "cluster-only"))
        attributes = self.attrs(outcome)
        self.assertEqual(attributes["agent_type"]["value"], "service")
        self.assertEqual(attributes["agent_type"]["authored_by"], "platform")
        for name in ("skills_inventory", "model_name", "llm_provider", "harness_identity", "deployment"):
            self.assertEqual((attributes[name]["status"], attributes[name]["reason"]),
                             ("BLIND", "NO_SOURCE_ACCESS"), name)
        self.assertEqual(attributes["owner"]["value"], {"owner": "team-a", "source": "namespace label"})
        self.assertEqual(attributes["image_digest"]["status"], "ANSWERED")
        self.assertIsNone(attributes["agent_instance"]["value"]["in_pod_view_from"])
        self.assertEqual(outcome.bundle["inputs_attempted"]["runtime"],
                         {"attempted": False, "reason": "NO_SOURCE_ACCESS"})

    def test_an_unlabeled_workload_with_no_sidecar_sends_nothing(self):
        pod = make_pod(f"agent-{OLD}-aaaaa", sidecar=False)
        outcome = self.build(FakeReader([pod]), register_without_sidecar=True)
        self.assertEqual(outcome.action, "skip")
        self.assertEqual((outcome.pods, outcome.no_sidecar), (1, 1))

    def test_no_labeled_pod_is_gone(self):
        self.assertEqual(self.build(FakeReader([])).action, "gone")

    def test_the_in_pod_attributes_are_a_pod_mode_bundles(self):
        """A cluster-only bundle names every attribute a merged one would."""
        names = set(REPORT_TEMPLATE["attributes"]) - bundle_mod.REPORT_IGNORED
        self.assertEqual(names, set(bundle_mod.IN_POD_ATTRIBUTES))

    def test_every_bundle_carries_the_names_its_pack_declares(self):
        """DR-367: merged or cluster-only, from a sidecar that lists file_content or one that doesn't."""
        pinned = json.loads((ROOT / "tests" / "unit" / "fixtures" / "rule-packs.json").read_text())["packs"]
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod)
        merged = self.build(FakeReader([pod])).bundle
        on = copy.deepcopy(REPORT_TEMPLATE["inputs_attempted"])
        on["file_content"] = {"attempted": True, "reached": True}
        with mock.patch.dict(REPORT_TEMPLATE, {"inputs_attempted": on}):
            self.report(pod)
        self.assertEqual(self.build(FakeReader([pod])).bundle["inputs_attempted"]["file_content"], on["file_content"])
        older = {k: v for k, v in on.items() if k != "file_content"}
        with mock.patch.dict(REPORT_TEMPLATE, {"inputs_attempted": older}):
            self.report(pod)
        before = self.build(FakeReader([pod])).bundle
        alone = make_pod(f"agent-{OLD}-aaaaa", sidecar=False, labels={"rail.datrail.io/agent-type": "service"})
        cluster_only = self.build(FakeReader([alone]), register_without_sidecar=True).bundle
        for label, bundle in (("merged", merged), ("older sidecar", before), ("cluster-only", cluster_only)):
            with self.subTest(label):
                self.assertEqual(bundle["rule_pack_compatible_from"], evidence.RULE_PACK_COMPATIBLE_FROM)
                self.assertIn("attempted", bundle["inputs_attempted"]["file_content"])
                for pack in range(evidence.RULE_PACK_COMPATIBLE_FROM, evidence.RULE_PACK_VERSION + 1):
                    names = pinned[str(pack)]
                    self.assertLessEqual(set(names["sources"]), set(bundle["inputs_attempted"]))
                    self.assertLessEqual({*names["attributes"], *names["gke_attributes"]}, set(bundle["attributes"]))
        self.assertIs(before["inputs_attempted"]["file_content"]["attempted"], False)


class RecordedTest(BuildCase):
    def test_every_recorded_workloads_bundle_passes_verify_bundle(self):
        for cluster in CLUSTERS:
            pod = json.loads((FIXTURES / f"{cluster}.json").read_text())["pods"][0]
            pod["metadata"]["namespace"] = NAMESPACE
            pod["metadata"]["labels"]["app"] = "agent"
            pod.setdefault("status", {})["conditions"] = [{"type": "Ready", "status": "True"}]
            with self.subTest(cluster=cluster):
                self.store = reports_mod.ReportStore(self.sidecar_interval, clock=self.clock)
                self.report(pod)
                outcome = self.build(FakeReader([pod]))
                self.assertEqual(outcome.action, "send", outcome.detail)
                self.assertTrue(pod_has_sidecar(pod))
                self.assertEqual(self.attrs(outcome)["image_digest"]["status"], "ANSWERED")
                self.assertEqual(self.attrs(outcome)["agent_instance"]["value"]["pods"][0]["has_sidecar"], True)


def pod_has_sidecar(pod: dict[str, Any]) -> bool:
    return bundle_mod.pod_fields().has_sidecar(pod)


class InvalidTest(BuildCase):
    def test_a_bundle_that_fails_verify_bundle_is_not_sent(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod, lambda a: a.__setitem__("tool_names", {"status": "SOMETIMES", "value": None,
                                                                "tier": "observed"}))
        outcome = self.builder(FakeReader([pod])).build(WORKLOAD)
        self.assertEqual(outcome.action, "invalid")
        self.assertIn("fails verify_bundle", outcome.detail)
        self.assertIsNone(outcome.data)

    def test_a_bundle_over_4_mb_is_not_sent(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod)
        self.assertEqual(bundle_mod.MAX_BUNDLE_BYTES, 4 * 1024 * 1024)
        outcome = self.builder(FakeReader([pod]), max_bytes=1024).build(WORKLOAD)
        self.assertEqual(outcome.action, "invalid")
        self.assertIn("over the 1024-byte limit", outcome.detail)

    def test_the_scheduler_counts_it_and_sends_nothing(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod, lambda a: a.__setitem__("tool_names", {"status": "SOMETIMES", "value": None,
                                                                "tier": "observed"}))
        sent = []
        lines = []
        scheduler = scheduler_mod.Scheduler(self.builder(FakeReader([pod])).build,
                                            lambda w, data: sent.append(w), lambda ns: 0.0, 3600,
                                            clock=self.clock, submit=lambda job: job(), log=lines.append)
        scheduler.changed({WORKLOAD})
        self.clock.now += 10
        scheduler.tick()
        self.assertEqual(sent, [])
        self.assertEqual(scheduler.counts, {"invalid": 1})
        self.assertIn(f"{WORKLOAD}: invalid (fails verify_bundle", lines[-1])


# ── the report store ────────────────────────────────────────────────────────

class ReportStoreTest(unittest.TestCase):
    def test_reports_expire_after_two_sidecar_intervals_and_when_the_pod_is_gone(self):
        clock = Clock()
        changes: list[set[str]] = []
        store = reports_mod.ReportStore(60, clock=clock, on_change=changes.append)
        store.put("uid-a", NAMESPACE, "a", WORKLOAD, {})
        store.put("uid-b", NAMESPACE, "b", "agents/other", {})
        self.assertEqual(changes, [{WORKLOAD}, {"agents/other"}])
        clock.now += 119
        self.assertEqual(set(store.for_workload(WORKLOAD)), {"uid-a"})
        self.assertEqual(store.expire(live_pod_uids={"uid-a", "uid-b"}), set())
        self.assertEqual(store.expire(live_pod_uids={"uid-a"}), {"agents/other"}, "uid-b's pod is gone")
        clock.now += 1
        self.assertIsNone(store.current("uid-a"))
        self.assertEqual(store.expire(), {WORKLOAD})
        self.assertEqual(len(store), 0)
        self.assertEqual(changes[-1], {WORKLOAD})

    def test_a_report_from_a_pod_the_reader_hasnt_had_yet_is_kept_until_it_shows_up(self):
        # The intake reads a pod the watch hasn't delivered from the API. Its
        # report stays until the pod is in the copy, and is dropped once the
        # pod has been there and left.
        clock = Clock()
        store = reports_mod.ReportStore(60, clock=clock)
        store.put("uid-new", NAMESPACE, "new", WORKLOAD, {})
        self.assertEqual(store.expire(live_pod_uids=set()), set())
        self.assertEqual(store.expire(live_pod_uids={"uid-other"}), set())
        self.assertIsNotNone(store.current("uid-new"))
        self.assertEqual(store.expire(live_pod_uids={"uid-new"}), set(), "the pod has shown up")
        self.assertEqual(store.expire(live_pod_uids=set()), {WORKLOAD}, "and is now gone")
        self.assertEqual(len(store), 0)

    def test_a_report_whose_pod_never_shows_up_still_expires_after_two_sidecar_intervals(self):
        clock = Clock()
        store = reports_mod.ReportStore(60, clock=clock)
        store.put("uid-unwatched", NAMESPACE, "unwatched", WORKLOAD, {})
        clock.now += 119
        self.assertEqual(store.expire(live_pod_uids=set()), set())
        clock.now += 1
        self.assertEqual(store.expire(live_pod_uids=set()), {WORKLOAD})
        self.assertEqual(len(store), 0)


# ── the scheduler, with a fake clock ────────────────────────────────────────

class FakeBuild:
    def __init__(self):
        self.builds: list[tuple[float, str]] = []
        self.actions: dict[str, str] = {}

    def __call__(self, clock):
        def build(workload: str):
            self.builds.append((clock.now, workload))
            action = self.actions.get(workload, "send")
            return bundle_mod.Outcome(workload, action, "test", data=b"{}" if action == "send" else None, pods=1)
        return build


class SchedulerTest(unittest.TestCase):
    interval = 3600

    def setUp(self):
        self.clock = Clock()
        self.build = FakeBuild()
        self.sent: list[tuple[float, str]] = []
        self.age: dict[str, float | None] = {}
        self.jobs: list[Any] = []
        self.lines: list[str] = []
        self.scheduler = scheduler_mod.Scheduler(
            self.build(self.clock), lambda w, data: self.sent.append((self.clock.now, w)),
            lambda ns: self.age.get(ns, 0.0), self.interval, clock=self.clock, submit=lambda job: job(),
            log=self.lines.append)

    def run_for(self, seconds: float, step: float = 1.0) -> None:
        end = self.clock.now + seconds
        while self.clock.now < end:
            self.clock.now += step
            self.scheduler.tick()

    def test_a_rollout_burst_gives_one_build(self):
        for _ in range(8):  # pods replaced one after another, 3 seconds apart
            self.scheduler.changed({WORKLOAD})
            self.run_for(3)
        self.assertEqual(self.build.builds, [])
        self.run_for(10)
        self.assertEqual(len(self.build.builds), 1)
        self.assertEqual(len(self.sent), 1)

    def test_a_report_or_a_service_change_rebuilds_the_workloads_it_affects(self):
        store = reports_mod.ReportStore(3600, clock=self.clock, on_change=self.scheduler.changed)
        store.put("uid-a", NAMESPACE, "a", WORKLOAD, {})
        self.run_for(10)
        self.assertEqual([w for _, w in self.build.builds], [WORKLOAD])

        # A Service change, as the cluster reader reports it.
        event = reader_mod.ChangeEvent(reader_mod.SERVICES, NAMESPACE, "agent-gateway", "MODIFIED",
                                       frozenset({WORKLOAD, "agents/other"}))
        self.scheduler.changed(event.workloads)
        self.run_for(10)
        self.assertEqual(sorted(w for _, w in self.build.builds[1:]), sorted([WORKLOAD, "agents/other"]))

    def test_interval_resends(self):
        self.scheduler.changed({WORKLOAD})
        self.run_for(10)
        first = self.build.builds[0][0]
        self.run_for(2 * self.interval + 5, step=5)
        self.assertEqual([at - first for at, _ in self.build.builds], [0, self.interval, 2 * self.interval])
        self.assertEqual(len(self.sent), 3)

    def test_scaling_to_zero_stops_delivery(self):
        self.scheduler.changed({WORKLOAD})
        self.run_for(10)
        self.build.actions[WORKLOAD] = "gone"  # the last pod is deleted
        self.scheduler.changed({WORKLOAD})
        self.run_for(10)
        self.run_for(3 * self.interval, step=60)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(len(self.build.builds), 2, "forgotten: no interval rebuilds")

    def test_a_gone_workload_is_forgotten_by_the_delivery_too(self):
        forgotten: list[str] = []
        self.scheduler.forget = forgotten.append
        self.scheduler.changed({WORKLOAD})
        self.run_for(10)
        self.assertEqual(forgotten, [])
        self.build.actions[WORKLOAD] = "gone"
        self.scheduler.changed({WORKLOAD})
        self.run_for(10)
        self.assertEqual(forgotten, [WORKLOAD], "its waiting retry and kept bytes go too (RC-556)")

    def test_a_sidecar_silent_for_two_intervals_stops_delivery(self):
        """The store, the builder and the scheduler together."""
        pod = make_pod(f"agent-{OLD}-aaaaa")
        case = BuildCase()
        case.clock, case.store = self.clock, None
        store = reports_mod.ReportStore(600, clock=self.clock, on_change=lambda w: scheduler.changed(w))
        builder = bundle_mod.BundleBuilder(CLUSTER, FakeReader([pod]), store, scanner,
                                           bundle_mod.Sources(enforcement=Enforced()), registry_access=False,
                                           clock=self.clock)
        sent: list[float] = []
        scheduler = scheduler_mod.Scheduler(builder.build, lambda w, data: sent.append(self.clock.now),
                                            lambda ns: 0.0, 600, expire=store.expire, clock=self.clock,
                                            submit=lambda job: job(), log=self.lines.append)
        self.scheduler = scheduler
        store.put(pod["metadata"]["uid"], NAMESPACE, pod["metadata"]["name"], WORKLOAD, report_for(pod))
        self.run_for(10)
        self.assertEqual(len(sent), 1)
        self.run_for(1205, step=5)  # the sidecar never reports again
        self.assertEqual(len(sent), 2, "one interval resend while the report is current, none after")
        self.assertIn(f"{WORKLOAD}: hold (sidecar pods, and no Ready pod with a current report)", self.lines[-1])
        self.run_for(1800, step=30)
        self.assertEqual(len(sent), 2)

    def test_a_stale_api_copy_stops_delivery(self):
        self.scheduler.changed({WORKLOAD})
        self.age[NAMESPACE] = 2 * self.interval + 1
        self.run_for(30)
        self.assertEqual(self.build.builds, [])
        self.assertIn("past two intervals", self.lines[0])
        self.age[NAMESPACE] = None  # not listed yet is no better
        self.run_for(5)
        self.assertEqual(self.build.builds, [])
        self.age[NAMESPACE] = 10.0
        self.run_for(1)
        self.assertEqual(len(self.sent), 1, "built once the copy is current again")
        self.assertIn("current again", self.lines[-2])

    def test_at_most_four_at_a_time_one_per_workload(self):
        jobs: list[Any] = []
        self.scheduler._submit = jobs.append
        names = [f"{NAMESPACE}/w{i}" for i in range(6)]
        self.scheduler.changed(names)
        self.run_for(10)
        self.assertEqual(len(jobs), 4)
        self.scheduler.changed([names[0]])  # changed while its build runs
        self.run_for(10)
        self.assertEqual(len(jobs), 4, "no fifth, and no second build of the same workload")
        for job in list(jobs):
            job()
        self.run_for(1)
        self.assertEqual(len(jobs), 4 + 3, "the other two, and the one changed while it ran")


class ProbeTest(BuildCase):
    def test_with_the_probe_pool_an_agent_with_no_mcp_server_has_both_mcp_fields_absent(self):
        pod = make_pod(f"agent-{OLD}-aaaaa")
        self.report(pod)
        pools = []

        def pool():
            pools.append(scanner._probe_pool().ProbePool(workers=4))
            return pools[-1]

        builder = bundle_mod.BundleBuilder(CLUSTER, FakeReader([pod]), self.store, scanner,
                                           bundle_mod.Sources(enforcement=Enforced(), probe_pool=pool),
                                           registry_access=False, clock=self.clock)
        outcome = builder.build(WORKLOAD)
        evidence.verify_bundle(outcome.bundle)
        envelope = self.attrs(outcome)["tool_capability_envelope"]
        self.assertEqual((envelope["status"], envelope["note"]), ("ABSENT", mcp.NO_SERVER_NOTE))
        self.assertEqual(self.attrs(outcome)["http_operations"]["status"], "ABSENT")
        self.assertEqual(len(pools), 1, "one pool per build")

    def test_the_sidecar_reports_declared_servers_trust_and_route_reach_the_mcp_probes(self):
        # RC-619: the in-pod view's report gives the servers the agent
        # declares and what its probes trust and go through.
        pod = make_pod(f"agent-{OLD}-aaaaa")
        declared = [{"name": "outside", "url": "https://mcp.example.com/mcp"}]

        def change(attributes):
            attributes["mcp_servers_declared"] = {"status": "ANSWERED", "tier": "declared",
                                                  "authored_by": "subject", "value": declared}

        self.store.put(pod["metadata"]["uid"], NAMESPACE, pod["metadata"]["name"], WORKLOAD,
                       report_for(pod, change), probe_route={"https": "http://proxy:3128", "no_proxy": ".svc"})
        seen: dict[str, Any] = {}

        def mcp_attributes(*args: Any, **kwargs: Any) -> dict[str, Any]:
            seen.update(kwargs)
            note = {"note": "recorded"}
            return {"tool_capability_envelope": scanner_b("absent", note), "http_operations": scanner_b("absent", note)}

        builder = bundle_mod.BundleBuilder(CLUSTER, FakeReader([pod]), self.store, scanner,
                                           bundle_mod.Sources(enforcement=Enforced(),
                                                              probe_pool=lambda: scanner._probe_pool().ProbePool(1)),
                                           registry_access=False, clock=self.clock,
                                           external_mcp_servers={"https://mcp.example.com": {"image": "x"}})
        with mock.patch.object(bundle_mod.mcp_servers(), "mcp_attributes", mcp_attributes):
            builder.build(WORKLOAD)
        self.assertEqual(seen["declared"], declared)
        self.assertEqual(seen["network"].route.proxies(), {"https": "http://proxy:3128"})
        self.assertEqual(seen["network"].route.no_proxy, ".svc")
        self.assertEqual(seen["listings"], {"https://mcp.example.com": {"image": "x"}})


def scanner_b(name: str, extra: dict[str, Any]) -> dict[str, Any]:
    return {"status": "ABSENT", "tier": "declared", "method": "test", **extra}


# ── the platform an image is read for ───────────────────────────────────────

def pinned(pod: dict[str, Any], node_selector=None, terms=None) -> dict[str, Any]:
    if node_selector is not None:
        pod["spec"]["nodeSelector"] = node_selector
    if terms is not None:
        pod["spec"]["affinity"] = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": terms}}}
    return pod


def arch_in(*values: str) -> dict[str, Any]:
    return {"matchExpressions": [{"key": "kubernetes.io/arch", "operator": "In", "values": list(values)}]}


class RecordingImageReader:
    """Records the platform each agent image is asked for, and reads none."""

    def __init__(self):
        self.asked: list[tuple[str, str]] = []

    def read_image(self, ref, os, arch):
        self.asked.append((os, arch))
        error = registry_mod.RegistryError("PRIVATE_STORE", "not read in this test")
        return registry_mod.ImageReport(ref, f"{os}/{arch}", config_error=error, layers_error=error)


class PlatformTest(BuildCase):
    def test_the_pod_spec_pins_the_platform_or_it_is_linux_amd64(self):
        platform = image_fields_mod.pod_platform
        self.assertEqual(platform(make_pod("plain")), ("linux", "amd64"))
        self.assertEqual(platform(pinned(make_pod("sel"), {"kubernetes.io/arch": "arm64"})), ("linux", "arm64"))
        self.assertEqual(platform(pinned(make_pod("aff"), terms=[arch_in("arm64")])), ("linux", "arm64"))
        self.assertEqual(platform(pinned(make_pod("both"), terms=[arch_in("amd64", "arm64")])), ("linux", "amd64"),
                         "a pod allowed on either isn't pinned")
        self.assertEqual(platform(pinned(make_pod("open"), terms=[arch_in("arm64"), {"matchExpressions": []}])),
                         ("linux", "amd64"), "a term without the label lets the pod onto any node")
        self.assertEqual(platform(pinned(make_pod("terms"), terms=[arch_in("arm64"), arch_in("arm64")])),
                         ("linux", "arm64"))

    def test_the_agent_image_is_read_for_the_pods_architecture(self):
        pod = pinned(make_pod(f"agent-{OLD}-aaaaa"), {"kubernetes.io/arch": "arm64"})
        self.report(pod)
        images = RecordingImageReader()
        builder = bundle_mod.BundleBuilder(CLUSTER, FakeReader([pod]), self.store, scanner,
                                           bundle_mod.Sources(enforcement=Enforced(), image_reader=images),
                                           registry_access=True, clock=self.clock)
        outcome = builder.build(WORKLOAD)
        self.assertEqual(outcome.action, "send")
        self.assertEqual(images.asked, [("linux", "arm64")])


# ── against the real cluster reader, and a fake Rail Center ─────────────────

class StubKube:
    """Lists only: each test relists the reader's streams by hand."""

    def __init__(self) -> None:
        self.lists: dict[tuple[str, str | None, str | None], list[dict[str, Any]]] = {}

    def list_objects(self, api_version, plural, namespace=None, label_selector=None, field_selector=None):
        return {"metadata": {"resourceVersion": "1"}, "items": self.lists.get((plural, namespace, field_selector), [])}

    def watch(self, *args, **kwargs):
        return iter(())

    def get_object(self, *args):
        return None


class FakeCenter:
    def __init__(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        self.bodies: list[bytes] = []
        center = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                center.bodies.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                body = b'{"status": "registered"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


ABANDONED_BUILD = r"""
import sys, threading
sys.path.insert(0, sys.argv[1])
import test_gke_scan_bundle as t

started = threading.Event()

def build(workload):
    started.set()
    threading.Event().wait()   # a post that never answers

scheduler = t.scheduler_mod.Scheduler(build, lambda w, data: None, lambda ns: 0.0, 3600, debounce=0)
scheduler.changed({t.WORKLOAD})
scheduler.tick()
assert started.wait(5)
scheduler.stop()
print(scheduler.drain(grace=0.1))
"""


class ShutdownTest(unittest.TestCase):
    """SIGTERM gives builds and posts to Rail Center in flight up to 10
    seconds (gke_scan.main, with the intake's posts), then abandons them."""

    def setUp(self):
        self.release = threading.Event()
        self.running = threading.Event()
        self.daemon: list[bool] = []
        self.lines: list[str] = []

        def build(workload: str):
            self.daemon.append(threading.current_thread().daemon)
            self.running.set()
            self.release.wait(5)
            return bundle_mod.Outcome(workload, "send", "test", data=b"{}", pods=1)

        self.scheduler = scheduler_mod.Scheduler(build, lambda w, data: None, lambda ns: 0.0, 3600, debounce=0,
                                                 log=self.lines.append)
        self.addCleanup(self.release.set)

    def test_drain_waits_for_a_build_in_flight_and_counts_one_past_the_grace(self):
        self.scheduler.changed({WORKLOAD})
        self.assertEqual(self.scheduler.tick(), [WORKLOAD])
        self.assertTrue(self.running.wait(5))
        self.scheduler.stop()
        self.assertEqual(self.scheduler.drain(grace=0.1), 1)
        threading.Timer(0.1, self.release.set).start()
        self.assertEqual(self.scheduler.drain(grace=5), 0)
        self.assertIn("rail center answered", self.lines[-1])

    def test_nothing_starts_after_stop(self):
        self.scheduler.stop()
        self.scheduler.changed({WORKLOAD})
        self.assertEqual(self.scheduler.tick(), [])
        self.assertEqual(self.scheduler.drain(grace=0), 0)

    def test_a_build_runs_on_a_daemon_thread(self):
        self.scheduler.changed({WORKLOAD})
        self.scheduler.tick()
        self.assertTrue(self.running.wait(5))
        self.assertEqual(self.daemon, [True])

    def test_a_build_past_the_grace_doesnt_hold_the_process_open(self):
        proc = subprocess.run([sys.executable, "-c", ABANDONED_BUILD, str(Path(__file__).parent)],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, "1"), proc.stderr)


FIRST_BUILDS = r"""
import json, sys, threading
sys.path.insert(0, sys.argv[1])
import test_gke_scan_bundle as t

t.REPORT_TEMPLATE.update(json.loads(open(sys.argv[2]).read()))
store = t.reports_mod.ReportStore(3600, clock=t.Clock())
pods = []
for i in range(3):
    pod = t.make_pod(f"agent{i}-{t.OLD}-aaaaa", labels={"app": f"agent{i}"})
    report = t.report_for(pod)
    report["sandbox_name"] = f"{t.NAMESPACE}/agent{i}"
    store.put(pod["metadata"]["uid"], t.NAMESPACE, pod["metadata"]["name"], f"{t.NAMESPACE}/agent{i}", report)
    pods.append(pod)
pods.append(t.make_pod(f"agent3-{t.OLD}-aaaaa", sidecar=False,
                       labels={"app": "agent3", "rail.datrail.io/agent-type": "service"}))
sources = t.bundle_mod.Sources(enforcement=t.Enforced(),
                               probe_pool=lambda: t.scanner._probe_pool().ProbePool(workers=4))
builder = t.bundle_mod.BundleBuilder(t.CLUSTER, t.FakeReader(pods), store, t.scanner, sources,
                                     registry_access=False, register_without_sidecar=True, clock=t.Clock())

def ours():
    return {name for name, module in list(sys.modules.items())
            if str(getattr(module, "__file__", "") or "").startswith(sys.argv[3])}

before = ours()
start = threading.Barrier(4)
outcomes = {}

def build(workload):
    start.wait()
    try:
        outcomes[workload] = builder.build(workload).action
    except Exception as exc:
        outcomes[workload] = f"{type(exc).__name__}: {exc}"

threads = [threading.Thread(target=build, args=(f"{t.NAMESPACE}/agent{i}",)) for i in range(4)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(json.dumps({"outcomes": outcomes, "loaded": sorted(ours() - before)}))
"""


class FirstBuildsTest(unittest.TestCase):
    """The first relist after a start marks every workload changed, so the
    scheduler's first builds all start in the same tick, on up to 4 threads.
    The modules a build uses are loaded by path on first use, and each loader
    puts its module in sys.modules before running it: a second thread asking
    meanwhile would get a module still being loaded (AttributeError), and
    that workload wouldn't be built again until its next change or interval.
    BundleBuilder loads them all when it's made, on the thread that makes it."""

    def test_four_first_builds_at_once_each_send_and_a_build_loads_no_module_of_its_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            template = Path(tmp) / "report.json"
            template.write_text(json.dumps(REPORT_TEMPLATE))
            proc = subprocess.run(
                [sys.executable, "-c", FIRST_BUILDS, str(Path(__file__).parent), str(template), str(ROOT)],
                capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        answer = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(answer["outcomes"], {f"{NAMESPACE}/agent{i}": "send" for i in range(4)})
        self.assertEqual(answer["loaded"], [], "loaded during a build, not when the builder was made")


class EndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        from unittest import mock
        env = mock.patch.dict(os.environ, {"RAIL_AUTH_MODE": "bearer", "RAIL_AUTH_TOKEN": "gke-scan-credential"})
        env.start()
        self.addCleanup(env.stop)
        self.clock = Clock()
        self.kube = StubKube()
        self.center = FakeCenter()
        self.addCleanup(self.center.close)
        self.gke_scan = _load("gke_scan_entry_rc555", CENTRAL / "gke_scan.py")

    def test_a_reported_pod_reaches_rail_center_as_one_merged_bundle(self):
        old = make_pod(f"agent-{OLD}-aaaaa", OLD, "2026-11-30T09:00:00Z")
        new = make_pod(f"agent-{NEW}-bbbbb", NEW, "2026-11-30T10:00:00Z", digest="b" * 64)
        self.kube.lists[("pods", NAMESPACE, None)] = [old, new]
        self.kube.lists[("services", NAMESPACE, None)] = [SERVICE]
        self.kube.lists[("namespaces", None, f"metadata.name={NAMESPACE}")] = [namespace_obj()]
        scheduler_box: list[Any] = []
        reader = reader_mod.ClusterReader(self.kube, (NAMESPACE,), interval=3600,
                                          on_change=lambda event: scheduler_box[0].changed(event.workloads),
                                          workload_of=lambda ns, pod: f"{ns}/{pod['metadata']['labels']['app']}",
                                          clock=self.clock, log=lambda line: None)
        store = reports_mod.ReportStore(3600, clock=self.clock, on_change=lambda w: scheduler_box[0].changed(w))
        builder = bundle_mod.BundleBuilder(CLUSTER, reader, store, scanner,
                                           bundle_mod.Sources(enforcement=Enforced()), registry_access=False,
                                           clock=self.clock)
        lines: list[str] = []
        scheduler = scheduler_mod.Scheduler(builder.build, self.gke_scan.make_poster(self.center.url, timeout=5),
                                            reader.copy_age, 3600, clock=self.clock, submit=lambda job: job(),
                                            log=lines.append)
        scheduler_box.append(scheduler)
        self.assertIsNone(reader.copy_age(NAMESPACE), "not listed yet")
        for spec in reader.specs:
            reader.relist(spec)
        self.assertEqual(reader.workloads(), {WORKLOAD})
        self.assertEqual({p["metadata"]["name"] for p in reader.workload_pods(WORKLOAD)},
                         {old["metadata"]["name"], new["metadata"]["name"]})
        self.assertEqual(reader.copy_age(NAMESPACE), 0.0)

        self.clock.now += 10
        scheduler.tick()
        self.assertEqual(self.center.bodies, [], "sidecar pods, and no report yet: held")
        self.assertIn("hold", lines[-1])

        store.put(new["metadata"]["uid"], NAMESPACE, new["metadata"]["name"], WORKLOAD, report_for(new))
        self.clock.now += 10
        scheduler.tick()
        self.assertEqual(len(self.center.bodies), 1)
        sent = json.loads(self.center.bodies[0])
        evidence.verify_bundle(sent)
        self.assertEqual((sent["host_id"], sent["sandbox_name"]), (CLUSTER, WORKLOAD))
        self.assertEqual(sent["attributes"]["image_digest"]["value"], "sha256:" + "b" * 64)
        self.assertEqual(sent["attributes"]["agent_instance"]["value"]["in_pod_view_from"], new["metadata"]["name"])
        self.assertIn("rail center answered 200", lines[-1])

        # Past two intervals without a list, the copy is stale: nothing is sent.
        self.clock.now += 2 * 3600 + 1
        scheduler.tick()
        self.assertEqual(len(self.center.bodies), 1)


if __name__ == "__main__":
    unittest.main()
