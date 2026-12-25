"""gke-scan's bundle for a workload (RC-555): the cluster view merged with one
pod's in-pod view, verified, one v1 bundle per workload.

`BundleBuilder.build(workload)` reads the workload's pods from the cluster
reader's copy (cluster_reader.py), its sidecar reports from the report store
(reports.py), and decides what is sent, as the gke-scan design's "Which
pod's view, with replicas" and "agent_type, and what gke-scan sends" have it.

**Which pod's view.** The pods are grouped by revision (pod_fields'
`pod_revision`), newest first by their pods' creation times. The in-pod view
is a Ready pod's on the newest revision that has a Ready pod with a current
report: the one with the newest report, ties broken by pod name. An older
revision is used only while every newer one has none, and then
`image_digest` says so (a stuck rollout). Every other current report on that
revision is compared with it, attribute by attribute (status, reason and
value, with each pod's own name, UID and node taken out, leaving out
agent_instance), and an attribute that differs gets a note naming the pods.

**What is sent.**

| The workload's pods | Sent |
|---|---|
| A Ready pod with a current report | the merged bundle, agent_type from the report |
| The sidecar, and no Ready pod with a current report | nothing: it waits for the report (`hold`) |
| No sidecar, the `rail.datrail.io/agent-type` label, a Ready pod | a cluster-only bundle with `--register-without-sidecar`, agent_type from the label and the in-pod attributes BLIND; else nothing |
| No sidecar and no label | nothing |
| None | nothing, and the workload is forgotten (`gone`) |

**The merge.**

* From gke-scan, over the chosen revision's Ready pods: the cluster fields
  (CLUSTER_ATTRIBUTES), `agent_instance` (every pod with its name, UID,
  node, revision, Ready and has_sidecar, and the pod the in-pod view came
  from) and `http_operations` merged with the report's.
* From the report: every other attribute, `agent_type` included.
  `framework_identity` and `owner` are the report's unless it has no value
  (not ANSWERED, PARTIAL or TEMPLATED), and then gke-scan's: the image
  config's runtime versions and the namespace's `rail.datrail.io/owner`
  label. A report's copy of a cluster field and its agent_instance are
  never used.
* `http_operations`, merged by destination: the sidecar's for its MCP
  servers' origins (RC-512), gke-scan's for Services and MCP servers'
  upstreams (mcp_servers.py). A destination both report keeps the newer
  entry that served a spec (the report's arrival against gke-scan's build),
  else the newer one, so the merged status is the better of the two; the
  attribute's status is then worked out over the merged destinations as
  each side's is (mcp_servers.http_operations_from).
* The envelope: gke-scan's host_id (`--cluster-name`), the workload's key,
  a new bundle_id, the build's collected_at and gke-scan's rule pack; the
  report's attestations and inputs_attempted, with `image` and `manifest`
  gke-scan's, since it read both.
* Tier and authored_by: every gke-scan attribute that carries a value is
  authored by the platform (the cluster's objects and the image), but
  `http_operations` (interrogated: the MCP servers' own specs) and
  `tool_capability_envelope`, authored externally. One that carries no
  value has no authored_by, as the schema has it.

A bundle that fails `verify_bundle`, or whose compact JSON is over 4 MB, is
never sent (`invalid`), and the caller logs and counts it.

Like the other central_service modules, it uses only the standard library;
evidence_bundle.py and the scanner are loaded by path.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterable

HERE = Path(__file__).resolve().parent
SCAN_DIR = HERE.parent.parent

MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_INSTANCE_PODS = 256
OWNER_LABEL = "rail.datrail.io/owner"
VALUED = ("ANSWERED", "PARTIAL", "TEMPLATED")
# The better of two statuses, best first (an unranked one sorts last).
STATUS_RANK = ("ANSWERED", "PARTIAL", "TEMPLATED", "ABSENT", "BLIND", "FAILED")

# The cluster fields gke-scan answers, from its own reads: the gke-scan
# design's 12, with http_operations merged with the report's.
CLUSTER_ATTRIBUTES = (
    "image_digest", "mounts", "user", "permissions", "sandbox_network_policy", "egress_containment",
    "declared_ports", "services_exposing_agent", "http_operations", "credential_provenance",
    "in_layer_deleted_secrets", "tool_capability_envelope",
)
# Taken from the report unless it has no value there.
FALLBACK_ATTRIBUTES = ("framework_identity", "owner")
# Never taken from a report.
REPORT_IGNORED = frozenset(CLUSTER_ATTRIBUTES) | {"agent_instance"}
# What a pod-mode bundle carries besides the cluster fields and
# agent_instance: a cluster-only bundle has each of them BLIND, so it says
# what wasn't read rather than leave it out (test_gke_scan_bundle checks the
# list against a real pod-mode scan).
IN_POD_ATTRIBUTES = (
    "agent_type", "approval_policy", "container_identity", "credential_inventory", "declared_destinations",
    "deployment", "egress_proxy_declared", "framework_identity", "harness_identity", "inference_endpoint",
    "llm_provider", "mcp_servers_declared", "mcp_servers_observed", "model_name", "observed_destinations",
    "observed_file_access", "observed_ingress_peers", "observed_listeners", "owner", "sandbox_type",
    "sanitization", "skills_inventory", "system_info", "system_prompt_present", "system_prompt_text", "tool_allow_deny",
    "tool_names", "tool_schemas", "undeclared_destinations", "user_info",
)
EXTERNAL_ATTRIBUTES = frozenset({"http_operations", "tool_capability_envelope"})
HTTP_OPERATIONS_METHOD = (
    "the scan sidecar's GET of the usual spec paths on its MCP servers' origins (RC-512), and gke-scan's on "
    "MCP servers' Services and their upstreams, without credentials or redirects, merged by destination"
)
NO_SIDECAR_NOTE = "no scan sidecar in this workload's pods: read only by the sidecar"
NO_STATEMENT_NOTE = ("the scan sidecar's report holds no sanitization statement: its RailMon writes none, "
                     "so what its attributes passed is not known")
INSTANCE_METHOD = "the Kubernetes API: the workload's pods, their nodes, revisions, readiness and containers"


def _load(name: str, path: Path) -> ModuleType:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def evidence() -> ModuleType:
    return _load("evidence_bundle", SCAN_DIR / "evidence_bundle.py")


def pod_fields() -> ModuleType:
    return _load("gke_scan_pod_fields", HERE / "pod_fields.py")


def image_fields() -> ModuleType:
    return _load("gke_scan_image_fields", HERE / "image_fields.py")


def mcp_servers() -> ModuleType:
    return _load("gke_scan_mcp_servers", HERE / "mcp_servers.py")


def reader_module() -> ModuleType:
    return _load("gke_scan_cluster_reader", HERE / "cluster_reader.py")


def preload(scanner: Any) -> None:
    """Load every module a build uses, here, on the calling thread.

    Each is loaded by path on first use, and its loader puts it in sys.modules
    before running it, so a second thread asking meanwhile gets a module still
    being loaded. The first relist after a start marks every workload changed,
    and the scheduler starts up to 4 builds in the same tick, which would all
    ask at once. BundleBuilder calls this when it's made, before the scheduler
    starts; test_gke_scan_bundle.FirstBuildsTest checks a build loads nothing."""
    evidence()
    pod_fields()._egress()
    image = image_fields()
    image._pod_fields()
    image._registry()._image_layers()
    reader_module()._workload_module()
    mcp = mcp_servers()
    for load in (mcp._reader_module, mcp._pod_fields, mcp._registry, mcp._envelope, mcp.probe_pool_module):
        load()
    scanner._spec_probe()
    scanner._probe_pool()
    scanner._gke("probe_net")


def builders() -> dict[str, Callable[..., dict[str, Any]]]:
    e = evidence()
    return {"answered": e._answered, "partial": e._partial, "blind": e._blind, "absent": e._absent,
            "failed": e._failed}


# ── small readers ───────────────────────────────────────────────────────────

def _metadata(obj: Any) -> dict[str, Any]:
    value = obj.get("metadata") if isinstance(obj, dict) else None
    return value if isinstance(value, dict) else {}


def _name(pod: dict[str, Any]) -> str:
    return str(_metadata(pod).get("name") or "")


def _uid(pod: dict[str, Any]) -> str:
    return str(_metadata(pod).get("uid") or "")


def _created(pod: dict[str, Any]) -> str:
    return str(_metadata(pod).get("creationTimestamp") or "")


def _node(pod: dict[str, Any]) -> str | None:
    spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
    node = spec.get("nodeName")
    return node if isinstance(node, str) and node else None


def iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def _rank(status: Any) -> int:
    return STATUS_RANK.index(status) if status in STATUS_RANK else len(STATUS_RANK)


def has_value(attribute: Any) -> bool:
    return isinstance(attribute, dict) and attribute.get("status") in VALUED


# ── which pod's view ────────────────────────────────────────────────────────

def revisions(pods: Iterable[dict[str, Any]]) -> list[tuple[str | None, list[dict[str, Any]]]]:
    """The pods by revision, the newest revision first (by its newest pod's
    creation time, then its name for a stable order), each revision's pods
    newest first."""
    groups: dict[str | None, list[dict[str, Any]]] = {}
    for pod in pods:
        groups.setdefault(pod_fields().pod_revision(pod), []).append(pod)
    for members in groups.values():
        members.sort(key=lambda p: (_created(p), _name(p)), reverse=True)
    return sorted(groups.items(), key=lambda item: (max(_created(p) for p in item[1]), str(item[0] or "")),
                  reverse=True)


@dataclass
class View:
    """The revision and pod the in-pod view comes from."""

    revision: str | None
    pod: dict[str, Any]
    report: Any
    others: list[tuple[dict[str, Any], Any]]           # the revision's other Ready pods with a current report
    newer: list[tuple[str | None, list[dict[str, Any]]]]  # revisions newer than the chosen one


def choose_view(pods: list[dict[str, Any]], reports: dict[str, Any]) -> View | None:
    """A Ready pod with a current report on the newest revision that has one:
    the newest report, ties broken by pod name. None when no revision does."""
    ordered = revisions(pods)
    fields = pod_fields()
    for index, (revision, members) in enumerate(ordered):
        candidates = [(pod, reports[_uid(pod)]) for pod in members if fields.is_ready(pod) and _uid(pod) in reports]
        if not candidates:
            continue
        candidates.sort(key=lambda item: (-item[1].received_at, _name(item[0])))
        pod, report = candidates[0]
        return View(revision, pod, report, candidates[1:], ordered[:index])
    return None


def _scrubbed(attribute: dict[str, Any], pod: dict[str, Any]) -> str:
    """An attribute's status, reason and value as text, with the pod's own
    name, UID and node taken out, for comparing replicas."""
    text = json.dumps({key: attribute.get(key) for key in ("status", "reason", "value")}, sort_keys=True)
    for own in sorted({_name(pod), _uid(pod), _node(pod) or ""} - {""}, key=len, reverse=True):
        text = text.replace(own, "<pod>")
    return text


def differing(view: View) -> dict[str, list[str]]:
    """The in-pod attributes on which another current report of the chosen
    revision differs from the chosen one, each with the pods that differ."""
    mine = view.report.bundle.get("attributes") or {}
    found: dict[str, list[str]] = {}
    for pod, report in view.others:
        theirs = report.bundle.get("attributes") or {}
        for name in sorted(set(mine) | set(theirs)):
            if name in REPORT_IGNORED or name in evidence().DYNAMIC_ATTRIBUTES:
                continue
            a, b = mine.get(name), theirs.get(name)
            if not isinstance(a, dict) or not isinstance(b, dict) or \
                    _scrubbed(a, view.pod) != _scrubbed(b, pod):
                found.setdefault(name, []).append(_name(pod))
    return found


def _add_note(attribute: dict[str, Any], note: str) -> None:
    attribute["note"] = "; ".join(filter(None, [attribute.get("note"), note]))


# ── http_operations from both ───────────────────────────────────────────────

def _served(entry: dict[str, Any]) -> bool:
    return entry.get("status") in ("ANSWERED", "PARTIAL")


def _fallback_rank(attribute: dict[str, Any]) -> float:
    """_rank, with a BLIND that names a gap just ahead of ABSENT (see
    merge_http_operations)."""
    if attribute.get("status") == "BLIND" and attribute.get("reason") != "NOT_COLLECTED_BY_PACK":
        return _rank("ABSENT") - 0.5
    return _rank(attribute.get("status"))


def merge_http_operations(sidecar: Any, sidecar_at: float, cluster: dict[str, Any], cluster_at: float,
                          servers: int, spec: Any, b: dict[str, Callable[..., dict[str, Any]]]) -> dict[str, Any]:
    """The report's http_operations and gke-scan's, merged by destination."""
    timed: dict[str, tuple[float, dict[str, Any]]] = {}
    order: list[str] = []
    for attribute, at in ((cluster, cluster_at), (sidecar, sidecar_at)):
        value = attribute.get("value") if isinstance(attribute, dict) else None
        for entry in value if isinstance(value, list) else []:
            if not isinstance(entry, dict) or not isinstance(entry.get("destination"), str):
                continue
            key = entry["destination"]
            if key not in timed:
                order.append(key)
                timed[key] = (at, entry)
                continue
            held_at, held = timed[key]
            newer, older = ((at, entry), (held_at, held)) if at > held_at else ((held_at, held), (at, entry))
            timed[key] = newer if _served(newer[1]) or not _served(older[1]) else older
    destinations = [copy.deepcopy(timed[key][1]) for key in order]
    if destinations:
        merged = mcp_servers().http_operations_from(destinations, servers, spec, b)
    else:
        # Neither has a destination: the better of the two answers (ties to
        # the newer), as each side worked it out. One exception: a BLIND
        # that names a gap (a server that needs a credential, one that didn't
        # answer) beats an ABSENT. The sidecar's BLIND keeps no destination
        # entries when none served a spec, and gke-scan's ABSENT says only
        # that it found no server in the cluster: it doesn't make a server
        # the agent declares and couldn't read go away. A BLIND that only
        # says it didn't look (NOT_COLLECTED_BY_PACK) still loses to it.
        sides = [(cluster, cluster_at)] + ([(sidecar, sidecar_at)] if isinstance(sidecar, dict) else [])
        merged = copy.deepcopy(min(sides, key=lambda side: (_fallback_rank(side[0]), -side[1]))[0])
    merged["method"] = HTTP_OPERATIONS_METHOD
    merged["tier"] = "interrogated"
    return merged


# ── finishing ───────────────────────────────────────────────────────────────

def authored(attribute: dict[str, Any], name: str) -> dict[str, Any]:
    """authored_by as the schema wants it: on an attribute that carries a
    value, never on one that doesn't."""
    if attribute.get("status") in VALUED:
        attribute["authored_by"] = "external" if name in EXTERNAL_ATTRIBUTES else "platform"
    else:
        attribute.pop("authored_by", None)
    return attribute


def owner_attribute(namespace: dict[str, Any] | None, b: dict[str, Callable[..., dict[str, Any]]]) -> dict[str, Any]:
    """The namespace's rail.datrail.io/owner label, the sidecar's owner when it has none."""
    method = f"the namespace's {OWNER_LABEL} label"
    if namespace is None:
        return b["blind"]("NO_SOURCE_ACCESS", "declared", note="the namespace hasn't been read")
    labels = _metadata(namespace).get("labels")
    owner = labels.get(OWNER_LABEL) if isinstance(labels, dict) else None
    if isinstance(owner, str) and owner.strip():
        return b["answered"]({"owner": owner.strip(), "source": "namespace label"}, "declared", method=method,
                             note="the label the operator files the namespace's agents under; "
                                  "not part of the agent's identity")
    return b["absent"](method + ": not set", "declared")


def instance_attribute(pods: list[dict[str, Any]], chosen: dict[str, Any] | None,
                       b: dict[str, Callable[..., dict[str, Any]]]) -> dict[str, Any]:
    """agent_instance: every pod of the workload, and the one the in-pod view came from."""
    fields = pod_fields()
    listed = []
    for _, members in revisions(pods):
        for pod in members:
            entry: dict[str, Any] = {"name": _name(pod), "uid": _uid(pod)}
            if _node(pod):
                entry["node"] = _node(pod)
            entry.update(revision=fields.pod_revision(pod), ready=fields.is_ready(pod),
                         has_sidecar=fields.has_sidecar(pod))
            listed.append(entry)
    value: dict[str, Any] = {}
    if chosen is not None:
        value["pod"] = {key: v for key, v in (("name", _name(chosen)), ("uid", _uid(chosen)), ("node", _node(chosen)))
                        if v}
    value["in_pod_view_from"] = _name(chosen) if chosen is not None and fields.has_sidecar(chosen) else None
    value["pods"] = listed[:MAX_INSTANCE_PODS]
    note = ("dynamic (schemas/attribute-groups.json): the pods this workload runs now. A rollout, restart or "
            "reschedule changes them, so it is not drift")
    if len(listed) > MAX_INSTANCE_PODS:
        return b["partial"](value, "observed", "SIZE_CAP_EXCEEDED", authored_by="platform", method=INSTANCE_METHOD,
                            note=f"{note}; {len(listed) - MAX_INSTANCE_PODS} pod(s) past the first "
                                 f"{MAX_INSTANCE_PODS} aren't listed")
    return b["answered"](value, "observed", authored_by="platform", method=INSTANCE_METHOD, note=note)


# ── the builder ─────────────────────────────────────────────────────────────

SEND, HOLD, SKIP, GONE, INVALID = "send", "hold", "skip", "gone", "invalid"


@dataclass
class Outcome:
    """What a build decided for a workload. `data` is the bundle's bytes
    when `action` is SEND."""

    workload: str
    action: str
    detail: str
    bundle: dict[str, Any] | None = None
    data: bytes | None = None
    pods: int = 0
    no_sidecar: int = 0
    statuses: dict[str, int] = field(default_factory=dict)


@dataclass
class Sources:
    """What a build reads besides the reader's copy (the registry, the
    enforcement check, the spec probes), so tests can stand them in."""

    image_reader: Any = None                     # registry.RegistryReader, or None
    enforcement: Any = None                      # enforcement.EnforcementCheck, or None
    probe_pool: Callable[[], Any] | None = None  # a ProbePool per build, closed after it


class BundleBuilder:
    def __init__(self, cluster_name: str, reader: Any, reports: Any, scanner: Any, sources: Sources,
                 registry_access: bool = True, probe_external: bool = False, register_without_sidecar: bool = False,
                 clock: Callable[[], float] = time.time, max_bytes: int = MAX_BUNDLE_BYTES,
                 probe_ca: list[bytes] | None = None, external_mcp_servers: dict[str, dict[str, Any]] | None = None):
        self.cluster_name = cluster_name
        self.reader = reader
        self.reports = reports
        self.scanner = scanner
        self.sources = sources
        self.registry_access = registry_access
        self.probe_external = probe_external
        self.register_without_sidecar = register_without_sidecar
        self.clock = clock
        self.max_bytes = max_bytes
        # RC-619: gke-scan's own probeCa, added to each agent's reported
        # trust, and gkeScan.externalMcpServers, by origin.
        self.probe_ca = list(probe_ca or [])
        self.external_mcp_servers = external_mcp_servers or {}
        preload(scanner)
        self.b = builders()

    def build(self, workload: str) -> Outcome:
        now = self.clock()
        pods = self.reader.workload_pods(workload)
        if not pods:
            return Outcome(workload, GONE, "no labeled pod")
        fields = pod_fields()
        no_sidecar = sum(1 for pod in pods if not fields.has_sidecar(pod))
        counts = {"pods": len(pods), "no_sidecar": no_sidecar}
        reports = self.reports.for_workload(workload, now)
        view = choose_view(pods, reports)
        if view is not None:
            revision, ready, newer = view.revision, None, view.newer
        else:
            if no_sidecar < len(pods):
                return Outcome(workload, HOLD, "sidecar pods, and no Ready pod with a current report", **counts)
            label = fields.agent_type_attribute(pods, self.b)
            if label is None:
                return Outcome(workload, SKIP, "no sidecar and no rail.datrail.io/agent-type label", **counts)
            if not self.register_without_sidecar:
                return Outcome(workload, SKIP, "no sidecar: a cluster-only bundle is sent only with "
                                               "--register-without-sidecar", **counts)
            ordered = revisions(pods)
            found = next(((i, rev, m) for i, (rev, m) in enumerate(ordered) if any(fields.is_ready(p) for p in m)),
                         None)
            if found is None:
                return Outcome(workload, HOLD, "no sidecar, and no Ready pod yet", **counts)
            index, revision, members = found
            ready, newer = members, ordered[:index]
        members = ready if ready is not None else next(m for rev, m in revisions(pods) if rev == revision)
        bundle = self.assemble(workload, pods, members, view, newer, now)
        return self.finish(workload, bundle, counts)

    # ── assembling ──

    def _cluster_view(self, members: list[dict[str, Any]], pod: dict[str, Any], now: float,
                      report: Any = None) -> dict[str, Any]:
        """gke-scan's own attributes over the revision's Ready pods; image and
        MCP fields from `pod`, the in-pod view's (or the first Ready one).
        `report` is that pod's sidecar report, whose declared MCP servers and
        probe trust and route (RC-619) the MCP probes use."""
        r = reader_module()
        namespace = str(_metadata(pod).get("namespace") or "")

        def here(store: str) -> list[dict[str, Any]]:
            return [o for o in self.reader.objects(store) if _metadata(o).get("namespace") == namespace]

        # On each pod's own node (RC-572): the view is read at most once per
        # interval, and a node it has no enforcer pod on is listed again on its
        # own (enforcement.EnforcementCheck.for_node). A check that has only
        # the cluster-wide answer gives that.
        check = self.sources.enforcement
        enforcement = None
        if check is not None:
            enforcement = check.for_node if hasattr(check, "for_node") else check.current()
        attributes = pod_fields().pod_spec_attributes(members, here(r.SERVICES), here(r.CLAIMS),
                                                      here(r.NETWORK_POLICIES), self.b, enforcement) or {}
        if "egress_containment" not in attributes:
            attributes["egress_containment"] = self.b["blind"](
                "NO_SOURCE_ACCESS", "observed", note="whether the cluster enforces NetworkPolicies isn't read")
        image_report = None
        if self.sources.image_reader is not None:
            # Read for the pod's platform (image_fields.pod_platform), not a fixed
            # linux/amd64, so an arm64 pod's multi-arch image is its arm64 build.
            image_report = image_fields().read_agent_image(self.sources.image_reader, pod, self.registry_access)
        shapers = {name: getattr(self.scanner, name) for name in
                   ("looks_secret", "is_benign_secret_name", "classify_secret_type", "url_carries_credential",
                    "redact_url")}
        attributes.update(image_fields().image_field_attributes(
            pod, image_report, self.registry_access and self.sources.image_reader is not None, self.b, shapers))
        if self.sources.probe_pool is not None:
            declared = ((getattr(report, "bundle", None) or {}).get("attributes") or {}).get("mcp_servers_declared")
            network = self.scanner._gke("probe_net").from_report(
                getattr(report, "probe_trust", None), getattr(report, "probe_route", None), self.probe_ca)
            pool = self.sources.probe_pool()
            try:
                attributes.update(mcp_servers().mcp_attributes(
                    pod, self.reader.objects(r.MCP_SERVERS), self.reader.objects(r.SERVICES),
                    self.sources.image_reader, pool, self.scanner, self.b, probe_external=self.probe_external,
                    registry_access=self.registry_access and self.sources.image_reader is not None,
                    declared=declared.get("value") if isinstance(declared, dict) else None, network=network,
                    listings=self.external_mcp_servers))
            finally:
                pool.close()
        else:
            for name in ("tool_capability_envelope", "http_operations"):
                attributes[name] = self.b["blind"]("NOT_COLLECTED_BY_PACK", "declared",
                                                   note="gke-scan's MCP probes aren't run")
        namespaces = [o for o in self.reader.objects(r.NAMESPACES) if _metadata(o).get("name") == namespace]
        attributes["owner"] = owner_attribute(namespaces[0] if namespaces else None, self.b)
        attributes["_image_report"] = report
        return attributes

    def assemble(self, workload: str, pods: list[dict[str, Any]], members: list[dict[str, Any]],
                 view: View | None, newer: list[tuple[str | None, list[dict[str, Any]]]],
                 now: float) -> dict[str, Any]:
        fields = pod_fields()
        ready = [pod for pod in members if fields.is_ready(pod)]
        pod = view.pod if view is not None else ready[0]
        cluster = self._cluster_view(members, pod, now, view.report if view is not None else None)
        image_report = cluster.pop("_image_report")
        b = self.b
        attributes: dict[str, Any] = {}
        if view is not None:
            source = view.report.bundle
            for name, attribute in (source.get("attributes") or {}).items():
                if name not in REPORT_IGNORED and isinstance(attribute, dict):
                    attributes[name] = copy.deepcopy(attribute)
            if "sanitization" not in attributes:
                # Every bundle says which sanitization policy it passed. A
                # report can come from a sidecar whose RailMon writes no
                # statement, while the pack on the merged bundle is
                # gke-scan's own, so the merged bundle says it is not known.
                attributes["sanitization"] = b["blind"]("NOT_COLLECTED_BY_PACK", "declared", note=NO_STATEMENT_NOTE)
            for name, notes in differing(view).items():
                if name in attributes:
                    _add_note(attributes[name], f"differs on {', '.join(sorted(notes))} of this revision "
                                                f"(this is {_name(view.pod)}'s)")
            for name in FALLBACK_ATTRIBUTES:
                mine = attributes.get(name)
                if not has_value(mine) and has_value(cluster.get(name)):
                    taken = cluster[name]
                    _add_note(taken, "from gke-scan: the sidecar had none"
                                     + (f" ({mine['status']}, {mine.get('reason')})" if isinstance(mine, dict) else ""))
                    attributes[name] = authored(taken, name)
            inputs = copy.deepcopy(source.get("inputs_attempted") or {})
            attestations = copy.deepcopy(source.get("attestations") or [])
        else:
            for name in IN_POD_ATTRIBUTES:
                attributes[name] = b["blind"]("NO_SOURCE_ACCESS", "declared", note=NO_SIDECAR_NOTE)
            attributes["agent_type"] = authored(fields.agent_type_attribute(pods, b), "agent_type")
            for name in FALLBACK_ATTRIBUTES:
                if has_value(cluster.get(name)):
                    attributes[name] = authored(cluster[name], name)
            e = evidence()
            inputs = {"runtime": e._source(False, False, "NO_SOURCE_ACCESS"),
                      "repo": e._source(False, False, "NOT_FIRST_PARTY")}
            attestations = []
        for name in CLUSTER_ATTRIBUTES:
            if name == "http_operations":
                continue
            attributes[name] = authored(cluster[name], name)
        sidecar_ops = None if view is None else (view.report.bundle.get("attributes") or {}).get("http_operations")
        attributes["http_operations"] = authored(merge_http_operations(
            sidecar_ops, view.report.received_at if view is not None else 0.0, cluster["http_operations"], now,
            0, self.scanner._spec_probe(), b), "http_operations")
        attributes["agent_instance"] = instance_attribute(pods, pod, b)
        if newer:
            waiting = "; ".join(f"revision {rev or '(none)'}: {', '.join(_name(p) for p in m)}" for rev, m in newer)
            _add_note(attributes["image_digest"],
                      f"a newer revision has no Ready pod with a current report yet, so this is revision "
                      f"{view.revision if view is not None else fields.pod_revision(pod)}'s ({waiting})"
                      if view is not None else
                      f"a newer revision has no Ready pod yet, so this is revision {fields.pod_revision(pod)}'s "
                      f"({waiting})")
        e = evidence()
        reached_image = image_report is not None and getattr(image_report, "config", None) is not None
        if not (self.registry_access and self.sources.image_reader is not None):
            inputs["image"] = e._source(False, False, "NO_SOURCE_ACCESS")
        else:
            inputs["image"] = e._source(True, reached_image, "NO_SOURCE_ACCESS" if image_report is None else
                                        (image_report.config_error.reason if getattr(image_report, "config_error", None)
                                         else "NO_SOURCE_ACCESS"))
        inputs["manifest"] = e._source(True, True, "NO_SOURCE_ACCESS")
        # A sidecar from before pack 26 leaves it out with its setting off, and there is none cluster-only.
        inputs.setdefault(e.FILE_CONTENT_SOURCE, e.file_content_input(False))
        namespace, _, name = workload.partition("/")
        return {
            "bundle_version": e.BUNDLE_VERSION,
            "bundle_id": str(uuid.uuid4()),
            "host_id": self.cluster_name,
            "sandbox_name": workload,
            "collected_at": iso(now),
            "rule_pack_version": e.RULE_PACK_VERSION,
            "rule_pack_compatible_from": e.RULE_PACK_COMPATIBLE_FROM,
            "redaction_version": self.scanner.REDACTION_VERSION,
            "inputs_attempted": {key: inputs[key] for key in sorted(inputs)},
            "attestations": attestations,
            "attributes": {key: attributes[key] for key in sorted(attributes)},
        }

    def finish(self, workload: str, bundle: dict[str, Any], counts: dict[str, int]) -> Outcome:
        """Verify and render: SEND with the bytes, or INVALID."""
        statuses: dict[str, int] = {}
        for attribute in bundle["attributes"].values():
            statuses[attribute["status"]] = statuses.get(attribute["status"], 0) + 1
        e = evidence()
        problems = e.contract_problems(bundle)
        if problems:
            return Outcome(workload, INVALID, f"fails verify_bundle: {'; '.join(problems[:3])}", bundle,
                           statuses=statuses, **counts)
        data = e.render_bundle_bytes(bundle, compact=True)
        if len(data) > self.max_bytes:
            return Outcome(workload, INVALID, f"{len(data)} bytes, over the {self.max_bytes}-byte limit", bundle,
                           statuses=statuses, **counts)
        return Outcome(workload, SEND, "merged" if bundle["attributes"]["agent_instance"]["value"].get(
            "in_pod_view_from") else "cluster-only", bundle, data, statuses=statuses, **counts)
