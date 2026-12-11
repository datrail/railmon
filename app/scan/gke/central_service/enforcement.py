"""Whether the cluster enforces NetworkPolicies (RC-552), for
egress_containment: a policy restricts a pod's traffic only where a node
agent enforces it.

On GKE that is anetd (Dataplane V2, Autopilot's and many Standard clusters'
dataplane) or calico-node (the older network policy add-on), each a
DaemonSet in kube-system. gke-scan reads them by name, once per interval.
A DaemonSet that exists enforces only through its pods, so its status is
read too:

| Answer | enforced | by |
|---|---|---|
| anetd exists, with every scheduled pod Ready | true | anetd |
| calico-node exists, with every scheduled pod Ready (and anetd doesn't) | true | calico-node |
| neither exists, or each that does is scheduled on no node | false | null |
| one exists with a pod not Ready or no status yet, and none is Ready | null | null |
| a read is refused (403) or fails | null | null |

A refused or failed read, or an enforcer not every node is running, is
unknown, never "not enforced": egress_containment is PARTIAL then, and never
contained. It needs `get` on daemonsets in kube-system (the chart's Role,
RC-557); the status comes with the same read.

**On the pod's own node (RC-572).** A DaemonSet runs only where its
nodeSelector and tolerations let it: GKE's calico-node runs only on nodes
where network policy is turned on, so a node pool part way through enabling
it has none, and an agent pod there was reported enforced while nothing
enforced its policies. `node_view` lists, once per interval, the pods of
each enforcer DaemonSet that exists (by its selector, owned by it), keeping
only each pod's name, node and readiness, and `NodeView.for_node` answers for
one node:

| On the agent pod's node | enforced | by |
|---|---|---|
| A Ready anetd or calico-node pod | true | that one (anetd first) |
| An enforcer pod, none Ready | null | null |
| No enforcer pod, while an enforcer DaemonSet exists | false | null |
| No anetd or calico-node DaemonSet at all | false | null |
| The pod list refused (403) or failed, or a DaemonSet read failed | null | null |
| The pod isn't on a node yet | null | null |

A view is kept for the interval, but nodes come and go within one (the
autoscaler, Autopilot, a pool upgrade), and a node added after the view was
read has no enforcer pods in it. So a node with none in a kept view is
listed again on its own (`spec.nodeName`) before it is called not enforced;
what that finds is kept for the rest of the interval, and a refused or
failed one is unknown.

The list needs `list` on pods in kube-system (the chart's Role). A Role can't
narrow a list by label, so gke-scan asks only for the enforcers' own pods
(their DaemonSet's selector) and keeps nothing of them but those three
things. Like the other central_service modules, it uses only the standard
library.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

ENFORCERS = (("anetd", "GKE Dataplane V2"), ("calico-node", "Calico"))
NAMESPACE = "kube-system"


class Objects(Protocol):
    def get_object(self, api_version: str, plural: str, namespace: str, name: str) -> dict[str, Any] | None: ...


class Lister(Objects, Protocol):
    def list_objects(self, api_version: str, plural: str, namespace: str | None = None,
                     label_selector: str | None = None, field_selector: str | None = None) -> dict[str, Any]: ...


def _readiness(daemonset: dict[str, Any]) -> tuple[int, int] | None:
    """(Ready pods, scheduled pods) from the DaemonSet's status, or None
    when the controller hasn't written one."""
    status = daemonset.get("status")
    if not isinstance(status, dict):
        return None
    desired, ready = status.get("desiredNumberScheduled"), status.get("numberReady")
    if not isinstance(desired, int) or isinstance(desired, bool):
        return None
    return (ready if isinstance(ready, int) and not isinstance(ready, bool) else 0), desired


def check(kube: Objects) -> dict[str, Any]:
    """{"enforced": True/False/None, "by": name or None, "detail": ...}."""
    not_ready: list[str] = []
    unscheduled: list[str] = []
    for name, what in ENFORCERS:
        try:
            found = kube.get_object("apps/v1", "daemonsets", NAMESPACE, name)
        except Exception as exc:  # noqa: BLE001 - unknown, never "not enforced"
            refused = getattr(exc, "status", None) == 403
            return {"enforced": None, "by": None,
                    "detail": (f"gke-scan's role may not read DaemonSet {name} in {NAMESPACE}" if refused
                               else f"reading DaemonSet {name} in {NAMESPACE} failed: {exc}")}
        if found is None:
            continue
        readiness = _readiness(found)
        if readiness is None:
            not_ready.append(f"{what}: DaemonSet {name} in {NAMESPACE} has no status yet")
            continue
        ready, desired = readiness
        if desired == 0:
            unscheduled.append(f"DaemonSet {name} in {NAMESPACE} is scheduled on no node")
        elif ready < desired:
            not_ready.append(f"{what}: DaemonSet {name} in {NAMESPACE} has {ready} of {desired} pods Ready")
        else:
            return {"enforced": True, "by": name, "detail": f"{what}: DaemonSet {name} in {NAMESPACE}"}
    if not_ready:
        return {"enforced": None, "by": None, "detail": "; ".join(not_ready)}
    if unscheduled:
        return {"enforced": False, "by": None, "detail": "; ".join(unscheduled)}
    return {"enforced": False, "by": None,
            "detail": f"no {' or '.join(name for name, _ in ENFORCERS)} DaemonSet in {NAMESPACE}"}


# ── on each node (RC-572) ───────────────────────────────────────────────────

def _is_ready(pod: dict[str, Any]) -> bool:
    metadata = pod.get("metadata") if isinstance(pod.get("metadata"), dict) else {}
    status = pod.get("status") if isinstance(pod.get("status"), dict) else {}
    if metadata.get("deletionTimestamp"):
        return False
    conditions = status.get("conditions") if isinstance(status.get("conditions"), list) else []
    return any(isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)


def _owned_by(pod: dict[str, Any], daemonset: dict[str, Any]) -> bool:
    """The pod's controller is this DaemonSet (by name and, when given, UID)."""
    metadata = pod.get("metadata") if isinstance(pod.get("metadata"), dict) else {}
    ds_meta = daemonset.get("metadata") if isinstance(daemonset.get("metadata"), dict) else {}
    for ref in metadata.get("ownerReferences") or []:
        if isinstance(ref, dict) and ref.get("kind") == "DaemonSet" and ref.get("name") == ds_meta.get("name") \
                and (not ds_meta.get("uid") or ref.get("uid") == ds_meta.get("uid")):
            return True
    return False


def _selector(daemonset: dict[str, Any]) -> str | None:
    """The DaemonSet's matchLabels as a label selector, to list only its pods."""
    spec = daemonset.get("spec") if isinstance(daemonset.get("spec"), dict) else {}
    selector = spec.get("selector") if isinstance(spec.get("selector"), dict) else {}
    labels = selector.get("matchLabels") if isinstance(selector.get("matchLabels"), dict) else {}
    pairs = [f"{k}={v}" for k, v in sorted(labels.items()) if isinstance(k, str) and isinstance(v, str)]
    return ",".join(pairs) or None


@dataclass
class EnforcerPod:
    name: str
    by: str
    ready: bool


@dataclass
class NodeView:
    """Which enforcer pods run on which node; `error` when that couldn't be read."""

    present: list[str] = field(default_factory=list)          # the enforcer DaemonSets that exist
    nodes: dict[str, list[EnforcerPod]] = field(default_factory=dict)
    error: str | None = None

    def for_node(self, node: str | None) -> dict[str, Any]:
        """{"enforced": True/False/None, "by": ..., "detail": ...} for a pod on `node`."""
        if self.error is not None:
            return {"enforced": None, "by": None, "detail": self.error}
        if not self.present:
            return {"enforced": False, "by": None,
                    "detail": f"no {' or '.join(name for name, _ in ENFORCERS)} DaemonSet in {NAMESPACE}"}
        if not node:
            return {"enforced": None, "by": None, "detail": "the pod isn't on a node yet"}
        pods = self.nodes.get(node, [])
        for name, what in ENFORCERS:
            ready = [p for p in pods if p.by == name and p.ready]
            if ready:
                return {"enforced": True, "by": name,
                        "detail": f"{what}: {name} pod {ready[0].name} is Ready on node {node}"}
        if pods:
            return {"enforced": None, "by": None,
                    "detail": f"{', '.join(sorted(p.name for p in pods))} on node {node} isn't Ready"}
        return {"enforced": False, "by": None,
                "detail": f"no {' or '.join(self.present)} pod on node {node}: nothing there enforces policies"}


def node_view(kube: Lister, node: str | None = None) -> NodeView:
    """The enforcer DaemonSets that exist, and their pods' nodes and
    readiness: on every node, or with `node`, on that one only."""
    view = NodeView()
    on_node = f"spec.nodeName={node}" if node else None
    for name, _ in ENFORCERS:
        try:
            daemonset = kube.get_object("apps/v1", "daemonsets", NAMESPACE, name)
        except Exception as exc:  # noqa: BLE001 - unknown, never "not enforced"
            refused = getattr(exc, "status", None) == 403
            view.error = (f"gke-scan's role may not read DaemonSet {name} in {NAMESPACE}" if refused
                          else f"reading DaemonSet {name} in {NAMESPACE} failed: {exc}")
            return view
        if daemonset is None:
            continue
        view.present.append(name)
        try:
            found = kube.list_objects("v1", "pods", NAMESPACE, label_selector=_selector(daemonset),
                                      field_selector=on_node)
        except Exception as exc:  # noqa: BLE001 - unknown, never "not enforced"
            refused = getattr(exc, "status", None) == 403
            view.error = (f"gke-scan's role may not list pods in {NAMESPACE}, so which nodes run {name} "
                          "is unknown" if refused else f"listing {name}'s pods in {NAMESPACE} failed: {exc}")
            return view
        for pod in found.get("items") or []:
            if not isinstance(pod, dict) or not _owned_by(pod, daemonset):
                continue
            spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
            node = spec.get("nodeName")
            if isinstance(node, str) and node:
                pod_name = str((pod.get("metadata") or {}).get("name") or name)
                view.nodes.setdefault(node, []).append(EnforcerPod(pod_name, name, _is_ready(pod)))
    return view


class EnforcementCheck:
    """check() and node_view(), each at most once per interval; a failed one
    is tried again on the next call. A node with no enforcer pod in the kept
    view is listed again on its own before it is called not enforced."""

    def __init__(self, kube: Objects, interval: float, clock: Callable[[], float] = time.monotonic):
        self.kube = kube
        self.interval = interval
        self.clock = clock
        self._answer: dict[str, Any] | None = None
        self._at: float | None = None
        self._view: NodeView | None = None
        self._view_at: float | None = None
        self._looked: set[str] = set()                         # nodes listed since the view was read

    def nodes(self) -> NodeView:
        now = self.clock()
        if self._view is None or self._view_at is None or now - self._view_at >= self.interval:
            view = node_view(self.kube)
            if view.error is not None:
                return view
            self._view, self._view_at, self._looked = view, now, set()
        return self._view

    def for_node(self, node: str | None) -> dict[str, Any]:
        """The enforcement on `node` (RC-572), from the view of this interval.
        A node the view has no enforcer pod on may have been added since it
        was read, so it is listed again, on its own, once an interval."""
        view = self.nodes()
        answer = view.for_node(node)
        if answer["enforced"] is not False or not view.present or not node or node in self._looked \
                or view is not self._view:
            return answer
        fresh = node_view(self.kube, node)
        answer = fresh.for_node(node)
        if fresh.error is None:
            self._looked.add(node)
            if fresh.nodes.get(node):
                view.nodes[node] = fresh.nodes[node]
        return answer

    def current(self) -> dict[str, Any]:
        now = self.clock()
        if self._answer is None or self._at is None or now - self._at >= self.interval:
            answer = check(self.kube)
            if answer["enforced"] is None:
                return answer
            self._answer, self._at = answer, now
        return self._answer
