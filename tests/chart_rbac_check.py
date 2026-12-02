#!/usr/bin/env python3
"""gke-scan's access in a rendered railmon-gke chart is least privilege (RC-557).

`helm template` output is YAML, and the runner's Python has no YAML library,
so this reads the chart's own shapes: each document split on `---`, and a
rule's `apiGroups`, `resources`, `resourceNames` and `verbs` as flow lists
(`["pods"]`) or block lists, as the chart writes them. Checked:

1. Every Role and ClusterRole the chart makes for gke-scan grants only get,
   list and watch, never on Secrets or ConfigMaps' contents, a subresource
   (pods/exec, pods/log, services/proxy, ...) or `*`.
2. Every ClusterRoleBinding to gke-scan's service account is to
   system:auth-delegator (TokenReview), or to a ClusterRole whose every rule
   names its objects (resourceNames): nothing cluster-wide beyond them.
3. In kube-system, gke-scan may get the anetd and calico-node DaemonSets by
   name (RC-552's enforcement check) and list pods (RC-572's per-node check,
   which asks only for the enforcers' pods), and nothing else: no watch, no
   other kind.
4. gke-scan can read what its cluster reader lists and watches (RC-550):
   pods, Services, PVCs and NetworkPolicies in each enrolled namespace (each
   namespace a workload-reader RoleBinding is in), and each of those
   namespaces by name, so a real cluster doesn't refuse every read.
5. gke-scan's settings ConfigMap carries every required setting, and the
   Deployment takes it with envFrom, with its checksum on the pod template.

  python3 tests/chart_rbac_check.py rendered.yaml
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field

SERVICE_ACCOUNT = "gke-scan"
READ_VERBS = {"get", "list", "watch"}
NEVER = {"secrets", "configmaps", "*"}
KUBE_SYSTEM_RULES = [
    {"apiGroups": ["apps"], "resources": ["daemonsets"], "resourceNames": ["anetd", "calico-node"], "verbs": ["get"]},
    # RC-572: which nodes the enforcers' pods run on.
    {"apiGroups": [""], "resources": ["pods"], "resourceNames": [], "verbs": ["list"]},
]
# What cluster_reader.stream_specs lists and watches in each enrolled namespace.
READER_KINDS = {("", "pods"), ("", "services"), ("", "persistentvolumeclaims"),
                ("networking.k8s.io", "networkpolicies")}
WORKLOAD_READER = "rail-gke-scan-workload-reader"
SETTINGS = ("RAIL_INTERVAL_SECONDS", "RAIL_LAYER_BUDGET", "RAIL_PROBE_EXTERNAL", "RAIL_REGISTER_WITHOUT_SIDECAR")


@dataclass
class Document:
    kind: str
    name: str
    namespace: str | None
    text: str
    rules: list[dict[str, list[str]]] = field(default_factory=list)


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _flow(value: str) -> list[str]:
    return [str(v) for v in json.loads(value.replace("'", '"'))]


def _top(text: str, key: str) -> str | None:
    match = re.search(rf"^{key}: *(.+)$", text, re.MULTILINE)
    return _scalar(match.group(1)) if match else None


def _block(text: str, key: str) -> dict[str, str]:
    """A top-level mapping's own scalar keys (`metadata:`'s `name`, `roleRef:`'s
    `kind`), read line by line: no regular expression that backtracks."""
    found: dict[str, str] = {}
    inside = False
    for line in text.splitlines():
        if not inside:
            inside = line.rstrip() == f"{key}:"
            continue
        if line and not line.startswith(" "):
            break
        entry = re.match(r"^  (\w+): *(\S.*)$", line)
        if entry:
            found.setdefault(entry.group(1), _scalar(entry.group(2)))
    return found


def _metadata(text: str, key: str) -> str | None:
    return _block(text, "metadata").get(key)


def parse_rules(text: str) -> list[dict[str, list[str]]]:
    """A Role's rules, from `rules:` to the next top-level key."""
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == "rules:")
    except StopIteration:
        return []
    rules: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] | None = None
    block_key: str | None = None
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        item = re.match(r"^  - (\w+): *(.*)$", line)
        key = item or re.match(r"^    (\w+): *(.*)$", line)
        if item:
            current = {"apiGroups": [], "resources": [], "resourceNames": [], "verbs": []}
            rules.append(current)
        if key and current is not None:
            name, value = key.group(1), key.group(2).strip()
            if value:
                current[name] = _flow(value)
                block_key = None
            else:
                current[name], block_key = [], name
            continue
        listed = re.match(r"^ +- *(.+)$", line)
        if listed and current is not None and block_key:
            current[block_key].append(_scalar(listed.group(1)))
            continue
        raise ValueError(f"a rule line this check doesn't read: {line!r}")
    return rules


def documents(rendered: str) -> list[Document]:
    found = []
    for text in re.split(r"^---\s*$", rendered, flags=re.MULTILINE):
        kind = _top(text, "kind")
        if not kind:
            continue
        doc = Document(kind, _metadata(text, "name") or "", _metadata(text, "namespace"), text)
        if kind in ("Role", "ClusterRole"):
            doc.rules = parse_rules(text)
        found.append(doc)
    return found


def _binds_gke_scan(doc: Document) -> bool:
    return bool(re.search(rf"kind: ServiceAccount\n +name: {SERVICE_ACCOUNT}\n", doc.text))


def _role_ref(doc: Document) -> tuple[str | None, str | None]:
    ref = _block(doc.text, "roleRef")
    return ref.get("kind"), ref.get("name")


def problems(rendered: str) -> list[str]:
    docs = documents(rendered)
    roles = {(d.kind, d.name, d.namespace if d.kind == "Role" else None): d
             for d in docs if d.kind in ("Role", "ClusterRole")}
    bindings = [d for d in docs if d.kind in ("RoleBinding", "ClusterRoleBinding") and _binds_gke_scan(d)]
    found: list[str] = []
    granted: set[tuple[str, str | None]] = set()
    # (namespace or None for cluster-wide, apiGroup, resource, resourceName or "") -> verbs
    reads: dict[tuple[str | None, str, str, str], set[str]] = {}
    for binding in bindings:
        ref_kind, ref_name = _role_ref(binding)
        namespace = binding.namespace if binding.kind == "RoleBinding" else None
        if ref_kind == "ClusterRole" and ref_name == "system:auth-delegator":
            if binding.kind != "ClusterRoleBinding":
                found.append(f"{binding.kind} {binding.name}: system:auth-delegator is cluster-wide")
            continue
        role = roles.get((ref_kind, ref_name, namespace if ref_kind == "Role" else None))
        if role is None:
            found.append(f"{binding.kind} {binding.name} binds gke-scan to {ref_kind} {ref_name}, "
                         "which the chart doesn't make")
            continue
        granted.add((ref_name, namespace))
        for rule in role.rules:
            for group in rule["apiGroups"]:
                for resource in rule["resources"]:
                    for name in rule["resourceNames"] or [""]:
                        reads.setdefault((namespace, group, resource, name), set()).update(rule["verbs"])
            where = f"{role.kind} {role.name} rule {rule}"
            if set(rule["verbs"]) - READ_VERBS:
                found.append(f"{where}: verbs other than get, list and watch")
            if set(rule["resources"]) & NEVER or "*" in rule["apiGroups"] or "*" in rule["verbs"]:
                found.append(f"{where}: Secrets, ConfigMaps or *")
            if any("/" in resource for resource in rule["resources"]):
                found.append(f"{where}: a subresource")
            if binding.kind == "ClusterRoleBinding" and not rule["resourceNames"]:
                found.append(f"{where}: bound cluster-wide without resourceNames")
        if namespace == "kube-system":
            rules = sorted(role.rules, key=lambda r: r["resources"])
            if rules != sorted(KUBE_SYSTEM_RULES, key=lambda r: r["resources"]):
                found.append(f"{role.kind} {role.name} in kube-system grants {role.rules}, "
                             "not only the enforcers' DaemonSets by name and list on pods")
    if not any(namespace == "kube-system" for _, namespace in granted):
        found.append("no Role in kube-system for the enforcement check (anetd, calico-node)")

    enrolled = sorted(namespace for name, namespace in granted if name == WORKLOAD_READER and namespace)
    if not enrolled:
        found.append(f"no RoleBinding of {WORKLOAD_READER} to gke-scan in any enrolled namespace")
    for namespace in enrolled:
        for group, resource in sorted(READER_KINDS):
            verbs = reads.get((namespace, group, resource, ""), set()) | reads.get((None, group, resource, ""), set())
            if not {"list", "watch"} <= verbs:
                found.append(f"gke-scan can't list and watch {resource} in {namespace}, "
                             "which its cluster reader reads")
        verbs = reads.get((None, "", "namespaces", namespace), set()) | reads.get((None, "", "namespaces", ""), set())
        if not {"list", "watch"} <= verbs:
            found.append(f"gke-scan can't list and watch the namespace {namespace} by name, "
                         "which its cluster reader reads")

    settings = next((d for d in docs if d.kind == "ConfigMap" and d.name == "gke-scan-settings"), None)
    if settings is None:
        found.append("no gke-scan-settings ConfigMap")
    else:
        missing = [key for key in SETTINGS if not re.search(rf"^  {key}: ", settings.text, re.MULTILINE)]
        if missing:
            found.append(f"gke-scan-settings has no {', '.join(missing)}")
    deployment = next((d for d in docs if d.kind == "Deployment" and d.name == "gke-scan"), None)
    if deployment is None:
        found.append("no gke-scan Deployment")
    else:
        if not re.search(r"envFrom:\n +- configMapRef:\n +name: gke-scan-settings", deployment.text):
            found.append("the gke-scan Deployment doesn't take gke-scan-settings with envFrom")
        if "checksum/settings:" not in deployment.text:
            found.append("the gke-scan pod template has no checksum/settings annotation")
        found += runtime_problems(deployment.text, docs)
    return found


def runtime_problems(deployment: str, docs: list[Document]) -> list[str]:
    """RC-556: the state emptyDir, the metrics port, the httpGet probes, the
    grace period, and the metrics port's ingress in gke-scan's NetworkPolicy."""
    found = []
    if not re.search(r"- name: state\n +mountPath: /var/lib/gke-scan", deployment):
        found.append("gke-scan has no state volume at /var/lib/gke-scan")
    if not re.search(r"- name: state\n +emptyDir:\n +sizeLimit: ", deployment):
        found.append("gke-scan's state volume isn't a sized emptyDir")
    port = re.search(r"- name: metrics\n +containerPort: (\d+)", deployment)
    if not port:
        found.append("gke-scan has no metrics port")
    for probe, path in (("readinessProbe", "/readyz"), ("livenessProbe", "/healthz")):
        if not re.search(rf"{probe}:\n +httpGet:\n +path: {path}\n +port: metrics", deployment):
            found.append(f"gke-scan's {probe} isn't an httpGet of {path} on the metrics port")
    if "tcpSocket:" in deployment:
        found.append("gke-scan still has a tcpSocket probe")
    grace = re.search(r"terminationGracePeriodSeconds: (\d+)", deployment)
    if not grace or int(grace.group(1)) < 30:
        found.append("gke-scan's terminationGracePeriodSeconds is under 30")
    policy = next((d for d in docs if d.kind == "NetworkPolicy" and d.name == "gke-scan"), None)
    if policy is not None and port and not re.search(
            rf"ingress:\n(?:.*\n)*? +- \{{protocol: TCP, port: {port.group(1)}\}}", policy.text):
        found.append("gke-scan's NetworkPolicy has no ingress to the metrics port")
    return found


def main(argv: list[str]) -> int:
    with open(argv[1], encoding="utf-8") as handle:
        found = problems(handle.read())
    for problem in found:
        print(f"::error::{problem}")
    if not found:
        print("gke-scan's RBAC and settings are as the chart means them")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
