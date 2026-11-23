"""Egress containment: can the agent open a connection to any outside host itself (DR-207).

The design is railxia/docs `design/2026-10-11-egress-containment`. One closed level, read
from what the Docker API says about the container and its networks, never from what the
container declares. The observations it rests on travel with it, so a consumer can
re-derive it (RailMon provides data; Daniel, 2026-10-08).

`classify` is a pure function of inspect output. `collect_inputs` is the only part that
calls Docker, and it runs in the scan that already inspected the target.
`classify_kubernetes` is gke-scan's, for a pod (RC-552): its levels are
allow_list_enforced (enforcer `kubernetes_network_policy`), open and
host_network.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime
from typing import Any, Callable

# The schema's bounds (`$defs.egress_containment_value`). A bundle past one
# fails its contract and is not delivered at all, so the value is cut here:
# the level is always decided on everything inspected, and the lists say how
# much they left out.
MAX_LIST = 64
MAX_REASON = 1024
# Other containers inspected per scan, over every internal network, to find
# gateway peers: each is a `docker container inspect`, and a scan runs every
# minute. Peers past the budget aren't checked; the level doesn't depend on them.
PEER_INSPECT_BUDGET = 64
# A NetworkMode that is never an internal network.
_DEFAULT_BRIDGE_MODES = ("bridge", "default")

# Ordered as the design's §4.2 walks them; the first three are contained.
CONTAINED_LEVELS = ("allow_list_enforced", "no_network", "internal_network")
LEVELS = (*CONTAINED_LEVELS, "open", "host_network", "host_process")

# OpenShell 0.1.3's Docker driver writes these last, over any template label
# (openshell-driver-docker/src/lib.rs), and refuses a sandbox that isn't
# NetworkMode=none with no attached network.
OPENSHELL_LABELS = {
    "openshell.ai/managed-by": "openshell",
    "openshell.ai/isolation-backend": "openshell-sandbox",
    "openshell.ai/isolation-role": "sandbox",
}

# The sandbox a container is the workload of (OpenShell's Docker driver).
OPENSHELL_SANDBOX_LABEL = "openshell.ai/sandbox-name"

# The allow-list (DR-266): what `railmon openshell` read from `openshell
# policy get` and wrote to RAIL_OPENSHELL_POLICY_FILE. Bounds as the schema's
# `$defs.egress_containment_value.allow_list`.
MAX_ALLOW_ENTRIES = 256
MAX_ALLOW_RULES = 32
MAX_ALLOW_BINARIES = 32
MAX_ALLOW_TEXT = 256
MAX_ALLOW_PATH = 1024
MAX_ALLOW_IPS = 32
MAX_ALLOW_IP = 64
# All entries together, as compact JSON: past it, entries are left out and
# counted, so a large policy can't push the bundle past its 1 MiB bound.
MAX_ALLOW_BYTES = 128 * 1024
ALLOW_RULE_FIELDS = ("method", "path", "command", "operation_type", "tool")
# The policy file's own bound; a larger one isn't read.
MAX_POLICY_FILE = 1024 * 1024
# A copy older than this many of the collector's intervals (plus a minute)
# is a stopped collector's, not the sandbox's policy now.
POLICY_STALE_INTERVALS = 3

SOCKET_NAMES = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")
KNOWN_SOCKET_PATHS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/var/run/podman/podman.sock",
    "/run/crio/crio.sock",
    "/var/run/crio/crio.sock",
)
# Rootless Docker and Podman: /run/user/<uid>/docker.sock and
# /run/user/<uid>/podman/podman.sock, for a uid we don't know. A source that
# is one of them, or a directory on the way to one, reaches a socket.
_ROOTLESS = re.compile(r"^/run/user(/[0-9]+(/docker\.sock|/podman(/podman\.sock)?)?)?$")


def _norm(path: Any) -> str:
    text = str(path or "").strip()
    if not text.startswith("/"):
        return ""
    collapsed = re.sub(r"/+", "/", text)
    return collapsed.rstrip("/") or "/"


def _is_above(directory: str, path: str) -> bool:
    return directory == "/" or path.startswith(directory + "/")


def _reaches_socket(source: str, extra_sockets: tuple[str, ...]) -> bool:
    """A bind source that is a known runtime socket or any directory above one."""
    if not source:
        return False
    if _ROOTLESS.match(source) or _is_above(source, "/run/user"):
        return True
    return any(source == sock or _is_above(source, sock) for sock in (*KNOWN_SOCKET_PATHS, *extra_sockets))


def runtime_socket_mounts(inspect: dict[str, Any], extra_sockets: tuple[str, ...] = ()) -> list[str]:
    """The targets of the mounts that put a container-runtime socket in reach."""
    found: list[str] = []
    for mount in inspect.get("Mounts") or []:
        if not isinstance(mount, dict) or mount.get("Type") not in (None, "bind"):
            continue
        source = _norm(mount.get("Source"))
        target = _norm(mount.get("Destination") or mount.get("Target"))
        named = any(p.endswith("/" + name) for p in (source, target) if p for name in SOCKET_NAMES)
        if named or _reaches_socket(source, extra_sockets):
            found.append(target or source)
    return sorted(set(found))


def _attached_networks(inspect: dict[str, Any]) -> list[str]:
    """Attached network names, without the entry Docker names `none` for
    `--network none` (OpenShell's driver filters it the same way)."""
    networks = ((inspect.get("NetworkSettings") or {}).get("Networks")) or {}
    if not isinstance(networks, dict):
        return []
    return sorted(name for name in networks if name != "none")


def _container_name(inspect: dict[str, Any]) -> str:
    return str(inspect.get("Name") or "").lstrip("/") or str(inspect.get("Id") or "")[:12]


def _downgrades(inspect: dict[str, Any], extra_sockets: tuple[str, ...]) -> tuple[list[str], list[str]]:
    reasons: list[str] = []
    sockets = runtime_socket_mounts(inspect, extra_sockets)
    if sockets:
        reasons.append(_joined("container-runtime socket in reach: ", sockets))
    if (inspect.get("HostConfig") or {}).get("Privileged"):
        reasons.append("privileged container")
    return reasons, sockets


def collect_inputs(
    inspect: dict[str, Any],
    inspect_container: Callable[[str], dict[str, Any] | None],
    inspect_network: Callable[[str], dict[str, Any] | None],
) -> dict[str, Any]:
    """Everything `classify` reads beyond the target's own inspect: the
    namespace owner in `container:` mode, each attached network, and, for an
    internal network, which other containers on it can also reach outside.

    The two callables return None when Docker can't answer; nothing here
    raises."""
    owner = None
    mode = str((inspect.get("HostConfig") or {}).get("NetworkMode") or "")
    if mode.startswith("container:"):
        owner = inspect_container(mode.partition(":")[2])
    subject = owner if owner is not None else inspect
    network_cache: dict[str, dict[str, Any] | None] = {}

    def network(name: str) -> dict[str, Any] | None:
        if name not in network_cache:
            network_cache[name] = inspect_network(name)
        return network_cache[name]

    networks: dict[str, dict[str, Any] | None] = {}
    budget = PEER_INSPECT_BUDGET
    for name in _attached_networks(subject):
        info = network(name)
        if info is None:
            networks[name] = None
            continue
        entry: dict[str, Any] = {"internal": bool(info.get("Internal")), "gateway_peers": [], "unchecked": 0}
        if entry["internal"]:
            own_id = str(subject.get("Id") or "")
            members = info.get("Containers") or {}
            for peer_id in sorted(members if isinstance(members, dict) else {}):
                peer = members[peer_id]
                if peer_id == own_id or not isinstance(peer, dict):
                    continue
                if budget <= 0:
                    entry["unchecked"] += 1
                    continue
                budget -= 1
                peer_inspect = inspect_container(peer_id)
                if peer_inspect is None:
                    entry["unchecked"] += 1
                    continue
                peer_mode = str((peer_inspect.get("HostConfig") or {}).get("NetworkMode") or "")
                outside = peer_mode == "host" or any(
                    (network(other) or {"Internal": False}).get("Internal") is not True
                    for other in _attached_networks(peer_inspect)
                )
                if outside:
                    entry["gateway_peers"].append(str(peer.get("Name") or _container_name(peer_inspect)))
            entry["gateway_peers"].sort()
        networks[name] = entry
    return {"owner": owner, "owner_wanted": mode.startswith("container:"), "networks": networks}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any, limit: int = MAX_ALLOW_TEXT) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() else None


def allow_list_entries(view: Any, binary_path_max: int = MAX_ALLOW_PATH) -> tuple[list[dict[str, Any]], int, bool]:
    """The allow-list of one `openshell policy get` view, as the collector
    stripped it: one entry per endpoint and port, `{host, allowed_ips, port,
    path, protocol, enforcement, access, rules, deny_rules, binaries}`
    (deny_rules a count: the collector keeps no deny matcher), sorted, a
    port the endpoint names none of being null and a host-less endpoint
    (allowed_ips only) having a null host. Also how many entries the bounds
    left out, and whether anything was cut inside the list: an endpoint or
    allow rule with a field that is there but can't be kept (dropped whole,
    never kept without it and so broader than the policy), or rules,
    binaries or addresses past their cap. A binary's path longer than
    `binary_path_max` is one that can't be kept: MAX_ALLOW_PATH, less the
    room a sanitization policy's marker takes in a path."""
    policy = view.get("policy") if isinstance(view, dict) else None
    network = policy.get("network_policies") if isinstance(policy, dict) else None
    entries: dict[str, dict[str, Any]] = {}
    cut = False
    for rule in (network.values() if isinstance(network, dict) else ()):
        if not isinstance(rule, dict):
            continue
        paths = [_text(binary.get("path") if isinstance(binary, dict) else binary, binary_path_max)
                 for binary in _list(rule.get("binaries"))]
        binaries = sorted({path for path in paths if path})
        unread_binaries = rule.get("unread_binaries")
        cut = (cut or None in paths or len(binaries) > MAX_ALLOW_BINARIES
               or (isinstance(unread_binaries, int) and not isinstance(unread_binaries, bool) and unread_binaries > 0))
        binaries = binaries[:MAX_ALLOW_BINARIES]
        for endpoint in _list(rule.get("endpoints")):
            if not isinstance(endpoint, dict):
                cut = True
                continue
            # A field that narrows the endpoint and is there but can't be
            # kept drops the endpoint whole: kept without it, the entry
            # would allow more than the policy does.
            narrowing = {field: _text(endpoint.get(field), limit)
                         for field, limit in (("host", 253), ("path", MAX_ALLOW_PATH), ("protocol", MAX_ALLOW_TEXT),
                                              ("enforcement", MAX_ALLOW_TEXT), ("access", MAX_ALLOW_TEXT))}
            if any(value is None and endpoint.get(field) is not None for field, value in narrowing.items()):
                cut = True
                continue
            if any(endpoint.get(field) is not None and not isinstance(endpoint.get(field), list)
                   for field in ("ports", "allowed_ips", "rules")):
                cut = True
                continue
            host = narrowing["host"]
            ips_in = _list(endpoint.get("allowed_ips"))
            read = [_text(item, MAX_ALLOW_IP) for item in ips_in]
            ips = sorted({ip for ip in read if ip})
            if (host is None and not ips) or None in read:
                cut = True
                continue
            cut = cut or len(ips) > MAX_ALLOW_IPS
            ips = ips[:MAX_ALLOW_IPS]
            named = [port for port in [endpoint.get("port"), *_list(endpoint.get("ports"))] if port is not None]
            ports = [port for port in named
                     if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535]
            if len(ports) < len(named):
                cut = True
                continue
            deny = endpoint.get("deny_rules")
            deny_rules = len(deny) if isinstance(deny, list) else 0
            rules: list[dict[str, str]] = []
            for allow_rule in _list(endpoint.get("rules")):
                allow = allow_rule.get("allow") if isinstance(allow_rule, dict) else None
                if not isinstance(allow, dict):
                    continue
                kept = {field: _text(allow.get(field), MAX_ALLOW_PATH) for field in ALLOW_RULE_FIELDS
                        if field in allow}
                if not kept or None in kept.values():
                    cut = True
                    continue
                rules.append(kept)  # type: ignore[arg-type]
            unread = endpoint.get("unread_rules")
            unread = unread if isinstance(unread, int) and not isinstance(unread, bool) and unread > 0 else 0
            if (_list(endpoint.get("rules")) or unread) and not rules:
                # Every allow rule dropped (here, or by the collector, which
                # counts what it couldn't read): listed with none, it would
                # read as no L7 restriction at all.
                cut = True
                continue
            cut = cut or bool(unread)
            rules = sorted(rules, key=lambda item: sorted(item.items()))
            cut = cut or len(rules) > MAX_ALLOW_RULES
            rules = rules[:MAX_ALLOW_RULES]
            for port in sorted(set(ports)) or [None]:
                entry = {"host": host, "allowed_ips": ips, "port": port, "path": narrowing["path"],
                         "protocol": narrowing["protocol"], "enforcement": narrowing["enforcement"],
                         "access": narrowing["access"], "rules": rules, "deny_rules": deny_rules,
                         "binaries": binaries}
                entries[json.dumps(entry, sort_keys=True)] = entry
    ordered = sorted(entries.values(), key=lambda entry: (entry["host"] or "", entry["port"] or 0,
                                                         json.dumps(entry, sort_keys=True)))
    kept_entries: list[dict[str, Any]] = []
    used = 0
    for entry in ordered:
        size = len(json.dumps(entry, separators=(",", ":")))
        if len(kept_entries) >= MAX_ALLOW_ENTRIES or used + size > MAX_ALLOW_BYTES:
            break
        kept_entries.append(entry)
        used += size
    return kept_entries, len(ordered) - len(kept_entries), cut


def read_policy_file(path: str | None) -> dict[str, Any] | None:
    """RAIL_OPENSHELL_POLICY_FILE as `railmon openshell` wrote it, or None
    when there is no file, it is too large or isn't one of those. Never
    raises: without a copy the allow-list just stays unread."""
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_POLICY_FILE + 1)
        if len(raw) > MAX_POLICY_FILE:
            return None
        body = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or body.get("kind") != "openshell_policy":
        return None
    return body


def _policy_age(body: dict[str, Any], now: float) -> float | None:
    try:
        read_at = datetime.fromisoformat(str(body.get("read_at")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
    return now - read_at


def allow_list_for(
    sandbox: str | None, body: dict[str, Any] | None, now: float, binary_path_max: int = MAX_ALLOW_PATH,
) -> tuple[list[dict[str, Any]] | None, list[str]]:
    """(allow_list, reasons) for an OpenShell sandbox's container: the list
    from the collector's copy when it is for this sandbox and fresh, else
    None and a reason why. No copy at all adds no reason, so a stack
    without the collector says what it said before DR-266. A reason carries
    no time, so it doesn't change from one scan to the next."""
    if body is None:
        return None, []
    if not sandbox:
        return None, ["allow-list not read: the container names no OpenShell sandbox"]
    if body.get("sandbox") != sandbox:
        return None, ["allow-list not read: railmon openshell follows another sandbox"]
    every = body.get("every")
    every = float(every) if isinstance(every, (int, float)) and not isinstance(every, bool) and 5 <= every <= 3600 else 60.0
    age = _policy_age(body, now)
    if age is None or age > POLICY_STALE_INTERVALS * every + 60 or age < -60:
        return None, ["allow-list not read: railmon openshell's copy of the policy is not current"]
    entries, left_out, cut = allow_list_entries(body.get("view"), binary_path_max)
    # No revision number: OpenShell numbers every `policy set`, the same
    # content included, and the entries already say what changed.
    reasons = ["allow-list: OpenShell's loaded policy, read by railmon openshell"]
    if left_out:
        reasons.append(f"{left_out} more allow-list entries not listed")
    if cut:
        reasons.append("some endpoints, allow rules, binaries or addresses could not be listed")
    return entries, reasons


def _joined(prefix: str, names: list[str]) -> str:
    text = prefix + ", ".join(names)
    return text if len(text) <= MAX_REASON else text[: MAX_REASON - 1] + "…"


def _capped(items: list[Any]) -> list[Any]:
    return items[:MAX_LIST]


def classify(
    inspect: dict[str, Any],
    inputs: dict[str, Any],
    extra_sockets: tuple[str, ...] = (),
) -> tuple[str, dict[str, Any] | None]:
    """(status, value) for the `egress_containment` attribute of a Docker
    target: `ANSWERED`, `PARTIAL` (an uninspected network decided it, at
    level `open`) or `FAILED` (no value: the namespace owner or the network
    mode couldn't be read)."""
    host_config = inspect.get("HostConfig") or {}
    mode = str(host_config.get("NetworkMode") or "")
    if not mode:
        return "FAILED", None
    owner = inputs.get("owner")
    if inputs.get("owner_wanted") and owner is None:
        return "FAILED", None
    subject = owner if owner is not None else inspect
    subject_mode = str((subject.get("HostConfig") or {}).get("NetworkMode") or "")
    labels = ((subject.get("Config") or {}).get("Labels")) or {}
    openshell = all(labels.get(k) == v for k, v in OPENSHELL_LABELS.items())

    reasons, sockets = _downgrades(inspect, extra_sockets)
    if owner is not None:
        owner_reasons, owner_sockets = _downgrades(owner, extra_sockets)
        reasons += [f"namespace owner {_container_name(owner)}: {r}" for r in owner_reasons]
        sockets = sorted(set(sockets) | set(owner_sockets))

    networks_in = inputs.get("networks") or {}
    networks = [
        {"name": name, "internal": (info or {}).get("internal") if info is not None else None,
         "gateway_peers": list((info or {}).get("gateway_peers") or [])}
        for name, info in sorted(networks_in.items())
    ]
    unchecked = sum(int((info or {}).get("unchecked") or 0) for info in networks_in.values())
    attached = [n["name"] for n in networks]
    status = "ANSWERED"
    enforcer = None
    allow_list: list[dict[str, Any]] | None = None

    if reasons:
        level = "open"
    elif subject_mode == "host":
        level, reasons = "host_network", ["NetworkMode host"]
    elif subject_mode == "none" and not attached:
        if openshell:
            level, enforcer = "allow_list_enforced", "openshell"
            reasons = ["openshell sandbox labels", "NetworkMode none, no attached network"]
            allow_list, allow_reasons = allow_list_for(
                labels.get(OPENSHELL_SANDBOX_LABEL), inputs.get("openshell_policy"), float(inputs.get("now") or 0),
                MAX_ALLOW_PATH - int(inputs.get("path_growth") or 0))
            reasons += allow_reasons
        else:
            level, reasons = "no_network", ["NetworkMode none, no attached network"]
    elif not attached:
        level, reasons = "open", [f"NetworkMode {subject_mode} with no attached network"]
    elif subject_mode in _DEFAULT_BRIDGE_MODES:
        level, reasons = "open", [f"NetworkMode {subject_mode}: the default bridge is never internal"]
    else:
        open_nets = [n["name"] for n in networks if n["internal"] is False]
        unknown = [n["name"] for n in networks if n["internal"] is None]
        if open_nets:
            level, reasons = "open", [_joined("not internal: ", open_nets)]
        elif unknown:
            level, status = "open", "PARTIAL"
            reasons = [_joined("could not inspect: ", unknown)]
        else:
            level = "internal_network"
            reasons = [_joined("every attached network is internal: ", attached)]
            peers = sorted({p for n in networks for p in n["gateway_peers"]})
            if peers:
                reasons.append(_joined("reaches outside only through: ", peers))
            if unchecked:
                reasons.append(f"{unchecked} other container(s) on these networks not checked for outside reach")
    for n in networks:
        n["gateway_peers"] = _capped(n["gateway_peers"])
    if len(networks) > MAX_LIST:
        reasons.append(f"{len(networks) - MAX_LIST} more attached network(s) not listed")

    value = {
        "level": level,
        "contained": level in CONTAINED_LEVELS,
        "enforcer": enforcer,
        "observations": {
            "network_mode": subject_mode,
            "networks": _capped(networks),
            "openshell_labels": openshell,
            "privileged": bool(host_config.get("Privileged"))
            or bool(owner is not None and (owner.get("HostConfig") or {}).get("Privileged")),
            "runtime_socket_mounts": _capped(sockets),
        },
        "via": f"container:{_container_name(owner)}" if owner is not None else None,
        "allow_list": allow_list,
        "reasons": [reason[:MAX_REASON] for reason in reasons][:16],
    }
    return status, value


# ── Kubernetes (RC-552) ──────────────────────────────────────────────────
# gke-scan's view of a pod: the NetworkPolicies that select it (as
# central_service/pod_fields.py's selecting_policies gives them) and whether
# the cluster enforces policies at all. Kubernetes allows a pod everything
# until a policy of type Egress selects it, then only the union of what the
# selecting policies allow; and a pod on the node's network isn't subject to
# policies at all.

KUBERNETES_ENFORCER = "kubernetes_network_policy"


def _is_any_address(cidr: Any) -> bool:
    """0.0.0.0/0 or ::/0, however it's written: Kubernetes masks an ipBlock's
    cidr, so 10.0.0.0/0 is 0.0.0.0/0. A cidr that doesn't parse isn't."""
    if not isinstance(cidr, str):
        return False
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return False


def _any_address_peers(rule: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The rule's peers that are any address: None when the rule names no
    peer (any destination), else the ipBlocks of 0.0.0.0/0 or ::/0. An
    except list carves out ranges, not the internet, so it doesn't count."""
    peers = rule.get("to")
    if not isinstance(peers, list) or not peers:
        return None
    return [peer["ipBlock"] for peer in peers if isinstance(peer, dict)
            and isinstance(peer.get("ipBlock"), dict) and _is_any_address(peer["ipBlock"].get("cidr"))]


def _ports_text(ports: Any) -> str:
    if not isinstance(ports, list) or not ports:
        return "every port"
    return ", ".join(f"{p.get('protocol', 'TCP')} {p.get('port', 'any')}" + (f"-{p['endPort']}" if p.get("endPort") else "")
                     for p in ports if isinstance(p, dict))


def classify_kubernetes(host_network: bool, selecting: list[dict[str, Any]], unevaluable: list[str],
                        enforcement: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """(status, value) for a pod's `egress_containment`: ANSWERED, or PARTIAL
    when a policy's selector couldn't be evaluated (it may select the pod and
    allow more) or enforcement couldn't be checked (a restrictive policy may
    not be enforced). Both are reported at level open: nothing is called
    contained that wasn't shown to be.

    `selecting` is the policies that select the pod, each with `name`,
    `policy_types` and `egress` (rules as written); `enforcement` is
    `{"enforced": True/False/None, "by": "anetd"/"calico-node"/None,
    "detail": ...}`."""
    egress_policies = [p for p in selecting if "Egress" in (p.get("policy_types") or [])]
    allowed, open_to_any, reasons = [], [], []
    for policy in egress_policies:
        for rule in policy.get("egress") or []:
            if not isinstance(rule, dict):
                continue
            ports = rule.get("ports") if isinstance(rule.get("ports"), list) and rule.get("ports") else None
            peers = rule.get("to") if isinstance(rule.get("to"), list) and rule.get("to") else None
            allowed.append({"policy": policy["name"], "to": _capped(peers) if peers else None,
                            "ports": _capped(ports) if ports else None})
            anywhere = _any_address_peers(rule)
            if anywhere is None:
                open_to_any.append({"policy": policy["name"], "ports": _capped(ports) if ports else None,
                                    "cidr": None, "except": []})
            for block in anywhere or []:
                open_to_any.append({"policy": policy["name"], "ports": _capped(ports) if ports else None,
                                    "cidr": block.get("cidr"),
                                    "except": _capped([str(e)[:64] for e in block.get("except") or [] if e])})
    enforced = enforcement.get("enforced")
    status = "ANSWERED"
    enforcer = None
    if host_network:
        level, reasons = "host_network", ["hostNetwork: the pod uses the node's network, which NetworkPolicies "
                                          "don't apply to"]
    elif not egress_policies:
        level, reasons = "open", ["no NetworkPolicy of type Egress selects the pod"]
    elif any(a["to"] is None and a["ports"] is None for a in allowed):
        level = "open"
        reasons = [_joined("a policy allows all egress: ", sorted({a["policy"] for a in allowed
                                                                   if a["to"] is None and a["ports"] is None}))]
    elif enforced is False:
        level, reasons = "open", [f"egress is restricted by policy, but the cluster doesn't enforce policies "
                                  f"({enforcement.get('detail')})"]
    elif open_to_any:
        ports = sorted({_ports_text(o["ports"]) for o in open_to_any})
        level, reasons = "open", [f"a policy allows {'; '.join(ports)} to any address"]
        if enforced is None:
            reasons.append(f"whether policies are enforced couldn't be checked ({enforcement.get('detail')})")
    elif enforced is None:
        level, status = "open", "PARTIAL"
        reasons = [_joined("egress is restricted by policy: ", [p["name"] for p in egress_policies]),
                   f"whether the cluster enforces policies couldn't be checked ({enforcement.get('detail')})"]
    else:
        level, enforcer = "allow_list_enforced", KUBERNETES_ENFORCER
        reasons = [_joined("egress is restricted by policy: ", [p["name"] for p in egress_policies]),
                   f"enforced by {enforcement.get('by')}"]
    if unevaluable and not host_network:
        status = "PARTIAL"
        if level == "allow_list_enforced":
            level, enforcer = "open", None
        reasons.append(_joined("not evaluated, and may select the pod and allow more: ", unevaluable))
    if len(allowed) > MAX_LIST:
        reasons.append(f"{len(allowed) - MAX_LIST} more egress rule(s) not listed")
    value = {
        "level": level,
        "contained": level in CONTAINED_LEVELS,
        "enforcer": enforcer,
        "observations": {
            "host_network": bool(host_network),
            "enforcement": {"enforced": enforced if enforced in (True, False) else None,
                            "by": enforcement.get("by") if enforcement.get("by") in ("anetd", "calico-node") else None,
                            "detail": str(enforcement.get("detail") or "not checked")[:MAX_REASON]},
            "egress_policies": _capped([p["name"] for p in egress_policies]),
            "unevaluable_policies": _capped(list(unevaluable)),
            "allowed_egress": _capped(allowed),
            "open_to_any_address": _capped(open_to_any),
        },
        "via": None,
        "allow_list": None,
        "reasons": [reason[:MAX_REASON] for reason in reasons][:16],
    }
    return status, value


def host_process_value() -> dict[str, Any]:
    """A process scanned on the host, outside any container."""
    return {
        "level": "host_process",
        "contained": False,
        "enforcer": None,
        "observations": {
            "network_mode": None,
            "networks": [],
            "openshell_labels": False,
            "privileged": False,
            "runtime_socket_mounts": [],
        },
        "via": None,
        "allow_list": None,
        "reasons": ["a host process, not in a container"],
    }


PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


def declared_proxy(env: dict[str, str], redact_url: Callable[[str | None], str | None]) -> dict[str, str] | None:
    """The proxy variables the container's environment sets, either case, with
    credentials removed; None when it sets none. NO_PROXY is a host list, not a
    URL, and is kept as written."""
    found: dict[str, str] = {}
    for name in PROXY_VARS:
        value = env.get(name) or env.get(name.lower())
        if not value:
            continue
        if name == "NO_PROXY":
            found[name] = value
        else:
            found[name] = redact_url(value) or "[unparseable]"
    return found or None

