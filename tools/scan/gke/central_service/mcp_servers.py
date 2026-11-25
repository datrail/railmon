"""gke-scan's MCP servers (RC-554): which servers an agent uses, what each
one's code can do (`tool_capability_envelope`), and the API operations behind
their Services and upstreams (gke-scan's part of `http_operations`).

**Discovery.** An MCP server is a pod labeled `rail.datrail.io/mcp-server=true`
or annotated `rail.datrail.io/source` (the cluster reader keeps them,
cluster_reader.py), reached through the Services that select it.

**An agent's servers** are the Services its pod spec names in a URL-shaped
literal env value (`AGENT_MCP_URL=http://finretail-mcp-server:23004/mcp`):
by its bare name from its own namespace, or `<name>.<namespace>`, `.svc` or
`.svc.cluster.local` from anywhere. A server the agent names only in its
config files isn't in its pod spec: `tool_capability_envelope` is ABSENT, with
a note, and the sidecar's `mcp_servers_declared` has it.

**The envelope.** A server whose pod carries `rail.datrail.io/source` (where
its code comes from, `github.com/org/repo@commit#path`) has its image read
by digest (registry.py's `read_sources`: the JavaScript and TypeScript under
its WorkingDir, as text, never run) and run through
tool_envelope.envelope_from_sources: each tool it registers, the HTTP calls
its handler makes, its network call sites, and whether it touches the
filesystem or child processes. Without the annotation it is BLIND with
NO_SOURCE_ACCESS: nothing says the image holds the server's code. Its
upstreams are the URL-shaped literal env values in the server's own pod spec
(never from a Secret, given redacted); each upstream's API spec is asked for,
and `uncalled_operations` lists what no tool's handler calls.

**The spec probes.** The scanner's own `probe_openapi` (sidecar/spec_probe.py,
RC-512), without credentials, without following a redirect to another
origin, http and https only, 5 seconds a path, on each server's Service (the
origin the agent uses) and each upstream. Only cluster-local names (a bare
Service, `*.svc`, `*.cluster.local`) are asked unless `--probe-external` is
set; another is listed BLIND (NOT_COLLECTED_BY_PACK), not asked. The image
reads and the probes share one pool of 4 workers (sidecar/probe_pool.py's
ProbePool).

Like the other central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
SCAN_DIR = HERE.parent.parent
SOURCE_ANNOTATION = "rail.datrail.io/source"
POOL_WORKERS = 4
MAX_SERVERS = 32
MAX_UPSTREAMS = 16
ENVELOPE_METHOD = ("each MCP server's image read by digest: the JavaScript and TypeScript under its WorkingDir "
                   "through tool_envelope (the tools it registers and the calls their handlers make), in gke-scan")
SPEC_METHOD = ("GET /openapi.json, /v3/api-docs, /swagger.json and /api-docs on each MCP server's Service and "
               "upstream, without credentials, in gke-scan")
NO_SERVER_NOTE = ("the agent's pod spec names no MCP server's Service in a URL env value; a server named only in "
                  "its config files is the sidecar's to report (mcp_servers_declared)")

Builder = Callable[..., dict[str, Any]]


def _load(name: str, path: Path) -> ModuleType:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def _reader_module() -> ModuleType:
    return _load("gke_scan_cluster_reader", HERE / "cluster_reader.py")


def _pod_fields() -> ModuleType:
    return _load("gke_scan_pod_fields", HERE / "pod_fields.py")


def _registry() -> ModuleType:
    return _load("gke_scan_registry", HERE / "registry.py")


def _envelope() -> ModuleType:
    return _load("tool_envelope", SCAN_DIR / "tool_envelope.py")


def probe_pool_module() -> ModuleType:
    return _load("gke_probe_pool", SCAN_DIR / "gke" / "sidecar" / "probe_pool.py")


def _metadata(obj: Any) -> dict[str, Any]:
    metadata = obj.get("metadata") if isinstance(obj, dict) else None
    return metadata if isinstance(metadata, dict) else {}


def _name(obj: Any) -> str:
    return str(_metadata(obj).get("name") or "")


def _namespace(obj: Any) -> str:
    return str(_metadata(obj).get("namespace") or "")


# ── URLs in a pod spec ──────────────────────────────────────────────────────

def env_urls(pod: dict[str, Any]) -> list[tuple[str, str]]:
    """(variable, URL) for each URL-shaped literal env value of the pod's main
    container (pod_fields.agent_container): never one from a Secret or a
    ConfigMap, which the pod spec doesn't hold."""
    container, _ = _pod_fields().agent_container(pod)
    found = []
    for var in (container or {}).get("env") or []:
        if not isinstance(var, dict) or not isinstance(var.get("value"), str) or not isinstance(var.get("name"), str):
            continue
        value = var["value"].strip()
        parts = urlsplit(value) if "://" in value else None
        if parts is not None and parts.scheme in ("http", "https") and parts.hostname:
            found.append((var["name"], value))
    return found


def origin(url: str) -> str | None:
    """scheme://host[:port] of an http or https URL, without userinfo."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def cluster_local(url: str) -> bool:
    """A bare Service name, or one under .svc or .cluster.local."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return bool(host) and ("." not in host or host.endswith(".svc") or host.endswith(".cluster.local")
                           or ".svc." in host)


# ── discovery and mapping ───────────────────────────────────────────────────

@dataclass
class Server:
    namespace: str
    service: str
    configured_by: str               # the agent's env variable that names it
    url: str                         # as the agent's pod spec names it, redacted
    origin: str                      # where its spec is asked for
    pods: list[dict[str, Any]] = field(default_factory=list)

    @property
    def name(self) -> str:
        return f"{self.namespace}/{self.service}"


def servers_for_agent(agent_pod: dict[str, Any], mcp_pods: Iterable[dict[str, Any]],
                      services: Iterable[dict[str, Any]], redact_url: Callable[[str], str | None]) -> list[Server]:
    """The MCP servers the agent's pod spec names, by the Services that select
    their pods; each once, in the order the agent names them."""
    reader = _reader_module()
    mcp_pods, services = list(mcp_pods), list(services)
    agent_namespace = _namespace(agent_pod)
    servers: dict[str, Server] = {}
    for variable, url in env_urls(agent_pod):
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        for service in services:
            if host not in reader.service_hosts(service, _namespace(service) == agent_namespace):
                continue
            pods = [pod for pod in mcp_pods if reader.service_selects(service, pod)]
            key = f"{_namespace(service)}/{_name(service)}"
            if pods and key not in servers and len(servers) < MAX_SERVERS:
                servers[key] = Server(_namespace(service), _name(service), variable, redact_url(url) or "",
                                      origin(url) or "", sorted(pods, key=_name))
    return list(servers.values())


def source_of(server: Server) -> str | None:
    """The rail.datrail.io/source annotation of the server's pods, if any carries one."""
    for pod in server.pods:
        annotations = _metadata(pod).get("annotations")
        value = annotations.get(SOURCE_ANNOTATION) if isinstance(annotations, dict) else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def upstreams(server: Server, redact_url: Callable[[str], str | None]) -> list[dict[str, str]]:
    """The server's upstreams: URL-shaped literal env values of its pods'
    main containers, by variable, redacted, each origin once."""
    found: dict[str, dict[str, str]] = {}
    for pod in server.pods:
        for variable, url in env_urls(pod):
            base = origin(url)
            if base and base not in found and len(found) < MAX_UPSTREAMS:
                found[base] = {"configured_by": variable, "base_url": redact_url(base) or "", "_origin": base}
    return list(found.values())


# ── the envelope and the probes ─────────────────────────────────────────────

def _summarize(files: dict[str, str], workdir: str) -> dict[str, Any]:
    """tool_envelope over the files, named relative to the image's WorkingDir."""
    registry = _registry()
    named = {registry.source_path(path, workdir): text for path, text in files.items()}
    result = _envelope().envelope_from_sources({k: v for k, v in sorted(named.items()) if k})
    result["files"] = sorted(k for k in named if k)
    return result


def _skipped_entry(destination: str, redact_text: Callable[[str], str]) -> dict[str, Any]:
    return {"destination": redact_text(destination), "status": "BLIND", "reason": "NOT_COLLECTED_BY_PACK",
            "note": "outside the cluster: asked only with --probe-external"}


def _unanswered_entry(destination: str, redact_text: Callable[[str], str]) -> dict[str, Any]:
    return {"destination": redact_text(destination), "status": "BLIND", "reason": "NO_SOURCE_ACCESS",
            "note": "the probe didn't finish"}


def mcp_attributes(agent_pod: dict[str, Any], mcp_pods: Iterable[dict[str, Any]], services: Iterable[dict[str, Any]],
                   reader: Any, pool: Any, scanner: Any, b: dict[str, Builder], probe_external: bool = False,
                   registry_access: bool = True, os: str = "linux", arch: str = "amd64") -> dict[str, dict[str, Any]]:
    """`tool_capability_envelope` and gke-scan's `http_operations` for one
    agent pod. `pool` is a ProbePool (probe_pool_module().ProbePool) shared
    with the image reads; `scanner` is scan_agent_environment, for its
    redaction and the spec prober it registers."""
    spec = scanner._spec_probe()
    redact_url, redact_text = scanner.redact_url, scanner.redact_text
    servers = servers_for_agent(agent_pod, mcp_pods, services, redact_url)
    if not servers:
        return {"tool_capability_envelope": b["absent"](ENVELOPE_METHOD, "declared", note=NO_SERVER_NOTE),
                "http_operations": b["absent"](SPEC_METHOD, "declared", note=NO_SERVER_NOTE)}

    image_ids = _load("gke_scan_image_fields", HERE / "image_fields.py")
    probes: list[tuple[str, str, Server, dict[str, str] | None]] = []  # (destination, via, server, upstream)
    reads: dict[str, Any] = {}
    for server in servers:
        probes.append((server.origin, "service", server, None))
        for upstream in upstreams(server, redact_url):
            probes.append((upstream["_origin"], "upstream", server, upstream))
        ref = next((r for r in (image_ids.agent_image_ref(p) for p in server.pods) if r is not None), None)
        if registry_access and source_of(server) and ref is not None:
            reads[server.name] = ref
            pool.submit(("sources", str(ref)), reader.read_sources, ref, _summarize, os, arch)
    for destination, _, _, _ in probes:
        if destination and (probe_external or cluster_local(destination)):
            pool.submit(("spec", destination), spec.probe_openapi, destination)

    def probed(destination: str) -> dict[str, Any]:
        if not (probe_external or cluster_local(destination)):
            return _skipped_entry(destination, redact_text)
        return dict(pool.wait(("spec", destination), _unanswered_entry(destination, redact_text)))

    # http_operations: each destination once, with what reaches it.
    destinations: dict[str, dict[str, Any]] = {}
    for destination, via, server, upstream in probes:
        if not destination:
            continue
        entry = destinations.get(destination)
        if entry is None:
            entry = destinations[destination] = {**probed(destination), "via": via, "servers": []}
        if server.name not in entry["servers"]:
            entry["servers"].append(server.name)
    # A destination not asked (outside the cluster) doesn't count as one that
    # didn't answer: it is listed beside the others, and the note names it.
    skipped = [e for e in destinations.values() if e.get("reason") == "NOT_COLLECTED_BY_PACK"]
    asked = spec.cap_http_operations([e for e in destinations.values() if e not in skipped])
    http_operations = spec.http_operations_attribute(asked, {}, b, servers=len(servers))
    http_operations["method"] = SPEC_METHOD
    if skipped:
        names = ", ".join(e["destination"] for e in skipped)
        note = f"not asked, outside the cluster (--probe-external asks them): {names}"
        http_operations["note"] = "; ".join(filter(None, [http_operations.get("note"), note]))
        if isinstance(http_operations.get("value"), list):
            http_operations["value"] = http_operations["value"] + skipped

    # tool_capability_envelope: one entry per server.
    entries = []
    for server in servers:
        entry: dict[str, Any] = {"server": server.name, "configured_by": server.configured_by, "url": server.url,
                                 "pods": [_name(p) for p in server.pods][:16]}
        source = source_of(server)
        ref = reads.get(server.name)
        if source:
            entry["source"] = redact_text(source)
        if not registry_access:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS", note="--no-registry-access: the image isn't read")
        elif not source:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS",
                         note=f"no {SOURCE_ANNOTATION} annotation on the server's pods, so nothing says its image "
                              "holds its code; set it to where the code comes from")
        elif ref is None:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS", note="the server's pods report no image digest yet")
        else:
            failed = _registry().SourceReport(ref, f"{os}/{arch}")
            failed.error = _registry().RegistryError("NO_SOURCE_ACCESS", "the image read didn't finish")
            report = pool.wait(("sources", str(ref)), failed)
            entry["image"] = str(ref)
            if report.error is not None:
                entry.update(status="BLIND", reason=report.error.reason, note=report.error.detail)
            elif report.summary is None:
                entry.update(status="BLIND", reason="NOT_COLLECTED_BY_PACK",
                             note=f"no JavaScript or TypeScript under the image's WorkingDir ({report.workdir})")
            else:
                summary = report.summary
                entry.update(status="ANSWERED", workdir=report.workdir, files=summary["files"],
                             tools=summary["tools"], network_calls=summary["network_calls"],
                             filesystem=summary["filesystem"], child_process=summary["child_process"])
                if report.skipped:
                    entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED",
                                 note=f"{report.skipped} source file(s) over 512 KiB weren't read")
                ups = []
                for upstream in upstreams(server, redact_url):
                    found = destinations.get(upstream["_origin"]) or {}
                    item: dict[str, Any] = {"configured_by": upstream["configured_by"],
                                            "base_url": upstream["base_url"], "spec_status": found.get("status")}
                    if found.get("operations") is not None:
                        operations = found["operations"]
                        item.update(spec_path=found.get("spec_path"), operations=len(operations),
                                    not_called_by_any_tool=_envelope().uncalled_operations(summary["tools"], operations))
                    ups.append(item)
                entry["upstreams"] = ups
        entries.append(entry)
    statuses = [e["status"] for e in entries]
    gaps = [e for e in entries if e["status"] != "ANSWERED"]
    notes = "; ".join(f"{e['server']}: {e.get('note')}" for e in gaps if e.get("note"))
    if all(s == "ANSWERED" for s in statuses):
        envelope = b["answered"](entries, "declared", method=ENVELOPE_METHOD,
                                 note="names, routes and hosts read from the code by pattern; no code is copied")
    elif any(s in ("ANSWERED", "PARTIAL") for s in statuses):
        envelope = b["partial"](entries, "declared", gaps[0].get("reason") or "NO_SOURCE_ACCESS",
                                method=ENVELOPE_METHOD, note=notes)
    else:
        envelope = b["blind"](gaps[0].get("reason") or "NO_SOURCE_ACCESS", "declared", method=ENVELOPE_METHOD,
                              note=notes)
    return {"tool_capability_envelope": envelope, "http_operations": http_operations}
