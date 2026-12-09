"""gke-scan's MCP servers (RC-554): which servers an agent uses, what each
one's code can do (`tool_capability_envelope`), and the API operations behind
their Services and upstreams (gke-scan's part of `http_operations`).

**Discovery.** An MCP server is a pod labeled `rail.datrail.io/mcp-server=true`
or annotated `rail.datrail.io/source` (the cluster reader keeps them,
cluster_reader.py), reached through the Services that select it.

**An agent's servers** are the Services its pod spec names in a URL-shaped
literal env value (`AGENT_MCP_URL=http://finretail-mcp-server:23004/mcp`),
and those its sidecar report declares (`mcp_servers_declared`, read from the
agent's config files and harness profile, RC-619): by its bare name from its
own namespace, or `<name>.<namespace>`, `.svc` or `.svc.cluster.local` from
anywhere. A declared http or https server that matches no Service runs
outside the cluster, and is listed by its origin. With neither, both fields
are ABSENT with a note.

**The envelope.** A server whose pod carries `rail.datrail.io/source` (where
its code comes from, `github.com/org/repo@commit#path`) has its image read
by digest (registry.py's `read_sources`: the JavaScript and TypeScript under
its WorkingDir, as text, never run) and run through
tool_envelope.envelope_from_sources: each tool it registers, the HTTP calls
its handler makes, its network call sites, and whether it touches the
filesystem or child processes. Without the annotation it is BLIND with
NO_SOURCE_ACCESS: nothing says the image holds the server's code. A server
outside the cluster has no pod to say what it runs: its entry in
gkeScan.externalMcpServers (`listings`) names its image by digest, source and
upstreams, and without one it is BLIND with NO_SOURCE_ACCESS and a note. Its
upstreams are the URL-shaped literal env values in the server's own pod spec
(never from a Secret, given redacted); each upstream's API spec is asked for,
and `uncalled_operations` lists what no tool's handler calls.

**The spec probes.** The scanner's own `probe_openapi` (sidecar/spec_probe.py,
RC-512), without credentials, without following a redirect to another
origin, http and https only, 5 seconds a path, on each server's Service (the
origin the agent uses), each server outside the cluster, and each upstream.
Each trusts the CAs the agent does and goes through the agent's proxy (the
sidecar report's probe_trust and probe_route, sidecar/probe_net.py), plus the
operator's RAIL_PROBE_CA_FILE. Cluster-local names (a bare Service, `*.svc`,
`*.cluster.local`) and the servers the agent declares outside the cluster are
asked; any other upstream only with `--probe-external`, and without it is
listed BLIND (NOT_COLLECTED_BY_PACK), not asked. An outside server that
doesn't answer is BLIND with NO_SOURCE_ACCESS and a note naming
networkPolicy.specTargets, which gke-scan's egress needs it in. gke-scan
runs in its own namespace, where a bare name means another Service or none,
so a name is asked as it resolves where it was written (`ask_origin`): a
server's Service, bare or `<name>.<namespace>` (a shape an outside name such
as `github.com` has too), as the `<name>.<namespace>.svc` it matched, and a
bare upstream as `<name>.<namespace>.svc` in the server's namespace. Each is
listed as it was written, with `asked_as`. The image
reads and the probes share one pool of 4 workers (sidecar/probe_pool.py's
ProbePool).

Like the other central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import importlib.util
import json
import re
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
# What the envelope's server entries take in all, as compact JSON. One
# server's entry stays under 1 MiB (tool_envelope's caps), but an agent can
# name MAX_SERVERS of them, and a bundle past 4 MB isn't sent at all. A
# server whose entry would pass this, after the ones before it, is listed
# BLIND with SIZE_CAP_EXCEEDED in its place.
MAX_ENVELOPE_BYTES = 2 * 1024 * 1024
MAX_UPSTREAMS = 16
MAX_SOURCE_CHARS = 512              # the rail.datrail.io/source annotation, as listed
# A Service's name is a DNS-1035 label: it starts with a letter, so no IP
# address in any spelling the resolver takes (decimal, hex, octal) is one.
_SERVICE_NAME = re.compile(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?")
ENVELOPE_METHOD = ("each MCP server's image read by digest: the JavaScript and TypeScript under its WorkingDir "
                   "through tool_envelope (the tools it registers and the calls their handlers make), in gke-scan")
SPEC_METHOD = ("GET /openapi.json, /v3/api-docs, /swagger.json and /api-docs on each MCP server's Service, each "
               "server the agent declares outside the cluster, and each upstream, without credentials, trusting "
               "and routing as the agent does, in gke-scan")
NO_SERVER_NOTE = ("neither the agent's pod spec nor its sidecar report (mcp_servers_declared) names an http or "
                  "https MCP server")
# RC-619: what an external server's entries say where gke-scan can't see.
SPEC_TARGETS_NOTE = ("gke-scan couldn't reach it: where its NetworkPolicy is on (networkPolicy.railSystem), the "
                     "address it goes to needs to be in networkPolicy.specTargets; the sidecar's entry for this "
                     "destination still counts")
EXTERNAL_NO_IMAGE_NOTE = ("outside the cluster, nothing says what image the server runs; "
                          "gkeScan.externalMcpServers can name it by digest")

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
    ConfigMap, which the pod spec doesn't hold. A value whose host or port
    doesn't parse (`http://[x`, `http://h:99999`) isn't a URL and is skipped:
    the pod spec is the pod owner's, and one bad value must not cost the
    agent both attributes."""
    container, _ = _pod_fields().agent_container(pod)
    found = []
    for var in (container or {}).get("env") or []:
        if not isinstance(var, dict) or not isinstance(var.get("value"), str) or not isinstance(var.get("name"), str):
            continue
        value = var["value"].strip()
        if "://" not in value:
            continue
        try:
            parts = urlsplit(value)
            _ = parts.port
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.hostname:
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
    """A bare Service name (a DNS-1035 label, so never `localhost` or an
    address like `2852039166` or `0x7f000001`), or a name ending in .svc or
    .cluster.local. Only the suffix counts: `a.svc.example.com` is outside."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if "." not in host:
        return host != "localhost" and _SERVICE_NAME.fullmatch(host) is not None
    return host.endswith(".svc") or host.endswith(".cluster.local")


# ── discovery and mapping ───────────────────────────────────────────────────

@dataclass
class Server:
    namespace: str
    service: str
    configured_by: str               # the agent's env variable that names it, or where it declares it
    url: str                         # as the agent names it, redacted
    origin: str                      # the origin the agent uses, under which its spec is listed
    pods: list[dict[str, Any]] = field(default_factory=list)
    ask_as: str = ""                 # where gke-scan asks for its spec (`ask_origin`)
    mount: str | None = None         # the path its URL is mounted under (spec_probe.mcp_mount_path)
    external: bool = False           # no cluster Service with visible pods serves it (RC-619)
    listing: dict[str, Any] | None = None  # its gkeScan.externalMcpServers entry, if any

    @property
    def name(self) -> str:
        return self.origin if self.external else f"{self.namespace}/{self.service}"


def declared_urls(declared: Any) -> list[tuple[str, str]]:
    """(where it is declared, URL) for each http or https server in the
    sidecar report's `mcp_servers_declared` value (RC-619): the harness's
    config files, AGENT_MCP_URL and the harness profile, as the sidecar found
    them. Untrusted input: anything not shaped so is skipped."""
    found = []
    for entry in declared if isinstance(declared, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("url"), str):
            continue
        url = entry["url"].strip()
        if origin(url) is None:
            continue
        name = entry.get("name") if isinstance(entry.get("name"), str) else "?"
        found.append((f"mcp_servers_declared: {name[:128]}", url))
    return found


def servers_for_agent(agent_pod: dict[str, Any], mcp_pods: Iterable[dict[str, Any]],
                      services: Iterable[dict[str, Any]], redact_url: Callable[[str], str | None],
                      mount_path: Callable[[str], str | None] | None = None,
                      declared: Any = None) -> list[Server]:
    """The MCP servers the agent's pod spec names, by the Services that select
    their pods, then those it declares (`declared`, the sidecar report's
    mcp_servers_declared value, RC-619) that match one too; each once, in
    that order. `mount_path` (the sidecar's spec_probe.mcp_mount_path) reads
    each URL's mount path before it is redacted."""
    reader = _reader_module()
    mcp_pods, services = list(mcp_pods), list(services)
    agent_namespace = _namespace(agent_pod)
    servers: dict[str, Server] = {}
    for variable, url in env_urls(agent_pod) + declared_urls(declared):
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        for service in services:
            if host not in reader.service_hosts(service, _namespace(service) == agent_namespace):
                continue
            pods = [pod for pod in mcp_pods if reader.service_selects(service, pod)]
            key = f"{_namespace(service)}/{_name(service)}"
            if pods and key not in servers and len(servers) < MAX_SERVERS:
                base = origin(url) or ""
                servers[key] = Server(_namespace(service), _name(service), variable, redact_url(url) or "",
                                      base, sorted(pods, key=_name),
                                      ask_origin(base, _namespace(service), _name(service)),
                                      mount_path(url) if mount_path else None)
    return list(servers.values())


def external_servers(agent_pod: dict[str, Any], in_cluster: list[Server], declared: Any,
                     redact_url: Callable[[str], str | None], listings: dict[str, dict[str, Any]] | None = None,
                     mount_path: Callable[[str], str | None] | None = None) -> list[Server]:
    """The agent's MCP servers outside the cluster (RC-619): every http or
    https server it declares (`declared`, the sidecar report's
    mcp_servers_declared value) whose origin no in-cluster server has, each
    origin once, named by it. No setting lists them. `listings`
    (gkeScan.externalMcpServers, by origin) names what image one runs, for
    its envelope."""
    seen = {server.origin for server in in_cluster}
    found: dict[str, Server] = {}
    namespace = _namespace(agent_pod)
    for where, url in declared_urls(declared):
        base = origin(url)
        if not base or base in seen or base in found or len(in_cluster) + len(found) >= MAX_SERVERS:
            continue
        found[base] = Server(namespace, "", where, redact_url(url) or "", base, [], ask_origin(base, namespace),
                             mount_path(url) if mount_path else None, True, (listings or {}).get(base))
    return list(found.values())


def parse_external_servers(text: str) -> dict[str, dict[str, Any]]:
    """gkeScan.externalMcpServers (RC-619), as the chart renders it into
    RAIL_EXTERNAL_MCP_SERVERS_FILE: a JSON list of entries, each with `url`
    (the server's origin), `image` (by digest), and optionally `source` (what
    the rail.datrail.io/source annotation would hold) and `upstreams` (its
    upstream base URLs). By origin. ValueError for a malformed file or entry,
    an image not by digest included: an operator's setting, wrong at start."""
    try:
        entries = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"not JSON: {exc}") from None
    if not isinstance(entries, list):
        raise ValueError("a list of entries")
    found: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(entries):
        where = f"entry {index}"
        if not isinstance(entry, dict):
            raise ValueError(f"{where}: an object with url and image")
        unknown = set(entry) - {"url", "image", "source", "upstreams"}
        if unknown:
            raise ValueError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")
        base = origin(entry["url"]) if isinstance(entry.get("url"), str) else None
        if base is None:
            raise ValueError(f"{where}: url is an http or https URL")
        if base in found:
            raise ValueError(f"{where}: {base} is listed twice")
        if _registry().parse_image_id(entry.get("image")) is None:
            raise ValueError(f"{where}: image is a registry/repository@sha256:... reference, by digest")
        source = entry.get("source")
        if source is not None and (not isinstance(source, str) or not source.strip()):
            raise ValueError(f"{where}: source is a non-empty string")
        ups = entry.get("upstreams", [])
        if not isinstance(ups, list) or not all(isinstance(u, str) and origin(u) for u in ups):
            raise ValueError(f"{where}: upstreams is a list of http or https URLs")
        found[base] = {"image": entry["image"].strip(), "source": source, "upstreams": ups[:MAX_UPSTREAMS]}
    return found


def ask_origin(base: str, namespace: str, service: str | None = None) -> str:
    """Where gke-scan asks for `base`'s spec. gke-scan runs in its own
    namespace, so a name is spelled out as it resolves where it was written:
    a server's Service (`service`), named bare or as `<name>.<namespace>`, as
    `<service>.<namespace>.svc`, the Service it matched; a bare upstream as
    `<name>.<namespace>.svc` in the server's namespace. Any other name is
    asked as written: `*.svc` and `*.cluster.local` already say where they
    are, and another isn't cluster-local."""
    if not base:
        return ""
    parts = urlsplit(base)
    host = (parts.hostname or "").lower().rstrip(".")
    port = f":{parts.port}" if parts.port else ""
    qualified = host.endswith(".svc") or host.endswith(".cluster.local")
    if service is not None and not qualified:
        return f"{parts.scheme}://{service}.{namespace}.svc{port}"
    if service is None and "." not in host and cluster_local(base):
        return f"{parts.scheme}://{host}.{namespace}.svc{port}"
    return base


# A fragment kept as written: a path in the repository (`#mcp-server`,
# `#packages/mcp`), never `#access_token=...`.
_PLAIN_FRAGMENT = re.compile(r"[A-Za-z0-9_./-]{0,256}")


def redact_source(source: str, redact_text: Callable[[str], str]) -> str:
    """The source annotation (`github.com/org/repo@commit#path`, with or
    without a scheme) as it can be listed, parsed here rather than by
    `redact_url`, whose 20-character rule would take the commit with it:
    userinfo dropped (whatever comes before the first `@` when no `/` does:
    `user:pw@`, `token@`, `git@`, a `#` in a password included); the query
    dropped; the fragment kept only when it is a plain path, else
    `#[redacted]`; then `redact_text` for a key-shaped value anywhere, cut to
    MAX_SOURCE_CHARS. `repo@commit` keeps its `@`: a `/` comes before it."""
    value = source.strip()
    scheme = re.match(r"[A-Za-z][A-Za-z0-9+.-]{0,16}://", value)
    prefix = scheme.group(0) if scheme else ""
    rest = value[len(prefix):]
    userinfo, at, after = rest.partition("@")
    if at and "/" not in userinfo:
        rest = after
    base, hashed, fragment = rest.partition("#")
    base = base.split("?", 1)[0]
    if hashed and not _PLAIN_FRAGMENT.fullmatch(fragment):
        fragment = "[redacted]"
    return redact_text(prefix + base + hashed + fragment)[:MAX_SOURCE_CHARS]


def source_of(server: Server) -> str | None:
    """The rail.datrail.io/source annotation of the server's pods, if any
    carries one; for a server outside the cluster, its listing's `source`."""
    if server.external:
        source = (server.listing or {}).get("source")
        return source.strip() if isinstance(source, str) and source.strip() else None
    for pod in server.pods:
        annotations = _metadata(pod).get("annotations")
        value = annotations.get(SOURCE_ANNOTATION) if isinstance(annotations, dict) else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def upstreams(server: Server, redact_url: Callable[[str], str | None]) -> list[dict[str, str]]:
    """The server's upstreams: URL-shaped literal env values of its pods'
    main containers, by variable, redacted, each origin once; for a server
    outside the cluster, its listing's `upstreams`."""
    found: dict[str, dict[str, str]] = {}
    if server.external:
        for index, url in enumerate((server.listing or {}).get("upstreams") or []):
            base = origin(url) if isinstance(url, str) else None
            if base and base not in found and len(found) < MAX_UPSTREAMS:
                found[base] = {"configured_by": f"externalMcpServers upstreams[{index}]",
                               "base_url": redact_url(base) or "", "_origin": base,
                               "_ask": ask_origin(base, server.namespace)}
        return list(found.values())
    for pod in server.pods:
        for variable, url in env_urls(pod):
            base = origin(url)
            if base and base not in found and len(found) < MAX_UPSTREAMS:
                found[base] = {"configured_by": variable, "base_url": redact_url(base) or "", "_origin": base,
                               "_ask": ask_origin(base, server.namespace)}
    return list(found.values())


# ── the envelope and the probes ─────────────────────────────────────────────

def _summarize(files: dict[str, str], workdir: str) -> dict[str, Any]:
    """tool_envelope over the files, named relative to the image's WorkingDir."""
    registry = _registry()
    named = {registry.source_path(path, workdir): text for path, text in files.items()}
    envelope = _envelope()
    result = envelope.envelope_from_sources({k: v for k, v in sorted(named.items()) if k})
    result["files"], cut = envelope.file_names([k for k in named if k])
    result["names_cut"] = result.get("names_cut", 0) + cut
    return result


def _skipped_entry(destination: str, redact_text: Callable[[str], str]) -> dict[str, Any]:
    return {"destination": redact_text(destination), "status": "BLIND", "reason": "NOT_COLLECTED_BY_PACK",
            "note": "outside the cluster: asked only with --probe-external"}


def _unanswered_entry(destination: str, redact_text: Callable[[str], str]) -> dict[str, Any]:
    return {"destination": redact_text(destination), "status": "BLIND", "reason": "NO_SOURCE_ACCESS",
            "note": "the probe didn't finish"}


def http_operations_from(destinations: list[dict[str, Any]], servers: int, spec: Any,
                         b: dict[str, Builder]) -> dict[str, Any]:
    """http_operations over destination entries, through the sidecar's
    `http_operations_attribute` (spec_probe.py). A destination not asked
    (outside the cluster) doesn't count as one that didn't answer: it is
    listed beside the others, and the note names it. Also used for the
    merge with the sidecar's destinations (bundle.py, RC-555)."""
    skipped = [e for e in destinations if e.get("reason") == "NOT_COLLECTED_BY_PACK"]
    asked = spec.cap_http_operations([e for e in destinations if e not in skipped])
    skipped_note = ("not asked, outside the cluster (--probe-external asks them): "
                    + ", ".join(e["destination"] for e in skipped)) if skipped else None
    if skipped and not asked:
        # Every destination was left out, so nothing is established: BLIND,
        # not the no-destination ABSENT ("only command servers").
        return b["blind"]("NOT_COLLECTED_BY_PACK", "declared", note=skipped_note)
    attribute = spec.http_operations_attribute(asked, {}, b, servers=servers)
    if skipped:
        attribute["note"] = "; ".join(filter(None, [attribute.get("note"), skipped_note]))
        if isinstance(attribute.get("value"), list):
            attribute["value"] = attribute["value"] + skipped
    return attribute


def _entry_bytes(entry: dict[str, Any]) -> int:
    return len(json.dumps(entry, separators=(",", ":"), ensure_ascii=False).encode())


def _within_envelope_budget(entries: list[dict[str, Any]],
                            limit: int | None = None) -> list[dict[str, Any]]:
    """The entries, in order, each kept whole while the whole ones fit in
    MAX_ENVELOPE_BYTES; one that doesn't keeps only what names the server,
    BLIND with SIZE_CAP_EXCEEDED, and a later smaller one can still fit. So
    several large servers can't take the bundle past 4 MB and stop it from
    being sent."""
    limit = MAX_ENVELOPE_BYTES if limit is None else limit
    kept, used = [], 0
    for entry in entries:
        size = _entry_bytes(entry)
        if used + size <= limit:
            kept.append(entry)
            used += size
            continue
        stub = {key: entry[key] for key in ("server", "configured_by", "url", "source", "image") if key in entry}
        stub.update(status="BLIND", reason="SIZE_CAP_EXCEEDED",
                    note=f"its envelope ({size} bytes) would take the envelope past {limit} bytes "
                         "after the servers listed before it")
        kept.append(stub)  # a few hundred bytes, at most MAX_SERVERS of them: not counted
    return kept


def mcp_attributes(agent_pod: dict[str, Any], mcp_pods: Iterable[dict[str, Any]], services: Iterable[dict[str, Any]],
                   reader: Any, pool: Any, scanner: Any, b: dict[str, Builder], probe_external: bool = False,
                   registry_access: bool = True, declared: Any = None, network: Any = None,
                   listings: dict[str, dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """`tool_capability_envelope` and gke-scan's `http_operations` for one
    agent pod. `pool` is a ProbePool (probe_pool_module().ProbePool) shared
    with the image reads; `scanner` is scan_agent_environment, for its
    redaction and the spec prober it registers. Each server's image is read
    for the platform of the pod its digest came from (image_fields.pod_platform).

    RC-619: `declared` is the sidecar report's mcp_servers_declared value,
    whose servers are this agent's too, inside the cluster or out of it;
    `network` (sidecar/probe_net.py's ProbeNetwork, from the report's
    probe_trust and probe_route) is what every spec probe for this agent
    trusts and goes through; `listings` (gkeScan.externalMcpServers, by
    origin) names what image a server outside the cluster runs."""
    spec = scanner._spec_probe()
    redact_url, redact_text = scanner.redact_url, scanner.redact_text
    servers = servers_for_agent(agent_pod, mcp_pods, services, redact_url, spec.mcp_mount_path, declared)
    servers += external_servers(agent_pod, servers, declared, redact_url, listings, spec.mcp_mount_path)
    opener = network.opener(spec._NoFollow) if network is not None else None
    if not servers:
        return {"tool_capability_envelope": b["absent"](ENVELOPE_METHOD, "declared", note=NO_SERVER_NOTE),
                "http_operations": b["absent"](SPEC_METHOD, "declared", note=NO_SERVER_NOTE)}

    image_ids = _load("gke_scan_image_fields", HERE / "image_fields.py")
    # (where it is asked, as it was written, via, server, upstream)
    probes: list[tuple[str, str, str, Server, dict[str, str] | None]] = []
    reads: dict[str, tuple[Any, str, str]] = {}   # server name: (image ref, os, arch)
    for server in servers:
        probes.append((server.ask_as or server.origin, server.origin, "external" if server.external else "service",
                       server, None))
        for upstream in upstreams(server, redact_url):
            probes.append((upstream["_ask"], upstream["_origin"], "upstream", server, upstream))
        ref, ref_pod = next(((r, p) for r, p in ((image_ids.agent_image_ref(p), p) for p in server.pods)
                             if r is not None), (None, None))
        if server.external and server.listing:
            ref = _registry().parse_image_id(server.listing.get("image"))
        if registry_access and source_of(server) and ref is not None:
            os, arch = image_ids.pod_platform(ref_pod) if ref_pod is not None else image_ids.DEFAULT_PLATFORM
            reads[server.name] = (ref, os, arch)
            pool.submit(("sources", str(ref), os, arch), reader.read_sources, ref, _summarize, os, arch)
    # Each destination is asked where `ask_origin` puts it and keyed by that,
    # so the same bare name in two namespaces is two destinations; it is
    # listed as it was written (the sidecar's spelling too), with `asked_as`.
    # A server outside the cluster is asked by default (RC-619): it is a
    # destination the agent's own config names, which the sidecar asks too.
    # --probe-external widens it to the upstreams beyond.
    external_asks = {server.ask_as for server in servers if server.external}

    def in_scope(ask: str) -> bool:
        return probe_external or cluster_local(ask) or ask in external_asks

    # A server behind a context path (`/finretail/mcp`) serves its spec there
    # too (`/finretail/v3/api-docs`): its mount paths are asked as the
    # sidecar asks them (RC-512), at most SPEC_MOUNT_PATHS_MAX a destination.
    mounts: dict[str, list[str]] = {}
    for ask, _, via, server, _ in probes:
        if via in ("service", "external") and server.mount and server.mount not in mounts.setdefault(ask, []) \
                and len(mounts[ask]) < spec.SPEC_MOUNT_PATHS_MAX:
            mounts[ask].append(server.mount)
    for ask, _, _, _, _ in probes:
        if ask and in_scope(ask):
            pool.submit(("spec", ask), spec.probe_openapi, ask, spec.OPENAPI_PATH_TIMEOUT_SECONDS,
                        tuple(mounts.get(ask, ())), opener)

    def probed(ask: str, written: str) -> dict[str, Any]:
        if not in_scope(ask):
            return _skipped_entry(written, redact_text)
        entry = dict(pool.wait(("spec", ask), _unanswered_entry(written, redact_text)))
        if ask in external_asks and entry.get("status") == "BLIND" and entry.get("reason") == "NO_SOURCE_ACCESS":
            entry["note"] = "; ".join(filter(None, [entry.get("note"), SPEC_TARGETS_NOTE]))
        if ask != written:
            entry.update(destination=redact_text(written), asked_as=redact_text(ask))
        return entry

    # http_operations: each destination once, with what reaches it.
    destinations: dict[str, dict[str, Any]] = {}
    for ask, written, via, server, upstream in probes:
        if not ask:
            continue
        entry = destinations.get(ask)
        if entry is None:
            entry = destinations[ask] = {**probed(ask, written), "via": via, "servers": []}
        if server.name not in entry["servers"]:
            entry["servers"].append(server.name)
    http_operations = http_operations_from(list(destinations.values()), len(servers), spec, b)
    http_operations["method"] = SPEC_METHOD
    # A BLIND attribute lists no destinations, so the hint an unreached
    # outside server's entry carries is said on the attribute too.
    if any(SPEC_TARGETS_NOTE in (entry.get("note") or "") for entry in destinations.values()):
        http_operations["note"] = "; ".join(filter(None, [http_operations.get("note"), SPEC_TARGETS_NOTE]))

    # tool_capability_envelope: one entry per server.
    entries = []
    for server in servers:
        # No pod names: they change on every rollout of the server, and an
        # ANSWERED list is compared exactly, so they would read as drift.
        entry: dict[str, Any] = {"server": server.name, "configured_by": server.configured_by, "url": server.url}
        source = source_of(server)
        read = reads.get(server.name)
        ref = read[0] if read is not None else None
        if source:
            entry["source"] = redact_source(source, redact_text)
        if server.external and not server.listing:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS", note=EXTERNAL_NO_IMAGE_NOTE)
        elif not registry_access:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS", note="--no-registry-access: the image isn't read")
        elif server.external and ref is None:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS",
                         note="its gkeScan.externalMcpServers entry names no image by digest")
        elif not source:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS",
                         note=f"no {SOURCE_ANNOTATION} annotation on the server's pods, so nothing says its image "
                              "holds its code; set it to where the code comes from")
        elif ref is None:
            entry.update(status="BLIND", reason="NO_SOURCE_ACCESS", note="the server's pods report no image digest yet")
        else:
            _, os, arch = read
            failed = _registry().SourceReport(ref, f"{os}/{arch}")
            failed.error = _registry().RegistryError("NO_SOURCE_ACCESS", "the image read didn't finish")
            report = pool.wait(("sources", str(ref), os, arch), failed)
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
                caps = _envelope()
                over = [note for count, note in (
                    (report.skipped, f"{report.skipped} source file(s) over 512 KiB weren't read"),
                    (summary.get("tools_over_cap", 0),
                     f"{summary.get('tools_over_cap', 0)} tool(s) past the first {caps.MAX_TOOLS} aren't listed"),
                    (summary.get("hosts_over_cap", 0),
                     f"{summary.get('hosts_over_cap', 0)} host(s) past {caps.MAX_HOSTS_PER_FILE} a file or "
                     f"{caps.MAX_HOSTS} in all aren't listed"),
                    (summary.get("names_cut", 0),
                     f"{summary.get('names_cut', 0)} name(s), path(s) or host(s) were cut to their first "
                     f"{caps.MAX_NAME_CHARS} to {caps.MAX_PATH_CHARS} characters")) if count]
                if over:
                    entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED", note="; ".join(over))
                ups = []
                for upstream in upstreams(server, redact_url):
                    found = destinations.get(upstream["_ask"]) or {}
                    item: dict[str, Any] = {"configured_by": upstream["configured_by"],
                                            "base_url": upstream["base_url"], "spec_status": found.get("status")}
                    if found.get("operations") is not None:
                        operations = found["operations"]
                        item.update(spec_path=found.get("spec_path"), operations=len(operations),
                                    not_called_by_any_tool=_envelope().uncalled_operations(
                                        summary["tools"], operations, summary.get("called_route_digests")))
                    ups.append(item)
                entry["upstreams"] = ups
        entries.append(entry)
    entries = _within_envelope_budget(entries)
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
