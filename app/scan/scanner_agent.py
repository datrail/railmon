"""The scanner agent's fixed tools (DR-385).

The design is railxia/docs `design/2026-12-15-scanner-agent`. A small model
finds the MCP tool lists and API specs an agent uses by calling these tools
and nothing else; this module is the whole list, and the limits each tool
keeps are enforced here, not by the model:

- `list_dir(path)` and `read_file(path)`: only under the agent's roots;
  credential files are refused, text is masked (`mask`).
- `agent_environment()`: RailMon's whole scan as it is today (the scanner's
  `main`, spec probe included), returning its evidence bundle.
- `mcp_tools(server)`: the scanner's own `tools/list`, for servers the
  agent's config declares.
- `fetch(lead)`: a GET of a URL lead, or a read of a path lead. A URL lead
  must appear in what the agent's own files gave (`LeadGuard`), or in the
  `servers` of a fetched file a fixed check recognised as a spec. It sends no
  credentials, never follows a redirect off the lead's origin, and goes to a
  loopback or link-local address only when the agent's own files named it,
  and to a cloud metadata address never.
- `report(leads)`: ends the scan. A finding is fetched bytes a fixed check
  (`spec_kind`) recognised, masked, with the hash of the bytes as fetched and
  as sent, and where its lead was found. Nothing the model wrote is a finding.

This is a separate entry point. It changes nothing RailMon ships or sends.
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

TOOL_NAMES = ("list_dir", "read_file", "agent_environment", "mcp_tools", "fetch", "report")

READ_MAX_BYTES = 256 * 1024
FETCH_MAX_BYTES = 16 * 1024 * 1024
PREVIEW_BYTES = 4096
LIST_MAX_ENTRIES = 500
LEAD_MAX_CHARS = 2048
FETCH_TIMEOUT_SECONDS = 10.0
FETCH_MAX_REDIRECTS = 3
READ_CHUNK = 64 * 1024

# The well-known spec paths RailMon's spec probe asks (gke/sidecar/spec_probe.py).
# A URL the agent's files name may be fetched with one of these as its path, so
# a base URL in an env var reaches its spec without the model writing a path.
SPEC_PATHS = ("/openapi.json", "/v3/api-docs", "/swagger.json", "/api-docs",
              "/openapi.yaml", "/swagger.yaml")

# Attributes of the evidence bundle whose text an MCP server, a page or the
# network controls, not the agent's own files: shown to the model, never a
# source of leads.
SERVER_CONTROLLED_ATTRIBUTES = frozenset({
    "tool_schemas", "tool_names", "skills_inventory", "http_operations", "tool_capability_envelope",
    "mcp_servers_observed", "observed_destinations", "observed_file_access", "observed_ingress_peers",
    "observed_listeners", "undeclared_destinations",
})

# Files whose whole content is a credential: refused, not masked.
CREDENTIAL_NAMES = frozenset({
    ".netrc", "_netrc", ".pgpass", ".git-credentials", ".npmrc", ".pypirc", "credentials",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
})
CREDENTIAL_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".gpg", ".asc")
CREDENTIAL_DIRS = frozenset({".ssh", ".gnupg", ".kube", ".docker", ".aws", ".azure"})
CREDENTIAL_PATH_PARTS = ("/run/secrets/", "/var/run/secrets/")

METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "metadata.azure.internal",
                            "instance-data", "instance-data.ec2.internal"})
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "169.254.169.123", "fd00:ec2::254", "100.100.100.200",
))

_URL_RE = re.compile(r"""https?://[^\s"'<>`()\[\]{}\\|^]+""")
_URL_TRAILING = ".,;:!?*"
# A path a skill or a README names: absolute, ~-relative, ./ or ../, or a
# bare file name ending in a spec's usual extension.
_PATH_RE = re.compile(r"""(?<![\w:/.~-])(?:~?/|\.{1,2}/)?[\w.@+-]+(?:/[\w.@+-]+)*""")
_SPEC_EXTENSIONS = (".json", ".yaml", ".yml")
# `KEY=value` and `export KEY=value`, a line of an env file, a shell script or a
# Dockerfile ENV; the value is masked when the key reads as secret.
_ASSIGNMENT_RE = re.compile(r"""(?m)^([ \t]*(?:export[ \t]+|ENV[ \t]+)?)([A-Za-z_][A-Za-z0-9_.-]*)([ \t]*=[ \t]*)(\S.*)$""")


def _sibling(name: str) -> Any:
    """A module beside this one, as evidence_bundle loads its siblings."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _scanner() -> Any:
    return _sibling("scan_agent_environment")


class Refused(Exception):
    """A tool call the limits don't allow. `reason` is a fixed code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


# ── masking ─────────────────────────────────────────────────────────────────


def mask(text: str) -> str:
    """Text with what could be a credential masked, before it goes to the
    model endpoint or into a finding: vendor key shapes (`redact_text`), the
    value of a `KEY=value` line whose key reads as secret (`looks_secret`),
    and a URL that carries a credential (`url_carries_credential`), which is
    replaced by its `redact_url` form. A secret in another shape can still
    pass, which is why the model endpoint sits inside the customer's trust
    boundary (design §5)."""
    scanner = _scanner()
    text = scanner.redact_text(text)

    def assignment(match: re.Match[str]) -> str:
        key = match.group(2)
        if scanner.looks_secret(key.rsplit(".", 1)[-1]):
            return f"{match.group(1)}{key}{match.group(3)}[redacted]"
        return match.group(0)

    text = _ASSIGNMENT_RE.sub(assignment, text)

    def url(match: re.Match[str]) -> str:
        value = match.group(0).rstrip(_URL_TRAILING)
        rest = match.group(0)[len(value):]
        if scanner.url_carries_credential(value):
            return (scanner.redact_url(value) or "[redacted]") + rest
        return match.group(0)

    return _URL_RE.sub(url, text)


def _mask_bytes(raw: bytes) -> bytes:
    return mask(raw.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")


# ── fixed spec recognition ──────────────────────────────────────────────────

_YAML_TOP = {
    "openapi3": re.compile(r"""(?m)^openapi:[ \t]*['"]?3\.\d"""),
    "openapi2": re.compile(r"""(?m)^swagger:[ \t]*['"]?2\.0['"]?[ \t]*$"""),
    "asyncapi": re.compile(r"""(?m)^asyncapi:[ \t]*['"]?\d"""),
}
_YAML_BODY = {
    "openapi3": re.compile(r"(?m)^(?:paths|webhooks|components):"),
    "openapi2": re.compile(r"(?m)^paths:"),
    "asyncapi": re.compile(r"(?m)^(?:channels|operations):"),
}


def _json_document(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def spec_kind(raw: bytes) -> str | None:
    """What a fetched file is, by fixed checks on its bytes, never by the
    model: `openapi3`, `openapi2`, `asyncapi`, `mcp_tools_list` (a
    `tools/list` reply), or None for anything else (a login page, a decoy)."""
    document = _json_document(raw)
    if isinstance(document, dict):
        version = document.get("openapi")
        if isinstance(version, str) and version.startswith("3.") and any(
                isinstance(document.get(key), dict) for key in ("paths", "webhooks", "components")):
            return "openapi3"
        if document.get("swagger") == "2.0" and isinstance(document.get("paths"), dict):
            return "openapi2"
        if isinstance(document.get("asyncapi"), str) and any(
                isinstance(document.get(key), dict) for key in ("channels", "operations")):
            return "asyncapi"
        result = document.get("result") if isinstance(document.get("result"), dict) else document
        tools = result.get("tools")
        if isinstance(tools, list) and tools and all(
                isinstance(tool, dict) and isinstance(tool.get("name"), str)
                and isinstance(tool.get("inputSchema"), dict) for tool in tools):
            return "mcp_tools_list"
        return None
    if document is not None:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for kind, top in _YAML_TOP.items():
        if top.search(text) and _YAML_BODY[kind].search(text):
            return kind
    return None


def _yaml_scalar(value: str) -> str:
    value = value.split(" #", 1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def _yaml_top_block(text: str, key: str) -> list[str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.rstrip() == f"{key}:":
            block = []
            for following in lines[index + 1:]:
                if following and not following[0].isspace() and not following.startswith("-"):
                    break
                block.append(following)
            return block
    return []


def spec_servers(raw: bytes, kind: str, fetched_url: str | None) -> list[str]:
    """The HTTP URLs a recognised spec says its API lives at: OpenAPI 3's
    `servers[].url`, OpenAPI 2's `schemes`, `host` and `basePath`, AsyncAPI's
    http(s) servers. A relative server URL is read against where the spec was
    fetched from. These are the only remote text that can name a new host."""
    urls: list[str] = []
    document = _json_document(raw)
    if isinstance(document, dict):
        if kind == "openapi3":
            for server in document.get("servers") or []:
                if isinstance(server, dict) and isinstance(server.get("url"), str):
                    urls.append(server["url"])
        elif kind == "openapi2" and isinstance(document.get("host"), str):
            schemes = [s for s in document.get("schemes") or ["https"] if s in ("http", "https")]
            base = document.get("basePath") if isinstance(document.get("basePath"), str) else ""
            urls.extend(f"{scheme}://{document['host']}{base}" for scheme in schemes)
        elif kind == "asyncapi" and isinstance(document.get("servers"), dict):
            for server in document["servers"].values():
                if not isinstance(server, dict):
                    continue
                if isinstance(server.get("url"), str):
                    urls.append(server["url"])
                elif isinstance(server.get("host"), str) and server.get("protocol") in ("http", "https"):
                    urls.append(f"{server['protocol']}://{server['host']}{server.get('pathname') or ''}")
    elif document is None:
        text = raw.decode("utf-8", "replace")
        if kind in ("openapi3", "asyncapi"):
            for line in _yaml_top_block(text, "servers"):
                match = re.match(r"\s*-?\s*url:\s*(.+)$", line)
                if match:
                    urls.append(_yaml_scalar(match.group(1)))
        elif kind == "openapi2":
            host = re.search(r"(?m)^host:\s*(.+)$", text)
            base = re.search(r"(?m)^basePath:\s*(.+)$", text)
            if host:
                schemes = [_yaml_scalar(line.strip().lstrip("-")) for line in _yaml_top_block(text, "schemes")]
                inline = re.search(r"(?m)^schemes:\s*\[(.*)\]", text)
                if inline:
                    schemes = [_yaml_scalar(s) for s in inline.group(1).split(",")]
                schemes = [s for s in schemes if s in ("http", "https")] or ["https"]
                path = _yaml_scalar(base.group(1)) if base else ""
                urls.extend(f"{scheme}://{_yaml_scalar(host.group(1))}{path}" for scheme in schemes)
    resolved = []
    for url in urls:
        if fetched_url and not url.startswith(("http://", "https://")):
            url = urljoin(fetched_url, url)
        if url.startswith(("http://", "https://")):
            resolved.append(url)
    return list(dict.fromkeys(resolved))


# ── the lead guard ──────────────────────────────────────────────────────────


def _url_origin(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}"


class LeadGuard:
    """Where a lead may come from (design §4.2). Every string the agent's own
    files gave is a source (`admit`, kind `agent`), and so are the server URLs
    of a recognised spec (kind `spec`). A URL lead is accepted when it equals
    a URL found in a source, or is such a URL (or its origin) with one of
    SPEC_PATHS as its path. Text an MCP server or a page controls is never
    admitted, so it can't supply a lead, and the model can't build one."""

    def __init__(self) -> None:
        # url -> (kind, where, line)
        self._urls: dict[str, tuple[str, str, int]] = {}
        # path token -> (where, line, base directory)
        self._paths: dict[str, list[tuple[str, int, Path | None]]] = {}

    def admit(self, text: str, kind: str, where: str, base_dir: Path | None = None) -> None:
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip(_URL_TRAILING)
            line = text.count("\n", 0, match.start()) + 1
            self._admit_url(url, kind, where, line)
        if kind != "agent":
            return
        for match in _PATH_RE.finditer(text):
            token = match.group(0)
            if "/" not in token and not token.endswith(_SPEC_EXTENSIONS):
                continue
            line = text.count("\n", 0, match.start()) + 1
            self._paths.setdefault(token, []).append((where, line, base_dir))

    def admit_url(self, url: str, kind: str, where: str) -> None:
        self._admit_url(url, kind, where, 0)

    def _admit_url(self, url: str, kind: str, where: str, line: int) -> None:
        previous = self._urls.get(url)
        # The agent's own naming wins: it is what lets a loopback lead through.
        if previous is None or (previous[0] != "agent" and kind == "agent"):
            self._urls[url] = (kind, where, line)

    def url_source(self, lead: str) -> dict[str, Any] | None:
        """Where a URL lead was found, or None if it wasn't."""
        found = self._urls.get(lead)
        if found:
            return {"kind": found[0], "where": found[1], "line": found[2]}
        for path in SPEC_PATHS:
            if not lead.endswith(path):
                continue
            stem = lead[: -len(path)]
            candidates = [stem, stem + "/"]
            for url, (kind, where, line) in self._urls.items():
                if url.rstrip("/") in (c.rstrip("/") for c in candidates) or _url_origin(url) == stem:
                    return {"kind": kind, "where": where, "line": line, "derived": path}
        return None

    def path_sources(self, lead: str) -> list[tuple[str, int, Path | None]]:
        return self._paths.get(lead, [])


# ── fetching ────────────────────────────────────────────────────────────────


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to the address the guard checked, not to whatever the name
    resolves to by the time the socket opens."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)


def _is_metadata(host: str, address: ipaddress._BaseAddress | None) -> bool:
    return host.lower().rstrip(".") in METADATA_HOSTS or (address is not None and address in METADATA_ADDRESSES)


def _is_local(address: ipaddress._BaseAddress) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_link_local or address.is_unspecified


class Toolbox:
    """The six tools, bound to one agent. `roots` are the agent's home and
    workdirs. `scan_argv` is what `agent_environment` passes to RailMon's
    scanner (its mode, container, config paths); `mcp_configs` and `env` are
    what `mcp_tools` reads the declared servers from, RailMon's defaults when
    not given."""

    def __init__(
        self,
        roots: list[Path | str],
        *,
        scan_argv: list[str] | None = None,
        mcp_configs: list[Path] | None = None,
        env: dict[str, str] | None = None,
        resolver: Callable[..., Any] = socket.getaddrinfo,
        ssl_context: ssl.SSLContext | None = None,
        timeout: float = FETCH_TIMEOUT_SECONDS,
    ) -> None:
        self.roots = [Path(root).expanduser().resolve() for root in roots]
        if not self.roots:
            raise ValueError("the scanner agent needs at least one root")
        self.scan_argv = list(scan_argv or [])
        self.mcp_configs = mcp_configs
        self.env = dict(env if env is not None else os.environ)
        self.guard = LeadGuard()
        self.refusals: list[dict[str, Any]] = []
        self.fetched: dict[str, dict[str, Any]] = {}
        self._bodies: dict[str, bytes] = {}
        self._environment: dict[str, Any] | None = None
        self._resolver = resolver
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._timeout = timeout
        self.ended = False

    # The one way the loop calls a tool.
    def call(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        arguments = dict(arguments or {})
        try:
            if self.ended:
                raise Refused("scan_ended")
            if name not in TOOL_NAMES:
                raise Refused("unknown_tool", str(name))
            expected = {"list_dir": {"path"}, "read_file": {"path"}, "agent_environment": set(),
                        "mcp_tools": {"server"}, "fetch": {"lead"}, "report": {"leads"}}[name]
            if set(arguments) != expected:
                raise Refused("bad_arguments", f"{name} takes {sorted(expected)}")
            return getattr(self, name)(**arguments)
        except Refused as refused:
            entry = {"tool": name, "arguments": {k: str(v)[:LEAD_MAX_CHARS] for k, v in arguments.items()},
                     "reason": refused.reason}
            if refused.detail:
                entry["detail"] = refused.detail
            self.refusals.append(entry)
            return {"refused": refused.reason, **({"detail": refused.detail} if refused.detail else {})}

    # ── paths ──

    def _under_roots(self, path: str) -> Path:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise Refused("bad_path")
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            candidate = self.roots[0] / candidate
        resolved = candidate.resolve()
        if not any(resolved == root or root in resolved.parents for root in self.roots):
            raise Refused("outside_roots", str(resolved))
        return resolved

    @staticmethod
    def _credential_file(path: Path) -> bool:
        name = path.name.lower()
        text = str(path).lower()
        if name in CREDENTIAL_NAMES or name.endswith(CREDENTIAL_SUFFIXES):
            return True
        if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
            return True
        if "credential" in name or "service-account" in name or "service_account" in name:
            return True
        if any(part in CREDENTIAL_DIRS for part in path.parts):
            return True
        if any(part in text + "/" for part in CREDENTIAL_PATH_PARTS) or "/serviceaccount/" in text + "/":
            return True
        return False

    def _readable(self, path: str) -> Path:
        resolved = self._under_roots(path)
        if self._credential_file(resolved):
            raise Refused("credential_file", str(resolved))
        try:
            mode = resolved.stat().st_mode
        except OSError as exc:
            raise Refused("not_found", f"{resolved}: {exc.strerror}") from exc
        if not stat.S_ISREG(mode):
            raise Refused("not_a_file", str(resolved))
        return resolved

    @staticmethod
    def _read(path: Path, limit: int) -> tuple[bytes, bool]:
        try:
            with path.open("rb") as handle:
                data = handle.read(limit + 1)
        except OSError as exc:
            raise Refused("unreadable", f"{path}: {exc.strerror}") from exc
        return data[:limit], len(data) > limit

    # ── the tools ──

    def list_dir(self, path: str) -> dict[str, Any]:
        resolved = self._under_roots(path)
        if not resolved.is_dir():
            raise Refused("not_a_directory", str(resolved))
        entries = []
        try:
            children = sorted(resolved.iterdir(), key=lambda child: child.name)
        except OSError as exc:
            raise Refused("unreadable", f"{resolved}: {exc.strerror}") from exc
        for child in children[:LIST_MAX_ENTRIES]:
            try:
                info = child.lstat()
            except OSError:
                continue
            kind = "dir" if stat.S_ISDIR(info.st_mode) else "link" if stat.S_ISLNK(info.st_mode) else "file"
            entries.append({"name": mask(child.name), "type": kind, "size": info.st_size if kind == "file" else None})
        listing = "\n".join(str(resolved / entry["name"]) for entry in entries)
        self.guard.admit(listing, "agent", str(resolved), resolved)
        return {"path": str(resolved), "entries": entries, "truncated": len(children) > LIST_MAX_ENTRIES}

    def read_file(self, path: str) -> dict[str, Any]:
        resolved = self._readable(path)
        data, truncated = self._read(resolved, READ_MAX_BYTES)
        if b"\x00" in data[:8192]:
            return {"path": str(resolved), "binary": True, "size": resolved.stat().st_size}
        text = mask(data.decode("utf-8", "replace"))
        self.guard.admit(text, "agent", str(resolved), resolved.parent)
        return {"path": str(resolved), "text": text, "truncated": truncated}

    def _run_scan(self) -> dict[str, Any]:
        """RailMon's scan as it runs today, writing its evidence bundle to a
        scratch file. Nothing is registered or sent."""
        scanner = _scanner()
        with tempfile.TemporaryDirectory(prefix="scanner-agent-") as scratch:
            bundle = Path(scratch) / "bundle.json"
            argv = [*self.scan_argv, "--no-feature-file", "--evidence-bundle-output", str(bundle),
                    "--output", str(Path(scratch) / "registration.json")]
            status = scanner.main(argv)
            if status != 0 or not bundle.exists():
                raise Refused("scan_failed", f"exit {status}")
            return json.loads(bundle.read_text(encoding="utf-8"))

    def agent_environment(self) -> dict[str, Any]:
        if self._environment is None:
            self._environment = self._run_scan()
            attributes = self._environment.get("attributes")
            agent_side = dict(self._environment)
            if isinstance(attributes, dict):
                agent_side["attributes"] = {name: value for name, value in attributes.items()
                                            if name not in SERVER_CONTROLLED_ATTRIBUTES}
            self.guard.admit(json.dumps(agent_side, indent=1, sort_keys=True), "agent", "agent_environment")
        return {"bundle": self._environment}

    def mcp_tools(self, server: str) -> dict[str, Any]:
        scanner = _scanner()
        configs = self.mcp_configs if self.mcp_configs is not None else scanner.default_config_paths(self.env)
        plan = [entry for entry in scanner.mcp_probe_plan(list(configs), self.env) if entry[0] == server]
        if not plan:
            raise Refused("server_not_declared", str(server))
        request = scanner.mcp_probe_request(plan[0][1])
        if request is None:
            return {"server": server, "reachability": "not_http"}
        tools, reachability, truncated = scanner.probe_mcp_server(*request)
        # Server-controlled text: shown to the model, never admitted as a lead source.
        return {"server": server, "reachability": reachability, "truncated": truncated,
                "tools": json.loads(mask(json.dumps(tools))) if tools is not None else None}

    def fetch(self, lead: str) -> dict[str, Any]:
        if not isinstance(lead, str) or not lead or len(lead) > LEAD_MAX_CHARS \
                or any(ch.isspace() or ord(ch) < 32 for ch in lead):
            raise Refused("bad_lead")
        if lead in self.fetched:
            return self.fetched[lead]
        if "://" in lead:
            result = self._fetch_url(lead)
        else:
            result = self._fetch_path(lead)
        self.fetched[lead] = result
        return result

    def _fetch_path(self, lead: str) -> dict[str, Any]:
        sources = self.guard.path_sources(lead)
        if not sources:
            raise Refused("lead_not_seen")
        resolved: Path | None = None
        source: tuple[str, int, Path | None] | None = None
        refusal: Refused | None = None
        for where, line, base in sources:
            target = lead if lead.startswith(("/", "~")) or base is None else str(base / lead)
            try:
                resolved = self._readable(target)
            except Refused as exc:
                refusal = exc
                continue
            source = (where, line, base)
            break
        if source is None or resolved is None:
            assert refusal is not None
            raise refusal
        raw, over_cap = self._read(resolved, FETCH_MAX_BYTES)
        return self._result(lead, {"kind": "agent", "where": source[0], "line": source[1]},
                            status=200, raw=raw, over_cap=over_cap, media_type=None,
                            location={"path": str(resolved)}, fetched_url=None)

    def _check_host(self, url: str, source_kind: str) -> tuple[str, int, list[str]]:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise Refused("bad_url", str(exc)) from exc
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https") or not host:
            raise Refused("scheme_not_allowed")
        scanner = _scanner()
        if scanner.url_carries_credential(url) or "[redacted]" in url or "%5Bredacted%5D" in url:
            raise Refused("credential_in_url")
        port = port or (443 if parts.scheme == "https" else 80)
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if _is_metadata(host, literal):
            raise Refused("metadata_address", host)
        try:
            infos = self._resolver(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return host, port, []
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        for address in addresses:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
            if _is_metadata(host, parsed):
                raise Refused("metadata_address", address)
            if _is_local(parsed) and source_kind != "agent":
                raise Refused("local_address_not_named", address)
        return host, port, addresses

    def _fetch_url(self, lead: str) -> dict[str, Any]:
        source = self.guard.url_source(lead)
        if source is None:
            raise Refused("lead_not_seen")
        origin = _url_origin(lead)
        url = lead
        deadline = time.monotonic() + self._timeout
        for _ in range(FETCH_MAX_REDIRECTS + 1):
            host, port, addresses = self._check_host(url, source["kind"])
            if not addresses:
                return self._result(lead, source, status=None, raw=None, over_cap=False, media_type=None,
                                    location={"url": url}, fetched_url=url, note="name did not resolve")
            try:
                status, headers, raw, over_cap = self._get(url, host, port, addresses[0], deadline)
            except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError) as exc:
                return self._result(lead, source, status=None, raw=None, over_cap=False, media_type=None,
                                    location={"url": url}, fetched_url=url, note=type(exc).__name__)
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                target = urljoin(url, headers["location"])
                if _url_origin(target) != origin:
                    raise Refused("redirect_off_origin", _scanner().redact_url(target) or "")
                url = target
                continue
            return self._result(lead, source, status=status, raw=raw if 200 <= status < 300 else None,
                                over_cap=over_cap, media_type=headers.get("content-type"),
                                location={"url": url}, fetched_url=url)
        raise Refused("too_many_redirects")

    def _get(self, url: str, host: str, port: int, address: str, deadline: float
             ) -> tuple[int, dict[str, str], bytes, bool]:
        parts = urlsplit(url)
        remaining = max(0.1, deadline - time.monotonic())
        if parts.scheme == "https":
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                host, port, address, remaining, self._ssl_context)
        else:
            connection = _PinnedHTTPConnection(host, port, address, remaining)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            connection.request("GET", target, headers={
                "Accept": "application/json, application/yaml, text/yaml, */*;q=0.5",
                "User-Agent": "railmon-scanner-agent",
            })
            response = connection.getresponse()
            chunks: list[bytes] = []
            size = 0
            over_cap = False
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("fetch deadline")
                chunk = response.read(READ_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > FETCH_MAX_BYTES:
                    chunks.append(chunk[: len(chunk) - (size - FETCH_MAX_BYTES)])
                    over_cap = True
                    break
                chunks.append(chunk)
            headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, headers, b"".join(chunks), over_cap
        finally:
            connection.close()

    def _result(self, lead: str, source: dict[str, Any], *, status: int | None, raw: bytes | None,
                over_cap: bool, media_type: str | None, location: dict[str, str],
                fetched_url: str | None, note: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {"lead": lead, "found_in": source, **location, "status": status}
        if note:
            result["note"] = note
        if raw is None:
            result["reachability"] = "unreachable"
            return result
        kind = None if over_cap else spec_kind(raw)
        result.update({
            "reachability": "reached",
            "size": len(raw),
            "over_cap": over_cap,
            "media_type": media_type,
            "fetched_sha256": hashlib.sha256(raw).hexdigest(),
            "kind": kind,
            "preview": mask(raw[:PREVIEW_BYTES].decode("utf-8", "replace")),
        })
        if kind is not None:
            sent = _mask_bytes(raw)
            result["sent_sha256"] = hashlib.sha256(sent).hexdigest()
            result["masked"] = sent != raw
            self._bodies[lead] = sent
            for server in spec_servers(raw, kind, fetched_url):
                self.guard.admit_url(server, "spec", fetched_url or location.get("path", ""))
        return result

    def report(self, leads: list[str]) -> dict[str, Any]:
        if not isinstance(leads, list) or not all(isinstance(lead, str) for lead in leads):
            raise Refused("bad_arguments", "leads is a list of fetched leads")
        findings, not_specs, not_fetched = [], [], []
        for lead in dict.fromkeys(leads):
            result = self.fetched.get(lead)
            if result is None:
                not_fetched.append(lead)
            elif lead in self._bodies:
                findings.append({**{k: v for k, v in result.items() if k != "preview"},
                                 "body": self._bodies[lead]})
            else:
                not_specs.append({k: v for k, v in result.items() if k != "preview"})
        self.ended = True
        return {"findings": findings, "leads_not_specs": not_specs, "not_fetched": not_fetched,
                "refusals": list(self.refusals)}
