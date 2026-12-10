"""tool_capability_envelope, from an MCP server's code (RC-554, from the
RC-406 prototype).

The envelope is what a tool's code can do, the branches no run takes
included, so it is read from the code rather than from traffic. This reads an
MCP server's JavaScript or TypeScript by pattern, not as an AST, so it is a
first guess in the way the tool classifier's data_action is:

- each tool the server registers (registerTool("x", ...) or a helper named
  register...("x", ...)) and the client method its handler calls;
- the HTTP method and path that client method sends (this.get / this.post);
- every network call site (fetch, or an injected fetchImpl) and the hosts in
  URL constants beside it, with the condition an auth call runs under;
- whether any file imports the filesystem or child processes.

Names and paths only; no code is copied into the result. gke-scan reads the
code from the server's image (gke/central_service/registry.py's
`read_sources`); `uncalled_operations` sets the tools' calls against the
operations of the upstream's API spec.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
from pathlib import Path
from typing import Any

# The text is the image's, so a hostile one is expected, and `re` holds the
# GIL while it matches: a pattern that backtracks quadratically would stall
# all of gke-scan, not one worker. So every pattern is anchored where it can
# start (a line, a registration) and every span between its parts is bounded,
# which keeps a match's cost constant and a file's linear in its size.
_TOOL = re.compile(r"\b(?:registerTool|register\w*)\(\s*[\"'`](\w+)[\"'`]\s*,")
# A tool's handler is what follows its registration, up to the next one.
_CLIENT_CALL = re.compile(r"\bclient\.(\w+)\(")
_ROUTE = re.compile(
    r"^[ \t]*(?:async[ \t]+)?(\w+)\([^)]{0,1000}\)[^{;]{0,200}\{\s{0,200}return\s{1,200}"
    r"this\.(get|post|put|patch|delete)(?:<[^>]{0,200}>)?\(\s{0,200}[`\"']([^`\"']{1,2000})[`\"']",
    re.MULTILINE,
)
_NETWORK = re.compile(r"\b(?:fetch|fetchImpl)\(")
# A host spelled out in the code; a bare service name (http://data-service:8000)
# is left out, since the code names those in examples and error messages, and
# the real one comes from configuration.
_HOST = re.compile(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_FS = re.compile(r"(?:from\s+[\"'](?:node:)?fs(?:/promises)?[\"']|require\(\s*[\"'](?:node:)?fs(?:/promises)?[\"']\s*\))")
_PROCESS = re.compile(r"child_process")
_AUTH_MODE = re.compile(r"\b([A-Z][A-Z0-9_]*AUTH_MODE)\b")
# What a hostile file can make the result hold: the envelope goes into the
# agent's bundle, which past 4 MB isn't sent at all. So both how many things
# it lists and how long each one is are capped, and what is left out or cut
# is counted (`tools_over_cap`, `hosts_over_cap`, `names_cut`). With the
# 512-file source cap, one server's envelope stays under 1 MiB.
MAX_TOOLS = 512
MAX_HOSTS_PER_FILE = 32
MAX_HOSTS = 128                      # across all the files
MAX_NAME_CHARS = 128                 # a tool, client method, file or variable name
MAX_PATH_CHARS = 256                 # a route's path
MAX_HOST_CHARS = 253                 # a DNS name's longest


def _load_asp_redaction() -> Any:
    """The URL redaction rule every RailMon consumer applies
    (python/asp_spelling/asp_redaction.py), loaded by path from the same tree
    as scan_agent_environment loads it (the image copies it there too), so a
    route is judged by the very rule a URL is, and the two can't drift."""
    path = Path(__file__).resolve().parent.parent.parent / "python" / "asp_spelling" / "asp_redaction.py"
    spec = importlib.util.spec_from_file_location("asp_redaction", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_asp_redaction = _load_asp_redaction()
# A route's parameter (`{symbol}`, `{userAccountIdentifier}`), from
# `${enc(x)}`: a name, not a value, kept whatever its length so the route
# still matches its spec operation.
_PARAMETER = re.compile(r"\{\w{1,64}\}")


def route_path(path: str) -> str:
    """A route's path as the code spells it, safe to list: `unredacted_path`,
    then every segment but a `{parameter}` through
    `asp_redaction.redact_path_segment`, the rule `redact_url` applies to a
    URL's path: a vendor-shaped key or any segment of 20 or more characters
    as `[redacted]`, a stray `[` or `]` percent-encoded (a literal
    `[redacted]` in the code stays as written)."""
    return "/".join(segment if _PARAMETER.fullmatch(segment) else _asp_redaction.redact_path_segment(segment)
                    for segment in unredacted_path(path).split("/"))


def unredacted_path(path: str) -> str:
    """A route's path as an operation names it: `${enc(x)}` as `{x}`, the
    query and fragment dropped. Never listed: a long segment in it may be a
    key, so it is matched against the spec only as a digest
    (`route_digest`), and `route_path` is what is listed."""
    path = re.sub(r"\$\{enc\((\w+)\)\}", r"{\1}", path)
    return re.split(r"[?#]", path, maxsplit=1)[0]


def route_digest(method: str, path: str) -> str:
    """A route's key (`_route_key`) as a SHA-256 digest: what a tool calls is
    matched against an upstream's operations on the route as written, before
    redaction, so a long literal segment (`/account-balance-summary`) still
    matches its operation, while what the code spelled is kept, in memory and
    in the source cache, only as this digest."""
    verb, key = _route_key(method, path)
    return hashlib.sha256(f"{verb} {key}".encode("utf-8", "replace")).hexdigest()


def envelope_from_sources(files: dict[str, str]) -> dict[str, Any]:
    """The envelope of the tools registered across `files` ({name: text})."""
    names_cut = 0

    def cut(value: str, limit: int) -> str:
        nonlocal names_cut
        if len(value) <= limit:
            return value
        names_cut += 1
        return value[:limit]

    text = "\n".join(files.values())
    routes = {name: {"method": verb.upper(),
                     "path": cut(route_path(path), MAX_PATH_CHARS)}
              for name, verb, path in _ROUTE.findall(text)}
    digests = {name: route_digest(verb, unredacted_path(path)) for name, verb, path in _ROUTE.findall(text)}
    called: set[str] = set()
    tools = []
    seen: set[str] = set()
    tools_over_cap = 0
    registrations = list(_TOOL.finditer(text))
    for index, registration in enumerate(registrations):
        tool = registration.group(1)
        if tool in seen:
            continue
        seen.add(tool)
        if len(tools) >= MAX_TOOLS:
            tools_over_cap += 1
            continue
        tool_name = cut(tool, MAX_NAME_CHARS)
        end = registrations[index + 1].start() if index + 1 < len(registrations) else len(text)
        call = _CLIENT_CALL.search(text, registration.end(), end)
        if call is None:
            tools.append({"tool": tool_name, "calls": []})
            continue
        method = call.group(1)
        if method in digests:
            called.add(digests[method])
        tools.append({"tool": tool_name, "calls": [routes[method]] if method in routes else [],
                      **({} if method in routes else {"unresolved": f"client.{cut(method, MAX_NAME_CHARS)}"})})
    network = {}
    hosts_over_cap = 0
    hosts_listed = 0
    for name, source in sorted(files.items()):
        if _NETWORK.search(source):
            hosts = sorted({cut(h, MAX_HOST_CHARS) for h in _HOST.findall(source)})
            room = max(0, min(MAX_HOSTS_PER_FILE, MAX_HOSTS - hosts_listed))
            hosts_over_cap += max(0, len(hosts) - room)
            hosts_listed += min(len(hosts), room)
            entry: dict[str, Any] = {"hosts": hosts[:room] or ["from configuration"]}
            mode = _AUTH_MODE.search(source)
            if mode and "metadata" in source:
                entry["condition"] = f"only when {cut(mode.group(1), MAX_NAME_CHARS)} selects it"
            network[cut(name, MAX_NAME_CHARS)] = entry
    return {
        "tools": tools,
        "network_calls": network,
        "filesystem": sorted(cut(n, MAX_NAME_CHARS) for n, s in files.items() if _FS.search(s)),
        "child_process": sorted(cut(n, MAX_NAME_CHARS) for n, s in files.items() if _PROCESS.search(s)),
        "tools_over_cap": tools_over_cap,
        "hosts_over_cap": hosts_over_cap,
        "names_cut": names_cut,
        # Matched against an upstream's operations by `uncalled_operations`;
        # not listed (mcp_servers copies the fields it lists by name).
        "called_route_digests": sorted(called),
    }


def file_names(names: list[str]) -> tuple[list[str], int]:
    """`names` sorted, each cut to MAX_NAME_CHARS, and how many were cut."""
    listed = sorted(n[:MAX_NAME_CHARS] for n in names)
    return listed, sum(1 for n in names if len(n) > MAX_NAME_CHARS)


def _route_key(method: str, path: str) -> tuple[str, str]:
    """A route with its parameter names left out: /quote/{symbol} and
    /quote/{id} are the same route."""
    return method.upper(), re.sub(r"\{[^}/]*\}", "{}", path.rstrip("/") or "/")


def uncalled_operations(tools: list[dict[str, Any]], operations: list[dict[str, Any]],
                        called_route_digests: list[str] | None = None) -> list[dict[str, str]]:
    """The upstream's declared operations that no tool's handler calls: what
    the server's tools can't reach, whatever the agent asks. Matched on
    `called_route_digests` (envelope_from_sources'), the routes as the code
    wrote them, when given: the listed `tools` have theirs redacted, and a
    redacted route matches no operation. Without them, on the listed routes."""
    if called_route_digests is not None:
        called_digests = set(called_route_digests)
        return [{"method": o["method"], "path": o["path"]} for o in operations
                if route_digest(o["method"], o["path"]) not in called_digests]
    called = {_route_key(c["method"], c["path"]) for t in tools for c in t.get("calls") or []
              if c.get("method") and c.get("path")}
    return [{"method": o["method"], "path": o["path"]} for o in operations
            if _route_key(o["method"], o["path"]) not in called]

