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

import re
from typing import Any

_TOOL = re.compile(r"\b(?:registerTool|register\w*)\(\s*[\"'`](\w+)[\"'`]\s*,[\s\S]*?\bclient\.(\w+)\(")
_ROUTE = re.compile(
    r"\n\s*(?:async\s+)?(\w+)\([^)]*\)[^{;]*\{\s*return\s+this\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*[`\"']([^`\"']+)[`\"']"
)
_NETWORK = re.compile(r"\b(?:fetch|fetchImpl)\(")
# A host spelled out in the code; a bare service name (http://data-service:8000)
# is left out, since the code names those in examples and error messages, and
# the real one comes from configuration.
_HOST = re.compile(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_FS = re.compile(r"(?:from\s+[\"'](?:node:)?fs(?:/promises)?[\"']|require\(\s*[\"'](?:node:)?fs(?:/promises)?[\"']\s*\))")
_PROCESS = re.compile(r"child_process")
_AUTH_MODE = re.compile(r"\b([A-Z][A-Z0-9_]*AUTH_MODE)\b")


def envelope_from_sources(files: dict[str, str]) -> dict[str, Any]:
    """The envelope of the tools registered across `files` ({name: text})."""
    text = "\n".join(files.values())
    routes = {name: {"method": verb.upper(), "path": re.sub(r"\$\{enc\((\w+)\)\}", r"{\1}", path)}
              for name, verb, path in _ROUTE.findall(text)}
    tools = []
    for tool, method in _TOOL.findall(text):
        if any(t["tool"] == tool for t in tools):
            continue
        tools.append({"tool": tool, "calls": [routes[method]] if method in routes else [],
                      **({} if method in routes else {"unresolved": f"client.{method}"})})
    network = {}
    for name, source in sorted(files.items()):
        if _NETWORK.search(source):
            entry: dict[str, Any] = {"hosts": sorted(set(_HOST.findall(source))) or ["from configuration"]}
            mode = _AUTH_MODE.search(source)
            if mode and "metadata" in source:
                entry["condition"] = f"only when {mode.group(1)} selects it"
            network[name] = entry
    return {
        "tools": tools,
        "network_calls": network,
        "filesystem": sorted(n for n, s in files.items() if _FS.search(s)),
        "child_process": sorted(n for n, s in files.items() if _PROCESS.search(s)),
    }


def _route_key(method: str, path: str) -> tuple[str, str]:
    """A route with its parameter names left out: /quote/{symbol} and
    /quote/{id} are the same route."""
    return method.upper(), re.sub(r"\{[^}/]*\}", "{}", path.rstrip("/") or "/")


def uncalled_operations(tools: list[dict[str, Any]], operations: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The upstream's declared operations that no tool's handler calls: what
    the server's tools can't reach, whatever the agent asks."""
    called = {_route_key(c["method"], c["path"]) for t in tools for c in t.get("calls") or []
              if c.get("method") and c.get("path")}
    return [{"method": o["method"], "path": o["path"]} for o in operations
            if _route_key(o["method"], o["path"]) not in called]

