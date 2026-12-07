"""Mock agents in the modes the scanner has to tell apart, and the field
statuses each one must produce (RC-558's field checks, without real agents).

Each mode is one Deployment with one replica, labelled for the webhook, so
its sidecar is the injected one. The agent is the same stub as workloads.py's
(`sleep` under an agent's command name), and the mode lives in its files: a
ConfigMap per mounted folder, built here, so a binary file such as an
OpenClaw transcript database is made by sqlite3 at apply time rather than
committed.

`expect` holds the fields a mode drives, as (status, reason), and `values`
what must be in them, so a mode checks what was extracted as well as how it
was judged. The fields that need the agent's MCP server answering
(tool_schemas, skills_inventory, http_operations) are checked only against
mock_mcp.py, which runs in rail-test and answers one way per Service
(public, locked, spec-only), never against a name kind can't resolve except
on purpose (mcp-unreachable). Every status, reason and value here was checked
against the scanner itself, with mock_mcp.py on 127.0.0.1 (`--materialize`
writes the files for that, with `--mcp-base` pointing at it).

  python3 modes.py --mock | kubectl apply -f -   mock_mcp.py, its Services and journal
  python3 modes.py | kubectl apply -f -          the mock agents
  python3 modes.py --materialize DIR [--mcp-base http://127.0.0.1]

Needs only the standard library.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import workloads  # noqa: E402

FIXTURES = ROOT / "tests-python" / "fixtures"
OPENCLAW = json.loads((FIXTURES / "openclaw" / "openclaw.json").read_text())
CLAUDE = FIXTURES / "claude-code"
CLAUDE_TRANSCRIPT = "0cf9746c-7773-486a-9058-fb795c31ab97.jsonl"
HOME = "/home/agent"
OC_HOME = workloads.CONFIG_HOME
MCP_NS = "rail-test"
URL_KEY = "e2e-url-key-not-real-77aa"
# Each mock_mcp.py behaviour's Service, and one that doesn't exist.
SERVICES = {"public": "mcp-public", "locked": "mcp-locked", "spec-only": "mcp-spec-only"}
UNREACHABLE = f"http://mcp-nowhere.{MCP_NS}.svc:8080"
# Values the fixtures carry that no bundle may hold: the config's API key
# placeholder (OpenClaw's and Claude Code's), the prompt text, which isn't
# collected unless sidecar.collectSystemPrompt is set, and the key in
# mcp-key-in-url's server URL.
SECRETS = ("fixture-placeholder-not-a-key", "prompt-text-placeholder", URL_KEY)
PROMPT = "# FinRetail assistant\nprompt-text-placeholder\n"
SKILL = "---\nname: stock-lookup\ndescription: Look up a stock price\n---\n"

A = ("ANSWERED", None)
BLIND = lambda reason: ("BLIND", reason)  # noqa: E731
ABSENT = ("ABSENT", None)


def transcript(tool_names: list[str]) -> bytes:
    """agents/<id>/agent/openclaw-agent.sqlite's transcript_events, as
    OpenClaw 2026.9 writes it (tests-python/test_openclaw_profile.py)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "t.sqlite"
        db = sqlite3.connect(path)
        db.execute("create table transcript_events (session_id text, seq integer, event_json text, created_at text)")
        events = [json.dumps({"type": "message", "message": {"role": "assistant", "content": [
            {"type": "toolCall", "name": name, "arguments": {"symbol": "argument-placeholder"}}]}})
            for name in tool_names]
        db.executemany("insert into transcript_events values ('s1', ?, ?, '')", list(enumerate(events)))
        db.commit()
        db.close()
        return path.read_bytes()


def openclaw_files(config: dict | None = None, raw: str | None = None, tools: list[str] | None = None,
                   skills: bool = False, prompt: bool = False) -> dict[str, bytes]:
    """An OpenClaw home's files, relative to ~/.openclaw."""
    files = {"openclaw.json": (raw if raw is not None else json.dumps(config or OPENCLAW, indent=2) + "\n").encode(),
             "agents/main/.keep": b""}
    if tools:
        files["agents/main/agent/openclaw-agent.sqlite"] = transcript(tools)
    if skills:
        files["skills/stock-lookup/SKILL.md"] = SKILL.encode()
    if prompt:
        files["workspace/AGENTS.md"] = PROMPT.encode()
    return files


def without(*keys: str) -> dict:
    config = copy.deepcopy(OPENCLAW)
    for k in keys:
        config.pop(k, None)
    return config


def origins(base: str | None) -> dict[str, str]:
    """Each mock behaviour's origin: its Service in kind, or base:port for a
    local run against mock_mcp.py."""
    if base:
        sys.path.insert(0, str(HERE))
        import mock_mcp
        return {b: f"{base}:{port}" for b, port in mock_mcp.PORTS.items()}
    return {b: f"http://{svc}.{MCP_NS}.svc:8080" for b, svc in SERVICES.items()}


def with_server(url: str) -> dict:
    """The OpenClaw fixture with its one MCP server at url."""
    config = copy.deepcopy(OPENCLAW)
    config["mcp"]["servers"] = {"finretail": {"url": url, "transport": "streamable-http"}}
    return config


def _tools(origin: str) -> Callable[[dict], list[str]]:
    """tool_schemas and skills_inventory hold mock_mcp's tools, as it
    declares them, from the server that was reached."""
    def check(attributes: dict) -> list[str]:
        sys.path.insert(0, str(HERE))
        import mock_mcp
        want = {t["name"]: t for t in mock_mcp.TOOLS}
        out = []
        servers = (attributes.get("tool_schemas") or {}).get("value") or []
        if len(servers) != 1 or servers[0].get("server") != "finretail" or servers[0].get("reachability") != "reached":
            out.append(f"tool_schemas: want finretail reached, got {[(s.get('server'), s.get('reachability')) for s in servers]}")
        else:
            got = {t.get("name"): t for t in servers[0].get("tools") or []}
            if set(got) != set(want):
                out.append(f"tool_schemas: tools {sorted(got)}, want {sorted(want)}")
            for n in set(got) & set(want):
                for part in ("inputSchema", "annotations", "description"):
                    if got[n].get(part) != want[n][part]:
                        out.append(f"tool_schemas: {n}'s {part} is {got[n].get(part)!r}, want {want[n][part]!r}")
            if servers[0].get("endpoints") != [f"{origin}/mcp"]:
                out.append(f"tool_schemas: endpoints {servers[0].get('endpoints')}, want {[origin + '/mcp']}")
        skills = (attributes.get("skills_inventory") or {}).get("value") or []
        got = {s.get("name"): s for s in skills if s.get("entry") == "tool"}
        if set(got) != set(want):
            out.append(f"skills_inventory: tool entries {sorted(got)}, want {sorted(want)}")
        for n, s in got.items():
            if s.get("reachability") != "reached" or s.get("source_type") != "mcp_config":
                out.append(f"skills_inventory: {n} is {s.get('reachability')}/{s.get('source_type')}, want reached/mcp_config")
            if n in want and s.get("annotations") != want[n]["annotations"]:
                out.append(f"skills_inventory: {n}'s annotations {s.get('annotations')}, want {want[n]['annotations']}")
        return out
    return check


def _operations(origin: str) -> Callable[[dict], list[str]]:
    """http_operations holds mock_mcp's spec, read from origin's /openapi.json."""
    want = [{"method": "GET", "operationId": "getQuote", "path": "/quotes/{symbol}"},
            {"method": "POST", "operationId": "buyStock", "path": "/orders", "request_content_types": ["application/json"]}]

    def check(attributes: dict) -> list[str]:
        dests = (attributes.get("http_operations") or {}).get("value") or []
        mine = [d for d in dests if d.get("destination") == origin]
        if len(mine) != 1:
            return [f"http_operations: want one destination {origin}, got {[d.get('destination') for d in dests]}"]
        d, out = mine[0], []
        if (d.get("status"), d.get("spec_path"), d.get("spec_version")) != ("ANSWERED", "/openapi.json", "3.0.3"):
            out.append(f"http_operations: {origin} is {d.get('status')} from {d.get('spec_path')} "
                       f"({d.get('spec_version')}), want ANSWERED from /openapi.json (3.0.3)")
        if d.get("operations") != want:
            out.append(f"http_operations: operations {d.get('operations')}, want {want}")
        return out
    return check


def _server_entry(reachability: str, url_part: str | None = None) -> Callable[[dict], list[str]]:
    """skills_inventory has finretail as one server entry, not reached, saying why."""
    def check(attributes: dict) -> list[str]:
        skills = (attributes.get("skills_inventory") or {}).get("value") or []
        entries = [s for s in skills if s.get("name") == "finretail" and s.get("entry") == "server"]
        if len(entries) != 1:
            return [f"skills_inventory: want finretail as one server entry, got {[(s.get('name'), s.get('entry')) for s in skills]}"]
        out = []
        if entries[0].get("reachability") != reachability:
            out.append(f"skills_inventory: finretail is {entries[0].get('reachability')}, want {reachability}")
        if url_part is not None and not any(url_part in e for e in entries[0].get("destination_endpoints") or []):
            out.append(f"skills_inventory: finretail's endpoints {entries[0].get('destination_endpoints')} lack {url_part!r}")
        return out
    return check


def build_modes(mcp_base: str | None = None) -> dict[str, dict]:
    """Every mode; mcp_base points the MCP modes at a local mock_mcp.py."""
    o = origins(mcp_base)
    unreachable = "http://mcp-nowhere.invalid:8080" if mcp_base else UNREACHABLE
    return {
    # An MCP server that lists its tools and serves its spec: all three
    # fields ANSWERED, holding what mock_mcp declared, asked with no credential.
    "mcp-public": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(with_server(f"{o['public']}/mcp"))},
        "expect": {"mcp_servers_declared": A, "tool_schemas": A, "skills_inventory": A, "http_operations": A},
        "values": [_tools(o["public"]), _operations(o["public"])],
    },
    # One that refuses everything without a token: never sent one, so PRIVATE_STORE.
    "mcp-locked": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(with_server(f"{o['locked']}/mcp"))},
        "expect": {"tool_schemas": BLIND("PRIVATE_STORE"), "http_operations": BLIND("PRIVATE_STORE"),
                   "skills_inventory": ("PARTIAL", "NO_SOURCE_ACCESS")},
        "values": [_server_entry("auth_refused")],
    },
    # A public spec in front of a locked MCP endpoint: the operations, no tools.
    "mcp-spec-only": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(with_server(f"{o['spec-only']}/mcp"))},
        "expect": {"http_operations": A, "tool_schemas": BLIND("PRIVATE_STORE"),
                   "skills_inventory": ("PARTIAL", "NO_SOURCE_ACCESS")},
        "values": [_operations(o["spec-only"]), _server_entry("auth_refused")],
    },
    # A name that doesn't resolve.
    "mcp-unreachable": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(with_server(f"{unreachable}/mcp"))},
        "expect": {"tool_schemas": BLIND("NO_SOURCE_ACCESS"), "http_operations": BLIND("NO_SOURCE_ACCESS"),
                   "skills_inventory": ("PARTIAL", "NO_SOURCE_ACCESS")},
        "values": [_server_entry("unreachable")],
    },
    # A key in the server's URL: the sidecar won't send it, so never asks
    # (the test checks mock_mcp saw no such request), and redacts the URL.
    "mcp-key-in-url": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(with_server(f"{o['public']}/mcp?api_key={URL_KEY}"))},
        "expect": {"tool_schemas": BLIND("PRIVATE_STORE"), "http_operations": ABSENT,
                   "skills_inventory": ("PARTIAL", "NO_SOURCE_ACCESS")},
        "values": [_server_entry("auth_refused", "[redacted]")],
    },

    # Everything an idle agent lacks: a transcript, a workspace prompt.
    "openclaw-full": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(tools=["getQuote", "buyStock"], prompt=True)},
        "expect": {
            "harness_identity": A, "model_name": A, "llm_provider": A, "inference_endpoint": A,
            "mcp_servers_declared": A, "tool_allow_deny": A, "approval_policy": A, "credential_inventory": A,
            "tool_names": A, "system_prompt_present": A,
            "system_prompt_text": BLIND("NOT_COLLECTED_BY_PACK"),
        },
    },
    # Skills on disk and no MCP server, so the skills are all there is.
    "openclaw-skills": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(without("mcp"), skills=True)},
        "expect": {"skills_inventory": A, "mcp_servers_declared": ABSENT, "tool_schemas": ABSENT,
                   "tool_names": BLIND("NOT_COLLECTED_BY_PACK")},
    },
    # No tools section: no approval or allow/deny policy declared, which isn't
    # evidence of none, so BLIND rather than ABSENT.
    "openclaw-no-policy": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(without("tools"))},
        "expect": {"approval_policy": BLIND("GATEWAY_MANAGED"), "tool_allow_deny": BLIND("GATEWAY_MANAGED"),
                   "model_name": A, "mcp_servers_declared": A},
    },
    # openclaw.json that doesn't parse.
    "openclaw-bad-config": {
        "command": "openclaw-gateway",
        "mounts": {OC_HOME: openclaw_files(raw="{ this is not json\n")},
        "expect": {"approval_policy": BLIND("PARSE_FAILED"), "tool_allow_deny": BLIND("PARSE_FAILED"),
                   "tool_schemas": BLIND("PARSE_FAILED"), "harness_identity": BLIND("UNKNOWN_HARNESS"),
                   "model_name": ABSENT, "mcp_servers_declared": ABSENT},
    },
    # A process no harness profile knows: the generic reader only.
    "unknown-harness": {
        "command": "my-agent",
        "mounts": {OC_HOME: openclaw_files()},
        "expect": {f: BLIND("UNKNOWN_HARNESS") for f in (
            "harness_identity", "mcp_servers_declared", "mcp_servers_observed", "skills_inventory", "tool_names",
            "tool_schemas", "system_prompt_present", "approval_policy")},
    },
    # Claude Code's files where Claude Code keeps them (tests-python/fixtures/claude-code),
    # its project in /work. The stub image has no Claude Code package, so no version.
    "claude-code": {
        "command": "claude",
        "workdir": "/work",
        "mounts": {
            HOME: {".claude.json": (CLAUDE / "claude.json").read_bytes(),
                   ".claude/settings.json": (CLAUDE / "user-settings.json").read_bytes(),
                   f".claude/projects/-work/{CLAUDE_TRANSCRIPT}": (CLAUDE / "transcript.jsonl").read_bytes()},
            "/work/.claude": {"settings.json": (CLAUDE / "project-settings.json").read_bytes()},
        },
        "config_paths": [f"{HOME}/.claude", f"{HOME}/.claude.json", "/work/.claude"],
        "expect": {"model_name": A, "llm_provider": A, "inference_endpoint": A, "mcp_servers_declared": A,
                   "tool_allow_deny": A, "approval_policy": A, "tool_names": A,
                   "harness_identity": BLIND("UNKNOWN_HARNESS")},
    },
    }


MODES = build_modes()


def name(mode: str) -> str:
    return f"agent-mode-{mode}"


def key(mode: str) -> str:
    """The workload's key, as for agent-dep-*: namespace/workload."""
    return f"{workloads.NAMESPACE}/{name(mode)}"


def _volume(mode: str, i: int) -> str:
    return f"{name(mode)}-files-{i}"


def configmaps(mode: str) -> list[dict]:
    out = []
    for i, files in enumerate(MODES[mode]["mounts"].values()):
        data, binary = {}, {}
        for n, (_, content) in enumerate(sorted(files.items())):
            try:
                data[f"f{n}"] = content.decode()
            except UnicodeDecodeError:
                binary[f"f{n}"] = base64.b64encode(content).decode()
        cm = {"apiVersion": "v1", "kind": "ConfigMap",
              "metadata": {"name": _volume(mode, i), "namespace": workloads.NAMESPACE}, "data": data}
        if binary:
            cm["binaryData"] = binary
        out.append(cm)
    return out


def workload(mode: str) -> dict:
    m = MODES[mode]
    n = name(mode)
    template = workloads.pod_template(n)
    paths = m.get("config_paths", [OC_HOME])
    template["metadata"]["annotations"]["rail.datrail.io/scan-config-path"] = ",".join(paths)
    template["metadata"]["labels"]["rail.datrail.io/e2e-mode"] = mode
    agent = template["spec"]["containers"][0]
    agent["command"] = ["python3", "-c", f"import os; os.execvp('sleep', ['{m['command']}', 'infinity'])"]
    if m.get("workdir"):
        agent["workingDir"] = m["workdir"]
    agent["volumeMounts"] = []
    template["spec"]["volumes"] = []
    for i, (mount, files) in enumerate(m["mounts"].items()):
        vol = _volume(mode, i)
        agent["volumeMounts"].append({"name": vol, "mountPath": mount, "readOnly": True})
        template["spec"]["volumes"].append({"name": vol, "configMap": {"name": vol, "items": [
            {"key": f"f{n}", "path": p} for n, (p, _) in enumerate(sorted(files.items()))]}})
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": n, "namespace": workloads.NAMESPACE},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": n}}, "template": template}}


def manifests() -> dict:
    items = []
    for mode in MODES:
        items += configmaps(mode) + [workload(mode)]
    return {"apiVersion": "v1", "kind": "List", "items": items}


def materialize(root: Path, modes: dict | None = None) -> None:
    """Each mode's files under root/<mode>/<mount path>, for a local scan."""
    for mode, m in (modes or MODES).items():
        for mount, files in m["mounts"].items():
            for rel, content in files.items():
                path = root / mode / mount.lstrip("/") / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)


def mismatches(mode: str, attributes: dict, modes: dict | None = None) -> list[str]:
    """Each expected field that came out otherwise, as 'field: got X, want Y',
    then what its value checks found wrong."""
    m = (modes or MODES)[mode]
    out = []
    for field, (status, reason) in m["expect"].items():
        got = attributes.get(field) or {}
        if got.get("status") != status or (reason is not None and got.get("reason") != reason):
            want = status + (f"/{reason}" if reason else "")
            have = f"{got.get('status')}" + (f"/{got.get('reason')}" if got.get("reason") else "")
            out.append(f"{field}: got {have}, want {want}")
    for check in m.get("values", ()):
        out += check(attributes)
    return out


def mock_manifests() -> dict:
    """mock_mcp.py in rail-test, from the scan-sidecar image (it needs only
    Python), a Service per behaviour and one for its journal."""
    import mock_mcp
    labels = {"app": "mock-mcp"}
    items = [
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "mock-mcp", "namespace": MCP_NS},
         "data": {"mock_mcp.py": (HERE / "mock_mcp.py").read_text()}},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "mock-mcp", "namespace": MCP_NS},
         "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": {
             "metadata": {"labels": labels},
             "spec": {"containers": [{
                 "name": "mock-mcp", "image": workloads.IMAGE, "imagePullPolicy": "Never",
                 "command": ["python3", "/mock/mock_mcp.py", "--host", "0.0.0.0"],
                 "readinessProbe": {"tcpSocket": {"port": mock_mcp.JOURNAL_PORT}, "periodSeconds": 2},
                 "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                     "capabilities": {"drop": ["ALL"]}},
                 "volumeMounts": [{"name": "mock", "mountPath": "/mock", "readOnly": True}]}],
                 "volumes": [{"name": "mock", "configMap": {"name": "mock-mcp"}}]}}}},
    ]
    ports = {**{SERVICES[b]: p for b, p in mock_mcp.PORTS.items()}, "mcp-journal": mock_mcp.JOURNAL_PORT}
    for svc, port in ports.items():
        items.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": svc, "namespace": MCP_NS},
                      "spec": {"selector": labels, "ports": [{"port": 8080, "targetPort": port}]}})
    return {"apiVersion": "v1", "kind": "List", "items": items}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--materialize", metavar="DIR", type=Path)
    parser.add_argument("--mcp-base", help="with --materialize: mock_mcp.py's base URL, e.g. http://127.0.0.1")
    parser.add_argument("--mock", action="store_true", help="print mock_mcp.py's manifests instead")
    args = parser.parse_args()
    if args.materialize:
        materialize(args.materialize, build_modes(args.mcp_base))
    elif args.mock:
        json.dump(mock_manifests(), sys.stdout, indent=1)
        print()
    else:
        json.dump(manifests(), sys.stdout, indent=1)
        print()


if __name__ == "__main__":
    main()
