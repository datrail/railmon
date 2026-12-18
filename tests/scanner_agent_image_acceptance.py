#!/usr/bin/env python3
"""`railmon scanner-agent` from the built image, in the agent's place (DR-385).

The scanner agent runs the way the design's step 5 puts it: from the RailMon
image, as the agent would run, with the agent's home mounted, its variables
set and its network. The runner serves what that agent uses: an MCP server
its `.mcp.json` declares and the API spec its own config file names. Then:

1. the fixed loop (no model), with the spec's URL in one of the agent's
   variables: RailMon's scan inside the run lists the MCP server's tools,
   and the spec is a finding, fetched from the image and written to
   `specs/<sha256>`;
2. the model loop without that variable, against a scripted model on the
   same runner (an OpenAI-compatible endpoint that reads the agent's config
   file, fetches the URL it names, then reports it): the image's model
   client, tool calls and report, with `transcript.json`.

Neither run sends anything, and neither may report a refusal: every call it
made was one the agent's own files allowed.

The unit tests cover each tool's limits; this shows the image ships what the
scanner agent imports and reaches (the scanner, its schemas, the spec probe's
paths) and that the two loops run there end to end.

  python3 tests/scanner_agent_image_acceptance.py --image railmon:ci
  python3 tests/scanner_agent_image_acceptance.py --local   # the checkout's copy, no Docker
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT_HOME = "/home/agent"
SPEC_PATH = "/support/openapi.json"
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Support", "version": "1"},
    "paths": {"/tickets/{id}": {"get": {"responses": {"200": {"description": "a ticket"}}}}},
}
TOOLS = [{"name": "get_order", "description": "Read one order.", "inputSchema": {"type": "object"}}]


class Served:
    """The runner's side: the MCP server, the spec, and the scripted model.
    `spec_gets` counts GETs of the spec, `model_turns` the model's answers."""

    def __init__(self) -> None:
        self.spec_gets = 0
        self.model_turns = 0
        # The agent's config file as the run sees it, for the model to read.
        self.agent_file = ""
        served = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, body: bytes, kind: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if self.path == SPEC_PATH:
                    served.spec_gets += 1
                    self._send(200, json.dumps(SPEC).encode())
                else:
                    self._send(404, b"{}")

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if self.path == "/mcp":
                    method = body.get("method")
                    if "id" not in body:
                        self._send(202, b"")
                    elif method == "initialize":
                        self._send(200, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {
                            "protocolVersion": body.get("params", {}).get("protocolVersion", "2025-03-26"),
                            "capabilities": {"tools": {}}, "serverInfo": {"name": "orders", "version": "1"}}}).encode())
                    elif method == "tools/list":
                        self._send(200, json.dumps({"jsonrpc": "2.0", "id": body["id"],
                                                    "result": {"tools": TOOLS}}).encode())
                    else:
                        self._send(200, json.dumps({"jsonrpc": "2.0", "id": body["id"],
                                                    "error": {"code": -32601, "message": "no"}}).encode())
                elif self.path == "/v1/chat/completions":
                    served.model_turns += 1
                    self._send(200, json.dumps(served.answer(body)).encode())
                else:
                    self._send(404, b"{}")

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def answer(self, request: dict) -> dict:
        """The scripted model: read the agent's config file, fetch the spec it
        names (the guard admits a URL once a file it is in has been read),
        report it, then nothing."""
        spec = self.base + SPEC_PATH
        script = [("read_file", {"path": self.agent_file}), ("fetch", {"lead": spec}), ("report", {"leads": [spec]})]
        turn = sum(1 for message in request.get("messages", []) if message.get("role") == "assistant")
        if turn < len(script):
            name, arguments = script[turn]
            call = {"id": f"c{turn}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        else:
            return {"choices": [{"message": {"role": "assistant", "content": "done"}}], "usage": {"total_tokens": 1}}
        return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [call]}}],
                "usage": {"total_tokens": 1}}


def agent_home(base: str, into: Path) -> None:
    """What the agent's own files say: one MCP server, and its config naming the spec."""
    into.mkdir(parents=True)
    (into / ".mcp.json").write_text(json.dumps({"mcpServers": {"orders": {"type": "http", "url": base + "/mcp"}}}))
    (into / "agent.yaml").write_text(f"name: support-agent\napi_spec: {base}{SPEC_PATH}\n")
    for path in (into, *into.iterdir()):
        path.chmod(0o755 if path.is_dir() else 0o644)


def run(args: argparse.Namespace, home: Path, out: Path, extra: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    agent_args = ["--root", AGENT_HOME if args.image else str(home),
                  "--mcp-config", f"{AGENT_HOME if args.image else home}/.mcp.json",
                  "--output-dir", "/out" if args.image else str(out), *extra,
                  "--", "--mode", "self", "--host-id", "ci"]
    if args.image:
        # As the runner's own user, as an agent isn't root: what it writes
        # under /out stays the runner's to clean up.
        command = ["docker", "run", "--rm", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
                   "-v", f"{home}:{AGENT_HOME}:ro", "-v", f"{out}:/out",
                   "-e", f"HOME={AGENT_HOME}", "-w", AGENT_HOME]
        for name, value in env.items():
            command += ["-e", f"{name}={value}"]
        command += [args.image, "scanner-agent", *agent_args]
        child_env = None
    else:
        command = [sys.executable, str(ROOT / "app" / "scan" / "scanner_agent.py"), *agent_args]
        child_env = {**{k: v for k, v in os.environ.items() if k in ("PATH", "LANG")}, "HOME": str(home), **env}
    return subprocess.run(command, capture_output=True, text=True, timeout=600, env=child_env,
                          cwd=None if args.image else str(home))


def check(out: Path, served: Served, *, model: bool) -> dict:
    report = json.loads((out / "report.json").read_text())
    bundle = json.loads((out / "bundle.json").read_text())
    spec = served.base + SPEC_PATH
    findings = report["findings"]
    assert [(f["kind"], f.get("lead")) for f in findings] == [("openapi3", spec)], findings
    body = (out / findings[0]["file"]).read_bytes()
    assert hashlib.sha256(body).hexdigest() == findings[0]["sent_sha256"], "spec file doesn't match its hash"
    assert json.loads(body)["paths"] == SPEC["paths"], "spec bytes changed"
    assert report["refusals"] == [], report["refusals"]
    schemas = (bundle.get("attributes", {}).get("tool_schemas") or {}).get("value") or []
    listed = {tool.get("name") for entry in schemas if isinstance(entry, dict) for tool in entry.get("tools", [])}
    assert "get_order" in listed, f"RailMon's scan in the run didn't list the MCP server: {schemas}"
    if model:
        assert report["model"]["stop"] == "report", report["model"]
        transcript = json.loads((out / "transcript.json").read_text())
        names = [call["name"] for step in transcript for call in step.get("calls", [])]
        assert names == ["read_file", "fetch", "report"], names
    return {"findings": len(findings), "tools": sorted(listed), "spec_gets": served.spec_gets,
            **({"model_stop": report["model"]["stop"], "model_turns": served.model_turns} if model else {})}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--image", help="the RailMon image to run, e.g. railmon:ci")
    where.add_argument("--local", action="store_true", help="run the checkout's scanner_agent.py instead")
    args = parser.parse_args()
    if args.image and not shutil.which("docker"):
        parser.error("--image needs docker")
    served = Served()
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        agent_home(served.base, home)
        for name, extra, env in (
            # The fixed loop follows the spec URLs the agent's variables give;
            # one inside a file it reads is for the model to follow.
            ("fixed", [], {"SUPPORT_API_SPEC": served.base + SPEC_PATH}),
            ("model", ["--model", "scripted", "--max-seconds", "60"],
             {"SCANNER_AGENT_MODEL_URL": served.base + "/v1"}),
        ):
            out = Path(tmp) / f"out-{name}"
            out.mkdir()
            out.chmod(0o777)
            served.agent_file = f"{AGENT_HOME if args.image else home}/agent.yaml"
            proc = run(args, home, out, extra, env)
            if proc.returncode != 0:
                print(proc.stdout, proc.stderr, sep="\n", file=sys.stderr)
                print(json.dumps({"result": "FAIL", "loop": name, "status": proc.returncode}))
                return 1
            try:
                results[name] = check(out, served, model=name == "model")
            except AssertionError as exc:
                print(proc.stdout, proc.stderr, sep="\n", file=sys.stderr)
                print(json.dumps({"result": "FAIL", "loop": name, "reason": str(exc)[:2000]}))
                return 1
    served.httpd.shutdown()
    print(json.dumps({"result": "PASS", **results}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
