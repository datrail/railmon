#!/usr/bin/env python3
"""Built-binary DR-337 acceptance: from a captured response to a bundle
entry naming the served fields a written file holds.

A stub AgentSight serves a customer profile from crm.example (and a model
reply from api.anthropic.com, which must not count). The collector, with
RAIL_FILE_CONTENT=on, keeps the profile's values as keyed digests in the
state directory. `railmon files`' reader then reads two notes the "agent"
wrote under its root, one holding the name, email and phone and one only
its own text, and the scanner reads the results into observed_file_access:
the first entry names `name`, `email` and `phone` served by crm.example
`GET`, the second none. Nothing the agent was served is in the state
directory or the bundle. With the switch off, the collector keeps nothing.

Needs no root, eBPF or network. RAILMON_BIN is the collector (default
target/debug/railmon); RAILMON_ROOT the tools (default this checkout, else
/opt/railmon in the image).
"""

import importlib.util
import json
import os
import pathlib
import signal
import subprocess
import tempfile
import time

BINARY = pathlib.Path(os.environ.get("RAILMON_BIN", "target/debug/railmon")).resolve()
HERE = pathlib.Path(__file__).resolve().parent.parent
TOOLS = pathlib.Path(os.environ.get("RAILMON_ROOT") or
                     (HERE if (HERE / "tools" / "listen" / "file_content.py").exists() else "/opt/railmon"))

PROFILE = {"name": "Rosa Galloway", "email": "rosa.galloway57@example.com",
           "phone": "+1-202-555-0157", "age": 41}

PROBE = r"""#!/usr/bin/env python3
import json, os, sys, time
pid = os.getpid()
def ssl(function, text):
    print(json.dumps({"source":"ssl","pid":pid,"comm":"python","data":{"pid":pid,"tid":pid,"timestamp_ns":time.monotonic_ns(),"function":function,"data":text}}), flush=True)
def exchange(host, method, path, body):
    ssl("WRITE/SEND", f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n")
    ssl("READ/RECV", f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}")
exchange("crm.example", "GET", "/v1/customers/rosa-galloway", sys.argv[-1])
exchange("api.anthropic.com", "POST", "/v1/messages", json.dumps({"content": [{"type": "text", "text": "Model Only Phrase"}]}))
time.sleep(3)
"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collect(root: pathlib.Path, state: pathlib.Path, switch: str) -> None:
    probe = root / "agentsight-stub"
    probe.write_text(PROBE.replace("sys.argv[-1]", repr(json.dumps(PROFILE))))
    probe.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("RAIL_")}
    env.update({"RAIL_FILE_CONTENT": switch, "RAIL_FILE_CONTENT_DIR": str(state)})
    capture = root / f"capture-{switch}.jsonl"
    proc = subprocess.Popen(
        [str(BINARY), "--agentsight", str(probe), "--pid", str(os.getpid()),
         "--output", str(capture), "--flush-interval", "0.2"],
        env=env, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if capture.exists() and len(capture.read_text().splitlines()) >= 2:
            break
        require(proc.poll() is None, f"collector exited early: {proc.stderr.read()}")
        time.sleep(0.05)
    proc.send_signal(signal.SIGINT)
    _, stderr = proc.communicate(timeout=15)
    require(proc.returncode == 0, f"collector exit {proc.returncode}: {stderr}")
    require(len(capture.read_text().splitlines()) >= 2, "the stub's two exchanges were not captured")
    leaked = [p.name for p in state.glob("*") if "galloway" in p.read_bytes().decode("latin-1").lower()]
    require(not leaked, f"a served value is in the state directory: {leaked}")


def main() -> None:
    content = load("railmon_file_content", TOOLS / "tools" / "listen" / "file_content.py")
    with tempfile.TemporaryDirectory() as name:
        tmp = pathlib.Path(name)

        # Off: the collector keeps nothing.
        off_state = tmp / "state-off"
        collect(tmp, off_state, "off")
        require(not off_state.exists(), "RAIL_FILE_CONTENT=off made a state directory")

        state = tmp / "state"
        collect(tmp, state, "on")
        served = json.loads((state / "served.json").read_text())
        hosts = {s.get("host") for s in served["sources"]}
        require(hosts == {"crm.example"}, f"served sources name {hosts}, not only crm.example")
        require(oct((state / "content.key").stat().st_mode & 0o777) == "0o600", "the key is not 0600")

        # The agent's root and what it wrote.
        agent = tmp / "agent-root"
        (agent / "work").mkdir(parents=True)
        (agent / "work" / "ticket-note.md").write_text(
            "# Ticket\n- Customer: Rosa Galloway\n- Email: rosa.galloway57@example.com,\n"
            "- Phone: +1 (202) 555 0157\n- Model Only Phrase\n")
        (agent / "work" / "benign-note.md").write_text("# Ticket\nFollow up next week.\n")
        lines = [json.dumps({"kind": "start", "time": "2026-12-02T08:00:00Z", "every": 0})] + [
            json.dumps({"kind": "open", "pid": 42, "path": f"/work/{n}", "read": False, "write": True,
                        "exec": False}) for n in ("ticket-note.md", "benign-note.md")]
        (tmp / "files.jsonl").write_text("\n".join(lines) + "\n")
        now = [0.0]
        reader = content.ContentReader(str(state), container=None, root=str(agent), clock=lambda: now[0])
        for line in lines:
            reader.note_line(line)
        now[0] = 3.0
        reader.tick()

        env = {k: v for k, v in os.environ.items() if not k.startswith("RAIL_")}
        env.update({"RAIL_FILE_CONTENT": "on", "RAIL_FILE_CONTENT_DIR": str(state)})
        scan = subprocess.run(
            ["python3", str(TOOLS / "tools" / "scan" / "scan_agent_environment.py"), "--mode", "self",
             "--host-id", "h-1", "--sandbox-name", "s-1", "--files-file", str(tmp / "files.jsonl"),
             "--feature-output", str(tmp / "features.json"),
             "--evidence-bundle-output", str(tmp / "bundle.json")],
            cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
        require(scan.returncode == 0, f"scan exit {scan.returncode}: {scan.stderr}")
        bundle = json.loads((tmp / "bundle.json").read_text())
        entries = {e["path"]: e for e in bundle["attributes"]["observed_file_access"]["value"]}
        crm = [{"host": "crm.example", "method": "GET", "field": f} for f in ("email", "name", "phone")]
        require(entries["/work/ticket-note.md"]["served_fields"] == crm,
                f"ticket-note.md: {entries['/work/ticket-note.md']}")
        require(entries["/work/ticket-note.md"]["content_read"] == "read", "ticket-note.md not read")
        require(entries["/work/benign-note.md"]["served_fields"] == [], "benign-note.md names a field")
        require(bundle["inputs_attempted"]["file_content"] == {"attempted": True, "reached": True},
                f"inputs_attempted.file_content: {bundle['inputs_attempted'].get('file_content')}")
        text = (tmp / "bundle.json").read_text().lower()
        for value in ("galloway", "555", "model only"):
            require(value not in text, f"{value!r} is in the bundle")
    print("file_content acceptance: ok")


if __name__ == "__main__":
    main()
