#!/usr/bin/env python3
"""Built-binary DR-339 acceptance: `--extra-binary-path` starts a probe of its
own beside `--binary-path`'s, and both probes' traffic is captured.

An agent with TLS built in (Claude Code's Bun, Codex's rustls, Node) is
attached through its own binary, while the tools it runs (curl, git, python)
use the system libssl, which needs a second AgentSight probe: one probe takes
one `--binary-path`. Two cases, with a stub AgentSight that answers for the
file it was given:

- both probes run: one row per probe, each from the path its probe attached,
  the filters handed to both, and a clean stop on SIGINT;
- one probe fails at start (its attach fails): the collector exits non-zero
  with the probe's status, as it does with one probe, so the supervisor
  restarts it instead of capturing half the agent's traffic.

Needs no root, privilege or eBPF; CI runs it inside the built image with the
other acceptance scripts (see `ci.yml`), `RAILMON_BIN` picks the binary.
"""

import json
import os
import pathlib
import shutil
import signal
import subprocess
import tempfile
import time

BUILTIN = "/opt/agent/bin/agent"
LIBSSL = "/usr/lib/x86_64-linux-gnu/libssl.so.3"

STUB = """#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
path = args[args.index("--binary-path") + 1] if "--binary-path" in args else ""
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
if path and path == os.environ.get("STUB_FAIL_PATH"):
    print(f"binary-path attach failed for {path}", file=sys.stderr, flush=True)
    sys.exit(3)
pid = os.getpid()
base = {"source": "ssl", "pid": pid, "comm": "stub",
        "data": {"pid": pid, "tid": pid, "timestamp_ns": time.monotonic_ns(), "function": "SSL_write"}}
request = json.loads(json.dumps(base))
request["data"].update({"message_type": "request", "method": "POST", "path": "/via" + path,
                        "headers": {"host": "example.test"}, "body": "{}"})
print(json.dumps(request), flush=True)
response = json.loads(json.dumps(base))
response["data"].update({"message_type": "response", "status": 200, "headers": {}, "body": "{}"})
print(json.dumps(response), flush=True)
time.sleep(60)
"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def collector_args(stub: pathlib.Path, output: pathlib.Path) -> list[str]:
    return ["--agentsight", str(stub), "--uid", "1000", "--binary-path", BUILTIN,
            "--extra-binary-path", LIBSSL, "--output", str(output)]


def both_probes_captured(binary: pathlib.Path, root: pathlib.Path, stub: pathlib.Path, env: dict) -> None:
    output = root / "both.jsonl"
    railmon = subprocess.Popen([str(binary), *collector_args(stub, output)], env=env)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if output.exists() and len(output.read_text().splitlines()) >= 2:
                break
            require(railmon.poll() is None, f"RailMon exited ({railmon.returncode}) before capturing")
            time.sleep(0.05)
        else:
            raise RuntimeError("RailMon did not write a row for each probe before timeout")
        time.sleep(1)
        require(railmon.poll() is None, "RailMon stopped while both probes ran")
        railmon.send_signal(signal.SIGINT)
        require(railmon.wait(timeout=5) == 0, "RailMon did not stop cleanly")
    finally:
        if railmon.poll() is None:
            railmon.kill()
    rows = [json.loads(line) for line in output.read_text().splitlines()]
    paths = sorted(row["request"]["path"] for row in rows)
    require(paths == sorted(["/via" + BUILTIN, "/via" + LIBSSL]), f"rows are not one per probe: {paths}")
    calls = [json.loads(line) for line in pathlib.Path(env["STUB_LOG"]).read_text().splitlines()]
    attached = sorted(call[call.index("--binary-path") + 1] for call in calls)
    require(attached == sorted([BUILTIN, LIBSSL]), f"probes did not attach one path each: {calls}")
    for call in calls:
        require(call[-2:] == ["-u", "1000"], f"a probe was started without the filters: {call}")


def failing_probe_fails_collector(binary: pathlib.Path, root: pathlib.Path, stub: pathlib.Path, env: dict) -> None:
    output = root / "failing.jsonl"
    railmon = subprocess.run([str(binary), *collector_args(stub, output)],
                             env={**env, "STUB_FAIL_PATH": LIBSSL}, timeout=20)
    require(railmon.returncode != 0, "RailMon exited 0 although a probe failed to attach")


def main() -> None:
    binary = pathlib.Path(os.environ.get("RAILMON_BIN", "target/debug/railmon")).resolve()
    root = pathlib.Path(tempfile.mkdtemp(prefix="dr339-"))
    try:
        stub = root / "agentsight"
        stub.write_text(STUB)
        stub.chmod(0o700)
        env = {**os.environ, "STUB_LOG": str(root / "stub.log"), "RUST_LOG": "info"}
        both_probes_captured(binary, root, stub, env)
        (root / "stub.log").unlink()
        failing_probe_fails_collector(binary, root, stub, env)
        print("DR-339 acceptance passed")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
