#!/usr/bin/env python3
"""gke-scan starts in the scan-sidecar image as the chart runs it (RC-557).

`railmon gke-scan` from the built image, with what the chart's Deployment
gives it: a read-only root filesystem, UID and GID 65532, no capabilities,
no-new-privileges, a writable /tmp only, the intake's certificate mounted
read-only, and the gke-scan-settings variables. It runs against a fake
Kubernetes API on loopback (list and watch, answering empty) and a fake Rail
Center. Checked:

1. the intake listens over HTTPS with the mounted certificate, and refuses a
   post with no token (401) without asking the API anything;
2. the cluster reader lists, then watches, pods, Services, NetworkPolicies,
   PersistentVolumeClaims and the enrolled namespace, with gke-scan's token,
   and asks the API for nothing else: no Secret, no write;
3. the settings reach it (the reader's interval is the one set);
4. /readyz answers 200 once every kind is listed, /healthz 200, and
   /metrics counts the lists, on the metrics port (RC-556);
5. every line on stderr is a JSON event (RC-556), and nothing was written
   outside /tmp and the state dir (`docker diff` shows only the mount
   points, which Docker makes);
6. SIGTERM stops it with exit 0 within 10 seconds.

Needs Docker and openssl, as CI's runner has.

  python3 tests/gke_scan_container_acceptance.py --image scan-sidecar:ci

`--local` runs tools/scan/gke/central_service/gke_scan.py from the checkout
instead, with no container: the same checks but the read-only and diff ones,
for running the test where there is no Docker.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
NAMESPACE = "ci-agents"
TOKEN = "gke-scan-ci-token"
INTERVAL = "1800"
KINDS = ("pods", "services", "networkpolicies", "persistentvolumeclaims", "namespaces")


class FakeAPI:
    """Lists answer empty; a watch stays open, quiet, for 2 seconds."""

    def __init__(self) -> None:
        self.requests: list[dict[str, str]] = []
        self.lock = threading.Lock()
        api = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args: object) -> None:
                return

            def handle_any(self) -> None:
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                with api.lock:
                    api.requests.append({"method": self.command, "path": parts.path,
                                         "watch": query.get("watch", ""), "auth": self.headers.get("Authorization", "")})
                if self.command != "GET":
                    self.send_response(405)
                    self.end_headers()
                    return
                if query.get("watch") == "true":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    time.sleep(2)
                    return
                body = json.dumps({"kind": "List", "metadata": {"resourceVersion": "100"}, "items": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def seen(self) -> list[dict[str, str]]:
        with self.lock:
            return list(self.requests)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(test, timeout: float, what: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if test():
            return
        time.sleep(0.1)
    raise SystemExit(f"FAIL: timed out waiting for {what}")


def make_certificate(folder: Path) -> None:
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=gke-scan.rail-system.svc", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(folder / "tls.key"), "-out", str(folder / "tls.crt")],
                   check=True, capture_output=True)
    (folder / "token").write_text(TOKEN + "\n")
    for path in folder.iterdir():  # the container's UID 65532 reads them
        path.chmod(0o644)
    folder.chmod(0o755)


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--image")
    mode.add_argument("--local", action="store_true")
    args = parser.parse_args()

    api = FakeAPI()
    center_port, intake_port, metrics_port = free_port(), free_port(), free_port()
    folder = Path(tempfile.mkdtemp())
    make_certificate(folder)
    name = f"gke-scan-ci-{uuid.uuid4().hex[:8]}"
    settings = {"RAIL_INTERVAL_SECONDS": INTERVAL, "RAIL_LAYER_BUDGET": "2Gi", "RAIL_PROBE_EXTERNAL": "false",
                "RAIL_REGISTER_WITHOUT_SIDECAR": "false", "RAIL_AUTH_MODE": "bearer",
                "RAIL_AUTH_TOKEN": "not-used-no-workload-is-sent"}
    certs = "/etc/rail/intake" if args.image else str(folder)
    gke_scan_args = ["--cluster-name", "ci", "--center-url", f"http://127.0.0.1:{center_port}",
                     "--tls-cert-file", f"{certs}/tls.crt", "--tls-key-file", f"{certs}/tls.key",
                     "--listen", f"127.0.0.1:{intake_port}", "--kube-api-url", f"http://127.0.0.1:{api.port}",
                     "--kube-token-file", f"{certs}/token", "--namespaces", NAMESPACE,
                     "--metrics-listen", f"127.0.0.1:{metrics_port}",
                     "--state-dir", "/var/lib/gke-scan" if args.image else str(folder / "state")]
    if args.image:
        command = ["docker", "run", "--name", name, "--network", "host", "--read-only",
                   "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--tmpfs", "/tmp:size=16m", "--tmpfs", "/var/lib/gke-scan:size=16m,uid=65532,gid=65532",
                   "-v", f"{folder}:/etc/rail/intake:ro"]
        for key, value in settings.items():
            command += ["-e", f"{key}={value}"]
        command += [args.image, "gke-scan", *gke_scan_args]
        env = None
    else:
        command = [sys.executable, str(ROOT / "tools" / "scan" / "gke" / "central_service" / "gke_scan.py"),
                   *gke_scan_args]
        env = {key: value for key, value in os.environ.items() if not key.startswith("RAIL_")}
        env.update(settings)
    stderr_lines: queue.Queue[str] = queue.Queue()
    log: list[str] = []
    process = subprocess.Popen(command, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, env=env)
    threading.Thread(target=lambda: [stderr_lines.put(line) for line in process.stderr], daemon=True).start()

    def drain() -> None:
        while not stderr_lines.empty():
            log.append(stderr_lines.get().rstrip())

    try:
        def listening() -> bool:
            drain()
            if process.poll() is not None:
                raise SystemExit("FAIL: gke-scan exited at start:\n" + "\n".join(log))
            return any("intake listening" in line for line in log)

        wait_for(listening, 60, "the intake to listen")

        # 1. HTTPS with the mounted certificate; no token is 401, and the
        # API isn't asked for a TokenReview.
        context = ssl.create_default_context(cafile=str(folder / "tls.crt"))
        request = Request(f"https://127.0.0.1:{intake_port}/v1/agents/register", data=b"{}", method="POST",
                          headers={"Content-Type": "application/json"})
        try:
            urlopen(request, timeout=10, context=context)
            raise SystemExit("FAIL: a post with no token was accepted")
        except HTTPError as exc:
            if exc.code != 401:
                raise SystemExit(f"FAIL: a post with no token got {exc.code}, not 401")
        print("ok: the intake serves HTTPS and refuses a post with no token")

        # 2. Every kind listed and watched in the enrolled namespace.
        def read(kind: str, watching: bool) -> bool:
            return any(r["path"].endswith(f"/{kind}") and (r["watch"] == "true") == watching for r in api.seen())

        wait_for(lambda: all(read(kind, False) and read(kind, True) for kind in KINDS), 30,
                 "a list and a watch of every kind")
        drain()
        for item in api.seen():
            if item["method"] != "GET":
                raise SystemExit(f"FAIL: gke-scan asked the API to {item['method']} {item['path']}")
            if "secrets" in item["path"] or "configmaps" in item["path"]:
                raise SystemExit(f"FAIL: gke-scan read {item['path']}")
            if item["auth"] != f"Bearer {TOKEN}":
                raise SystemExit(f"FAIL: {item['path']} without gke-scan's token")
            namespace = item["path"].split("/namespaces/")[1].split("/")[0] if "/namespaces/" in item["path"] else None
            if namespace not in (NAMESPACE, None):
                raise SystemExit(f"FAIL: {item['path']} is outside the enrolled namespace")
        print(f"ok: {', '.join(KINDS)} listed and watched in {NAMESPACE}, with gke-scan's token; "
              "no write, no Secret, nothing elsewhere")

        # 3. The settings reached it.
        if not any(f"listing again every {INTERVAL}s" in line for line in log):
            raise SystemExit(f"FAIL: RAIL_INTERVAL_SECONDS={INTERVAL} didn't reach gke-scan:\n" + "\n".join(log))
        print(f"ok: the settings reached it (interval {INTERVAL}s)")

        # 4. The health endpoints and metrics.
        def get(path: str) -> tuple[int, str]:
            try:
                with urlopen(f"http://127.0.0.1:{metrics_port}{path}", timeout=5) as resp:
                    return resp.status, resp.read().decode()
            except HTTPError as exc:
                return exc.code, exc.read().decode()

        wait_for(lambda: get("/readyz")[0] == 200, 30, "/readyz to answer 200")
        if get("/healthz")[0] != 200:
            raise SystemExit("FAIL: /healthz isn't 200")
        status, text = get("/metrics")
        if status != 200 or 'gke_scan_lists_total{kind="pods"}' not in text:
            raise SystemExit(f"FAIL: /metrics answered {status} without the lists:\n{text}")
        print("ok: /readyz, /healthz and /metrics answer on the metrics port")

        # 5. JSON lines only; nothing written outside /tmp and the state dir.
        drain()
        not_json = [line for line in log if line.strip() and not line.lstrip().startswith("{")]
        if not_json:
            raise SystemExit("FAIL: lines that aren't JSON events:\n" + "\n".join(not_json))
        print("ok: every line on stderr is a JSON event")
        if args.image:
            diff = subprocess.run(["docker", "diff", name], capture_output=True, text=True, check=True).stdout
            # Docker makes the certificate's mount point, and the directories
            # above it, in the container's layer before gke-scan starts:
            # those are Docker's, not a write. Anything else is.
            made_by_docker = {f"{kind} {path}" for path in ("/etc", "/etc/rail", certs, "/var", "/var/lib",
                                                            "/var/lib/gke-scan") for kind in "AC"}
            written = [line for line in diff.splitlines() if line.strip() and line.strip() not in made_by_docker]
            if written:
                raise SystemExit("FAIL: gke-scan wrote outside /tmp:\n" + "\n".join(written))
            print("ok: nothing written outside /tmp and the state dir")

        # 6. SIGTERM: exit 0 within 10 seconds.
        started = time.monotonic()
        if args.image:
            subprocess.run(["docker", "kill", "--signal", "TERM", name], check=True, capture_output=True)
        else:
            process.terminate()
        code = process.wait(timeout=30)
        took = time.monotonic() - started
        if code != 0 or took > 10:
            raise SystemExit(f"FAIL: SIGTERM gave exit {code} after {took:.1f}s")
        print(f"ok: SIGTERM stopped it in {took:.1f}s with exit 0")
        return 0
    finally:
        if process.poll() is None:
            process.kill()
        if args.image:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        api.close()
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
