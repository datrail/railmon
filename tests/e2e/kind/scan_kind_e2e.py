#!/usr/bin/env python3
"""DR-343 E1's scanner half, and E3's, on kind (RC-558's kind suite).

Run after up.sh, against the cluster it made:

  tests/e2e/kind/up.sh && python3 tests/e2e/kind/scan_kind_e2e.py

WireMock stands in for Rail Center and keeps every request gke-scan sends. The
five workload cases each run twice: with the scan sidecar written out by hand
(manual/, names ending -m) and labelled only, for the webhook (labelled/, -l).
Checked:

1. keys: each workload registers under host kind-e2e and the sandbox_name the
   report's table gives it (proxy-agent-id-in-gke-report.md): a Deployment's
   two replicas under one key, a StatefulSet's pods one key each, a bare pod
   and a CronJob under their names, a ReplicaSet's pod under the pod's name;
   no other key, and no agent_key but default;
2. a ReplicaSet's replacement pod registers under a new key;
3. every registration carries the test token as a bearer token, and each is
   accepted;
4. the webhook's sidecar matches the hand-written one, pod for pod;
5. neither the test token nor the agent's key appears in a bundle or in a log
   of gke-scan, the webhook or a sidecar;
6. with a wrong token in the Secret, gke-scan's posts carry it and are refused;
7. with authMode none, gke-scan's posts carry no credential and are refused;
8. each mock agent of modes.py registers, and its bundle carries the field
   statuses, reasons and values modes.MODES expects of it: a full OpenClaw,
   skills and no MCP server, no declared policy, a config that doesn't parse,
   an agent no profile knows, Claude Code, and an MCP server (mock_mcp.py)
   that answers, refuses without a token, serves only its spec, doesn't
   exist, or holds a key in its URL; none of the fixtures' placeholder key,
   prompt text, URL key or header token is in a bundle or a log;
9. mock_mcp.py was asked, during this run, for the server mcp-locked's
   .mcp.json gives a token, and saw no request with an Authorization
   header, and none for the URL holding a key;
10. RC-611's MCP servers outside the cluster (modes.py's external-*), whose
   fields 8 checks: the sidecar and gke-scan each read the spec of the
   server reached directly, gke-scan trusting the CA only the agent's
   NODE_EXTRA_CA_CERTS names; for the one behind the agent's HTTPS_PROXY,
   both went through the proxy, and the agent can't reach the server
   without it.

6 and 7 change what up.sh set up, the token Secret and then the release; the
test puts both back as up.sh left them, whatever fails.
Needs kubectl and helm, and no Python packages beyond the standard library.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import mock_mcp  # noqa: E402
import modes  # noqa: E402
import workloads  # noqa: E402

HOST = "kind-e2e"
NS = workloads.NAMESPACE
TOKEN = (HERE / "test-token").read_text().strip()
WRONG_TOKEN = "e2e-wrong-token-not-real-0000"
REGISTER = "/v1/agents/register"
SIDECAR = "rail-scan"
WAIT = 360
# Six sidecar intervals (values.yaml's sidecar.intervalSeconds is 20).
SETTLE = 120

failures: list[str] = []


def log(message: str) -> None:
    print(message, flush=True)


def check(ok: bool, message: str) -> bool:
    log(("ok   " if ok else "FAIL ") + message)
    if not ok:
        failures.append(message)
    return ok


class Cluster:
    def __init__(self, context: str) -> None:
        self.context = context

    def kubectl(self, *args: str, check: bool = True) -> str:
        run = subprocess.run(["kubectl", "--context", self.context, *args], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check and run.returncode != 0:
            raise SystemExit(f"kubectl {' '.join(args)}: {run.stderr.strip()}")
        return run.stdout

    def json(self, *args: str) -> dict:
        return json.loads(self.kubectl(*args, "-o", "json"))

    def pods(self) -> list[dict]:
        return [p for p in self.json("get", "pods", "-n", NS)["items"]
                if p["metadata"].get("deletionTimestamp") is None]

    def helm_upgrade(self, *sets: str) -> None:
        args = ["helm", "upgrade", "railmon-gke", str(ROOT / "deploy" / "helm" / "railmon-gke"),
                "--kube-context", self.context, "-n", "rail-system", "-f", str(HERE / "values.yaml"),
                "--wait", "--timeout", "5m"]
        for s in sets:
            args += ["--set", s]
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)

    def set_token(self, value: str) -> None:
        secret = {"apiVersion": "v1", "kind": "Secret",
                  "metadata": {"name": "rail-center-token", "namespace": "rail-system"},
                  "data": {"token": base64.b64encode(value.encode()).decode()}}
        subprocess.run(["kubectl", "--context", self.context, "apply", "-f", "-"],
                       input=json.dumps(secret), text=True, check=True, stdout=subprocess.DEVNULL)

    def logs(self, namespace: str) -> str:
        out = []
        for pod in self.json("get", "pods", "-n", namespace)["items"]:
            out.append(self.kubectl("logs", "-n", namespace, pod["metadata"]["name"],
                                    "--all-containers", "--prefix", check=False))
        return "\n".join(out)


class PortForward:
    """kubectl port-forward to a rail-test Service's port 8080, and JSON calls through it."""

    def __init__(self, cluster: Cluster, service: str, health: str) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.proc = subprocess.Popen(
            ["kubectl", "--context", cluster.context, "-n", "rail-test", "port-forward",
             f"svc/{service}", f"{self.port}:8080"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                self._call("GET", health)
                return
            except OSError:
                time.sleep(0.5)
        raise SystemExit(f"{service} didn't answer through the port-forward")

    def _call(self, method: str, path: str) -> dict:
        with urllib.request.urlopen(urllib.request.Request(
                f"http://127.0.0.1:{self.port}{path}", method=method), timeout=10) as r:
            body = r.read()
        return json.loads(body) if body else {}

    def close(self) -> None:
        self.proc.terminate()


class WireMock(PortForward):
    """WireMock's admin API, and its request journal."""

    def __init__(self, cluster: Cluster) -> None:
        super().__init__(cluster, "wiremock", "/__admin/health")

    def reset(self) -> None:
        self._call("DELETE", "/__admin/requests")

    def registrations(self) -> list[dict]:
        """Each POST to the register route: its auth header, status and bundle."""
        out = []
        for entry in self._call("GET", "/__admin/requests").get("requests", []):
            req = entry.get("request", {})
            if req.get("method") != "POST" or req.get("url", "").split("?")[0] != REGISTER:
                continue
            headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
            try:
                bundle = json.loads(req.get("body") or "")
            except ValueError:
                bundle = None
            out.append({"auth": headers.get("authorization"),
                        "status": (entry.get("responseDefinition") or {}).get("status"),
                        "bundle": bundle, "body": req.get("body") or ""})
        return out


def describe_auth(header: str | None) -> str:
    """Which credential a post carried, never the value."""
    if header is None:
        return "no Authorization header"
    if header == f"Bearer {TOKEN}":
        return "the test token"
    if header == f"Bearer {WRONG_TOKEN}":
        return "the wrong token"
    return "another credential"


def key(reg: dict) -> tuple | None:
    b = reg["bundle"]
    if not isinstance(b, dict):
        return None
    return b.get("host_id"), b.get("sandbox_name"), b.get("agent_key") or "default"


def expected_keys(cluster: Cluster) -> set[str]:
    keys = set()
    for v in ("l", "m"):
        keys |= {f"{NS}/agent-dep-{v}", f"{NS}/agent-sts-{v}-0", f"{NS}/agent-sts-{v}-1",
                 f"{NS}/agent-pod-{v}", f"{NS}/agent-cron-{v}"}
        keys |= {f"{NS}/{p['metadata']['name']}" for p in cluster.pods()
                 if p["metadata"]["labels"].get("app") == f"agent-rs-{v}"}
    return keys | {modes.key(m) for m in modes.MODES}


def wait_for(what: str, condition, timeout: int = WAIT):
    deadline = time.time() + timeout
    while True:
        value = condition()
        if value:
            return value
        if time.time() > deadline:
            return value
        time.sleep(5)


def since(journal: list[dict], mark: int) -> list[dict]:
    """mock_mcp.py's requests after the first `mark`; all of them if it restarted with a shorter journal."""
    return journal[mark:] if len(journal) >= mark else journal


def asked_keyed(requests: list[dict]) -> bool:
    """Whether one of `requests` is a sidecar asking the server mcp-locked's .mcp.json gives a token."""
    return any(r["server"] == "locked" and r["method"] == "POST" and r["path"] == modes.KEYED_PATH for r in requests)


def sidecar_view(pod: dict) -> dict:
    """The sidecar as the API server stored it, with the pod's own names out."""
    spec = pod["spec"]
    container = next((c for c in spec.get("initContainers", []) + spec.get("containers", [])
                      if c["name"] == SIDECAR), None)
    names = {v["name"] for v in spec.get("volumes", [])}
    own = {m["name"] for m in (container or {}).get("volumeMounts", [])}
    volumes = sorted((v for v in spec.get("volumes", []) if v["name"] in own and v["name"] != "openclaw-config"),
                     key=lambda v: v["name"])
    # kube-api-access-* is the service account token every pod gets; its
    # suffix differs per pod.
    volumes = [v for v in volumes if not v["name"].startswith("kube-api-access-")]
    if container:
        container = json.loads(json.dumps(container))
        container["volumeMounts"] = [m for m in container.get("volumeMounts", [])
                                     if not m["name"].startswith("kube-api-access-")]
    return {"container": container, "volumes": volumes, "shareProcessNamespace": spec.get("shareProcessNamespace"),
            "volume_names_present": sorted(n for n in names if not n.startswith("kube-api-access-"))}


def external(cluster: Cluster, seen: list[dict]) -> None:
    """Check 10, from mock_mcp.py's journal (`seen`) and the pods' addresses."""
    ip = {p["metadata"]["labels"].get("rail.datrail.io/e2e-mode"): p["status"].get("podIP") for p in cluster.pods()}
    scan = {p["status"].get("podIP") for p in cluster.json(
        "get", "pods", "-n", "rail-system", "-l", "app.kubernetes.io/name=gke-scan")["items"]}
    hosts = mock_mcp.EXTERNAL_HOSTS

    def host(r: dict) -> str:
        return r["headers"].get("host", "").split(":")[0]

    for case in ("plain", "listed"):
        n = modes.name(f"external-{case}")
        asked = {r["client"] for r in seen if r["server"] == "external" and host(r) == hosts[case]
                 and r["path"].split("?")[0] == "/openapi.json"}
        check(ip.get(f"external-{case}") in asked, f"{n}: its sidecar read {hosts[case]}'s spec")
        check(bool(asked & scan), f"{n}: gke-scan read {hosts[case]}'s spec, trusting the agent's CA")
    n, mode = modes.name("external-proxied"), "external-proxied"
    through = {r["client"] for r in seen if r["server"] == "proxy" and r["path"] == f"{hosts['proxied']}:443"}
    check(ip.get(mode) in through, f"{n}: its sidecar went through the agent's HTTPS_PROXY")
    check(bool(through & scan), f"{n}: gke-scan went through the agent's HTTPS_PROXY")
    check(not [r for r in seen if r["server"] == "external" and r["client"] == ip.get(mode)],
          f"{n}: nothing reached the server from the agent's pod but through the proxy")
    pod = next((p["metadata"]["name"] for p in cluster.pods()
                if p["metadata"]["labels"].get("rail.datrail.io/e2e-mode") == mode), None)

    def connects(target: str, port: int) -> bool:
        code = (f"import socket; socket.create_connection(({target!r}, {port}), timeout=5).close()")
        run = subprocess.run(["kubectl", "--context", cluster.context, "-n", NS, "exec", pod or "-", "-c", "agent",
                              "--", "python3", "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return run.returncode == 0

    check(pod is not None and connects(modes.PROXY.split("//")[1].split(":")[0], 3128),
          f"{n}: the agent reaches its proxy")
    check(pod is not None and not connects(hosts["proxied"], 443),
          f"{n}: the agent can't reach {hosts['proxied']} without it (NetworkPolicy)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--context", default="kind-railmon-e2e")
    args = parser.parse_args()
    cluster = Cluster(args.context)

    spec = json.loads(cluster.kubectl("get", "configmap", "rail-scan-sidecar-spec", "-n", "rail-system",
                                      "-o", "jsonpath={.data.sidecar\\.json}"))
    committed = json.loads((HERE / "sidecar-spec.json").read_text())
    if not check(spec == committed, "the chart's sidecar spec is sidecar-spec.json, which manual/ was written from"):
        return 1

    wm = WireMock(cluster)
    mcp = None
    try:
        # 1-3: registrations under the expected keys, each with the token. The
        # journal starts empty, so an earlier run's posts (its pods, its auth
        # cases) don't count. mock_mcp.py's journal is kept, since check 10
        # reads gke-scan's slower requests from it; its length here marks where
        # this run's requests start.
        mcp = PortForward(cluster, "mcp-journal", "/")
        mark = len(mcp._call("GET", "/"))
        wm.reset()
        log(f"waiting up to {WAIT}s for every workload to register")

        def all_registered():
            got = {k[1] for r in wm.registrations() if (k := key(r)) and r["status"] == 200}
            want = expected_keys(cluster)
            return want <= got and want

        wait_for("registrations", all_registered)
        regs = wm.registrations()
        want = expected_keys(cluster)
        got = {k[1] for r in regs if (k := key(r))}
        check(want <= got, f"every workload registered: missing {sorted(want - got) or 'none'}")
        check(got <= want, f"no key beyond the table's: extra {sorted(got - want) or 'none'}")
        check(all(key(r) and key(r)[0] == HOST for r in regs), f"every bundle's host_id is {HOST}")
        check(all(key(r) and key(r)[2] == "default" for r in regs), "every agent_key is default")
        for v in ("l", "m"):
            dep_pods = [p for p in cluster.pods() if p["metadata"]["labels"].get("app") == f"agent-dep-{v}"]
            check(len(dep_pods) == 2 and not any(k for r in regs if (k := key(r)) and k[1].startswith(f"{NS}/agent-dep-{v}-")),
                  f"agent-dep-{v}: two replicas, one key ({NS}/agent-dep-{v})")
        if not check(all(r["auth"] == f"Bearer {TOKEN}" for r in regs), "every registration carries the test token") \
                or not check(all(r["status"] == 200 for r in regs), "every registration was accepted"):
            for r in regs:
                if r["auth"] != f"Bearer {TOKEN}" or r["status"] != 200:
                    log(f"     {key(r)}: {describe_auth(r['auth'])}, status {r['status']}")

        # 8: each mock agent's fields, from its newest accepted bundle. A
        # sidecar's first scan can come before the agent's config is read or
        # an external MCP server answers; the next one, an interval later, is
        # what counts. So wait a few intervals for every agent's newest bundle
        # to match, then check (and report) whatever is newest.
        def newest_bundles() -> dict[str, dict]:
            newest: dict[str, dict] = {}
            for r in wm.registrations():
                k, b = key(r), r["bundle"]
                if k and r["status"] == 200 and isinstance(b, dict) and \
                        (k[1] not in newest or b.get("collected_at", "") > newest[k[1]].get("collected_at", "")):
                    newest[k[1]] = b
            return newest

        def fields_settled():
            newest = newest_bundles()
            return all((b := newest.get(modes.key(mode))) is not None
                       and not modes.mismatches(mode, b.get("attributes") or {}) for mode in modes.MODES)

        if not wait_for("each mock agent's fields", fields_settled, SETTLE):
            log(f"     not every mock agent's fields matched within {SETTLE}s; checking the newest bundles")
        newest = newest_bundles()
        for mode in modes.MODES:
            bundle = newest.get(modes.key(mode))
            if not check(bundle is not None, f"{modes.name(mode)}: registered"):
                continue
            wrong = modes.mismatches(mode, bundle.get("attributes") or {})
            m = modes.MODES[mode]
            if not check(not wrong, f"{modes.name(mode)}: {len(m['expect'])} fields"
                                    + (f" and {len(m.get('values', ()))} value checks" if m.get("values") else "")
                                    + " as expected"):
                for line in wrong:
                    log(f"     {line}")
                # What the scanner said about each field that came out otherwise.
                attributes = bundle.get("attributes") or {}
                for field in sorted({line.split(":", 1)[0] for line in wrong} & set(attributes)):
                    said = {k: v for k, v in attributes[field].items() if k != "value"}
                    log(f"     {field} said: {json.dumps(said, sort_keys=True)[:1500]}")

        # 9: what the mock MCP server was sent. The keyed server is what lets
        # the credential check fail: asked, the sidecar read the .mcp.json
        # holding its token. Only this run's requests count for it, and the
        # sidecar asks on every scan, so wait for one.
        keyed = wait_for("mcp-locked's sidecar to ask the keyed server",
                         lambda: asked_keyed(since(mcp._call("GET", "/"), mark)), 120)
        seen = mcp._call("GET", "/")
        check(bool(seen), f"mock_mcp.py was asked ({len(seen)} requests)")
        check(keyed, f"mcp-locked's sidecar asked the server its .mcp.json gives a token ({modes.KEYED_PATH}), this run")
        check(not [r for r in seen if "authorization" in r["headers"]], "no request to mock_mcp.py carried a credential")
        check(not [r for r in seen if modes.URL_KEY in r["path"]], "mock_mcp.py was never asked for the URL holding a key")

        # 10: the external servers, by who asked them and which way.
        external(cluster, seen)

        # 2: a ReplicaSet's replacement pod is a new key.
        for v in ("l", "m"):
            old = [p["metadata"]["name"] for p in cluster.pods() if p["metadata"]["labels"].get("app") == f"agent-rs-{v}"]
            if not check(len(old) == 1, f"agent-rs-{v} runs one pod"):
                continue
            cluster.kubectl("delete", "pod", "-n", NS, old[0], "--wait=false")

            def replaced(v=v, old=old):
                new = [p["metadata"]["name"] for p in cluster.pods()
                       if p["metadata"]["labels"].get("app") == f"agent-rs-{v}" and p["metadata"]["name"] != old[0]]
                got = {k[1] for r in wm.registrations() if (k := key(r)) and r["status"] == 200}
                return new and f"{NS}/{new[0]}" in got and new[0]

            new = wait_for(f"agent-rs-{v}'s replacement", replaced)
            check(bool(new), f"agent-rs-{v}: the replacement pod registered under a new key ({NS}/{new or '?'})")

        # 4: the webhook's sidecar is the hand-written one. A CronJob has a pod
        # only while a run is going, so wait for one of each.
        def both_running():
            ps = cluster.pods()
            apps = {p["metadata"]["labels"].get("app") for p in ps if p["status"].get("phase") == "Running"}
            return all(f"agent-{c}-{v}" in apps for c in workloads.CASES for v in ("l", "m")) and ps

        pods = wait_for("a running pod of each workload", both_running, 120) or cluster.pods()
        for case in workloads.CASES:
            by = {}
            for v in ("l", "m"):
                p = next((p for p in pods if p["metadata"]["labels"].get("app") == f"agent-{case}-{v}"
                          or p["metadata"]["name"] == f"agent-{case}-{v}"), None)
                by[v] = sidecar_view(p) if p else None
            ok = by["l"] is not None and by["m"] is not None and by["l"]["container"] is not None and by["l"] == by["m"]
            if not check(ok, f"agent-{case}: the webhook's sidecar matches the hand-written one"):
                log(json.dumps(by, indent=2, sort_keys=True)[:4000])

        # 5: no secret value in a bundle or a log.
        bodies = "\n".join(r["body"] for r in wm.registrations())
        logs = cluster.logs("rail-system") + cluster.logs(NS)
        for label, value in (("the test token", TOKEN), ("the agent's key", workloads.AGENT_KEY_VALUE),
                             ("the fixtures' key placeholder", modes.SECRETS[0]),
                             ("the fixtures' prompt text", modes.SECRETS[1]),
                             ("the key in an MCP server's URL", modes.URL_KEY),
                             ("the token in an MCP server's headers", modes.HEADER_KEY)):
            check(value not in bodies, f"{label} is in no bundle")
            check(value not in logs, f"{label} is in no log of gke-scan, the webhook or a sidecar")

        # 6: a wrong token is sent and refused. gke-scan reads the token file on
        # every post; the kubelet updates a Secret's files within about a minute.
        cluster.set_token(WRONG_TOKEN)
        wm.reset()
        log("waiting for gke-scan to post with the wrong token")
        wrong = wait_for("a post with the wrong token",
                         lambda: [r for r in wm.registrations() if r["auth"] == f"Bearer {WRONG_TOKEN}"])
        check(bool(wrong) and all(r["status"] == 401 for r in wrong), "a wrong token is sent, and refused")
        cluster.set_token(TOKEN)

        # 7: authMode none sends no credential, and is refused.
        cluster.helm_upgrade("gkeScan.authMode=none")
        wm.reset()
        log("waiting for gke-scan to post with authMode none")
        bare = wait_for("a post with no credential", lambda: wm.registrations())
        check(bool(bare) and all(r["auth"] is None for r in bare), "authMode none: no Authorization header")
        check(bool(bare) and all(r["status"] == 401 for r in bare), "authMode none: refused")
    finally:
        cluster.set_token(TOKEN)
        cluster.helm_upgrade()
        wm.close()
        if mcp:
            mcp.close()

    log("")
    if failures:
        log(f"{len(failures)} failed")
        return 1
    log("all passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
