#!/usr/bin/env python3
"""The probes' CA and the MCP servers outside the cluster in a rendered
railmon-gke chart (RC-619).

Renders the chart with `helm template` and reads the rendered text, as
chart_auth_check.py does. Checked:

1. Neither set (the default): no probe CA ConfigMap, mount or variable, no
   external servers ConfigMap, mount or variable; NOTES.txt's specTargets
   warning names networkPolicy.specTargets when railSystem is on.
2. probeCa.pem: a rail-probe-ca ConfigMap in the release namespace and each
   enrolled one, holding the PEM; gke-scan mounts it read-only and names it
   in RAIL_PROBE_CA_FILE; the sidecar spec does the same.
3. probeCa.configMap: the named ConfigMap and key are mounted, and the chart
   renders none of its own.
4. gkeScan.externalMcpServers: its JSON in the gke-scan-external-mcp-servers
   ConfigMap, mounted read-only and named in RAIL_EXTERNAL_MCP_SERVERS_FILE,
   with a checksum on the pod template so a change restarts gke-scan.
5. Refusals: probeCa with both pem and configMap.name; an entry whose image
   isn't by digest, or whose url isn't http(s).

  python3 tests/chart_probe_check.py [CHART_DIR]
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHART = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "deploy/helm/railmon-gke"
VALUES = CHART / "ci/test-values.yaml"
DIGEST = "europe-docker.pkg.dev/p/r/mcp@sha256:" + "a" * 64
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


def render(*sets: str, set_string: tuple[str, ...] = (), notes: bool = False) -> tuple[int, str]:
    args = ["helm", "template", "railmon-gke", str(CHART), "-n", "rail-system", "-f", str(VALUES),
            "--set", "enrolledNamespaces={agents,gke-test}"]
    for item in sets:
        args += ["--set", item]
    for item in set_string:
        args += ["--set-string", item]
    if notes:
        args.append("--render-subchart-notes")
    done = subprocess.run(args, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout if done.returncode == 0 else done.stderr


def docs(text: str) -> list[str]:
    return text.split("\n---")


def gke_scan_deployment(text: str) -> str:
    for doc in docs(text):
        if "kind: Deployment" in doc and "\n  name: gke-scan\n" in doc:
            return doc
    raise AssertionError("no gke-scan Deployment in the render")


def config_maps(text: str, name: str) -> dict[str, str]:
    """{namespace: document} for each ConfigMap called `name`."""
    found = {}
    for doc in docs(text):
        if "kind: ConfigMap" in doc and f"\n  name: {name}\n" in doc:
            namespace = doc.split("\n  namespace: ", 1)[1].split("\n", 1)[0].strip()
            found[namespace] = doc
    return found


def sidecar_spec(text: str) -> dict:
    [doc] = config_maps(text, "rail-scan-sidecar-spec").values()
    body = doc.split("sidecar.json: |", 1)[1]
    return json.loads("\n".join(line[4:] for line in body.splitlines()))


def env_value(doc: str, name: str) -> str | None:
    lines = doc.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"- name: {name}" and i + 1 < len(lines) and "value:" in lines[i + 1]:
            return lines[i + 1].split("value:", 1)[1].strip().strip('"')
    return None


def mounted_read_only(doc: str, path: str) -> bool:
    after = doc.split(f"mountPath: {path}", 1)
    return len(after) == 2 and after[1].splitlines()[1:2] == ["              readOnly: true"]


failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)


# 1. the default
code, out = render()
check(code == 0, "default: renders")
doc = gke_scan_deployment(out)
spec = sidecar_spec(out)
check("probe-ca" not in out and "RAIL_PROBE_CA_FILE" not in out, "default: no probe CA anywhere")
check("external-mcp-servers" not in out and "RAIL_EXTERNAL_MCP_SERVERS_FILE" not in out,
      "default: no external servers file anywhere")


def notes(*sets: str) -> str | None:
    """NOTES.txt as rendered, or None when it won't render. `helm template`
    leaves NOTES.txt out, and Helm 3's `helm install --dry-run=client` asks a
    cluster for its version, failing without one (as in CI). So a copy of the
    chart renders it through `tpl` into a ConfigMap, with no cluster."""
    with tempfile.TemporaryDirectory(prefix="chart-notes-") as tmp:
        chart = Path(tmp, CHART.name)
        shutil.copytree(CHART, chart)
        shutil.copy(chart / "templates/NOTES.txt", chart / "notes-check.txt")
        Path(chart, "templates/notes-check.yaml").write_text(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: notes-check\n"
            'data:\n  notes: {{ tpl (.Files.Get "notes-check.txt") . | toJson }}\n')
        args = ["helm", "template", "railmon-gke", str(chart), "-n", "rail-system", "-f", str(VALUES),
                "--show-only", "templates/notes-check.yaml"]
        for item in sets:
            args += ["--set", item]
        done = subprocess.run(args, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        return None
    _, _, value = done.stdout.partition("  notes: ")
    try:
        return json.loads(value.strip())
    except ValueError:
        return None


empty = notes("networkPolicy.railSystem.enabled=true", "networkPolicy.specTargets=null")
check(empty is not None and "networkPolicy.specTargets is empty" in empty and "BLIND with a note naming" in empty,
      "NOTES.txt: an empty networkPolicy.specTargets says what it does to outside servers")
off = notes("networkPolicy.railSystem.enabled=false", "networkPolicy.specTargets=null")
check(off is not None and "installed in rail-system" in off and "networkPolicy.specTargets is empty" not in off,
      "NOTES.txt: no specTargets warning with railSystem off")

# 2. probeCa.pem
code, out = render(set_string=(f"probeCa.pem={PEM}",))
check(code == 0, "probeCa.pem: renders")
maps = config_maps(out, "rail-probe-ca")
check(sorted(maps) == ["agents", "gke-test", "rail-system"], "probeCa.pem: a ConfigMap in rail-system and each enrolled namespace")
check(all("MIIB" in m for m in maps.values()), "probeCa.pem: each holds the PEM")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_PROBE_CA_FILE") == "/etc/rail/probe-ca/ca.crt", "probeCa.pem: gke-scan's RAIL_PROBE_CA_FILE")
check(mounted_read_only(doc, "/etc/rail/probe-ca"), "probeCa.pem: gke-scan mounts it read-only")
check('name: "rail-probe-ca"' in doc, "probeCa.pem: gke-scan's volume is the ConfigMap")
spec = sidecar_spec(out)
env = {e["name"]: e.get("value") for e in spec["container"]["env"]}
check(env.get("RAIL_PROBE_CA_FILE") == "/etc/rail/probe-ca/ca.crt", "probeCa.pem: the sidecar's RAIL_PROBE_CA_FILE")
check({"name": "rail-scan-probe-ca", "mountPath": "/etc/rail/probe-ca", "readOnly": True}
      in spec["container"]["volumeMounts"], "probeCa.pem: the sidecar mounts it read-only")
check({"name": "rail-scan-probe-ca", "configMap": {"name": "rail-probe-ca", "optional": True}} in spec["volumes"],
      "probeCa.pem: the sidecar's volume is the ConfigMap, optional so a missing one never blocks the agent's pod")

# 3. probeCa.configMap
code, out = render("probeCa.configMap.name=corp-ca", "probeCa.configMap.key=root.pem")
check(code == 0, "probeCa.configMap: renders")
check(not config_maps(out, "rail-probe-ca"), "probeCa.configMap: the chart renders no ConfigMap of its own")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_PROBE_CA_FILE") == "/etc/rail/probe-ca/root.pem" and 'name: "corp-ca"' in doc,
      "probeCa.configMap: gke-scan mounts the named ConfigMap and key")
env = {e["name"]: e.get("value") for e in sidecar_spec(out)["container"]["env"]}
check(env.get("RAIL_PROBE_CA_FILE") == "/etc/rail/probe-ca/root.pem", "probeCa.configMap: the sidecar names the key")
check({"name": "rail-scan-probe-ca", "configMap": {"name": "corp-ca", "optional": True}}
      in sidecar_spec(out)["volumes"], "probeCa.configMap: the sidecar's volume is optional")

# 4. gkeScan.externalMcpServers
entry = ["gkeScan.externalMcpServers[0].url=https://mcp.example.com/mcp",
         f"gkeScan.externalMcpServers[0].image={DIGEST}",
         "gkeScan.externalMcpServers[0].upstreams={https://api.example.com}"]
code, out = render(*entry)
check(code == 0, "externalMcpServers: renders")
[servers] = config_maps(out, "gke-scan-external-mcp-servers").values() or [""]
line = next((l for l in servers.splitlines() if "servers.json:" in l), "")
listed = json.loads(json.loads(line.split("servers.json:", 1)[1])) if line else None
check(listed == [{"url": "https://mcp.example.com/mcp", "image": DIGEST, "upstreams": ["https://api.example.com"]}],
      "externalMcpServers: the ConfigMap holds the list as JSON")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_EXTERNAL_MCP_SERVERS_FILE") == "/etc/rail/external-mcp-servers/servers.json",
      "externalMcpServers: gke-scan's RAIL_EXTERNAL_MCP_SERVERS_FILE")
check(mounted_read_only(doc, "/etc/rail/external-mcp-servers"), "externalMcpServers: mounted read-only")
check("checksum/external-mcp-servers:" in doc, "externalMcpServers: a change restarts gke-scan")
check("external-mcp-servers" not in json.dumps(sidecar_spec(out)), "externalMcpServers: not in the sidecar")

# 5. refusals
code, out = render("probeCa.configMap.name=corp-ca", set_string=(f"probeCa.pem={PEM}",))
check(code != 0 and "pem or configMap.name, not both" in out, "probeCa with both refuses")
code, out = render("gkeScan.externalMcpServers[0].url=https://mcp.example.com",
                   "gkeScan.externalMcpServers[0].image=europe-docker.pkg.dev/p/r/mcp:latest")
check(code != 0 and "externalMcpServers[0].image" in out and "by digest" in out, "an image not by digest refuses")
code, out = render("gkeScan.externalMcpServers[0].url=mcp.example.com", f"gkeScan.externalMcpServers[0].image={DIGEST}")
check(code != 0 and "externalMcpServers[0].url" in out, "a url that isn't http(s) refuses")

print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.exit(1 if failures else 0)
