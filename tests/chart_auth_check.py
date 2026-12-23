#!/usr/bin/env python3
"""gke-scan's credential to Rail Center in a rendered railmon-gke chart.

Renders the chart with `helm template` in each of gkeScan.authMode's modes and
checks gke-scan's container and volumes. The runner's Python has no YAML
library, so this reads the rendered text of gke-scan's Deployment, as
chart_rbac_check.py does. Checked:

1. gcp (the default): RAIL_AUTH_AUDIENCE is set, and no token file or token
   volume exists.
2. bearer with authToken.secretName: RAIL_AUTH_TOKEN_FILE names the mounted
   key, the Secret is mounted read-only at /etc/rail/center-token with only
   that key, there is no audience, and no token value is in the render.
3. bearer with authToken.volume: the given volume is used in place of a Secret.
4. none: neither an audience nor a token file, so the scanner sends nothing.
5. bearer with neither a Secret nor a volume, and an unknown mode, refuse to
   render, naming the value to set.
6. gcp-dev's values (bearer, the api's run.app URL, Google's private range for
   Rail Center and the registry) render and lint.

  python3 tests/chart_auth_check.py [CHART_DIR]
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHART = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "deploy/helm/railmon-gke"
VALUES = CHART / "ci/test-values.yaml"
TOKEN_DIR = "/etc/rail/center-token"


def render(*sets: str) -> tuple[int, str]:
    args = ["helm", "template", "railmon-gke", str(CHART), "-n", "rail-system", "-f", str(VALUES)]
    for item in sets:
        args += ["--set", item]
    done = subprocess.run(args, capture_output=True, text=True, check=False)
    return done.returncode, done.stdout if done.returncode == 0 else done.stderr


def gke_scan_deployment(text: str) -> str:
    for doc in text.split("\n---"):
        if "kind: Deployment" in doc and "\n  name: gke-scan\n" in doc:
            return doc
    raise AssertionError("no gke-scan Deployment in the render")


def env_value(doc: str, name: str) -> str | None:
    lines = doc.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"- name: {name}" and i + 1 < len(lines) and "value:" in lines[i + 1]:
            return lines[i + 1].split("value:", 1)[1].strip().strip('"')
    return None


failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)


# 1. gcp
code, out = render()
check(code == 0, "gcp: renders")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_AUTH_MODE") == "gcp", "gcp: RAIL_AUTH_MODE is gcp")
check(env_value(doc, "RAIL_AUTH_AUDIENCE") == "https://rail-center.example.com", "gcp: the audience defaults to centerUrl")
check("RAIL_AUTH_TOKEN_FILE" not in doc and "center-token" not in doc, "gcp: no token file or token volume")

# 2. bearer from a Secret
code, out = render("gkeScan.authMode=bearer", "gkeScan.authToken.secretName=rail-center-token")
check(code == 0, "bearer: renders with authToken.secretName")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_AUTH_MODE") == "bearer", "bearer: RAIL_AUTH_MODE is bearer")
check(env_value(doc, "RAIL_AUTH_TOKEN_FILE") == f"{TOKEN_DIR}/token", "bearer: RAIL_AUTH_TOKEN_FILE names the mounted key")
check("RAIL_AUTH_AUDIENCE" not in doc, "bearer: no audience")
check(f"mountPath: {TOKEN_DIR}" in doc, "bearer: the token is mounted at /etc/rail/center-token")
mount = doc.split(f"mountPath: {TOKEN_DIR}", 1)[-1].splitlines()[1:2]
check(bool(mount) and mount[0].strip() == "readOnly: true", "bearer: the mount is read-only")
check('secretName: "rail-center-token"' in doc, "bearer: the volume is the named Secret")
check("- key: \"token\"" in doc and 'path: "token"' in doc, "bearer: only the token's key is projected")
check("RAIL_AUTH_TOKEN\n" not in doc and "name: RAIL_AUTH_TOKEN\n" not in doc,
      "bearer: no token value in the environment")

# key override
code, out = render("gkeScan.authMode=bearer", "gkeScan.authToken.secretName=s", "gkeScan.authToken.key=rc_svc")
check(code == 0 and env_value(gke_scan_deployment(out), "RAIL_AUTH_TOKEN_FILE") == f"{TOKEN_DIR}/rc_svc",
      "bearer: authToken.key names the file")

# 3. bearer from a volume of the installer's own (a Secret Manager CSI volume)
code, out = render("gkeScan.authMode=bearer", "gkeScan.authToken.volume.csi.driver=secrets-store-gke.csi.k8s.io",
                   "gkeScan.authToken.volume.csi.readOnly=true",
                   "gkeScan.authToken.volume.csi.volumeAttributes.secretProviderClass=rail-center-token")
check(code == 0, "bearer: renders with authToken.volume")
doc = gke_scan_deployment(out)
check("driver: secrets-store-gke.csi.k8s.io" in doc and "secretName:" not in doc.split("name: center-token")[-1],
      "bearer: authToken.volume replaces the Secret")

# 4. none
code, out = render("gkeScan.authMode=none")
check(code == 0, "none: renders")
doc = gke_scan_deployment(out)
check("RAIL_AUTH_AUDIENCE" not in doc and "RAIL_AUTH_TOKEN_FILE" not in doc and "center-token" not in doc,
      "none: no audience, token file or token volume")

# 5. refusals
code, out = render("gkeScan.authMode=bearer")
check(code != 0 and "gkeScan.authToken.secretName" in out, "bearer without a token refuses, naming authToken.secretName")
code, out = render("gkeScan.authMode=token")
check(code != 0 and "gcp, bearer or none" in out, "an unknown authMode refuses, naming the modes")

# 6. gcp-dev's shape
dev = ["clusterName=dev-gke", "gkeScan.centerUrl=https://dev-api-0000000000.us-central1.run.app",
       "gkeScan.gcpServiceAccount=dev-gke-scan@railxia-rc-dev.iam.gserviceaccount.com",
       "gkeScan.authMode=bearer", "gkeScan.authToken.secretName=dev-gke-service-token-railmon",
       "networkPolicy.railCenterCidrs={199.36.153.8/30}", "networkPolicy.registryCidrs={199.36.153.8/30}"]
code, out = render(*dev)
check(code == 0, "gcp-dev values: render")
lint = subprocess.run(["helm", "lint", str(CHART), "-f", str(VALUES)] + [a for s in dev for a in ("--set", s)],
                      capture_output=True, text=True, check=False)
check(lint.returncode == 0, "gcp-dev values: lint")
doc = gke_scan_deployment(out)
check(env_value(doc, "RAIL_CLUSTER_NAME") == "dev-gke" and env_value(doc, "RAIL_REGISTRY_ACCESS") == "true",
      "gcp-dev values: cluster name dev-gke and registry reads on")

print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.exit(1 if failures else 0)
