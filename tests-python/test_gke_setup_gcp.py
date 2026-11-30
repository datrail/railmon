"""RC-557: deploy/gke/setup-gcp.sh, gke-scan's Google identity on a cluster.

The script runs against a fake `gcloud` on PATH that records each call and
answers from a little state of its own (which service accounts exist, which
bindings are there), so each test checks the calls the script makes: what it
creates on a new project, that it skips what is already done, that
--dry-run changes nothing, and what it refuses.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "gke" / "setup-gcp.sh"
GSA = "railmon-gke-scan@acme-prod.iam.gserviceaccount.com"
MEMBER = "serviceAccount:acme-prod.svc.id.goog[rail-system/gke-scan]"

FAKE_GCLOUD = r'''#!/usr/bin/env python3
import json, os, sys
state_file = os.environ["FAKE_GCLOUD_STATE"]
state = json.load(open(state_file))
args = sys.argv[1:]
state["calls"].append(args)
json.dump(state, open(state_file, "w"))
def flag(name):
    return args[args.index(name) + 1] if name in args else None
if args[:3] == ["container", "clusters", "describe"]:
    print(state.get("pool", "")); sys.exit(0)
if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0 if state.get("gsa_exists") else 1)
if args[:3] == ["iam", "service-accounts", "get-iam-policy"]:
    print("\n".join(state.get("gsa_members", []))); sys.exit(0)
if args[:3] == ["artifacts", "repositories", "get-iam-policy"]:
    print("\n".join(state.get("repo_members", {}).get(args[3], []))); sys.exit(0)
sys.exit(0)
'''


class SetupScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp())
        gcloud = self.folder / "gcloud"
        gcloud.write_text(FAKE_GCLOUD)
        gcloud.chmod(gcloud.stat().st_mode | stat.S_IXUSR)
        self.state = self.folder / "state.json"
        self.set_state()

    def tearDown(self) -> None:
        subprocess.run(["rm", "-rf", str(self.folder)])

    def set_state(self, **state) -> None:
        self.state.write_text(json.dumps({"calls": [], **state}))

    def run_script(self, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "PATH": f"{self.folder}:{os.environ['PATH']}", "FAKE_GCLOUD_STATE": str(self.state)}
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=30)

    def calls(self) -> list[list[str]]:
        return json.loads(self.state.read_text())["calls"]

    def changes(self) -> list[list[str]]:
        reads = ("describe", "get-iam-policy")
        return [call for call in self.calls() if call[2] not in reads]

    BASE = ("--project", "acme-prod", "--cluster-name", "gke-test", "--cluster-location", "us-central1",
            "--repository", "us-docker.pkg.dev/acme-prod/agents",
            "--repository", "us-central1-docker.pkg.dev/acme-shared/mcp-servers")

    def test_a_new_project_gets_the_account_the_binding_and_each_repositorys_reader(self):
        self.set_state(pool="acme-prod.svc.id.goog")
        result = self.run_script(*self.BASE)
        self.assertEqual(result.returncode, 0, result.stderr)
        changes = self.changes()
        self.assertEqual(changes[0][:4], ["iam", "service-accounts", "create", "railmon-gke-scan"])
        self.assertIn("acme-prod", changes[0])
        self.assertEqual(changes[1][:4], ["iam", "service-accounts", "add-iam-policy-binding", GSA])
        self.assertEqual(changes[1][changes[1].index("--role") + 1], "roles/iam.workloadIdentityUser")
        self.assertEqual(changes[1][changes[1].index("--member") + 1], MEMBER)
        repos = [(c[3], c[c.index("--location") + 1], c[c.index("--project") + 1]) for c in changes[2:]]
        self.assertEqual(repos, [("agents", "us", "acme-prod"), ("mcp-servers", "us-central1", "acme-shared")])
        for change in changes[2:]:
            self.assertEqual(change[change.index("--role") + 1], "roles/artifactregistry.reader")
            self.assertEqual(change[change.index("--member") + 1], f"serviceAccount:{GSA}")
        self.assertIn(f"--set gkeScan.gcpServiceAccount={GSA}", result.stdout)
        self.assertIn("for host_id gke-test only", result.stdout)

    def test_running_it_again_changes_nothing(self):
        self.set_state(pool="acme-prod.svc.id.goog", gsa_exists=True, gsa_members=[MEMBER],
                       repo_members={"agents": [f"serviceAccount:{GSA}"], "mcp-servers": [f"serviceAccount:{GSA}"]})
        result = self.run_script(*self.BASE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.changes(), [])
        self.assertIn("exists", result.stdout)

    def test_dry_run_changes_nothing_and_says_what_it_would_do(self):
        self.set_state(pool="acme-prod.svc.id.goog")
        result = self.run_script(*self.BASE, "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.changes(), [])
        self.assertEqual(result.stdout.count("would run: gcloud"), 4)
        self.assertIn("dry run: nothing was changed", result.stdout)

    def test_a_cluster_without_workload_identity_stops_it(self):
        self.set_state(pool="")
        result = self.run_script(*self.BASE)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Workload Identity", result.stderr)
        self.assertEqual(self.changes(), [])

    def test_bad_arguments_are_refused(self):
        for args, words in ((("--cluster-name", "c"), "--project is required"),
                            (("--project", "p"), "--cluster-name is required"),
                            (("--project", "p", "--cluster-name", "c", "--service-account", "X"), "service account ID"),
                            (("--project", "p", "--cluster-name", "c", "--repository", "gcr.io/p/r"),
                             "LOCATION-docker.pkg.dev/PROJECT/REPOSITORY"),
                            (("--nope",), "unknown argument")):
            with self.subTest(args=args):
                result = self.run_script(*args)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(words, result.stderr)

    def test_no_repository_reads_only_public_images(self):
        result = self.run_script("--project", "acme-prod", "--cluster-name", "gke-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reads only public images", result.stdout)
        self.assertFalse([c for c in self.calls() if c[0] == "container"], "no --cluster-location: no cluster check")


if __name__ == "__main__":
    unittest.main()
