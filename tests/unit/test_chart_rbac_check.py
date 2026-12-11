"""RC-557: tests/chart_rbac_check.py, which CI runs on the chart `helm template`
renders, catches what it is there to catch.

The fixture is the chart's gke-scan documents as `helm template` renders them
with ci/test-values.yaml (tests/unit/fixtures/railmon-gke/), so the check is
tested here without helm. Each test changes one thing and expects the check to
name it.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("chart_rbac_check", ROOT / "tests" / "chart_rbac_check.py")
check = importlib.util.module_from_spec(spec)
sys.modules["chart_rbac_check"] = check
spec.loader.exec_module(check)
RENDERED = (ROOT / "tests" / "unit" / "fixtures" / "railmon-gke" / "rendered-gke-scan.yaml").read_text()

class ChartRBACCheckTest(unittest.TestCase):
    def test_the_chart_as_rendered_passes(self):
        self.assertEqual(check.problems(RENDERED), [])

    def test_the_rules_are_read_as_written(self):
        expected = [{"apiGroups": [""], "resources": ["namespaces"],
                     "resourceNames": ["gke-test"], "verbs": ["get", "list", "watch"]}]
        block = RENDERED.replace('    resourceNames: ["gke-test"]\n', '    resourceNames:\n      - "gke-test"\n')
        for rendered in (RENDERED, block):
            self.assertEqual(check.problems(rendered), [])
            role = next(d for d in check.documents(rendered)
                        if d.name == "rail-gke-scan-namespace-reader" and d.kind == "ClusterRole")
            self.assertEqual(role.rules, expected)

    def assert_caught(self, rendered: str, words: str):
        found = check.problems(rendered)
        self.assertTrue(any(words in problem for problem in found), found)

    def test_secrets_are_caught(self):
        self.assert_caught(RENDERED.replace('resources: ["jobs", "cronjobs"]', 'resources: ["jobs", "secrets"]'),
                           "Secrets, ConfigMaps or *")

    def test_a_write_verb_is_caught(self):
        self.assert_caught(RENDERED.replace('resources: ["rollouts"]\n    verbs: ["get"]',
                                            'resources: ["rollouts"]\n    verbs: ["get", "patch"]'),
                           "verbs other than get, list and watch")

    def test_a_subresource_is_caught(self):
        self.assert_caught(RENDERED.replace('resources: ["jobs", "cronjobs"]', 'resources: ["pods/exec"]'),
                           "a subresource")

    def test_more_in_kube_system_is_caught(self):
        self.assert_caught(RENDERED.replace('    resourceNames: ["anetd", "calico-node"]\n', ''),
                           "in kube-system grants")
        # RC-572 lists pods there; watching them, or another kind, is more.
        self.assert_caught(RENDERED.replace('resources: ["pods"]\n    verbs: ["list"]',
                                            'resources: ["pods"]\n    verbs: ["list", "watch"]'),
                           "in kube-system grants")
        self.assert_caught(RENDERED.replace('resources: ["pods"]\n    verbs: ["list"]',
                                            'resources: ["pods", "services"]\n    verbs: ["list"]'),
                           "in kube-system grants")

    def test_kube_system_without_the_pod_list_is_caught(self):
        self.assert_caught(RENDERED.replace('  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["list"]\n'
                                            '---\n# Source: railmon-gke/templates/gke-scan-kube-system.yaml',
                                            '---\n# Source: railmon-gke/templates/gke-scan-kube-system.yaml'),
                           "in kube-system grants")

    def test_no_kube_system_role_is_caught(self):
        self.assert_caught(RENDERED.replace("namespace: kube-system", "namespace: elsewhere"),
                           "no Role in kube-system")

    def test_a_cluster_wide_read_without_names_is_caught(self):
        self.assert_caught(RENDERED.replace('    resourceNames: ["gke-test"]\n', ''),
                           "bound cluster-wide without resourceNames")

    def test_the_cluster_readers_reads_missing_are_caught(self):
        self.assert_caught(RENDERED.replace('resources: ["pods", "services", "persistentvolumeclaims"]\n'
                                            '    verbs: ["get", "list", "watch"]',
                                            'resources: ["pods", "services", "persistentvolumeclaims"]\n'
                                            '    verbs: ["get"]'),
                           "can't list and watch pods in gke-test")
        self.assert_caught(RENDERED.replace('resources: ["networkpolicies"]', 'resources: ["ingresses"]'),
                           "can't list and watch networkpolicies in gke-test")
        self.assert_caught(RENDERED.replace('resourceNames: ["gke-test"]', 'resourceNames: ["elsewhere"]'),
                           "can't list and watch the namespace gke-test by name")

    def test_the_workload_reader_bound_cluster_wide_is_caught(self):
        cluster_wide = """---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: rail-gke-scan-everywhere
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: rail-gke-scan-workload-reader
subjects:
  - kind: ServiceAccount
    name: gke-scan
    namespace: rail-system
"""
        self.assert_caught(RENDERED + cluster_wide, "bound cluster-wide without resourceNames")

    def test_settings_not_taken_are_caught(self):
        self.assert_caught(RENDERED.replace("envFrom:", "envFromX:"), "doesn't take gke-scan-settings")
        self.assert_caught(RENDERED.replace("checksum/settings:", "checksum/other:"), "no checksum/settings")
        self.assert_caught(RENDERED.replace('  RAIL_LAYER_BUDGET: "2Gi"\n', ''), "has no RAIL_LAYER_BUDGET")

    def test_rc_556s_runtime_pieces_are_checked(self):
        for change, words in (
                (("        - name: state\n          emptyDir:\n            sizeLimit: 1Gi", ""),
                 "sized emptyDir"),
                (("            - name: state\n              mountPath: /var/lib/gke-scan\n", ""), "no state volume"),
                (("              path: /readyz", "              path: /ready"), "readinessProbe isn't"),
                (("          livenessProbe:\n            httpGet:", "          livenessProbe:\n            tcpSocket:"),
                 "livenessProbe isn't"),
                (("terminationGracePeriodSeconds: 30", "terminationGracePeriodSeconds: 20"), "under 30"),
                (("        - {protocol: TCP, port: 9090}", "        - {protocol: TCP, port: 9091}"),
                 "no ingress to the metrics port"),
                (("            - name: metrics\n              containerPort: 9090\n", ""), "no metrics port")):
            with self.subTest(words=words):
                self.assertIn(change[0], RENDERED)
                self.assert_caught(RENDERED.replace(*change), words)

    def test_a_rule_line_it_cant_read_fails_loudly(self):
        with self.assertRaises(ValueError):
            check.parse_rules("rules:\n  - apiGroups: [\"\"]\n      odd: indentation\n")


if __name__ == "__main__":
    unittest.main()
