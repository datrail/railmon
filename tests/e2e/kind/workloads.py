"""The five workload cases of DR-343's E1, as the agents' pod templates.

One stub agent in every pod: the scan image's python3 exec'ing `sleep` under
the name openclaw-gateway, with the OpenClaw fixture config (agent-config.yaml)
and a placeholder key in its environment, as scan_sidecar_acceptance.py runs
it. It runs as 1000:1000 with no capabilities, so the sidecar, at the same UID
and with none, can read its process.

`python3 workloads.py` writes labelled/, the five cases carrying the scan label
only, for the webhook to add the sidecar. render_manual.py writes manual/ from
them, the same five with the sidecar written out. Each case's key, from the
report's table (proxy-agent-id-in-gke-report.md), is in scan_kind_e2e.py.
"""

from __future__ import annotations

import copy
from pathlib import Path

NAMESPACE = "agents"
IMAGE = "scan-sidecar:e2e"
CONFIG_HOME = "/home/agent/.openclaw"
# A stand-in for an agent's API key: the bundles and logs must never hold it.
AGENT_KEY_VALUE = "e2e-agent-key-not-real-5d21"

CASES = ("dep", "sts", "pod", "rs", "cron")
FILES = {"dep": "deployment.yaml", "sts": "statefulset.yaml", "pod": "pod.yaml",
         "rs": "replicaset.yaml", "cron": "cronjob.yaml"}


def name(case: str, variant: str) -> str:
    """variant: l (labelled only) or m (sidecar written out by hand)."""
    return f"agent-{case}-{variant}"


def pod_template(workload: str, run_seconds: str = "infinity") -> dict:
    return {
        "metadata": {
            "labels": {"app": workload, "rail.datrail.io/scan": "true", "rail.datrail.io/owner": "e2e"},
            "annotations": {"rail.datrail.io/scan-config-path": CONFIG_HOME},
        },
        "spec": {
            "terminationGracePeriodSeconds": 5,
            "securityContext": {"runAsUser": 1000, "runAsGroup": 1000},
            "containers": [{
                "name": "agent",
                "image": IMAGE,
                "imagePullPolicy": "Never",
                "command": ["python3", "-c", f"import os; os.execvp('sleep', ['openclaw-gateway', '{run_seconds}'])"],
                "env": [{"name": "HOME", "value": "/home/agent"},
                        {"name": "AGENT_LLM_API_KEY", "value": AGENT_KEY_VALUE}],
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "openclaw-config", "mountPath": CONFIG_HOME, "readOnly": True}],
            }],
            # agents/main/ as well as openclaw.json: the sidecar waits up to 300s
            # for both before its first scan (gke/sidecar/watcher.py), longer
            # than a CronJob's run. OpenClaw makes the folder when it starts.
            "volumes": [{"name": "openclaw-config", "configMap": {"name": "openclaw-config", "items": [
                {"key": "openclaw.json", "path": "openclaw.json"},
                {"key": "agents-main-keep", "path": "agents/main/.keep"}]}}],
        },
    }


def workload(case: str, variant: str) -> dict:
    n = name(case, variant)
    meta = {"name": n, "namespace": NAMESPACE}
    selector = {"matchLabels": {"app": n}}
    if case == "dep":
        return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta,
                "spec": {"replicas": 2, "selector": selector, "template": pod_template(n)}}
    if case == "sts":
        return {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": meta,
                "spec": {"replicas": 2, "serviceName": n, "selector": selector, "template": pod_template(n)}}
    if case == "rs":
        return {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": meta,
                "spec": {"replicas": 1, "selector": selector, "template": pod_template(n)}}
    if case == "pod":
        template = pod_template(n)
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {**meta, **template["metadata"]}, "spec": template["spec"]}
    if case == "cron":
        # A run every minute that lasts four, one at a time: gke-scan registers a
        # CronJob's pod only while its Job is among the CronJob's active runs.
        template = pod_template(n, "240")
        template["spec"]["restartPolicy"] = "Never"
        return {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": meta,
                "spec": {"schedule": "* * * * *", "concurrencyPolicy": "Forbid",
                         "successfulJobsHistoryLimit": 1, "failedJobsHistoryLimit": 1,
                         "jobTemplate": {"spec": {"backoffLimit": 0, "activeDeadlineSeconds": 300,
                                                  "template": template}}}}
    raise ValueError(case)


def pod_spec_of(obj: dict) -> dict:
    """The pod template (metadata and spec) inside a workload, as a reference."""
    kind = obj["kind"]
    if kind == "Pod":
        return obj
    if kind == "CronJob":
        return obj["spec"]["jobTemplate"]["spec"]["template"]
    return obj["spec"]["template"]


def main() -> None:
    import yaml
    here = Path(__file__).resolve().parent
    for case in CASES:
        header = (f"# DR-343 E3's scanner half: {case}, labelled only. The webhook adds the scan\n"
                  "# sidecar. Written by workloads.py; edit there.\n")
        (here / "labelled" / FILES[case]).write_text(
            header + yaml.safe_dump(copy.deepcopy(workload(case, "l")), sort_keys=False, width=110))


if __name__ == "__main__":
    main()
