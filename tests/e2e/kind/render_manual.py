#!/usr/bin/env python3
"""Write manual/: DR-343 E1's five workloads with the scan sidecar written out.

The chart README's "Without the webhook" is the procedure: copy the chart's
one sidecar spec (sidecar-spec.json, the rail-scan-sidecar-spec ConfigMap's
sidecar.json for values.yaml) into each pod template and fill in the per-pod
parts. This does it with the webhook's own patch (tools/scan/gke/webhook/
patch.py), so a hand-written pod and a labelled one differ only in who added
the sidecar; the e2e test checks that they match in the cluster.

  helm template railmon-gke ../../../deploy/helm/railmon-gke -n rail-system -f values.yaml \\
    | python3 ../../extract_sidecar_spec.py /dev/stdin > sidecar-spec.json
  python3 render_manual.py

The output is committed and reviewed like any manifest. The test refuses to
run when sidecar-spec.json no longer matches the chart, so a chart change
that touches the sidecar shows up here as a diff.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools" / "scan" / "gke" / "webhook"))
sys.path.insert(0, str(HERE))

import patch  # noqa: E402
import workloads  # noqa: E402


def with_sidecar(case: str, spec: dict) -> dict:
    obj = workloads.workload(case, "m")
    template = workloads.pod_spec_of(obj)
    result = patch.sidecar_patch(template, spec)
    if result.skipped or not result.patch:
        raise SystemExit(f"{case}: the sidecar wasn't added: {result.skipped}")
    for warning in result.warnings:
        print(f"{case}: warning: {warning}", file=sys.stderr)
    patched = patch.apply_patch(template, result.patch)
    # The webhook's record of having added the sidecar; a hand-written pod
    # has none.
    for key in (patch.INJECTED_ANNOTATION, patch.WARNINGS_ANNOTATION):
        patched["metadata"].get("annotations", {}).pop(key, None)
    template.clear()
    template.update(patched)
    return obj


def main() -> None:
    import yaml
    spec = json.loads((HERE / "sidecar-spec.json").read_text())
    for case in workloads.CASES:
        header = (f"# DR-343 E1: {case}, with the scan sidecar written out by hand: the chart's sidecar\n"
                  "# spec (sidecar-spec.json) and the per-pod parts, as the chart README's\n"
                  "# \"Without the webhook\" says. Written by render_manual.py; regenerate, don't edit.\n")
        (HERE / "manual" / workloads.FILES[case]).write_text(
            header + yaml.safe_dump(with_sidecar(case, spec), sort_keys=False, width=110))
    print(f"wrote {len(workloads.CASES)} manifests to manual/")


if __name__ == "__main__":
    main()
