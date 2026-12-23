"""gke-scan's store of sidecar reports (RC-555), in place of the relay (RC-515).

The intake (intake.py) checks each sidecar's post: the token, the size, the
bundle's version, its key against the token's pod and that pod's workload.
A post that passes is kept here as that pod's latest report, by pod UID, and
its workload is marked changed, so the scheduler (scheduler.py) builds the
workload's merged bundle after its debounce. Nothing a sidecar sends goes
to Rail Center as it is: gke-scan is the only writer for a workload's key,
and takes only the in-pod view from a report (bundle.py).

A report is current for two `--sidecar-interval`s after it arrived. `expire`
drops one older than that, and one whose pod is gone: the cluster reader
had the pod after the report arrived and no longer has it. It names the
workloads that lost a report, which are then rebuilt: with no current
report left, a workload with sidecar pods is not sent. A report whose pod
the reader hasn't had yet is kept. The intake reads such a pod from the
API (a watch running behind, or a `--label-selector` narrower than the
scan label), and dropping its report would leave the workload unsent
until the sidecar's next post, an interval later.

Reports are held in memory only. After a restart each workload waits for
its next report, at most one sidecar interval (the gke-scan design's
failure handling).

Like the other central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable


@dataclass(frozen=True)
class Report:
    """One pod's checked bundle, as the intake parsed it."""

    pod_uid: str
    namespace: str
    pod_name: str
    workload: str          # namespace/workload, the bundle's checked sandbox_name
    bundle: dict[str, Any]
    received_at: float     # the store's clock when the intake kept it
    # RC-619: the agent's probe trust and route, as the sidecar posted them
    # beside its bundle, never part of it (sidecar/probe_net.py).
    probe_trust: Any = None
    probe_route: Any = None


class ReportStore:
    def __init__(self, sidecar_interval: float, clock: Callable[[], float] = time.time,
                 on_change: Callable[[set[str]], None] | None = None):
        self.current_for = 2 * sidecar_interval
        self.clock = clock
        self.on_change = on_change or (lambda workloads: None)
        self._lock = threading.Lock()
        self._reports: dict[str, Report] = {}
        self._seen: set[str] = set()   # pod UIDs the reader has had since their report arrived

    def put(self, pod_uid: str, namespace: str, pod_name: str, workload: str, bundle: dict[str, Any],
            probe_trust: Any = None, probe_route: Any = None) -> Report:
        """Keep `bundle` as the pod's latest report, and mark its workload changed."""
        report = Report(pod_uid, namespace, pod_name, workload, bundle, self.clock(), probe_trust, probe_route)
        with self._lock:
            previous = self._reports.get(pod_uid)
            self._reports[pod_uid] = report
        changed = {workload} | ({previous.workload} if previous is not None else set())
        self.on_change(changed)
        return report

    def is_current(self, report: Report, now: float | None = None) -> bool:
        return (self.clock() if now is None else now) - report.received_at < self.current_for

    def current(self, pod_uid: str, now: float | None = None) -> Report | None:
        """The pod's report, when it is still current."""
        with self._lock:
            report = self._reports.get(pod_uid)
        return report if report is not None and self.is_current(report, now) else None

    def for_workload(self, workload: str, now: float | None = None) -> dict[str, Report]:
        """The workload's current reports, by pod UID."""
        with self._lock:
            reports = [r for r in self._reports.values() if r.workload == workload]
        return {r.pod_uid: r for r in reports if self.is_current(r, now)}

    def expire(self, live_pod_uids: Iterable[str] | None = None, now: float | None = None) -> set[str]:
        """Drop reports past two sidecar intervals, and those of pods gone
        from the cluster: in an earlier `live_pod_uids` and not in this one.
        A pod not yet in `live_pod_uids` keeps its report. Returns the
        workloads that lost one, after telling `on_change`."""
        now = self.clock() if now is None else now
        live = set(live_pod_uids) if live_pod_uids is not None else None
        with self._lock:
            if live is not None:
                self._seen.update(uid for uid in self._reports if uid in live)
            gone = [uid for uid, r in self._reports.items()
                    if not self.is_current(r, now) or (live is not None and uid in self._seen and uid not in live)]
            workloads = {self._reports.pop(uid).workload for uid in gone}
            self._seen.difference_update(gone)
        if workloads:
            self.on_change(workloads)
        return workloads

    def __len__(self) -> int:
        with self._lock:
            return len(self._reports)
