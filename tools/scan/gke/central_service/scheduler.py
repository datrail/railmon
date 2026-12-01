"""gke-scan's scheduler (RC-555): when each workload's bundle is built and sent.

* **On change.** Each workload a change affects (the cluster reader's
  ChangeEvent, a sidecar report the intake kept, a report that expired) is
  built 10 seconds after its last change (DEBOUNCE_SECONDS), so a rollout's
  burst of pod events gives one build.
* **On interval.** Every workload is built again `--interval` seconds after
  its last build, the liveness signal Rail Center's missed-scan check reads.
* **What is sent** is the build's decision (bundle.py): a new workload whose
  pods have the sidecar is held until its first report, and one with sidecar
  pods and no current report is not sent. A workload with no labeled pod
  left is forgotten, here and by the delivery (`forget`: its waiting retry
  and kept bytes), so nothing is sent for it again.
* **Stale copy.** A workload isn't built while the reader's copy of its
  namespace is older than two intervals (or not listed yet): its bundle
  would describe pods that may be gone. It stays due, and is built once the
  copy is current again.
* **At most 4 at a time** (MAX_DELIVERIES), one per workload: a workload
  changed while its build is running is built again after it.
* **On SIGTERM** nothing more starts (stop), and gke_scan.main waits for the
  builds and posts in flight up to the intake's 10-second grace (drain).
  Each build runs on a daemon thread, so one past the grace is abandoned and
  doesn't hold the process open past the pod's termination grace.

Each tick also expires reports (reports.py): one past two sidecar intervals,
or whose pod is gone, marks its workload changed, so a sidecar silent for two
intervals stops that workload's delivery.

What a delivery does with Rail Center's answer (dedupe, retries, backoff) is
RC-556's; here each build is logged in one line. Like the other
central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import sys
import threading
import time
from typing import Any, Callable, Iterable

DEBOUNCE_SECONDS = 10.0
MAX_DELIVERIES = 4
TICK_SECONDS = 1.0


def log(message: str) -> None:
    print(f"gke-scan: scheduler: {message}", file=sys.stderr, flush=True)


class Scheduler:
    def __init__(self, build: Callable[[str], Any], deliver: Callable[[str, bytes], Any],
                 copy_age: Callable[[str], float | None], interval: float,
                 expire: Callable[[], Any] | None = None, debounce: float = DEBOUNCE_SECONDS,
                 max_deliveries: int = MAX_DELIVERIES, clock: Callable[[], float] = time.time,
                 submit: Callable[[Callable[[], None]], Any] | None = None,
                 log: Callable[[str], None] = log, events: Callable[..., None] | None = None,
                 forget: Callable[[str], Any] | None = None):
        self.build = build
        self.deliver = deliver
        # RC-556: a gone workload's waiting retry and kept bytes go too (Delivery.forget).
        self.forget = forget or (lambda workload: None)
        self.copy_age = copy_age
        self.interval = interval
        self.expire = expire or (lambda: None)
        self.debounce = debounce
        self.max_deliveries = max_deliveries
        self.clock = clock
        self.log = log
        # RC-556: each build as a structured `build` event (telemetry.py) in
        # place of its text line, when given; the delivery logs its own.
        self.events = events
        # A thread per build: at most max_deliveries run at once (_running).
        self._submit = submit or (lambda job: threading.Thread(target=job, name="gke-scan-build", daemon=True).start())
        self._lock = threading.Lock()
        self._due: dict[str, float] = {}
        self._last: dict[str, float] = {}
        self._running: set[str] = set()
        self._stale: set[str] = set()
        self.counts: dict[str, int] = {}
        self._stop = threading.Event()

    # ── input ──

    def changed(self, workloads: Iterable[str]) -> None:
        """Build each workload DEBOUNCE_SECONDS after its last change."""
        due = self.clock() + self.debounce
        with self._lock:
            for workload in workloads:
                self._due[workload] = due

    # ── the loop ──

    def due(self, now: float) -> list[str]:
        """The workloads due now: changed and settled, or past their interval."""
        with self._lock:
            ready = {w: at for w, at in self._due.items() if at <= now}
            for workload, last in self._last.items():
                if workload not in self._due and last + self.interval <= now:
                    ready.setdefault(workload, last + self.interval)
            return sorted(ready, key=lambda w: (ready[w], w))

    def tick(self) -> list[str]:
        """Expire reports, then start the due builds the limit allows; the
        workloads started."""
        try:
            self.expire()
        except Exception as exc:  # noqa: BLE001 - a sweep's trouble never stops the builds
            self.log(f"expiring reports failed: {exc}")
        now = self.clock()
        started = []
        for workload in self.due(now):
            namespace = workload.partition("/")[0]
            age = self.copy_age(namespace)
            if age is None or age > 2 * self.interval:
                if namespace not in self._stale:
                    self._stale.add(namespace)
                    self.log(f"{namespace}: the cluster copy is " + (
                        "not listed yet" if age is None else f"{int(age)}s old, past two intervals")
                        + "; its workloads aren't sent until it is current")
                continue
            if namespace in self._stale:
                self._stale.discard(namespace)
                self.log(f"{namespace}: the cluster copy is current again")
            with self._lock:
                if self._stop.is_set():
                    break
                if workload in self._running:
                    continue
                if len(self._running) >= self.max_deliveries:
                    break
                self._running.add(workload)
                self._due.pop(workload, None)
                self._last[workload] = now
            started.append(workload)
            self._submit(lambda w=workload: self._run(w))
        return started

    def _run(self, workload: str) -> None:
        try:
            outcome = self.build(workload)
            self._count(outcome.action)
            if outcome.action == "gone":
                with self._lock:
                    self._last.pop(workload, None)
                self.forget(workload)
            if self.events is not None:
                self.events("build", workload=workload, action=outcome.action, detail=outcome.detail,
                            pods=outcome.pods, no_sidecar=outcome.no_sidecar, statuses=dict(outcome.statuses))
                if outcome.action == "send":
                    self.deliver(workload, outcome.data)
                return
            line = (f"{workload}: {outcome.action} ({outcome.detail}); {outcome.pods} pod(s), "
                    f"{outcome.no_sidecar} without the sidecar")
            if outcome.statuses:
                line += "; " + ", ".join(f"{n} {s}" for s, n in sorted(outcome.statuses.items()))
            if outcome.action == "send":
                answer = self.deliver(workload, outcome.data)
                line += f"; rail center answered {getattr(answer, 'status', answer)}"
            self.log(line)
        except Exception as exc:  # noqa: BLE001 - one workload's failure never stops the others
            self._count("error")
            if self.events is not None:
                self.events("build", workload=workload, action="error", detail=f"{exc.__class__.__name__}: {exc}")
            else:
                self.log(f"{workload}: the build failed: {exc.__class__.__name__}: {exc}")
        finally:
            with self._lock:
                self._running.discard(workload)

    def _count(self, action: str) -> None:
        with self._lock:
            self.counts[action] = self.counts.get(action, 0) + 1

    def running(self) -> int:
        with self._lock:
            return len(self._running)

    def run(self) -> None:
        """Tick every second until stop()."""
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001
                self.log(f"tick failed: {exc}")
            self._stop.wait(TICK_SECONDS)

    def start(self) -> threading.Thread:
        thread = threading.Thread(target=self.run, name="gke-scan-scheduler", daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        """Start nothing more; builds already running carry on (drain)."""
        self._stop.set()

    def drain(self, grace: float, clock: Callable[[], float] = time.monotonic,
              sleep: Callable[[float], None] = time.sleep) -> int:
        """Wait up to `grace` seconds for the builds and posts in flight; how
        many are left, abandoned with the process."""
        deadline = clock() + grace
        while self.running() and clock() < deadline:
            sleep(0.05)
        return self.running()
