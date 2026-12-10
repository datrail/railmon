"""gke-scan's delivery of each workload's bundle to Rail Center (RC-556).

The scheduler (scheduler.py) hands each bundle it builds to `Delivery.deliver`,
which posts it with gke-scan's credential (gke_scan.make_poster) and decides
what to do with Rail Center's answer:

| Answer | What happens |
|---|---|
| 2xx | Accepted. The bytes and their content hash are kept (below) |
| 429, 5xx, no answer | Retried: 5 seconds after the first failure, doubling with +/-20% jitter up to 5 minutes, never sooner than a `Retry-After` (up to an hour), the sidecar reporter's backoff (RC-513). One bundle per workload waits: a newer build replaces the waiting one and goes at its time |
| 401, 403 | gke-scan's credential refused: tried again once per interval, not on every build. The latest bundle waits for then |
| 409 | The bundle_id was used before: the kept bytes are dropped, so the next post is the fresh bundle, with its own bundle_id. When the kept bytes were what got 409, the fresh bundle goes at once |
| 413, 422, a redirect, another 4xx | Final for that content: the same content isn't posted again for an interval (a fix on Rail Center's side is picked up then), and a change to it goes at once |

**Duplicates.** The content hash leaves out `bundle_id` and `collected_at`
(evidence_bundle.content_fingerprint). When a build's hash matches the last
accepted one, the bytes accepted then are posted again, byte for byte, so
Rail Center answers duplicate and the agent's last-seen time moves on, which
is what the interval's resend is for. The bytes and hash are kept in
`--state-dir` (the chart's emptyDir at /var/lib/gke-scan), one pair of files
per workload, so a restarted gke-scan still sends a duplicate. They take at
most STATE_MAX_BYTES there (768 MiB, under the chart's 1Gi emptyDir, which
the kubelet would evict gke-scan for passing); past it, and without a
writable state dir, a workload's bundle is kept in memory only, and its
first bundle after a restart is sent as new.

**Gone workloads.** When a build finds no labeled pod left (`gone`), the
scheduler calls `forget`: the bundle waiting for a retry is dropped, the kept
files are removed from the state dir, and a post in flight then is neither
kept nor retried. Nothing is sent for the workload again until it comes back.

Retries run on the delivery's own thread (`start`), so a backoff never holds
up a build. The modules a delivery uses (the sidecar reporter's backoff and
evidence_bundle) are loaded when `Delivery` is made, on that thread: each is
loaded by path and put in sys.modules before it runs, so a build or retry
thread loading one meanwhile would get it half loaded (as bundle.preload
avoids for a build). An attempt that raises still clears its workload's
in-flight mark and keeps its bundle waiting for an interval, and a retry
that raises doesn't stop the others in the same tick. Each answer is one event, `delivery` (telemetry.py): the
workload, the status, whether it was a duplicate, and when it's tried again.

Like the other central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import random
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
SCAN_DIR = HERE.parent.parent
DEFAULT_STATE_DIR = "/var/lib/gke-scan"
# What the kept bundles may take on disk. The chart's emptyDir is 1Gi, and a
# pod whose emptyDir passes its sizeLimit is evicted, so past this a
# workload's bundle is kept in memory only.
STATE_MAX_BYTES = 768 * 1024 * 1024
TICK_SECONDS = 1.0

ACCEPTED, DUPLICATE, WAITING, RETRYING, REFUSED, HELD, DROPPED = (
    "accepted", "duplicate", "waiting", "retrying", "refused", "held", "dropped")


def _load(name: str, path: Path) -> ModuleType:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def reporter() -> ModuleType:
    """The sidecar reporter's backoff (RC-513), shared rather than copied."""
    return _load("gke_sidecar_reporter", SCAN_DIR / "gke" / "sidecar" / "reporter.py")


def content_hash(data: bytes) -> str:
    """The bundle's content hash, as Rail Center's duplicate check sees it."""
    evidence = _load("evidence_bundle", SCAN_DIR / "evidence_bundle.py")
    return evidence.content_fingerprint(json.loads(data))


@dataclass
class Result:
    """What became of one bundle. `status` is Rail Center's (None: no answer,
    or not posted); `outcome` one of the names above."""

    workload: str
    outcome: str
    status: int | None = None
    duplicate: bool = False
    retry_in: float | None = None
    detail: str = ""


@dataclass
class _State:
    sent_hash: str | None = None
    sent_data: bytes | None = None
    loaded: bool = False
    pending: tuple[bytes, str] | None = None  # the latest bundle waiting, and its hash
    due: float | None = None                   # when it may go
    failures: int = 0
    refused: dict[str, float] = field(default_factory=dict)  # content hash -> not before
    in_flight: bool = False
    disk_bytes: int = 0                         # what its files take in the state dir


class Delivery:
    def __init__(self, post: Callable[[str, bytes], Any], interval: float, state_dir: str | None = DEFAULT_STATE_DIR,
                 clock: Callable[[], float] = time.time, rand: Callable[[], float] = random.random,
                 event: Callable[..., None] | None = None, max_bytes: int = STATE_MAX_BYTES):
        self.post = post
        self.interval = interval
        self.clock = clock
        self.rand = rand
        self.event = event or (lambda kind, **fields: None)
        self._lock = threading.Lock()
        self._states: dict[str, _State] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.max_bytes = max_bytes
        # Loaded here, on the thread that makes the Delivery, never on a build's or the retries'.
        self._reporter = reporter()
        _load("evidence_bundle", SCAN_DIR / "evidence_bundle.py")  # content_hash's
        self.state_dir = self._usable(state_dir)
        # What every file there takes now, a restart's included.
        self._disk_bytes = sum(p.stat().st_size for p in self.state_dir.iterdir() if p.is_file()) \
            if self.state_dir is not None else 0

    # ── the kept bytes ──

    def _usable(self, state_dir: str | None) -> Path | None:
        if not state_dir:
            return None
        path = Path(state_dir)
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = tempfile.NamedTemporaryFile(dir=path, prefix=".probe-", delete=True)
            probe.close()
            return path
        except OSError as exc:
            self.event("delivery_state", state_dir=str(path), kept="memory",
                       detail=f"can't write it ({exc.__class__.__name__}): the last accepted bundles are kept "
                              "in memory only, so a restart sends each as new")
            return None

    def _files(self, workload: str) -> tuple[Path, Path] | None:
        if self.state_dir is None:
            return None
        name = hashlib.sha256(workload.encode()).hexdigest()[:40]
        return self.state_dir / f"{name}.bundle", self.state_dir / f"{name}.json"

    def _load_state(self, workload: str, state: _State) -> None:
        state.loaded = True
        files = self._files(workload)
        if files is None:
            return
        data_file, meta_file = files
        try:
            meta = json.loads(meta_file.read_text())
            data = data_file.read_bytes()
        except (OSError, ValueError):
            return
        # The kept bytes count only if they are what the meta says, for this workload.
        state.disk_bytes = len(data) + len(meta_file.read_bytes())
        if isinstance(meta, dict) and meta.get("workload") == workload and \
                meta.get("sha256") == hashlib.sha256(data).hexdigest() and isinstance(meta.get("hash"), str):
            state.sent_hash, state.sent_data = meta["hash"], data

    def _keep(self, workload: str, state: _State, data: bytes, digest: str) -> None:
        state.sent_hash, state.sent_data = digest, data
        files = self._files(workload)
        if files is None:
            return
        data_file, meta_file = files
        meta = json.dumps({"workload": workload, "hash": digest, "sha256": hashlib.sha256(data).hexdigest(),
                           "accepted_at": self.clock()}).encode()
        size = len(data) + len(meta)
        if self._disk_bytes - state.disk_bytes + size > self.max_bytes:
            self._unlink(state, files)
            self.event("delivery_state", workload=workload, kept="memory",
                       detail=f"the kept bundles would pass {self.max_bytes} bytes on disk: this one is kept in "
                              "memory only, and is sent as new after a restart")
            return
        try:
            # The new tmp files count against the cap until the old ones are replaced.
            for path, content in ((data_file, data), (meta_file, meta)):
                tmp = path.with_suffix(path.suffix + ".tmp")
                tmp.write_bytes(content)
                os.replace(tmp, path)
            self._disk_bytes += size - state.disk_bytes
            state.disk_bytes = size
        except OSError as exc:
            self._unlink(state, files)
            self.event("delivery_state", workload=workload, kept="memory",
                       detail=f"keeping the accepted bundle failed ({exc.__class__.__name__})")

    def _unlink(self, state: _State, files: tuple[Path, Path] | None) -> None:
        for path in files or ():
            for each in (path, path.with_suffix(path.suffix + ".tmp")):
                try:
                    each.unlink()
                except OSError:
                    pass
        self._disk_bytes -= state.disk_bytes
        state.disk_bytes = 0

    def _forget(self, workload: str, state: _State) -> None:
        state.sent_hash = state.sent_data = None
        self._unlink(state, self._files(workload))

    def _state(self, workload: str) -> _State:
        state = self._states.get(workload)
        if state is None:
            state = self._states[workload] = _State()
        if not state.loaded:
            self._load_state(workload, state)
        return state

    # ── delivering ──

    def deliver(self, workload: str, data: bytes) -> Result:
        """Post a new build's bundle now, or keep it as the one waiting."""
        digest = content_hash(data)
        now = self.clock()
        with self._lock:
            state = self._state(workload)
            not_before = state.refused.get(digest)
            if not_before is not None and now < not_before:
                result = Result(workload, REFUSED, detail="Rail Center refused this content; not posted again until "
                                                          "the content changes or an interval has passed")
                self._emit(result)
                return result
            if state.in_flight or (state.due is not None and now < state.due):
                replaced = state.pending is not None
                state.pending = (data, digest)
                if state.due is None:
                    state.due = now
                result = Result(workload, WAITING, retry_in=max(0.0, state.due - now),
                                detail="replaced the bundle waiting" if replaced else "waits for the one in flight")
                self._emit(result)
                return result
            state.in_flight = True
            state.pending, state.due = None, None
        return self._attempt(workload, data, digest, state)

    def _attempt(self, workload: str, data: bytes, digest: str, state: _State) -> Result:
        """Post for `state`, the workload's state when the post was decided; if
        `forget` has dropped it since, nothing is posted, kept or retried. If it
        raises, the workload isn't left in flight: its bundle waits an interval."""
        try:
            return self._post_once(workload, data, digest, state)
        except Exception:
            with self._lock:
                state.in_flight = False
                if self._states.get(workload) is state and state.pending is None:
                    state.pending, state.due = (data, digest), self.clock() + self.interval
            raise

    def _post_once(self, workload: str, data: bytes, digest: str, state: _State) -> Result:
        with self._lock:
            if self._states.get(workload) is not state:
                return self._gone(workload)
            duplicate = state.sent_hash == digest and state.sent_data is not None
            body = state.sent_data if duplicate else data
        try:
            answer = self.post(workload, body)
        except Exception as exc:  # noqa: BLE001 - a post that raised is one with no answer
            answer = None
            detail = f"{exc.__class__.__name__}"
        else:
            detail = getattr(answer, "detail", "") or ""
        status = getattr(answer, "status", None)
        retry_after = getattr(answer, "retry_after", None)
        now = self.clock()
        again: tuple[bytes, str] | None = None
        with self._lock:
            state.in_flight = False
            if self._states.get(workload) is not state:
                return self._gone(workload, status)
            if status is not None and 200 <= status <= 299:
                said_duplicate = _says_duplicate(getattr(answer, "body", b""))
                self._keep(workload, state, body, digest)
                state.failures = 0
                state.refused.pop(digest, None)
                result = Result(workload, DUPLICATE if (duplicate or said_duplicate) else ACCEPTED, status,
                                duplicate=duplicate or said_duplicate)
                if state.pending is not None:
                    state.due = now  # a newer build came in while this was in flight
            elif self._reporter.is_retryable(status):
                state.failures += 1
                wait = self._reporter.backoff_delay(state.failures, self.rand)
                asked = self._reporter.parse_retry_after(retry_after, now)
                if asked is not None:
                    wait = max(wait, asked)
                if state.pending is None:
                    state.pending = (data, digest)
                state.due = now + wait
                result = Result(workload, RETRYING, status, duplicate, retry_in=wait,
                                detail=detail or f"Rail Center answered {status}")
            elif status in (401, 403):
                if state.pending is None:
                    state.pending = (data, digest)
                state.failures = 0
                state.due = now + self.interval
                result = Result(workload, HELD, status, duplicate, retry_in=self.interval,
                                detail="Rail Center refused gke-scan's credential: tried again once an interval")
            elif status == 409:
                self._forget(workload, state)
                state.failures = 0
                result = Result(workload, DROPPED, status, duplicate,
                                detail="the bundle_id was used before: the kept bundle is dropped, and the next "
                                       "post is the fresh one, with its own bundle_id")
                if duplicate and body != data:
                    again = (data, digest)
                    state.in_flight = True
            else:
                state.refused[digest] = now + self.interval
                state.failures = 0
                if state.pending is not None and state.pending[1] == digest:
                    state.pending, state.due = None, None
                elif state.pending is not None:
                    state.due = now  # newer content came in while this was in flight
                result = Result(workload, REFUSED, status, duplicate,
                                detail=detail or f"Rail Center answered {status}: final for this content")
        self._emit(result)
        if again is not None:
            return self._attempt(workload, *again, state)
        return result

    def _gone(self, workload: str, status: int | None = None) -> Result:
        return Result(workload, DROPPED, status, detail="the workload is gone: not kept, not retried")

    def forget(self, workload: str) -> None:
        """The workload has no labeled pod left (the scheduler's `gone`): drop
        its waiting bundle and its kept bytes, here and in the state dir."""
        with self._lock:
            state = self._states.pop(workload, None)
            files = self._files(workload)
            # What its files take on disk, whether or not this run has read them.
            paths = [each for path in files or () for each in (path, path.with_suffix(path.suffix + ".tmp"))]
            held = sum(path.stat().st_size for path in paths if path.is_file())
            if state is None and not held:
                return
            dropped = state is not None and state.pending is not None
            self._unlink(_State(disk_bytes=held), files)
        self.event("delivery_state", workload=workload, kept="none",
                   detail="the workload is gone: its kept bundle is removed"
                          + (", and the bundle waiting for a retry is dropped" if dropped else ""))

    def _emit(self, result: Result) -> None:
        self.event("delivery", workload=result.workload, outcome=result.outcome, status=result.status,
                   duplicate=result.duplicate,
                   **({"retry_in": round(result.retry_in, 1)} if result.retry_in is not None else {}),
                   **({"detail": result.detail} if result.detail else {}))

    # ── retries ──

    def tick(self) -> list[Result]:
        """Post each waiting bundle whose time has come, one workload at a time."""
        now = self.clock()
        ready = []
        with self._lock:
            for workload, state in self._states.items():
                if state.pending is not None and not state.in_flight and state.due is not None and state.due <= now:
                    data, digest = state.pending
                    state.pending, state.due, state.in_flight = None, None, True
                    ready.append((workload, data, digest, state))
        results = []
        for workload, data, digest, state in ready:
            try:
                results.append(self._attempt(workload, data, digest, state))
            except Exception as exc:  # noqa: BLE001 - one workload's trouble never strands the others in flight
                self.event("delivery_error", workload=workload, detail=f"{exc.__class__.__name__}: {exc}")
        return results

    def waiting(self) -> int:
        with self._lock:
            return sum(1 for state in self._states.values() if state.pending is not None)

    def in_flight(self) -> int:
        with self._lock:
            return sum(1 for state in self._states.values() if state.in_flight)

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - a retry's trouble never stops the others
                self.event("delivery_error", detail=f"{exc.__class__.__name__}: {exc}")
            self._stop.wait(TICK_SECONDS)

    def start(self) -> threading.Thread:
        self._thread = threading.Thread(target=self.run, name="gke-scan-delivery", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        self._stop.set()


def _says_duplicate(body: Any) -> bool:
    try:
        answer = json.loads(body or b"{}")
    except (ValueError, TypeError):
        return False
    return isinstance(answer, dict) and (answer.get("duplicate") is True or answer.get("status") == "duplicate")
