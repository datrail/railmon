"""gke-scan's logs, metrics and health (RC-556).

**Logs.** Every line gke-scan writes to stderr is one JSON object:
`{"time", "component": "gke-scan", "event", ...}`. The events:

| Event | When | Fields |
|---|---|---|
| `list` | a kind listed again (at start, every interval, after a 410) | `stream`, `kept`, `changed` |
| `watch` | a watch started again (the API server ends each after 5 minutes) | `stream`, `restarts` |
| `stream_error` | a list or watch failed | `stream`, `detail` |
| `build` | a workload built | `workload`, `action`, `detail`, `pods`, `no_sidecar`, `statuses` (how many ANSWERED, PARTIAL, BLIND, ...) |
| `delivery` | Rail Center's answer (delivery.py) | `workload`, `outcome`, `status`, `duplicate`, `retry_in` |
| `intake`, `scheduler`, `reader`, ... | anything else a part says | `message` |

What goes in a line is names, keys, counts and statuses. Free text (a
message, an error's detail) goes through the scanner's `redact_url` for each
URL in it (userinfo and query dropped, key-shaped segments redacted) and
`redact_text` for the rest, and a bearer token is never written whatever the
text says, so a log holds no token, env value, credential-carrying URL or
spec content.

**Metrics.** `/metrics` on `--metrics-listen` (0.0.0.0:9090), in Prometheus'
text format:

| Metric | What |
|---|---|
| `gke_scan_workloads_covered` | workloads whose latest bundle Rail Center accepted, or answered duplicate |
| `gke_scan_pods_without_sidecar` | agent pods with no scan sidecar, over the workloads' latest builds |
| `gke_scan_workloads_waiting_for_report` | workloads with sidecar pods and no current report, so not sent |
| `gke_scan_builds_total{action}` | builds, by what was decided (send, hold, skip, gone, invalid) |
| `gke_scan_deliveries_total{status,outcome}` | Rail Center's answers (`none`: no answer), by status and what became of the bundle |
| `gke_scan_deliveries_waiting` | bundles waiting for a retry |
| `gke_scan_last_accepted_timestamp_seconds` | when Rail Center last accepted a bundle |
| `gke_scan_lists_total{kind}`, `gke_scan_watch_restarts_total{kind}` | the cluster reader's lists and watch restarts |
| `gke_scan_stream_errors_total{kind}` | the cluster reader's failed lists and watches |
| `gke_scan_registry_reads_total{kind,result,cache}` | images and MCP server sources asked of the registry reader, by result (`ok` or the reason, such as PRIVATE_STORE) and whether the answer came from its cache (`hit`) or the registry (`miss`) |

**Health.** `/healthz` answers 200 while the scheduler's loop has run in the
last 2 minutes (HEALTHY_WITHIN), else 503, so a stuck gke-scan is restarted.
`/readyz` answers 200 once every kind in every enrolled namespace has been
listed, and stays so: a later failed watch doesn't take gke-scan out of its
Service, since the intake still answers. Both, and `/metrics`, are plain HTTP
inside the cluster; the chart lets the kubelet and its `metricsFrom` peers
reach them.

Like the other central_service modules, it uses only the standard library.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, TextIO

HEALTHY_WITHIN = 120.0
DEFAULT_METRICS_LISTEN = "0.0.0.0:9090"
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+")
_ACCEPTED = ("accepted", "duplicate")


class Telemetry:
    def __init__(self, redact: Callable[[str], str] | None = None, stream: TextIO | None = None,
                 redact_url: Callable[[str], str | None] | None = None,
                 clock: Callable[[], float] = time.time, monotonic: Callable[[], float] = time.monotonic):
        self.redact = redact or (lambda text: text)
        self.redact_url = redact_url
        self.stream = stream
        self.clock = clock
        self.monotonic = monotonic
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self.counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._latest: dict[str, dict[str, Any]] = {}   # workload -> its latest build
        self._delivered: dict[str, bool] = {}          # workload -> its latest bundle accepted
        self.last_accepted: float | None = None
        self.heartbeat_at = monotonic()
        self._ready = False
        self.ready_check: Callable[[], bool] = lambda: True
        self.extra: list[Callable[[], list[tuple[str, dict[str, str], float]]]] = []

    # ── logs ──

    def _clean(self, value: Any) -> Any:
        if isinstance(value, str):
            if self.redact_url is not None:
                value = _URL.sub(lambda m: self.redact_url(m.group(0)) or "[redacted URL]", value)
            return _BEARER.sub(r"\1 [redacted]", self.redact(value))
        if isinstance(value, dict):
            return {str(k): self._clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._clean(v) for v in value]
        return value

    def event(self, event: str, **fields: Any) -> None:
        """One JSON line, and the metrics it moves."""
        self._count(event, fields)
        line = {"time": datetime.fromtimestamp(self.clock(), timezone.utc).isoformat().replace("+00:00", "Z"),
                "component": "gke-scan", "event": event, **self._clean(fields)}
        text = json.dumps(line, ensure_ascii=False, default=str)
        with self._write_lock:
            stream = self.stream or sys.stderr
            stream.write(text + "\n")
            stream.flush()

    def logger(self, component: str) -> Callable[[str], None]:
        """A part's text log, as `component` events with a `message`."""
        return lambda message: self.event(component, message=message)

    # ── metrics ──

    def _inc(self, name: str, labels: dict[str, Any], by: float = 1.0) -> None:
        key = (name, tuple(sorted((k, str(v)) for k, v in labels.items())))
        self.counters[key] = self.counters.get(key, 0.0) + by

    def _count(self, event: str, fields: dict[str, Any]) -> None:
        with self._lock:
            if event == "list":
                self._inc("gke_scan_lists_total", {"kind": fields.get("kind", "")})
            elif event == "watch":
                if fields.get("restarts", 0):
                    self._inc("gke_scan_watch_restarts_total", {"kind": fields.get("kind", "")})
            elif event == "stream_error":
                self._inc("gke_scan_stream_errors_total", {"kind": fields.get("kind", "")})
            elif event == "build":
                workload = fields.get("workload", "")
                self._inc("gke_scan_builds_total", {"action": fields.get("action", "")})
                if fields.get("action") == "gone":
                    self._latest.pop(workload, None)
                    self._delivered.pop(workload, None)
                else:
                    self._latest[workload] = fields
                    if fields.get("action") != "send":
                        self._delivered[workload] = False
            elif event == "delivery":
                outcome = fields.get("outcome", "")
                if fields.get("status") is not None or outcome in ("retrying", "held", "refused", "dropped",
                                                                    "accepted", "duplicate"):
                    status = fields.get("status")
                    self._inc("gke_scan_deliveries_total",
                              {"status": "none" if status is None else status, "outcome": outcome})
                if outcome in _ACCEPTED:
                    self._delivered[fields.get("workload", "")] = True
                    self.last_accepted = self.clock()
                elif outcome in ("refused", "dropped", "held"):
                    self._delivered[fields.get("workload", "")] = False

    def gauges(self) -> list[tuple[str, dict[str, str], float]]:
        with self._lock:
            latest = list(self._latest.values())
            covered = sum(1 for workload, ok in self._delivered.items() if ok and workload in self._latest)
            last = self.last_accepted
        found = [
            ("gke_scan_workloads_covered", {}, float(covered)),
            ("gke_scan_pods_without_sidecar", {}, float(sum(int(b.get("no_sidecar") or 0) for b in latest))),
            ("gke_scan_workloads_waiting_for_report", {},
             float(sum(1 for b in latest if b.get("action") == "hold"
                       and int(b.get("no_sidecar") or 0) < int(b.get("pods") or 0)))),
        ]
        if last is not None:
            found.append(("gke_scan_last_accepted_timestamp_seconds", {}, last))
        for more in self.extra:
            found.extend(more())
        return found

    def render(self) -> str:
        """Every metric, in Prometheus' text format."""
        with self._lock:
            counters = dict(self.counters)
        series: dict[str, list[tuple[dict[str, str], float]]] = {}
        kinds: dict[str, str] = {}
        for (name, labels), value in counters.items():
            series.setdefault(name, []).append((dict(labels), value))
            kinds[name] = "counter"
        for name, labels, value in self.gauges():
            series.setdefault(name, []).append((labels, value))
            kinds.setdefault(name, "counter" if name.endswith("_total") else "gauge")
        lines = []
        for name in sorted(series):
            lines.append(f"# TYPE {name} {kinds[name]}")
            for labels, value in sorted(series[name], key=lambda item: sorted(item[0].items())):
                label_text = ",".join(f'{k}="{_escape(v)}"' for k, v in sorted(labels.items()))
                lines.append(f"{name}{{{label_text}}} {_number(value)}" if label_text else f"{name} {_number(value)}")
        return "\n".join(lines) + "\n"

    # ── health ──

    def heartbeat(self) -> None:
        self.heartbeat_at = self.monotonic()

    def healthy(self) -> bool:
        return self.monotonic() - self.heartbeat_at < HEALTHY_WITHIN

    def ready(self) -> bool:
        """True once the readiness check has passed; it stays true after."""
        if not self._ready and self.ready_check():
            self._ready = True
        return self._ready


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


class _Handler(BaseHTTPRequestHandler):
    server: "HealthServer"
    protocol_version = "HTTP/1.1"
    server_version = "gke-scan"
    sys_version = ""
    timeout = 10.0

    def log_message(self, format: str, *args: Any) -> None:  # probes every 10 seconds aren't worth a line
        return

    def _send(self, status: int, body: str, content_type: str = "text/plain; charset=utf-8") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:
        telemetry = self.server.telemetry
        path = self.path.split("?", 1)[0]
        if path == "/metrics":
            self._send(200, telemetry.render(), "text/plain; version=0.0.4; charset=utf-8")
        elif path == "/healthz":
            ok = telemetry.healthy()
            self._send(200 if ok else 503, "ok\n" if ok else f"the main loop hasn't run for {HEALTHY_WITHIN:g}s\n")
        elif path == "/readyz":
            ok = telemetry.ready()
            self._send(200 if ok else 503, "ok\n" if ok else "not every kind has been listed yet\n")
        else:
            self._send(404, "not found\n")

    do_HEAD = do_GET


class HealthServer(ThreadingHTTPServer):
    """/metrics, /healthz and /readyz, plain HTTP, on its own port."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], telemetry: Telemetry):
        super().__init__(address, _Handler)
        self.telemetry = telemetry

    def start(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, name="gke-scan-health", daemon=True)
        thread.start()
        return thread
