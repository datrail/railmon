"""RC-556: gke-scan's delivery dedupes and retries safely (delivery.py), and
says what it did in JSON lines, metrics and health endpoints (telemetry.py).

The ticket's exit criteria, against a fake Rail Center on loopback for 2xx,
duplicate, 401, 403, 409, 413, 422, 429 with Retry-After, 503 and 500,
through gke-scan's real post (gke_scan.make_poster):

* unchanged content is sent as a byte-identical duplicate, across a restart
  too (DuplicateTest);
* a newer build replaces a waiting one (RetryTest);
* a redirect is not followed (FinalAnswerTest);
* metrics show the expected values, and readiness flips after the first
  lists (TelemetryTest);
* a log scan over a full run finds no token or secret, and SIGTERM exits
  within 10 seconds (EntryPointTest, the real gke_scan.py against a fake
  Kubernetes API and a Rail Center that never answers).
"""

from __future__ import annotations

import io
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.error import HTTPError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "tools" / "scan"
CENTRAL = SCAN / "gke" / "central_service"
sys.path.insert(0, str(SCAN))


def _load(name: str, path: Path):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


scanner = _load("scan_agent_environment", SCAN / "scan_agent_environment.py")
gke_scan = _load("gke_scan_entry_rc556", CENTRAL / "gke_scan.py")
delivery_mod = gke_scan.delivery_module()
telemetry_mod = gke_scan.telemetry_module()
reader_mod = gke_scan.reader_module()

CENTER_TOKEN = "center-credential-of-gke-scan-0123456789"
WORKLOAD = "agents/agent"


def bundle(content: str = "one", bundle_id: str | None = None) -> bytes:
    """A bundle as the builder renders it; `content` stands for what it says."""
    return json.dumps({
        "bundle_version": 1, "bundle_id": bundle_id or str(uuid.uuid4()), "host_id": "gke-test",
        "sandbox_name": WORKLOAD, "collected_at": f"2026-12-01T10:{uuid.uuid4().int % 60:02d}:00Z",
        "rule_pack_version": 19, "inputs_attempted": {}, "attestations": [],
        "attributes": {"harness_identity": {"value": content, "status": "ANSWERED", "tier": "declared",
                                            "authored_by": "subject"}},
    }, separators=(",", ":")).encode() + b"\n"


class FakeCenter:
    """Rail Center's register route: answers from a queue, then 202."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.answers: list[tuple[int, dict[str, str], bytes]] = []
        center = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                center.requests.append({"path": self.path, "body": data,
                                        "headers": {k.lower(): v for k, v in self.headers.items()}})
                status, headers, body = center.answers.pop(0) if center.answers else \
                    (202, {}, b'{"status": "accepted"}')
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def answer(self, status: int, body: bytes = b"{}", **headers: str) -> None:
        self.answers.append((status, headers, body))

    def bodies(self) -> list[bytes]:
        return [r["body"] for r in self.requests]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class DeliveryCase(unittest.TestCase):
    interval = 3600

    def setUp(self) -> None:
        env = mock.patch.dict(os.environ, {"RAIL_AUTH_MODE": "bearer", "RAIL_AUTH_TOKEN": CENTER_TOKEN})
        env.start()
        self.addCleanup(env.stop)
        self.center = FakeCenter()
        self.addCleanup(self.center.close)
        self.state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.state, True)
        self.clock = Clock()
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.delivery = self.make()

    def make(self, **kw: Any):
        return delivery_mod.Delivery(gke_scan.make_poster(self.center.url, timeout=5), self.interval,
                                     kw.pop("state_dir", str(self.state)), clock=self.clock, rand=lambda: 0.5,
                                     event=lambda kind, **fields: self.events.append((kind, fields)), **kw)


class DuplicateTest(DeliveryCase):
    def test_unchanged_content_is_resent_byte_for_byte(self):
        first = bundle("one")
        self.assertEqual(self.delivery.deliver(WORKLOAD, first).outcome, "accepted")
        again = bundle("one")  # a new build: another bundle_id and collected_at
        self.assertNotEqual(again, first)
        self.center.answer(200, b'{"status": "duplicate"}')
        result = self.delivery.deliver(WORKLOAD, again)
        self.assertEqual((result.outcome, result.status, result.duplicate), ("duplicate", 200, True))
        self.assertEqual(self.center.bodies(), [first, first])
        self.assertEqual(self.center.requests[1]["headers"]["authorization"], f"Bearer {CENTER_TOKEN}")

    def test_across_a_restart_too(self):
        first = bundle("one")
        self.delivery.deliver(WORKLOAD, first)
        restarted = self.make()
        restarted.deliver(WORKLOAD, bundle("one"))
        self.assertEqual(self.center.bodies(), [first, first])
        self.assertEqual(len(list(self.state.iterdir())), 2, "one bundle and its meta file per workload")

    def test_changed_content_is_sent_as_it_is(self):
        self.delivery.deliver(WORKLOAD, bundle("one"))
        changed = bundle("two")
        self.assertEqual(self.delivery.deliver(WORKLOAD, changed).outcome, "accepted")
        self.assertEqual(self.center.bodies()[-1], changed)
        restarted = self.make()
        restarted.deliver(WORKLOAD, bundle("two"))
        self.assertEqual(self.center.bodies()[-1], changed, "the newest accepted bytes are what's kept")

    def test_kept_bytes_for_another_workload_or_tampered_are_ignored(self):
        self.delivery.deliver(WORKLOAD, bundle("one"))
        for path in self.state.glob("*.bundle"):
            path.write_bytes(bundle("tampered"))
        restarted = self.make()
        fresh = bundle("one")
        restarted.deliver(WORKLOAD, fresh)
        self.assertEqual(self.center.bodies()[-1], fresh)

    def test_without_a_writable_state_dir_it_keeps_them_in_memory(self):
        blocked = self.state / "file"
        blocked.write_text("not a directory")
        delivery = self.make(state_dir=str(blocked / "state"))
        self.assertIsNone(delivery.state_dir)
        self.assertEqual(self.events[-1][0], "delivery_state")
        first = bundle("one")
        delivery.deliver(WORKLOAD, first)
        delivery.deliver(WORKLOAD, bundle("one"))
        self.assertEqual(self.center.bodies(), [first, first])

    def test_past_the_disk_cap_a_bundle_is_kept_in_memory_only(self):
        delivery = self.make(max_bytes=200)
        first = bundle("one" * 100)
        delivery.deliver(WORKLOAD, first)
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertIn("kept in memory only", self.events[-2][1]["detail"])
        delivery.deliver(WORKLOAD, bundle("one" * 100))
        self.assertEqual(self.center.bodies(), [first, first])


class RetryTest(DeliveryCase):
    def test_429_503_500_and_no_answer_are_retried_with_backoff_and_retry_after(self):
        for status, headers, wait in ((429, {"Retry-After": "30"}, 30.0), (503, {"Retry-After": "12"}, 12.0),
                                      (500, {}, 5.0)):
            with self.subTest(status=status):
                self.center.requests.clear()
                delivery = self.make(state_dir=None)
                self.center.answer(status, **headers)
                result = delivery.deliver(WORKLOAD, bundle(f"for {status}"))
                self.assertEqual((result.outcome, result.status, result.retry_in), ("retrying", status, wait))
                self.clock.now += wait - 1
                self.assertEqual(delivery.tick(), [])
                self.clock.now += 1
                self.assertEqual([r.outcome for r in delivery.tick()], ["accepted"])
                self.assertEqual(len(self.center.requests), 2)

    def test_the_backoff_doubles_up_to_five_minutes(self):
        delivery = self.make(state_dir=None)
        waits = []
        for _ in range(8):
            self.center.answer(503)
        result = delivery.deliver(WORKLOAD, bundle())
        waits.append(result.retry_in)
        for _ in range(7):
            self.clock.now += result.retry_in
            result = delivery.tick()[0]
            waits.append(result.retry_in)
        self.assertEqual(waits, [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0])

    def test_no_answer_is_retried(self):
        self.center.close()
        result = self.delivery.deliver(WORKLOAD, bundle())
        self.assertEqual((result.outcome, result.status), ("retrying", None))

    def test_a_newer_build_replaces_a_waiting_one(self):
        self.center.answer(503, **{"Retry-After": "30"})
        self.delivery.deliver(WORKLOAD, bundle("old"))
        self.assertEqual(self.delivery.deliver(WORKLOAD, bundle("newer")).outcome, "waiting")
        newest = bundle("newest")
        result = self.delivery.deliver(WORKLOAD, newest)
        self.assertEqual((result.outcome, result.detail), ("waiting", "replaced the bundle waiting"))
        self.assertEqual(len(self.center.requests), 1, "nothing posted before the Retry-After")
        self.clock.now += 30
        self.delivery.tick()
        self.assertEqual(self.center.bodies()[1:], [newest], "only the newest, once")
        self.assertEqual(self.delivery.waiting(), 0)

    def test_401_and_403_are_tried_again_once_an_interval(self):
        for status in (401, 403):
            with self.subTest(status=status):
                self.center.requests.clear()
                delivery = self.make(state_dir=None)
                self.center.answer(status)
                result = delivery.deliver(WORKLOAD, bundle("one"))
                self.assertEqual((result.outcome, result.retry_in), ("held", self.interval))
                latest = bundle("two")
                for _ in range(3):  # builds in the meantime don't post
                    self.clock.now += 600
                    delivery.deliver(WORKLOAD, latest)
                    delivery.tick()
                self.assertEqual(len(self.center.requests), 1)
                self.clock.now += self.interval - 1800
                delivery.tick()
                self.assertEqual(self.center.bodies()[1:], [latest])


class FinalAnswerTest(DeliveryCase):
    def test_413_and_422_are_final_for_that_content_for_an_interval(self):
        for status in (413, 422):
            with self.subTest(status=status):
                self.center.requests.clear()
                delivery = self.make(state_dir=None)
                self.center.answer(status, b'{"error": "no"}')
                self.assertEqual(delivery.deliver(WORKLOAD, bundle("bad")).outcome, "refused")
                self.assertEqual(delivery.deliver(WORKLOAD, bundle("bad")).outcome, "refused")
                self.assertEqual(len(self.center.requests), 1, "the same content isn't posted again")
                self.clock.now += 60
                delivery.deliver(WORKLOAD, bundle("good"))
                self.assertEqual(len(self.center.requests), 2, "changed content goes at once")
                self.clock.now += self.interval
                delivery.deliver(WORKLOAD, bundle("bad"))
                self.assertEqual(len(self.center.requests), 3, "and after an interval, it's tried again")

    def test_409_drops_the_kept_bytes_and_the_fresh_bundle_goes_with_its_own_bundle_id(self):
        first = bundle("one")
        self.delivery.deliver(WORKLOAD, first)
        self.center.answer(409, b'{"error": "bundle_id reused"}')
        fresh = bundle("one")
        result = self.delivery.deliver(WORKLOAD, fresh)
        self.assertEqual(result.outcome, "accepted")
        self.assertEqual(self.center.bodies(), [first, first, fresh])
        self.assertNotEqual(json.loads(fresh)["bundle_id"], json.loads(first)["bundle_id"])
        self.assertEqual(self.events[-2][1]["outcome"], "dropped")
        self.make().deliver(WORKLOAD, bundle("one"))
        self.assertEqual(self.center.bodies()[-1], fresh, "the fresh bytes are what's kept now")

    def test_a_409_on_a_new_bundle_isnt_resent(self):
        self.center.answer(409)
        self.assertEqual(self.delivery.deliver(WORKLOAD, bundle("one")).outcome, "dropped")
        self.assertEqual(len(self.center.requests), 1)
        self.assertEqual(self.delivery.waiting(), 0)

    def test_a_redirect_is_not_followed(self):
        self.center.answer(302, Location=self.center.url + "/elsewhere")
        result = self.delivery.deliver(WORKLOAD, bundle())
        self.assertEqual((result.outcome, result.status), ("refused", 302))
        self.assertEqual(len(self.center.requests), 1)

    def test_every_answer_the_ticket_names(self):
        expected = {200: "accepted", 201: "accepted", 202: "accepted", 401: "held", 403: "held", 409: "dropped",
                    413: "refused", 422: "refused", 429: "retrying", 500: "retrying", 503: "retrying"}
        for status, outcome in expected.items():
            with self.subTest(status=status):
                delivery = self.make(state_dir=None)
                self.center.answer(status)
                self.assertEqual(delivery.deliver(f"agents/w{status}", bundle(str(status))).outcome, outcome)
        self.center.answer(200, b'{"status": "duplicate"}')
        self.assertEqual(self.make(state_dir=None).deliver("agents/dup", bundle()).outcome, "duplicate")



class GoneTest(DeliveryCase):
    """A workload with no labeled pod left (the scheduler's `gone`) is forgotten."""

    def test_its_kept_bytes_leave_the_state_dir_across_a_restart_too(self):
        self.delivery.deliver(WORKLOAD, bundle("one"))
        self.delivery.deliver("agents/other", bundle("other"))
        self.assertEqual(len(list(self.state.iterdir())), 4)
        restarted = self.make()  # it hasn't read WORKLOAD's files
        restarted.forget(WORKLOAD)
        self.assertEqual(len(list(self.state.iterdir())), 2, "only the other workload's pair is left")
        self.assertEqual(restarted._disk_bytes, sum(p.stat().st_size for p in self.state.iterdir()))
        fresh = bundle("one")
        restarted.deliver(WORKLOAD, fresh)
        self.assertEqual(self.center.bodies()[-1], fresh, "back again, it is sent as new")

    def test_its_waiting_retry_is_dropped(self):
        self.center.answer(503, **{"Retry-After": "30"})
        self.delivery.deliver(WORKLOAD, bundle("one"))
        self.assertEqual(self.delivery.waiting(), 1)
        self.delivery.forget(WORKLOAD)
        self.assertEqual(self.delivery.waiting(), 0)
        self.clock.now += 3600
        self.assertEqual(self.delivery.tick(), [])
        self.assertEqual(len(self.center.requests), 1, "nothing is posted for it again")
        self.assertIn("dropped", self.events[-1][1]["detail"])

    def test_a_post_in_flight_then_is_neither_kept_nor_retried(self):
        post = gke_scan.make_poster(self.center.url, timeout=5)
        delivery = self.make(state_dir=str(self.state))

        def forgotten_meanwhile(workload: str, body: bytes) -> Any:
            answer = post(workload, body)
            delivery.forget(workload)
            return answer

        delivery.post = forgotten_meanwhile
        for status in (202, 503):
            with self.subTest(status=status):
                self.center.answer(status)
                result = delivery.deliver(WORKLOAD, bundle(str(status)))
                self.assertEqual((result.outcome, result.status), ("dropped", status))
                self.assertEqual(list(self.state.iterdir()), [])
                self.assertEqual((delivery.waiting(), delivery.in_flight(), delivery._disk_bytes), (0, 0, 0))


class AttemptRaisesTest(DeliveryCase):
    """An attempt that raises (say, a module half loaded on another thread)
    doesn't leave its workload in flight, or strand the others in its tick."""

    def test_a_retry_that_raises_leaves_none_in_flight_and_the_others_still_go(self):
        others = ["agents/a", "agents/b", "agents/c"]
        for _ in others:
            self.center.answer(503)
        for workload in others:
            self.delivery.deliver(workload, bundle(workload))
        self.assertEqual(self.delivery.waiting(), 3)
        real = self.delivery._post_once
        calls = []

        def first_raises(workload: str, *args: Any) -> Any:
            calls.append(workload)
            if len(calls) == 1:
                raise AttributeError("module 'gke_sidecar_reporter' has no attribute 'is_retryable'")
            return real(workload, *args)

        self.clock.now += 600
        with mock.patch.object(self.delivery, "_post_once", side_effect=first_raises):
            results = self.delivery.tick()
        self.assertEqual(len(calls), 3, "the others in the tick still went")
        self.assertEqual([r.outcome for r in results], ["accepted", "accepted"])
        self.assertEqual(self.delivery.in_flight(), 0)
        self.assertEqual(self.delivery.waiting(), 1, "the one that raised waits")
        self.assertEqual([f["workload"] for kind, f in self.events if kind == "delivery_error"], [calls[0]])
        self.assertEqual(self.delivery.tick(), [], "not before an interval")
        self.clock.now += self.interval
        self.assertEqual([r.outcome for r in self.delivery.tick()], ["accepted"])

    def test_a_delivery_that_raises_isnt_left_in_flight(self):
        with mock.patch.object(self.delivery, "_post_once", side_effect=AttributeError("half loaded")):
            with self.assertRaises(AttributeError):
                self.delivery.deliver(WORKLOAD, bundle("one"))
        self.assertEqual((self.delivery.in_flight(), self.delivery.waiting()), (0, 1))


class LoadsUpFrontTest(unittest.TestCase):
    def test_making_a_delivery_loads_what_its_attempts_use(self):
        """In a fresh interpreter: after Delivery() and before any post, the
        sidecar reporter and evidence_bundle are loaded, so no build or retry
        thread loads one."""
        code = (
            "import importlib.util, sys\n"
            f"sys.path.insert(0, {str(SCAN)!r})\n"
            f"spec = importlib.util.spec_from_file_location('d', {str(CENTRAL / 'delivery.py')!r})\n"
            "d = importlib.util.module_from_spec(spec); sys.modules['d'] = d; spec.loader.exec_module(d)\n"
            "assert 'gke_sidecar_reporter' not in sys.modules\n"
            "d.Delivery(lambda w, b: None, 60, None)\n"
            "print(sorted(m for m in ('gke_sidecar_reporter', 'evidence_bundle') if m in sys.modules))\n")
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "['evidence_bundle', 'gke_sidecar_reporter']")

class TelemetryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.stream = io.StringIO()
        self.clock = Clock()
        self.mono = [1000.0]
        self.telemetry = telemetry_mod.Telemetry(redact=scanner.redact_text, redact_url=scanner.redact_url,
                                                 stream=self.stream, clock=self.clock,
                                                 monotonic=lambda: self.mono[0])

    def lines(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.stream.getvalue().splitlines()]

    def test_each_line_is_one_json_event_and_carries_no_token(self):
        self.telemetry.event("build", workload=WORKLOAD, action="send", detail="merged", pods=2, no_sidecar=0,
                             statuses={"ANSWERED": 30, "BLIND": 5})
        self.telemetry.logger("intake")(f"refused Authorization: Bearer {CENTER_TOKEN}")
        self.telemetry.event("stream_error", stream="pods in agents", kind="pods",
                             detail="GET https://user:hunter2-secret-pass@api.example.com/x failed")
        lines = self.lines()
        self.assertEqual([line["event"] for line in lines], ["build", "intake", "stream_error"])
        self.assertTrue(all(line["component"] == "gke-scan" and line["time"].endswith("Z") for line in lines))
        self.assertEqual(lines[0]["statuses"], {"ANSWERED": 30, "BLIND": 5})
        text = self.stream.getvalue()
        self.assertNotIn(CENTER_TOKEN, text)
        self.assertNotIn("hunter2-secret-pass", text)

    def test_metrics_show_what_happened(self):
        t = self.telemetry
        t.event("list", stream="pods in agents", kind="pods", kept=3)
        t.event("watch", stream="pods in agents", kind="pods", restarts=0)
        t.event("watch", stream="pods in agents", kind="pods", restarts=1)
        t.event("build", workload="agents/a", action="send", pods=2, no_sidecar=0)
        t.event("delivery", workload="agents/a", outcome="accepted", status=202, duplicate=False)
        t.event("build", workload="agents/b", action="hold", pods=1, no_sidecar=0)
        t.event("build", workload="agents/c", action="skip", pods=2, no_sidecar=2)
        t.event("build", workload="agents/d", action="send", pods=1, no_sidecar=0)
        t.event("delivery", workload="agents/d", outcome="retrying", status=503, duplicate=False, retry_in=5)
        t.event("delivery", workload="agents/d", outcome="duplicate", status=200, duplicate=True)
        t.event("build", workload="agents/e", action="send", pods=1, no_sidecar=0)
        t.event("build", workload="agents/e", action="gone", pods=0, no_sidecar=0)
        t.extra.append(lambda: [("gke_scan_registry_reads_total", {"kind": "image", "result": "ok", "cache": "hit"},
                                 4.0)])
        text = t.render()
        for line in ("gke_scan_workloads_covered 2", "gke_scan_pods_without_sidecar 2",
                     "gke_scan_workloads_waiting_for_report 1",
                     'gke_scan_builds_total{action="send"} 3', 'gke_scan_builds_total{action="gone"} 1',
                     'gke_scan_deliveries_total{outcome="accepted",status="202"} 1',
                     'gke_scan_deliveries_total{outcome="retrying",status="503"} 1',
                     'gke_scan_deliveries_total{outcome="duplicate",status="200"} 1',
                     f"gke_scan_last_accepted_timestamp_seconds {int(self.clock.now)}",
                     'gke_scan_lists_total{kind="pods"} 1', 'gke_scan_watch_restarts_total{kind="pods"} 1',
                     'gke_scan_registry_reads_total{cache="hit",kind="image",result="ok"} 4',
                     "# TYPE gke_scan_registry_reads_total counter", "# TYPE gke_scan_workloads_covered gauge"):
            self.assertIn(line + "\n", text)

    def test_healthz_fails_two_minutes_after_the_loop_last_ran(self):
        self.telemetry.heartbeat()
        self.mono[0] += 119
        self.assertTrue(self.telemetry.healthy())
        self.mono[0] += 2
        self.assertFalse(self.telemetry.healthy())
        self.telemetry.heartbeat()
        self.assertTrue(self.telemetry.healthy())

    def test_readiness_flips_after_the_first_lists_and_stays(self):
        kube = _StubKube()
        reader = reader_mod.ClusterReader(kube, ("agents", "tools"), on_event=self.telemetry.event,
                                          log=lambda line: None)
        self.telemetry.ready_check = reader.listed_once
        specs = list(reader.specs)
        for spec in specs[:-1]:
            reader.relist(spec)
            self.assertFalse(self.telemetry.ready())
        reader.relist(specs[-1])
        self.assertTrue(self.telemetry.ready())
        reader.states[specs[0]].synced = False  # a stream failing later
        self.assertTrue(self.telemetry.ready())
        self.assertEqual(sum(1 for line in self.lines() if line["event"] == "list"), len(specs))

    def test_the_endpoints(self):
        self.telemetry.ready_check = lambda: False
        server = telemetry_mod.HealthServer(("127.0.0.1", 0), self.telemetry)
        server.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        def get(path: str) -> tuple[int, str]:
            try:
                with urlopen(base + path, timeout=5) as resp:
                    return resp.status, resp.read().decode()
            except HTTPError as exc:
                return exc.code, exc.read().decode()

        self.assertEqual(get("/healthz")[0], 200)
        self.assertEqual(get("/readyz")[0], 503)
        self.telemetry.ready_check = lambda: True
        self.assertEqual(get("/readyz")[0], 200)
        self.telemetry.event("build", workload="agents/a", action="hold", pods=1, no_sidecar=0)
        status, text = get("/metrics")
        self.assertEqual(status, 200)
        self.assertIn("gke_scan_workloads_waiting_for_report 1", text)
        self.assertEqual(get("/other")[0], 404)
        self.mono[0] += 200
        self.assertEqual(get("/healthz")[0], 503)


class _StubKube:
    def list_objects(self, api_version, plural, namespace=None, label_selector=None, field_selector=None):
        return {"metadata": {"resourceVersion": "1"}, "items": []}

    def watch(self, *args, **kwargs):
        return iter(())

    def get_object(self, *args):
        return None


class RegistryReadsTest(unittest.TestCase):
    def test_reads_are_counted_by_kind_result_and_cache(self):
        registry = _load("gke_scan_registry", CENTRAL / "registry.py")
        reader = registry.RegistryReader()
        ref = registry.parse_image_id("registry.invalid/team/agent@sha256:" + "a" * 64)
        with mock.patch.object(reader, "_read_image", side_effect=OSError("cut off")):
            reader.read_image(ref)
            reader.read_image(ref)  # kept in the cache until it's due to be tried again
        self.assertEqual(reader.read_counts(), {("image", "PARSE_FAILED", "miss"): 1,
                                                ("image", "PARSE_FAILED", "hit"): 1})


# ── the real entry point ────────────────────────────────────────────────────

POD_SECRET = "sk-live-pod-env-value-0123456789abcdef"


class FakeKubeAPI:
    """Lists and gets for one bare, labeled agent pod with no sidecar."""

    def __init__(self) -> None:
        pod = {"metadata": {"name": "solo-agent", "namespace": "agents", "uid": "uid-solo",
                            "creationTimestamp": "2026-12-01T10:00:00Z", "resourceVersion": "5",
                            "labels": {"rail.datrail.io/scan": "true", "rail.datrail.io/agent-type": "service"}},
               "spec": {"nodeName": "node-a", "containers": [{
                   "name": "agent", "image": "registry.example.com/agent:1",
                   "env": [{"name": "OPENAI_API_KEY", "value": POD_SECRET}]}]},
               "status": {"conditions": [{"type": "Ready", "status": "True"}],
                          "containerStatuses": [{"name": "agent",
                                                 "imageID": "registry.example.com/agent@sha256:" + "a" * 64}]}}
        self.pod = pod
        api = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args: Any) -> None:
                return

            def _json(self, code: int, body: Any) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                path, _, query = self.path.partition("?")
                if "watch=true" in query:
                    self.send_response(200)
                    self.end_headers()
                    time.sleep(1)
                    return
                parts = path.strip("/").split("/")
                if path.endswith("/namespaces/agents/pods"):
                    self._json(200, {"kind": "List", "metadata": {"resourceVersion": "10"}, "items": [api.pod]})
                elif path.endswith("/namespaces") and "agents" in query:
                    self._json(200, {"kind": "List", "metadata": {"resourceVersion": "10"},
                                     "items": [{"metadata": {"name": "agents", "resourceVersion": "1"}}]})
                elif parts[-1] in ("services", "networkpolicies", "persistentvolumeclaims", "namespaces"):
                    self._json(200, {"kind": "List", "metadata": {"resourceVersion": "10"}, "items": []})
                elif path.endswith("/pods/solo-agent"):
                    self._json(200, api.pod)
                else:
                    self._json(404, {"kind": "Status", "code": 404})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class HangingCenter:
    """A Rail Center that takes each post and never answers."""

    def __init__(self) -> None:
        self.posts = threading.Event()
        center = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                center.posts.set()
                time.sleep(60)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class EntryPointTest(unittest.TestCase):
    def test_a_full_run_logs_json_with_no_secret_serves_health_and_stops_within_10_seconds(self):
        if not shutil.which("openssl"):
            self.skipTest("needs openssl to make a test certificate")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        cert, key, token = folder / "tls.crt", folder / "tls.key", folder / "token"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        kube_token = "kube-token-of-gke-scan-abcdef0123456789"
        token.write_text(kube_token)
        api, center = FakeKubeAPI(), HangingCenter()
        self.addCleanup(api.close)
        metrics = free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("RAIL_")}
        env.update(RAIL_AUTH_MODE="bearer", RAIL_AUTH_TOKEN=CENTER_TOKEN)
        proc = subprocess.Popen(
            [sys.executable, str(CENTRAL / "gke_scan.py"), "--cluster-name", "gke-test", "--center-url", center.url,
             "--tls-cert-file", str(cert), "--tls-key-file", str(key), "--listen", "127.0.0.1:0",
             "--kube-api-url", api.url, "--kube-token-file", str(token), "--namespaces", "agents",
             "--no-registry-access", "--register-without-sidecar", "--state-dir", str(folder / "state"),
             "--metrics-listen", f"127.0.0.1:{metrics}"],
            stderr=subprocess.PIPE, text=True, env=env)
        lines: list[str] = []
        threading.Thread(target=lambda: [lines.append(line) for line in proc.stderr], daemon=True).start()
        try:
            deadline = time.monotonic() + 60
            while not center.posts.is_set() and time.monotonic() < deadline:
                self.assertIsNone(proc.poll(), "".join(lines))
                time.sleep(0.1)
            self.assertTrue(center.posts.is_set(), "the cluster-only bundle was never posted:\n" + "".join(lines))
            with urlopen(f"http://127.0.0.1:{metrics}/readyz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            with urlopen(f"http://127.0.0.1:{metrics}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            with urlopen(f"http://127.0.0.1:{metrics}/metrics", timeout=5) as resp:
                text = resp.read().decode()
            self.assertIn('gke_scan_builds_total{action="send"} 1', text)
            self.assertIn("gke_scan_pods_without_sidecar 1", text)
            # SIGTERM with the post to Rail Center still hanging.
            started = time.monotonic()
            proc.terminate()
            self.assertEqual(proc.wait(15), 0)
            self.assertLess(time.monotonic() - started, 10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        time.sleep(0.2)
        events = [json.loads(line) for line in lines if line.strip()]
        names = {event["event"] for event in events}
        self.assertTrue({"start", "list", "build", "stop"} <= names, names)
        build = next(e for e in events if e["event"] == "build")
        self.assertEqual((build["workload"], build["action"], build["pods"], build["no_sidecar"]),
                         ("agents/solo-agent", "send", 1, 1))
        self.assertIn("BLIND", build["statuses"])
        self.assertIn("abandoned", events[-1]["message"])
        log = "".join(lines)
        for secret in (CENTER_TOKEN, kube_token, POD_SECRET):
            self.assertNotIn(secret, log)


if __name__ == "__main__":
    unittest.main()
