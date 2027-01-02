"""AgentSight's process probe as `railmon listen`/`files`' source (DR-170).

The default source since AgentSight v1.0.35, the first release with
eunomia-bpf/agentsight#237 and the fix for #238. tests/fixtures/agentsight-v1.0.35
is a real capture by that release beside listensnoop and filesnoop. The synthetic
fixtures under tests/fixtures/agentsight-adapter model the 2026-10-08 parity run on
#237's head: `*.agentsight.jsonl` is the probe's output (the event shapes on
agentsight master: bpf/process.c, bpf/process_ext/map_flush.h), `*.expected.jsonl`
the adapter's golden output, and `*.listensnoop.jsonl` / `*.filesnoop.jsonl` what our
probes wrote for the same workload. Parity is checked where it matters: the scanner's
summary of either file is the same.
"""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "agentsight-adapter"
RELEASE = ROOT / "tests" / "fixtures" / "agentsight-v1.0.35"
ADAPTER = ROOT / "app" / "listen" / "agentsight_adapter.py"
SUPERVISOR = ROOT / "app" / "listen" / "follow_container.py"


def _load(name: str, path: Path):
    """A private copy, never put in sys.modules (see test_egress_containment)."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


adapter = _load("agentsight_adapter", ADAPTER)
scanner = _load("scan_agent_environment", ROOT / "app" / "scan" / "scan_agent_environment.py")
evidence_bundle = _load("evidence_bundle", ROOT / "app" / "scan" / "evidence_bundle.py")
follow = _load("follow_container", SUPERVISOR)

# Just after the fixtures' last heartbeat (10:00:04Z, every 2s): fresh.
NOW = datetime(2026, 10, 8, 10, 0, 5, tzinfo=timezone.utc)
WALL = 1791453600000000000  # 2026-10-08T10:00:00Z


def fixture(name: str) -> list[bytes]:
    return (FIXTURES / name).read_bytes().splitlines(keepends=True)


def adapt(lines, mode: str, instance=None) -> list[bytes]:
    return list(adapter.adapt_lines(lines, mode, instance))


def records(lines) -> list[dict]:
    return [json.loads(line) for line in lines]


def raw(**event) -> bytes:
    return json.dumps(event).encode() + b"\n"


def liveness(kind: str, k: int = 0, **extra) -> bytes:
    return raw(event="PROBE_LIVENESS", kind=kind, pid=0, comm="process", timestamp=k,
               wall_time_ns=WALL + k * 2_000_000_000, every=2, **extra)


def summary(kind: str, port: int, pid: int = 100, comm: str = "srv", **extra) -> bytes:
    return raw(timestamp=1, event="SUMMARY", comm=comm, pid=pid, process_start_ns=7,
               type=kind, detail="", count=1, port=port, **extra)


START = liveness("start", trace_net=True)
EXEC = raw(timestamp=2, event="EXEC", comm="srv", pid=100)
SNAPSHOT_FIELDS = ("listeners", "peers", "peers_reported", "lost", "unlisted", "peers_unlisted",
                   "malformed", "outside_namespace", "starts", "restarted", "last_alive", "stale")


class ReleaseParityTest(unittest.TestCase):
    """The real v1.0.35 capture (tests/fixtures/agentsight-v1.0.35/README.md):
    the scanner reads the same listeners, peers and files from it, adapted,
    as from listensnoop's and filesnoop's files for the same run, including
    a nested PID namespace's (agentsight#238), a child forked from a worker
    thread (#240), a process entered later, and nothing from outside."""

    @staticmethod
    def read(name: str) -> list[str]:
        return (RELEASE / name).read_bytes().decode("utf-8", "surrogateescape").splitlines()

    @staticmethod
    def adapted(mode: str) -> list[str]:
        lines = (RELEASE / "process.agentsight.jsonl").read_bytes().splitlines(keepends=True)
        return [line.decode("utf-8", "surrogateescape") for line in adapt(lines, mode)]

    @staticmethod
    def at_last_beat(summarize, lines):
        # Each probe's file read as of its own last heartbeat: the references
        # stopped when the workload's namespace ended, AgentSight later.
        result = summarize(lines, now=datetime(2026, 10, 23, tzinfo=timezone.utc))
        now = datetime.fromisoformat(result["last_alive"].replace("Z", "+00:00"))
        return summarize(lines, now=now)

    def test_listeners_and_peers(self):
        ours = self.at_last_beat(scanner.summarize_listeners, self.read("listen.listensnoop.jsonl"))
        theirs = self.at_last_beat(scanner.summarize_listeners, self.adapted("listen"))
        same = [k for k in SNAPSHOT_FIELDS if k != "last_alive"]
        self.assertEqual({k: theirs[k] for k in same}, {k: ours[k] for k in same})
        self.assertEqual((theirs["source"], ours["source"]), ("agentsight", "listensnoop"))
        ports = {entry["port"] for entry in theirs["listeners"]}
        # 7000 the nested namespace's, 7001 the thread-forked child's, 7002 the
        # entered process's; 7003 (outside) in neither.
        self.assertTrue({18170, 18171, 18172, 7000, 7001, 7002} <= ports, ports)
        self.assertNotIn(7003, ports)
        self.assertEqual(sum(entry["port"] == "ephemeral" for entry in theirs["listeners"]), 2)
        self.assertEqual(sorted(p["peer"] for p in theirs["peers"]), ["127.0.0.1", "::1"])
        self.assertEqual((theirs["stale"], theirs["lost"], theirs["outside_namespace"]), (False, 0, 0))

    def test_files(self):
        ours = self.at_last_beat(scanner.summarize_file_access, self.read("files.filesnoop.jsonl"))
        theirs = self.at_last_beat(scanner.summarize_file_access, self.adapted("files"))
        for result in (ours, theirs):
            result.pop("last_alive")
        self.assertEqual((theirs.pop("source"), ours.pop("source")), ("agentsight", "filesnoop"))
        self.assertEqual(theirs, ours)
        paths = {entry["path"] for entry in theirs["files"]}
        for name in ("nested.txt", "thread-child.txt", "exec.txt", "out.txt"):
            self.assertIn(f"/tmp/dr170w/{name}", paths)
        self.assertNotIn("/tmp/dr170w/control.txt", paths)
        self.assertEqual(sum(len(path) > 600 for path in paths), 1)  # the long path, whole
        # The two non-UTF-8 names print as one U+FFFD path, as filesnoop's do.
        self.assertEqual(sum(path.startswith("/tmp/dr170w/n\ufffd") for path in paths), 1)

class GoldenTest(unittest.TestCase):
    """The adapter's exact lines for the parity workload."""

    def test_listen(self):
        self.assertEqual(adapt(fixture("listen.agentsight.jsonl"), "listen"),
                         fixture("listen.expected.jsonl"))

    def test_files(self):
        self.assertEqual(adapt(fixture("files.agentsight.jsonl"), "files"),
                         fixture("files.expected.jsonl"))

    def test_the_debug_runners_wrapped_lines_adapt_the_same(self):
        # `agentsight debug process` prints a banner, then each event as
        # {"timestamp", "source": "process", "pid", "comm", "data": <raw>}.
        for mode in ("listen", "files"):
            wrapped = [b"Raw Process Events\n", b"=" * 40 + b"\n",
                       b"Starting process event stream with raw JSON output (press Ctrl+C to stop):\n"]
            for line in fixture(f"{mode}.agentsight.jsonl"):
                event = json.loads(line)
                wrapped.append(json.dumps({"timestamp": 1, "source": "process",
                                           "pid": event.get("pid", 0), "comm": event.get("comm", ""),
                                           "data": event}).encode() + b"\n")
            with self.subTest(mode=mode):
                self.assertEqual(adapt(wrapped, mode), fixture(f"{mode}.expected.jsonl"))

    def test_the_start_record_keeps_the_prefix_the_supervisor_looks_for(self):
        for mode in ("listen", "files"):
            first = adapt(fixture(f"{mode}.agentsight.jsonl"), mode)[0]
            self.assertTrue(first.startswith(b'{"kind":"start"'), first)


class ParityTest(unittest.TestCase):
    """What the scanner makes of each source's file for one workload: the
    2026-10-08 run's listeners (fixed, port 0, autobind, [::]:0, [::1], UDP),
    accepted peers (v4, v6, a v4 client of a dual-stack listener), and file
    opens (read, write, exec, creat/trunc/append, two non-UTF-8 names, a
    744-byte path, an unreadable path, a layer open, a loss)."""

    def test_listeners_and_peers(self):
        ours = scanner.summarize_listeners(
            [line.decode() for line in fixture("listen.listensnoop.jsonl")], now=NOW)
        theirs = scanner.summarize_listeners(
            [line.decode() for line in adapt(fixture("listen.agentsight.jsonl"), "listen")], now=NOW)
        self.assertEqual({k: theirs[k] for k in SNAPSHOT_FIELDS}, {k: ours[k] for k in SNAPSHOT_FIELDS})
        # Six listeners; the two kernel-chosen 0.0.0.0 ports are one "ephemeral" entry.
        self.assertEqual(len(theirs["listeners"]), 5)
        self.assertEqual([p["peer"] for p in theirs["peers"]], ["127.0.0.1", "127.0.0.1", "::1"])
        self.assertIs(theirs["peers_reported"], True)
        self.assertEqual((theirs["starts"], theirs["stale"]), (1, False))

    def test_resolved_file_opens(self):
        ours = scanner.summarize_file_access(
            [line.decode() for line in fixture("files.filesnoop.jsonl")], now=NOW)
        theirs = scanner.summarize_file_access(
            [line.decode() for line in adapt(fixture("files.agentsight.jsonl"), "files")], now=NOW)
        self.assertEqual((theirs.pop("source"), ours.pop("source")), ("agentsight", "filesnoop"))
        self.assertEqual(theirs, ours)
        self.assertEqual((theirs["unnamed"], theirs["lost"], theirs["starts"]), (1, 2, 1))

    def test_the_supervisor_dedupes_both_sources_alike(self):
        # `railmon files` keeps one record per distinct access (DR-185).
        def keys(lines):
            return {k for k in map(SUPERVISOR_MODULE.open_key, lines) if k is not None}
        ours = [line for line in fixture("files.filesnoop.jsonl")]
        theirs = adapt(fixture("files.agentsight.jsonl"), "files")
        self.assertEqual(len(keys(theirs)), len(keys(ours)))
        self.assertEqual(len(keys(theirs)), 9)  # the two non-UTF-8 names stay two

    def test_udp_send_without_bind_is_an_accepted_gap(self):
        # listensnoop's `autobind` (a UDP socket's first sendto() without a
        # bind); AgentSight does not report it, by design since #229.
        out = adapt([START, summary("NET_CONNECT", 0), EXEC], "listen")
        self.assertEqual([r["kind"] for r in records(out)], ["start"])


class ListenerMappingTest(unittest.TestCase):

    def test_ephemeral_is_a_port_the_process_did_not_ask_bind_for(self):
        out = records(adapt([
            START,
            summary("NET_BIND", 8080),  # bind() asked for 8080, in an earlier batch
            EXEC,
            summary("NET_LISTEN", 8080, protocol="tcp", address="0.0.0.0"),
            summary("NET_LISTEN", 8080, pid=101, protocol="tcp", address="0.0.0.0"),  # not its bind
            summary("NET_LISTEN", 9000, protocol="tcp", address="0.0.0.0"),
        ], "listen"))
        self.assertEqual([(r["pid"], r["port"], r["ephemeral"]) for r in out[1:]],
                         [(100, 8080, False), (101, 8080, True), (100, 9000, True)])

    def test_the_bare_fd_records_are_not_listeners(self):
        bare = raw(timestamp=1, event="SUMMARY", comm="srv", pid=100, process_start_ns=7,
                   type="NET_LISTEN", detail="fd=3", count=1, local_endpoint="fd=3")
        family = raw(timestamp=1, event="SUMMARY", comm="srv", pid=100, process_start_ns=7,
                     type="NET_BIND", detail="family=1", count=1, port=0)
        self.assertEqual(records(adapt([START, bare, family], "listen")),
                         [{"kind": "start", "time": "2026-10-08T10:00:00Z", "every": 2, "peers": True,
                           "probe": "agentsight"}])

    def test_datagram_protocols_listensnoop_names_are_binds(self):
        out = records(adapt([summary("NET_BIND", 5353, protocol=p, address="0.0.0.0")
                             for p in ("udp", "udplite", "icmp", "icmpv6")], "listen"))
        self.assertEqual([(r["kind"], r["protocol"]) for r in out],
                         [("bind", "udp"), ("bind", "udplite"), ("bind", "icmp"), ("bind", "icmpv6")])

    def test_addresses_are_written_as_inet_ntop_writes_them(self):
        cases = {
            "0000:0000:0000:0000:0000:0000:0000:0001": ("ipv6", "::1"),
            "fe80:0000:0000:0000:0000:0000:0000:00ab": ("ipv6", "fe80::ab"),
            "0000:0000:0000:0000:0000:ffff:7f00:0001": ("ipv6", "::ffff:127.0.0.1"),
            "10.1.2.3": ("ipv4", "10.1.2.3"),
        }
        for given, want in cases.items():
            with self.subTest(given=given):
                out = records(adapt([summary("NET_LISTEN", 80, protocol="tcp", address=given)], "listen"))
                self.assertEqual((out[0]["family"], out[0]["addr"]), want)

    def test_a_listener_it_cannot_write_is_a_gap(self):
        out = records(adapt([summary("NET_LISTEN", 80, protocol="tcp", address="fd=4")], "listen"))
        self.assertEqual(out, [{"kind": "lost", "count": 1}])

    def test_a_peer_on_a_snapshot_listener_takes_the_listeners_address(self):
        instance = adapter.Adapter("listen")
        instance.note_listeners([{"kind": "listen", "pid": 1, "comm": "srv", "protocol": "tcp",
                                  "family": "ipv4", "addr": "0.0.0.0", "port": 8443,
                                  "ephemeral": False, "snapshot": True}])
        accepted = summary("NET_ACCEPT", 8443, protocol="tcp", local_endpoint="172.17.0.2:8443",
                           address="172.17.0.2", peer="8.8.8.8")
        out = records(adapt([accepted], "listen", instance))
        self.assertEqual((out[0]["addr"], out[0]["peer"], out[0]["ephemeral"]),
                         ("0.0.0.0", "8.8.8.8", False))

    def test_a_server_caught_between_its_bind_and_its_listen_is_one_listener(self):
        # The probe attached after bind(8443), so it sees only the listen();
        # the snapshot lists the socket by its number.
        def snapshot(addr, family):
            return {"kind": "listen", "pid": 100, "comm": "srv", "protocol": "tcp", "family": family,
                    "addr": addr, "port": 8443, "ephemeral": False, "snapshot": True}
        instance = adapter.Adapter("listen")
        taken = [snapshot("127.0.0.1", "ipv4"), snapshot("::1", "ipv6")]
        instance.note_listeners(taken)
        seen = records(adapt([
            summary("NET_LISTEN", 8443, protocol="tcp", address="127.0.0.1"),
            summary("NET_LISTEN", 8443, protocol="tcp", address="0000:0000:0000:0000:0000:0000:0000:0001"),
            summary("NET_LISTEN", 8443, pid=101, protocol="tcp", address="127.0.0.1"),  # another process
            EXEC,
            summary("NET_LISTEN", 8443, protocol="tcp", address="127.0.0.1"),  # a later socket
        ], "listen", instance))
        self.assertEqual([(r["kind"], r["pid"], r["addr"], r["ephemeral"]) for r in seen], [
            ("listen", 100, "127.0.0.1", False), ("listen", 100, "::1", False),
            ("listen", 101, "127.0.0.1", True), ("listen", 100, "127.0.0.1", True)])

    def test_a_peer_on_an_unseen_listener_falls_back_to_the_local_address(self):
        accepted = summary("NET_ACCEPT", 8443, protocol="tcp", local_endpoint="172.17.0.2:8443",
                           address="172.17.0.2", peer="8.8.8.8")
        out = records(adapt([accepted], "listen"))
        self.assertEqual((out[0]["kind"], out[0]["addr"], out[0]["family"]), ("peer", "172.17.0.2", "ipv4"))
        self.assertEqual(scanner.peer_scope(scanner._peer_address(out[0]["peer"])), "public")

    def fake_proc(self, root: Path, pid: int, tgid: int, comm: bytes) -> None:
        (root / str(pid)).mkdir(parents=True, exist_ok=True)
        (root / str(pid) / "status").write_bytes(b"Name:\tThread-1 (serve\nTgid:\t%d\nPid:\t%d\n" % (tgid, pid))
        (root / str(tgid)).mkdir(parents=True, exist_ok=True)
        (root / str(tgid) / "comm").write_bytes(comm + b"\n")
        if tgid != pid:
            (root / str(tgid) / "status").write_bytes(b"Tgid:\t%d\n" % tgid)

    def test_a_peer_accepted_on_a_named_thread_is_named_for_its_process(self):
        # Python from 3.14 names the OS thread after the threading.Thread, so
        # AgentSight's comm on an accept in a worker is the thread's name.
        with tempfile.TemporaryDirectory() as tmp:
            self.fake_proc(Path(tmp), 100, 100, b"python3")
            instance = adapter.Adapter("listen", proc=tmp)
            out = records(adapt([summary("NET_LISTEN", 8443, protocol="tcp", address="0.0.0.0"),
                                 summary("NET_ACCEPT", 8443, comm="Thread-1 (serve", protocol="tcp",
                                         local_endpoint="172.17.0.2:8443", address="172.17.0.2",
                                         peer="172.17.0.5")], "listen", instance))
        self.assertEqual([(e["kind"], e["comm"]) for e in out], [("listen", "python3"), ("peer", "python3")])

    def test_a_threads_id_is_named_for_its_thread_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.fake_proc(Path(tmp), 101, 100, b"java")
            out = records(adapt([summary("NET_LISTEN", 80, pid=101, comm="http-nio-80-Acc", protocol="tcp",
                                         address="0.0.0.0")], "listen", adapter.Adapter("listen", proc=tmp)))
        self.assertEqual(out[0]["comm"], "java")

    def test_a_process_gone_before_its_record_keeps_the_records_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            instance = adapter.Adapter("listen", proc=tmp)
            out = records(adapt([summary("NET_LISTEN", 80, protocol="tcp", address="0.0.0.0")], "listen", instance))
            self.assertEqual(out[0]["comm"], "srv")
            # Read for every record: once the process can be read, its name is used.
            self.fake_proc(Path(tmp), 100, 100, b"python3")
            out = records(adapt([summary("NET_LISTEN", 81, protocol="tcp", address="0.0.0.0")], "listen", instance))
            self.assertEqual(out[0]["comm"], "python3")

    def test_without_proc_the_records_name_stands(self):
        out = records(adapt([summary("NET_ACCEPT", 8443, comm="Thread-1 (serve", protocol="tcp",
                                     local_endpoint="172.17.0.2:8443", address="172.17.0.2",
                                     peer="172.17.0.5")], "listen"))
        self.assertEqual(out[0]["comm"], "Thread-1 (serve")

    def test_process_names_are_one_character_per_byte_as_listensnoop_writes_them(self):
        out = records(adapt([summary("NET_LISTEN", 80, protocol="tcp", address="0.0.0.0",
                                     comm="naïve")], "listen"))
        # listensnoop escapes each byte >= 0x7f as \\u00XX.
        self.assertEqual(out[0]["comm"], "naÃ¯ve")

    def test_files_mode_ignores_network_and_listen_mode_ignores_files(self):
        opened = raw(timestamp=1, event="FILE_OPEN", comm="srv", pid=100, count=1, filepath="/a",
                     flags=0, read=True, write=False, exec=False, layer=False, dev=1, ino=1)
        overflow = raw(timestamp=0, event="WARNING", pid=0, type="AGG_MAP_OVERFLOW", overflow_count=4)
        self.assertEqual(adapt([summary("NET_LISTEN", 80, protocol="tcp", address="0.0.0.0"),
                                overflow], "files"), [])
        self.assertEqual(adapt([opened, raw(event="FILE_OPEN_LOST", pid=0, count=4)], "listen"), [])


class FileMappingTest(unittest.TestCase):

    def test_the_syscall_fallback_is_counted_never_listed(self):
        # On a kernel without the resolved hook AgentSight reports the path
        # as passed, with no access: not evidence of which file was opened.
        fallback = raw(timestamp=1, event="FILE_OPEN", comm="srv", pid=100, count=1,
                       filepath="relative.txt", flags=0o1101)
        out = records(adapt([liveness("start"), fallback], "files"))
        self.assertEqual(out[1]["path"], "")
        self.assertEqual((out[1]["write"], out[1]["creat"], out[1]["trunc"]), (True, True, True))
        result = scanner.summarize_file_access([json.dumps(r) for r in out], now=NOW)
        self.assertEqual((result["files"], result["unnamed"], result["unnamed_write_exec"]), ([], 1, 1))

    def test_dev_is_computed_from_the_raw_dev_not_dev_maj_min(self):
        # agentsight#235: dev_maj_min decodes the kernel dev_t as a userspace one.
        opened = raw(timestamp=1, event="FILE_OPEN", comm="srv", pid=100, count=1,
                     filepath="/etc/hostname", flags=0, read=True, write=False, exec=False,
                     layer=False, dev=271581185, dev_maj_min="0:66305", ino=5)
        self.assertEqual(records(adapt([opened], "files"))[0]["dev"], "259:1")


class LivenessTest(unittest.TestCase):
    """A dead or absent probe never reads as "nothing happened"."""

    def gaps(self, lines, mode, now=NOW):
        text = [line.decode() for line in adapt(lines, mode)]
        if mode == "listen":
            result = scanner.summarize_listeners(text, now=now)
            return evidence_bundle._probe_gaps(result, "listensnoop")
        result = scanner.summarize_file_access(text, now=now)
        return evidence_bundle._probe_gaps(result, "filesnoop")

    def test_a_probe_that_never_reported_liveness_is_unreachable(self):
        # No --heartbeat, or a probe that never started: no start record.
        gaps, unreachable = self.gaps([EXEC], "listen")
        self.assertTrue(unreachable)
        self.assertIn("no listensnoop start record (it may never have attached)", gaps)

    def test_liveness_without_wall_time_is_not_trusted(self):
        # v1.0.34's records had only a boot-time timestamp.
        old = raw(event="PROBE_LIVENESS", kind="start", timestamp=5, every=2)
        self.assertEqual(adapt([old], "files"), [])
        self.assertTrue(self.gaps([old], "files")[1])

    def test_a_start_without_trace_net_is_not_a_listener_probe(self):
        lines = [liveness("start", trace_net=False), liveness("alive", 1)]
        self.assertEqual(adapt(lines, "listen"), [])
        self.assertTrue(self.gaps(lines, "listen")[1])
        # The same probe still counts for files.
        self.assertEqual(len(adapt(lines, "files")), 2)

    def test_a_stopped_heartbeat_is_stale(self):
        lines = [START, liveness("alive", 1)]
        gaps, unreachable = self.gaps(lines, "listen", now=datetime(2026, 10, 8, 10, 1, tzinfo=timezone.utc))
        self.assertTrue(unreachable)
        self.assertIn("listensnoop stopped reporting (its heartbeat is stale)", gaps)
        self.assertEqual(self.gaps(lines, "listen"), ([], False))

    def test_a_restart_is_a_second_start(self):
        gaps, unreachable = self.gaps([START, liveness("alive", 1), liveness("start", 2, trace_net=True)],
                                      "listen")
        self.assertTrue(unreachable)
        self.assertIn("listensnoop restarted 1 time (what opened while it was down is missing)", gaps)

    def test_losses_are_lost_records(self):
        diagnostic = json.dumps({"timestamp": 1, "source": "diagnostic", "pid": 0, "comm": "",
                                 "data": {"reason": "missing pid", "parse_error_count": 1}}).encode()
        out = records(adapt([b"banner text\n", b'{"event": "FILE_OPEN", \n', diagnostic,
                             raw(event="FILE_OPEN_LOST", pid=0, comm="process", count=2)], "files"))
        self.assertEqual(out, [{"kind": "lost", "count": 1}, {"kind": "lost", "count": 1},
                               {"kind": "lost", "count": 2}])


    def test_a_refused_line_the_diagnostic_carries_is_read_as_itself(self):
        # DR-320: AgentSight's runner wraps a probe line it refused (missing
        # pid, comm or timestamp) in a runner_parse_error with the line as
        # `raw`. Only an event that is itself unwritable is a loss.
        def refused(line, reason="missing pid"):
            return json.dumps({"timestamp": 1, "source": "diagnostic", "pid": 0, "comm": "process",
                               "data": {"type": "runner_parse_error", "runner": "process",
                                        "reason": reason, "parse_error_count": 1,
                                        "raw": line}}).encode()
        logged: list[str] = []
        instance = adapter.Adapter("listen", log=logged.append)
        out = records(adapt([
            refused({"event": "WARNING", "type": "ATTACH_FALLBACK"}),
            refused({"event": "WARNING", "type": "AGG_MAP_OVERFLOW", "overflow_count": 3}),
            refused({"event": "SUMMARY", "type": "NET_LISTEN", "protocol": "tcp", "port": 80,
                     "address": "0.0.0.0", "timestamp": 1, "comm": "srv"}),
            refused("not an object"),
            json.dumps({"source": "diagnostic", "data": {"event": "CLOCK_SYNC"}}).encode(),
        ], "listen", instance))
        self.assertEqual(out, [{"kind": "lost", "count": 3}, {"kind": "lost", "count": 1},
                               {"kind": "lost", "count": 1}])
        self.assertEqual(logged, [
            "lost 3 events: the probe's network summary map overflowed (AGG_MAP_OVERFLOW)",
            "lost 1 event: a NET_LISTEN with no usable address, port or pid",
            "lost 1 event: AgentSight's runner refused a line (missing pid)",
        ])
        # A file open needs its pid: one refused without it is a loss, not
        # an open from pid 0 (outside the namespace).
        files = records(adapt([refused({"event": "FILE_OPEN", "filepath": "/a", "read": True,
                                        "write": False, "exec": False, "comm": "a"})], "files"))
        self.assertEqual(files, [{"kind": "lost", "count": 1}])
        recovered = records(adapt([refused({"event": "FILE_OPEN", "pid": 5, "filepath": "/a",
                                            "read": True, "write": False, "exec": False},
                                           "missing comm")], "files"))
        self.assertEqual([(r["kind"], r["path"], r["pid"]) for r in recovered], [("open", "/a", 5)])

    def test_each_cause_is_logged_a_bounded_number_of_times(self):
        logged: list[str] = []
        instance = adapter.Adapter("files", log=logged.append)
        adapt([b"{not json\n"] * (adapter.LOSS_LOGGED + 5)
              + [raw(event="FILE_OPEN_LOST", pid=0, comm="process", count=2)], "files", instance)
        self.assertEqual(len(logged), adapter.LOSS_LOGGED + 1)
        self.assertTrue(logged[adapter.LOSS_LOGGED - 1].endswith(
            "; further losses from this cause are not logged"), logged)
        self.assertEqual(logged[-1], "lost 2 events: the probe reported FILE_OPEN_LOST")

    def test_a_diagnostic_reason_is_quoted_short_and_printable(self):
        logged: list[str] = []
        instance = adapter.Adapter("files", log=logged.append)
        lines = [json.dumps({"source": "diagnostic",
                             "data": {"reason": f"bad\nline {n} " + "x" * 200,
                                      "parse_error_count": n}}).encode()
                 for n in range(adapter.LOSS_CAUSES + 3)]
        adapt(lines, "files", instance)
        self.assertTrue(all("\n" not in entry and len(entry) < 200 for entry in logged))
        self.assertEqual(len(instance.losses), adapter.LOSS_CAUSES + 1)
        self.assertEqual(instance.losses["other causes"], 3)


class StreamTest(unittest.TestCase):

    def test_a_held_batch_is_written_when_the_stream_goes_quiet(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as stream, os.fdopen(write_fd, "wb", buffering=0) as sink:
            sink.write(START + summary("NET_LISTEN", 80, protocol="tcp", address="0.0.0.0"))
            out = adapter.adapt_stream(stream, adapter.Adapter("listen"), idle=0.05)
            self.assertTrue(next(out).startswith(b'{"kind":"start"'))
            # The pipe is still open: only the idle pause ends the batch.
            self.assertIn(b'"kind":"listen"', next(out))
            sink.write(b'{"event":"PROBE_LIVENESS","kind":"alive","wall_time_ns":')
            threading.Timer(0.1, lambda: sink.write(b'%d,"every":2}\n' % WALL)).start()
            self.assertTrue(next(out).startswith(b'{"kind":"alive"'))

    def test_the_probe_command(self):
        with mock.patch.dict(os.environ, {"AGENTSIGHT_PATH": "/usr/local/bin/agentsight"}):
            os.environ.pop("RAIL_AGENTSIGHT_PROCESS", None)
            self.assertEqual(adapter.probe_command(4242, 60, "listen"),
                             ["/usr/local/bin/agentsight", "debug", "process", "--", "-m", "0",
                              "--pidns-of", "4242", "--trace-net", "--heartbeat", "60"])
            self.assertNotIn("--trace-net", adapter.probe_command(4242, 60, "files"))
        with mock.patch.dict(os.environ, {"RAIL_AGENTSIGHT_PROCESS": "/opt/process -v"}):
            self.assertEqual(adapter.probe_command(7, 5, "files", ["-x"]),
                             ["/opt/process", "-v", "-m", "0", "--pidns-of", "7", "--heartbeat", "5", "-x"])


SUPERVISOR_MODULE = _load("follow_container", SUPERVISOR)

# A stand-in for AgentSight: records its arguments, says it started, waits.
FAKE_AGENTSIGHT = """#!/bin/sh
echo "$*" >> "$FAKE_ARGS"
printf '%s\\n' '{"event":"PROBE_LIVENESS","kind":"start","pid":0,"comm":"process","timestamp":1,"wall_time_ns":1791453600000000000,"every":5,"trace_net":true}'
printf '%s\\n' '{"timestamp":1,"event":"FILE_OPEN","comm":"a","pid":5,"count":1,"filepath":"/a","flags":0,"read":true,"write":false,"exec":false,"layer":false,"dev":1,"ino":1}'
[ -n "$FAKE_EXIT" ] && exit 0
exec sleep 30
"""


class WiringTest(unittest.TestCase):
    """The selectors, the supervisor, and AgentSight as the default."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.args = self.dir / "args"
        fake = self.dir / "agentsight"
        fake.write_text(FAKE_AGENTSIGHT)
        fake.chmod(0o755)
        self.env = {**os.environ, "RAIL_AGENTSIGHT_PROCESS": str(fake), "FAKE_ARGS": str(self.args),
                    "RAILMON_ROOT": str(ROOT)}

    def tearDown(self):
        self.tmp.cleanup()

    def wait_for(self, predicate, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not predicate():
            time.sleep(0.05)
        return predicate()

    def test_the_supervisor_follows_the_container_and_restarts_on_a_new_pid(self):
        pid_file = self.dir / "pid"
        pid_file.write_text("4242\n")
        docker = self.dir / "docker"
        docker.write_text(f'#!/bin/sh\ncat "{pid_file}"\n')
        docker.chmod(0o755)
        output = self.dir / "files.jsonl"
        supervisor = subprocess.Popen(
            [sys.executable, str(SUPERVISOR), "--source", "agentsight", "--command", "files",
             "--output", str(output), "--distinct-opens", "--heartbeat", "5", "agent"],
            env={**self.env, "RAIL_DOCKER": str(docker)}, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.wait_for(lambda: output.exists() and output.read_text().count("\n") >= 2))
            pid_file.write_text("4343\n")  # the agent restarted
            self.assertTrue(self.wait_for(lambda: output.read_text().count('"kind":"start"') >= 2))
        finally:
            supervisor.send_signal(signal.SIGTERM)
            _, stderr = supervisor.communicate(timeout=20)
        lines = records(output.read_bytes().splitlines())
        self.assertEqual([r["kind"] for r in lines], ["start", "open", "start"])  # the open once (DR-185)
        self.assertEqual(self.args.read_text().splitlines(),
                         ["-m 0 --pidns-of 4242 --heartbeat 5", "-m 0 --pidns-of 4343 --heartbeat 5"])
        self.assertIn("[railmon files] attaching to agent (pid 4343)", stderr)
        self.assertEqual(supervisor.returncode, 0)

    def test_each_start_names_the_agents_run_so_its_restart_is_no_gap(self):
        # DR-320: a reboot or `docker restart` is a new run of the agent,
        # and the attach to it is not a probe restart. A probe that ended
        # while its run went on is a gap, whatever run comes next.
        first, second, third = (subprocess.Popen(["sleep", "60"]) for _ in range(3))
        expected = [follow.agent_run(p.pid) for p in (first, second, third)]
        pid_file = self.dir / "pid"
        pid_file.write_text(f"{first.pid}\n")
        docker = self.dir / "docker"
        docker.write_text(f'#!/bin/sh\ncat "{pid_file}"\n')
        docker.chmod(0o755)
        output = self.dir / "files.jsonl"
        supervisor = subprocess.Popen(
            [sys.executable, str(SUPERVISOR), "--source", "agentsight", "--command", "files",
             "--output", str(output), "--heartbeat", "5", "agent"],
            env={**self.env, "RAIL_DOCKER": str(docker)}, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(self.wait_for(lambda: output.exists() and '"kind":"start"' in output.read_text()))
            first.kill()  # the agent restarted: its old run is gone
            first.wait()
            pid_file.write_text(f"{second.pid}\n")
            self.assertTrue(self.wait_for(lambda: output.read_text().count('"kind":"start"') >= 2))
            # The probe stopped while `second` still runs (here: the watcher
            # saw another PID, as after Docker stopped answering), so the
            # attach to `third` follows a gap.
            pid_file.write_text(f"{third.pid}\n")
            self.assertTrue(self.wait_for(lambda: output.read_text().count('"kind":"start"') >= 3))
        finally:
            supervisor.send_signal(signal.SIGTERM)
            supervisor.communicate(timeout=20)
            for process in (first, second, third):
                process.kill()
                process.wait()
        lines = output.read_text().splitlines()
        starts = [json.loads(line) for line in lines if line.startswith('{"kind":"start"')][:3]
        self.assertTrue(all(expected), expected)
        self.assertEqual(len(set(expected)), 3)
        self.assertEqual([start["agent_run"] for start in starts], expected)
        self.assertEqual([start.get("after_gap") for start in starts], [None, None, True])
        summary = scanner.summarize_file_access(lines)
        self.assertEqual((summary["restarted"], summary["restarts"], summary["agent_restarts"]),
                         (True, 1, 1))

    def test_a_start_tag_keeps_kind_first_and_closes_the_gap(self):
        gap = follow.Gap()
        gap.open = True
        start = b'{"kind":"start","time":"t","every":5}\n'
        out = list(follow.tag_starts([start, start, b'{"kind":"alive"}\n'], "b:1:2", gap))
        self.assertTrue(out[0].startswith(b'{"kind":"start"'))
        self.assertEqual([json.loads(line).get("after_gap") for line in out[:2]], [True, None])
        self.assertEqual(json.loads(out[1])["agent_run"], "b:1:2")
        self.assertEqual(out[2], b'{"kind":"alive"}\n')
        self.assertEqual(list(follow.tag_starts([start], None)), [start])
        self.assertIsNone(follow.agent_run(2 ** 22 + 12345))  # no such process

    def test_a_run_that_ends_within_the_grace_is_no_gap(self):
        alive = subprocess.Popen(["sleep", "60"])
        ending = subprocess.Popen(["sleep", "0.2"])
        try:
            runs = follow.agent_run(alive.pid), follow.agent_run(ending.pid)
            threading.Thread(target=ending.wait, daemon=True).start()  # reaped as it exits
            self.assertTrue(follow.still_running(alive.pid, runs[0], grace=0.3))
            self.assertFalse(follow.still_running(ending.pid, runs[1], grace=2))
        finally:
            alive.kill()
            alive.wait()
            ending.wait()

    def test_tracefs_is_mounted_only_when_missing_and_a_refusal_is_logged(self):
        # A privileged container has no tracefs, and the process probe's
        # tracepoints need it (the image job's -ENOENT).
        mounted, missing = self.dir / "mounted", self.dir / "missing"
        (mounted / "events").mkdir(parents=True)
        missing.mkdir()
        mount = self.dir / "mount"
        mount.write_text('#!/bin/sh\necho "$*" >> "$FAKE_ARGS"\nmkdir -p "$4/events"\n')
        mount.chmod(0o755)
        refuse = self.dir / "refuse"
        refuse.write_text('#!/bin/sh\necho "permission denied" >&2\nexit 32\n')
        refuse.chmod(0o755)
        logged: list[str] = []
        with mock.patch.dict(os.environ, {"FAKE_ARGS": str(self.args)}):
            self.assertTrue(adapter.ensure_tracefs(logged.append, [str(missing), str(mounted)], str(mount)))
            self.assertFalse(self.args.exists())  # one already has tracepoints
            self.assertTrue(adapter.ensure_tracefs(logged.append, [str(missing)], str(mount)))
            self.assertEqual(self.args.read_text(), f"-t tracefs tracefs {missing}\n")
            other = self.dir / "other"
            other.mkdir()
            self.assertFalse(adapter.ensure_tracefs(logged.append, [str(other)], str(refuse)))
        self.assertEqual(len(logged), 1)
        self.assertTrue(logged[0].startswith(f"cannot mount tracefs at {other}: permission denied; "),
                        logged)
        self.assertIn(f"mount {other} into this container read-only", logged[0])  # DR-301

    def test_one_failed_inspect_does_not_restart_the_probe(self):
        # A restart makes every attribute PARTIAL (drift in RailDash), so the
        # watcher stops AgentSight only on another PID, or after
        # WATCH_MISSES polls in a row without an answer.
        class Child:
            def __init__(self):
                self.stopped = self.by_watcher = False

            def poll(self):
                return 0 if self.stopped else None

        def run(answers, misses=3):
            child, seen = Child(), iter(answers)

            def stop(c):
                c.stopped = c.by_watcher = True

            def inspect(*_):
                try:
                    return next(seen)
                except StopIteration:
                    child.stopped = True  # the probe exited by itself
                    return 4242
            with mock.patch.object(SUPERVISOR_MODULE, "POLL_SECONDS", 0), \
                    mock.patch.object(SUPERVISOR_MODULE, "container_pid", side_effect=inspect) as calls:
                SUPERVISOR_MODULE.watch_container("docker", "agent", 4242, child, stop, misses=misses)
            return calls.call_count, child.by_watcher

        self.assertEqual(run([4242, 0, 4242, 0, 0, 4242]), (7, False))  # misses apart: left running
        self.assertEqual(run([4242, 0, 4343]), (3, True))  # stopped on the new PID
        self.assertEqual(run([0, 0, 0, 4242]), (3, True))  # three misses in a row

    def test_the_entrypoint_runs_agentsight_by_default(self):
        listen = self.dir / "listen.jsonl"
        env = {k: v for k, v in self.env.items() if k not in ("RAIL_LISTEN_SOURCE", "RAIL_LISTEN_CONTAINER")}
        run = subprocess.run([str(ROOT / "entrypoint.sh"), "listen"],
                             env={**env, "FAKE_EXIT": "1",
                                  "RAIL_LISTEN_FILE": str(listen), "RAIL_LISTEN_HEARTBEAT": "5"},
                             capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(records(listen.read_bytes().splitlines()),
                         [{"kind": "start", "time": "2026-10-08T10:00:00Z", "every": 5, "peers": True,
                           "probe": "agentsight"}])
        args = self.args.read_text().split()
        # Its own PID namespace, as listensnoop -n: the agent's under --pid container:.
        self.assertEqual(args[:3] + args[4:], ["-m", "0", "--pidns-of", "--trace-net", "--heartbeat", "5"])
        self.assertTrue(args[3].isdigit())

    def test_an_operators_own_listensnoop_or_filesnoop_runs_when_asked(self):
        for command, var, source, probe_var in (
                ("listen", "RAIL_LISTEN_SOURCE", "listensnoop", "LISTENSNOOP_PATH"),
                ("files", "RAIL_FILES_SOURCE", "filesnoop", "FILESNOOP_PATH")):
            probe = self.dir / command
            probe.write_text('#!/bin/sh\necho "probe $*"\n')
            probe.chmod(0o755)
            env = {k: v for k, v in self.env.items()
                   if k not in ("RAIL_LISTEN_CONTAINER", "RAIL_FILES_CONTAINER", "RAIL_LISTEN_FILE",
                                "RAIL_FILES_FILE", "LISTENSNOOP_PATH", "FILESNOOP_PATH")}
            run = subprocess.run([str(ROOT / "entrypoint.sh"), command],
                                 env={**env, var: source, probe_var: str(probe)},
                                 capture_output=True, text=True, timeout=30)
            # The image ships neither, so without a path it is refused.
            missing = subprocess.run([str(ROOT / "entrypoint.sh"), command], env={**env, var: source},
                                     capture_output=True, text=True, timeout=30)
            with self.subTest(command=command):
                self.assertEqual(run.stdout, "probe -n -H 60\n")
                self.assertFalse(self.args.exists())
                self.assertEqual(missing.returncode, 64)
                self.assertIn(f"needs {probe_var}", missing.stderr)

    def test_an_unknown_source_is_refused(self):
        for command, var in (("listen", "RAIL_LISTEN_SOURCE"), ("files", "RAIL_FILES_SOURCE")):
            run = subprocess.run([str(ROOT / "entrypoint.sh"), command], env={**self.env, var: "ebpf"},
                                 capture_output=True, text=True, timeout=30)
            with self.subTest(command=command):
                self.assertEqual(run.returncode, 64)
                self.assertIn(f"{var} must be", run.stderr)


if __name__ == "__main__":
    unittest.main()
