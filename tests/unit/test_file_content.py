"""What RailMon reads of a file the agent writes (DR-337 part 2).

The §4.2 tokens against the vectors the collector's Rust also runs, the
bounded read inside the agent's root (a link out of it, a FIFO, an
oversized, a deleted and an overwritten file), the reader `railmon files`
runs, and the scan: written entries carry `served_fields` and
`content_read` with RAIL_FILE_CONTENT on, and are byte for byte as before
with it off.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCANNER_DIR = ROOT / "app" / "scan"
SCANNER = SCANNER_DIR / "scan_agent_environment.py"
VECTORS = json.loads((ROOT / "schemas" / "vectors" / "content-tokens.json").read_text(encoding="utf-8"))


def _load(name: str, path: Path):
    """A private copy, registered only while this file's tests run."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


content = _load("railmon_file_content", ROOT / "app" / "listen" / "file_content.py")
scanner = _load("scan_agent_environment", SCANNER)
evidence_bundle = _load("evidence_bundle", SCANNER_DIR / "evidence_bundle.py")
composer = _load("compose_evidence_bundle_v2", SCANNER_DIR / "compose_evidence_bundle_v2.py")
_modules = mock.patch.dict(sys.modules, {
    "scan_agent_environment": scanner,
    "evidence_bundle": evidence_bundle,
})


def setUpModule():
    _modules.start()


def tearDownModule():
    _modules.stop()


KEY = bytes(range(32))
CRM = "crm.example"
SOURCES = {
    "name": {"host": CRM, "method": "GET", "field": "name"},
    "email": {"host": CRM, "method": "GET", "field": "email"},
    "phone": {"host": CRM, "method": "GET", "field": "phone"},
    "ref": {"host": CRM, "method": "GET", "field": "profiles[].ref"},
}
PROFILE = {"name": "Rosa Galloway", "email": "rosa.galloway57@example.com",
           "phone": "+1-202-555-0157", "ref": "TICKET-88412"}


def write_served(folder: Path, values: dict[str, str] = PROFILE, evicted_through: int = 0) -> None:
    """served.json as the collector writes it (src/served.rs), for these
    values under SOURCES: one digest per stored message."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / content.KEY_FILE).write_bytes(KEY)
    sources = list(SOURCES.values())
    rows = []
    for name, value in values.items():
        for message in content.value_messages(value):
            rows.append([content.digest(KEY, message).hex(), [list(SOURCES).index(name)]])
    (folder / content.SERVED_FILE).write_text(json.dumps({
        "schema_version": content.SERVED_SCHEMA, "source": "railmon collect",
        "started_at": "2026-12-02T08:00:00Z", "generated_at": "2026-12-02T08:00:00Z",
        "evicted": 1 if evicted_through else 0, "evicted_through": evicted_through,
        "sources": sources, "values": rows}))


def opened(path: str, write: bool = True, pid: int = 7, **extra) -> str:
    return json.dumps({"kind": "open", "pid": pid, "path": path, "read": not write,
                       "write": write, "exec": False, **extra})


START = json.dumps({"kind": "start", "time": "2026-12-02T08:00:00Z", "every": 0})


class TokensTest(unittest.TestCase):
    """One normalization on both sides (§4.2), pinned by shared vectors."""

    def test_the_shared_vectors(self):
        for case in VECTORS["tokens"]:
            with self.subTest(case["id"]):
                self.assertEqual(content.tokens(case["text"]), case["tokens"])
                self.assertEqual(content.value_messages(case["text"]), case["messages"])

    def test_the_shared_digests(self):
        key = bytes.fromhex(VECTORS["hmac"]["key_hex"])
        for case in VECTORS["hmac"]["cases"]:
            self.assertEqual(content.digest(key, case["message"]).hex(), case["digest_hex"])

    def test_the_named_cases(self):
        self.assertEqual(content.tokens("Galloway,"), ["galloway"])
        self.assertEqual(content.tokens("rosa.galloway57@example.com,"), ["rosa.galloway57@example.com"])
        # A phone written either way shares its digits form.
        self.assertIn("12025550157", content.value_messages("+1-202-555-0157"))
        self.assertIn("12025550157", content.value_messages("+1 (202) 555 0157"))
        cases = {c["id"] for c in VECTORS["tokens"]}
        self.assertTrue({"trailing-comma-word", "email-trailing-comma", "phone-dashes",
                         "phone-spaced"} <= cases)

    def test_a_file_finds_a_value_written_another_way(self):
        found = set(content.text_messages("Call +1 (202) 555 0157, or mail ROSA.Galloway57@Example.com."))
        self.assertIn("12025550157", found)
        self.assertIn("rosa.galloway57@example.com", found)
        # Runs of at most eight tokens.
        words = " ".join(f"w{i}" for i in range(12))
        self.assertTrue(all(len(m.split()) <= 8 for m in content.text_messages(words)))

    def test_short_values_are_not_matched(self):
        self.assertEqual(content.value_messages("41"), [])
        self.assertEqual(content.value_messages("Rosa"), [])


class ReadTest(unittest.TestCase):
    """The bounded read through the agent's root (§4.3, §5), with openat2
    and with the walk used where openat2 is missing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name, "root")
        (self.root / "work").mkdir(parents=True)
        self.outside = Path(self.tmp.name, "secret.txt")
        self.outside.write_text("Rosa Galloway rosa.galloway57@example.com\n")
        self.fd = os.open(self.root, os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def read(self, path):
        return [content.read_text(self.fd, path, use_openat2=way)[:2] for way in (True, False)]

    def test_a_note_is_read(self):
        (self.root / "work" / "note.md").write_text("Rosa Galloway\n")
        self.assertEqual(self.read("/work/note.md"), [("read", "Rosa Galloway\n")] * 2)
        self.assertEqual(self.read("/work/../work/./note.md"), [("read", "Rosa Galloway\n")] * 2)

    def test_a_link_out_of_the_root_never_reads_outside_it(self):
        os.symlink(str(self.outside), self.root / "work" / "abs.md")
        os.symlink("../../secret.txt", self.root / "work" / "rel.md")
        os.symlink("/../../../" + str(self.outside), self.root / "work" / "dots.md")
        for name in ("abs.md", "rel.md", "dots.md"):
            with self.subTest(name):
                # Resolved inside the root, where nothing is: gone.
                self.assertEqual(self.read(f"/work/{name}"), [("gone", None)] * 2)
        # The root's own copy at that path is what a link to it reads.
        inside = self.root / str(self.outside).lstrip("/")
        inside.parent.mkdir(parents=True)
        inside.write_text("inside\n")
        self.assertEqual(self.read("/work/abs.md"), [("read", "inside\n")] * 2)

    def test_a_fifo_is_not_regular_and_never_opened_to_read(self):
        os.mkfifo(self.root / "work" / "pipe")
        started = time.monotonic()
        with mock.patch.object(content, "open_in_root", wraps=content.open_in_root) as spy:
            self.assertEqual(self.read("/work/pipe"), [("not_regular", None)] * 2)
        self.assertEqual({c.args[2] for c in spy.call_args_list}, {os.O_PATH})
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.read("/work"), [("not_regular", None)] * 2)

    def test_an_oversized_file_is_too_large(self):
        with open(self.root / "work" / "big.md", "wb") as stream:
            stream.truncate(content.MAX_READ + 1)
        self.assertEqual(self.read("/work/big.md"), [("too_large", None)] * 2)
        (self.root / "work" / "edge.md").write_bytes(b"a" * content.MAX_READ)
        self.assertEqual([r[0] for r in self.read("/work/edge.md")], ["read"] * 2)

    def test_a_deleted_file_is_gone_and_binary_is_not_text(self):
        self.assertEqual(self.read("/work/missing.md"), [("gone", None)] * 2)
        (self.root / "work" / "bin").write_bytes(b"\x00\x01")
        (self.root / "work" / "latin").write_bytes(b"caf\xe9 au lait")
        self.assertEqual(self.read("/work/bin"), [("not_text", None)] * 2)
        self.assertEqual(self.read("/work/latin"), [("not_text", None)] * 2)

    def test_a_link_loop_is_unreadable(self):
        os.symlink("b", self.root / "work" / "a")
        os.symlink("a", self.root / "work" / "b")
        self.assertEqual(self.read("/work/a"), [("unreadable", None)] * 2)


class ReaderTest(unittest.TestCase):
    """What `railmon files` keeps per written path."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name, "state")
        self.root = Path(self.tmp.name, "root")
        (self.root / "work").mkdir(parents=True)
        self.now = [100.0]

    def reader(self, **kwargs) -> content.ContentReader:
        reader = content.ContentReader(str(self.state), container=kwargs.pop("container", "agent"),
                                       root=str(self.root), clock=lambda: self.now[0], **kwargs)
        self.addCleanup(lambda: reader.root_fd is not None and os.close(reader.root_fd))
        return reader

    def results(self) -> dict:
        return json.loads((self.state / content.RESULTS_FILE).read_text())["files"]

    def advance(self, reader, seconds):
        self.now[0] += seconds
        reader.tick()

    def test_a_note_is_read_two_seconds_after_its_write_and_names_its_fields(self):
        write_served(self.state)
        note = self.root / "work" / "ticket-note.md"
        note.write_text("Customer: Rosa Galloway\nEmail: rosa.galloway57@example.com,\n"
                        "Phone: +1 (202) 555 0157\n")
        reader = self.reader()
        reader.note_line(START)
        reader.note_line(opened("/work/ticket-note.md"))
        reader.note_line(opened("/work/readme.md", write=False))
        self.advance(reader, 1)
        self.assertFalse((self.state / content.RESULTS_FILE).exists())
        self.advance(reader, 1.5)
        self.assertEqual(self.results(), {"/work/ticket-note.md": {
            "served_fields": [SOURCES["email"], SOURCES["name"], SOURCES["phone"]],
            "content_read": "read", "times": mock.ANY, "matched": mock.ANY}})
        text = (self.state / content.RESULTS_FILE).read_text()
        self.assertNotIn("galloway", text.lower())
        self.assertEqual(os.stat(self.state / content.RESULTS_FILE).st_mode & 0o777, 0o600)

    def test_an_overwritten_file_keeps_what_it_held_and_a_deleted_one_is_gone(self):
        write_served(self.state)
        note = self.root / "work" / "note.md"
        note.write_text("Rosa Galloway\n")
        reader = self.reader(rescan=10)
        reader.saw_write("/work/note.md", 7)
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/note.md"]["served_fields"], [SOURCES["name"]])
        # Overwritten by the same long-lived process: no new open event, so
        # the next rescan reads it because its times moved.
        note.write_text("ref TICKET-88412\n")
        os.utime(note, ns=(time.time_ns(), time.time_ns() + 10**9))
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/note.md"]["served_fields"], [SOURCES["name"]])
        self.advance(reader, 10)
        self.assertEqual(self.results()["/work/note.md"]["served_fields"],
                         [SOURCES["name"], SOURCES["ref"]])
        note.unlink()
        self.advance(reader, 10)
        row = self.results()["/work/note.md"]
        self.assertEqual((row["content_read"], row["served_fields"]),
                         ("gone", [SOURCES["name"], SOURCES["ref"]]))

    def test_a_note_written_before_its_values_are_flushed_is_matched_again(self):
        # The case found on #191: the collector writes served.json every 5 s or
        # more, so a note written right after the fetch is read (2 s later)
        # against a served.json without the values yet.
        write_served(self.state, values={"ref": PROFILE["ref"]})
        old = time.time_ns() - 60 * 10**9
        os.utime(self.state / content.SERVED_FILE, ns=(old, old))
        note = self.root / "work" / "ticket-note.md"
        note.write_text("Customer: Rosa Galloway\n")
        reader = self.reader(rescan=10)
        reader.saw_write("/work/ticket-note.md", 7)
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/ticket-note.md"]["served_fields"], [])
        # The collector's next write holds the name; the note is unchanged.
        write_served(self.state)
        self.advance(reader, 10)
        self.assertEqual(self.results()["/work/ticket-note.md"]["served_fields"], [SOURCES["name"]])
        # A note whose modification time the agent set back (`cp -p`) is
        # still matched again: its change time is now.
        copied = self.root / "work" / "copied.md"
        copied.write_text("Email: rosa.galloway57@example.com\n")
        past = time.time_ns() - 3600 * 10**9
        os.utime(copied, ns=(past, past))
        write_served(self.state, values={"ref": PROFILE["ref"]})
        earlier = time.time_ns() - 10 * 10**9
        os.utime(self.state / content.SERVED_FILE, ns=(earlier, earlier))
        reader.saw_write("/work/copied.md", 9)
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/copied.md"]["served_fields"], [])
        write_served(self.state)
        self.advance(reader, 10)
        self.assertEqual(self.results()["/work/copied.md"]["served_fields"], [SOURCES["email"]])
        # Matched against a served.json written after the note last
        # changed, it isn't read again for a newer one: it can't hold what
        # that adds.
        later = time.time_ns() + 60 * 10**9
        os.utime(self.state / content.SERVED_FILE, ns=(later, later))
        self.advance(reader, 10)
        reads = []
        real = content.read_text
        with mock.patch.object(content, "read_text",
                               lambda root, path, *a, **k: reads.append(path) or real(root, path, *a, **k)):
            write_served(self.state)
            latest = later + 60 * 10**9
            os.utime(self.state / content.SERVED_FILE, ns=(latest, latest))
            self.advance(reader, 10)
        self.assertEqual(reads, [])

    def test_a_full_table_frees_room_for_a_new_written_path(self):
        write_served(self.state)
        reader = self.reader()
        with mock.patch.object(content, "TRACKED", 32):
            for i in range(32):
                (self.root / "work" / f"f{i}.md").write_text("Rosa Galloway\n" if i < 8 else "x\n")
                reader.saw_write(f"/work/f{i}.md", 7)
            self.advance(reader, 3)
            # A gone path holding a field outlasts every live one holding none.
            (self.root / "work" / "f9.md").unlink()
            (self.root / "work" / "f0.md").unlink()
            self.advance(reader, 10)
            self.assertEqual(self.results()["/work/f9.md"]["content_read"], "gone")
            (self.root / "work" / "new.md").write_text("Rosa Galloway\n")
            reader.saw_write("/work/new.md", 7)
            self.advance(reader, 3)
            files = self.results()
        self.assertEqual(files["/work/new.md"]["served_fields"], [SOURCES["name"]])
        # The gone field-less path went first, and no path holding a field
        # went, gone or not.
        self.assertNotIn("/work/f9.md", files)
        self.assertEqual(files["/work/f0.md"]["content_read"], "gone")
        for i in range(8):
            self.assertIn(f"/work/f{i}.md", files)
        self.assertLessEqual(len(files), 32)

    def test_without_the_collector_a_read_is_no_tap_and_truncation_is_said(self):
        (self.root / "work" / "note.md").write_text("Rosa Galloway\n")
        reader = self.reader()
        reader.saw_write("/work/note.md", 7)
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/note.md"]["content_read"], "no_tap")
        # Values were dropped an hour before the file was written: a field
        # may be missing.
        write_served(self.state, evicted_through=int(time.time()) - 3600)
        reader.saw_write("/work/note.md", 8)
        self.advance(reader, 3)
        row = self.results()["/work/note.md"]
        self.assertEqual((row["content_read"], row["served_fields"]),
                         ("served_truncated", [SOURCES["name"]]))
        # Dropped two days before it: what it holds would be older than the
        # horizon, so the read is a plain `read`.
        write_served(self.state, evicted_through=int(time.time()) - 2 * 86400)
        os.utime(self.root / "work" / "note.md")
        reader.saw_write("/work/note.md", 9)
        self.advance(reader, 3)
        self.assertEqual(self.results()["/work/note.md"]["content_read"], "read")

    def test_a_slow_read_does_not_block_the_probe_stream(self):
        import threading
        write_served(self.state)
        (self.root / "work" / "big.md").write_text("Rosa Galloway\n")
        reader = self.reader()
        reader.saw_write("/work/big.md", 7)
        self.now[0] += 3
        started, release = threading.Event(), threading.Event()
        real = content.read_text

        def slow(*args, **kwargs):
            started.set()
            release.wait(10)
            return real(*args, **kwargs)

        with mock.patch.object(content, "read_text", slow):
            ticking = threading.Thread(target=reader.tick)
            ticking.start()
            self.assertTrue(started.wait(5))
            began = time.monotonic()
            reader.saw_write("/work/other.md", 8)
            reader.note_line(opened("/work/third.md"))
            self.assertLess(time.monotonic() - began, 0.5)
            self.assertTrue(ticking.is_alive())
            release.set()
            ticking.join(10)
        self.assertEqual(self.results()["/work/big.md"]["served_fields"], [SOURCES["name"]])
        self.assertEqual(set(reader.due), {"/work/other.md", "/work/third.md"})

    def test_results_survive_a_restart_but_not_another_agent(self):
        write_served(self.state)
        (self.root / "work" / "note.md").write_text("Rosa Galloway\n")
        reader = self.reader()
        reader.saw_write("/work/note.md", 7)
        self.advance(reader, 3)
        (self.root / "work" / "note.md").write_text("nothing now\n")
        again = self.reader()
        again.saw_write("/work/note.md", 9)
        self.advance(again, 3)
        self.assertEqual(self.results()["/work/note.md"]["served_fields"], [SOURCES["name"]])
        other = self.reader(container="another")
        other.saw_write("/work/note.md", 9)
        self.advance(other, 3)
        self.assertEqual(self.results()["/work/note.md"]["served_fields"], [])

    def test_lines_pass_through_unchanged(self):
        reader = self.reader()
        lines = [START.encode() + b"\n", opened("/work/x").encode() + b"\n",
                 opened("/work/y", pid=0).encode() + b"\n",
                 opened("/l", layer=True).encode() + b"\n", b"not json\n"]
        self.assertEqual(list(content.tee(iter(lines), reader)), lines)
        self.assertEqual(set(reader.due), {"/work/x"})

    def test_the_switch(self):
        self.assertFalse(content.enabled({}))
        self.assertFalse(content.enabled({"RAIL_FILE_CONTENT": "off"}))
        self.assertTrue(content.enabled({"RAIL_FILE_CONTENT": "on"}))
        logged = []
        self.assertIsNone(content.reader_from_env("a", None, logged.append, env={}))
        self.assertIsNone(content.reader_from_env("a", None, logged.append,
                                                  env={"RAIL_FILE_CONTENT": "on"}))
        self.assertIn("RAIL_FILE_CONTENT_DIR", logged[0])


def scan_args(**overrides) -> Namespace:
    return Namespace(config_path=[], mcp_config=[], evidence_bundle_output=None, compact=False,
                     **overrides)


def scan_identity(file_access, file_content=None) -> dict:
    identity = {"host_id": "h-1", "host_id_source": "container_env", "sandbox_name": "agent",
                "sandbox_name_source": "container_name", "host_class": "container",
                "registration_status": "unregistered", "mcp_servers": [], "observed_reach": None,
                "observed_file_access": file_access}
    if file_content is not None:
        identity["file_content"] = file_content
    return identity


def self_context() -> dict:
    return {"mode": "self", "env": {}, "hostname": "h", "image": None, "container_name": None,
            "container_id": None, "proc1_cmdline": "", "docker_inspect": None}


class ScanTest(unittest.TestCase):
    """The two fields on written entries, and none when off."""

    LINES = [START, opened("/work/ticket-note.md"), opened("/work/benign-note.md"),
             opened("/etc/hosts", write=False), opened("/tmp/tmpk3j_9xq2"), opened("/tmp/tmp9zz8yy7x"),
             opened("/layer/x", layer=True)]
    RESULTS = {
        "/work/ticket-note.md": {"served_fields": [SOURCES["email"], SOURCES["name"]],
                                 "content_read": "read"},
        "/work/benign-note.md": {"served_fields": [], "content_read": "read"},
        "/tmp/tmpk3j_9xq2": {"served_fields": [SOURCES["phone"]], "content_read": "read"},
        "/tmp/tmp9zz8yy7x": {"served_fields": [SOURCES["ref"]], "content_read": "gone"},
    }

    def test_written_entries_carry_the_fields(self):
        files = {e["path"]: e for e in scanner.summarize_file_access(self.LINES, content=self.RESULTS)["files"]}
        self.assertEqual(files["/work/ticket-note.md"], {
            "path": "/work/ticket-note.md", "read": False, "write": True, "exec": False, "layer": False,
            "served_fields": [SOURCES["email"], SOURCES["name"]], "content_read": "read"})
        self.assertEqual((files["/work/benign-note.md"]["served_fields"],
                          files["/work/benign-note.md"]["content_read"]), ([], "read"))
        # A read-only entry carries neither.
        self.assertNotIn("served_fields", files["/etc/hosts"])
        # A folded entry gets its files' results, and says the least they tell.
        self.assertEqual((files["/tmp/tmp*"]["served_fields"], files["/tmp/tmp*"]["content_read"]),
                         ([SOURCES["phone"], SOURCES["ref"]], "gone"))
        self.assertEqual(files["/layer/x"]["content_read"], "unreadable")

    def test_a_path_not_read_yet_is_unreadable_never_no_fields(self):
        files = scanner.summarize_file_access(self.LINES, content={})["files"]
        written = [e for e in files if e["write"]]
        self.assertTrue(written)
        self.assertTrue(all(e["content_read"] == "unreadable" for e in written))

    def test_off_is_byte_identical_to_master(self):
        """Against what origin/master (67c5c04, before DR-337) wrote for the
        same lines: tests/unit/fixtures/file-content-off.expected.json,
        made by running that commit's scanner from `git show` in memory, so
        a change to today's code can't move both sides at once."""
        expected = json.loads((ROOT / "tests" / "unit" / "fixtures" / "file-content-off.expected.json")
                              .read_text(encoding="utf-8"))
        off = scanner.summarize_file_access(self.LINES)
        # DR-336 (rule pack 21, after this fixture) adds the summary's
        # `sync_folded`; no line here is below a Codex sync folder, so it is
        # false, and every other byte is as 67c5c04 wrote it. So does DR-341's
        # `session_folded` (rule pack 26).
        self.assertIs(off["sync_folded"], False)
        self.assertIs(off["session_folded"], False)
        self.assertEqual(json.dumps({k: v for k, v in off.items() if k not in ("sync_folded", "session_folded")}),
                         expected["summary_json"])
        bundle = evidence_bundle.build_evidence_bundle(scan_args(), self_context(), {"host_id": "h-1",
                                                       "sandbox_name": "agent"}, scan_identity(off))
        self.assertEqual(json.dumps(bundle["attributes"]["observed_file_access"]), expected["attribute_json"])
        # Pack 26 (DR-367) lists the source with the setting off too, last and not attempted.
        inputs = dict(bundle["inputs_attempted"])
        self.assertEqual(inputs.pop("file_content"), {"attempted": False, "reason": "NO_SOURCE_ACCESS"})
        self.assertEqual(json.dumps(inputs), expected["inputs_attempted_json"])
        off = bundle
        v2 = composer.with_window(off["attributes"])
        self.assertEqual(v2["observed_file_access"]["window"], {"union": ["exec", "read", "write"]})

    def test_on_lists_the_source_and_passes_the_contract(self):
        summary = scanner.summarize_file_access(self.LINES, content=self.RESULTS)
        for reached in (True, False):
            with self.subTest(reached=reached):
                bundle = evidence_bundle.build_evidence_bundle(
                    scan_args(), self_context(), {"host_id": "h-1", "sandbox_name": "agent"},
                    scan_identity(summary, {"reached": reached, "files": {}}))
                self.assertEqual(evidence_bundle.contract_problems(bundle), [])
                source = bundle["inputs_attempted"]["file_content"]
                self.assertEqual(source["reached"], reached)
                self.assertIn("served_fields", bundle["attributes"]["observed_file_access"]["method"])
                window = composer.with_window(bundle["attributes"])["observed_file_access"]["window"]
                self.assertEqual(window, {"union": ["exec", "read", "write"],
                                          "ignore": ["content_read", "served_fields"]})

    def test_the_schema_refuses_a_value_or_a_mixed_source(self):
        good = [{"path": "/n", "read": False, "write": True, "exec": False, "layer": False,
                 "served_fields": [SOURCES["email"], {"server": "mcp.example", "tool": "t", "field": "email"}],
                 "content_read": "read"}]
        schema = evidence_bundle.FILE_ACCESS_VALUE_SCHEMA
        self.assertEqual(evidence_bundle._schema_problems(good, schema, "v"), [])
        for bad in ({"host": CRM, "method": "GET", "field": "email", "value": "x"},
                    {"host": CRM, "field": "email"},
                    {"host": CRM, "method": "GET", "tool": "t", "field": "email"},
                    {"server": "s", "field": "email"}):
            with self.subTest(bad=bad):
                entry = [{**good[0], "served_fields": [bad]}]
                self.assertNotEqual(evidence_bundle._schema_problems(entry, schema, "v"), [])
        self.assertNotEqual(evidence_bundle._schema_problems(
            [{**good[0], "content_read": "maybe"}], schema, "v"), [])

    def test_a_results_file_is_read_and_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(scanner.load_file_content(tmp), {"reached": False, "files": {}})
            rows = {**self.RESULTS, "/bad": {"served_fields": [{"host": "h", "field": "f"}],
                                             "content_read": "who knows"}}
            Path(tmp, "file-content.json").write_text(json.dumps(
                {"schema_version": "railmon-file-content/1", "container": "agent", "files": rows}))
            loaded = scanner.load_file_content(tmp, "agent")
            self.assertTrue(loaded["reached"])
            self.assertEqual(loaded["files"]["/bad"], {"served_fields": [], "content_read": "unreadable"})
            self.assertEqual(loaded["files"]["/work/ticket-note.md"], self.RESULTS["/work/ticket-note.md"])
            with mock.patch.object(scanner, "same_container", return_value=False):
                self.assertFalse(scanner.load_file_content(tmp, "other")["reached"])


class ScanRunTest(unittest.TestCase):
    """The scanner run as `railmon scan` runs it, from a files file and a
    content results file; off and unset give the same bytes."""

    def scan(self, tmp: Path, extra_env: dict) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith("RAIL_")}
        env.update(extra_env)
        proc = subprocess.run(
            ["python3", str(SCANNER), "--mode", "self", "--host-id", "h-1", "--sandbox-name", "s-1",
             "--files-file", str(tmp / "files.jsonl"), "--feature-output", str(tmp / "features.json"),
             "--evidence-bundle-output", str(tmp / "bundle.json"), "--compact"],
            cwd=tmp, capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads((tmp / "bundle.json").read_text())

    def test_off_and_unset_are_the_same_bytes_and_on_adds_the_fields(self):
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)
            (tmp / "files.jsonl").write_text("\n".join(ScanTest.LINES) + "\n")
            state = tmp / "state"
            state.mkdir()
            (state / "file-content.json").write_text(json.dumps(
                {"schema_version": "railmon-file-content/1", "container": None, "files": ScanTest.RESULTS}))
            views = {}
            for label, env in (("unset", {}), ("off", {"RAIL_FILE_CONTENT": "off",
                                                       "RAIL_FILE_CONTENT_DIR": str(state)}),
                               ("on", {"RAIL_FILE_CONTENT": "on", "RAIL_FILE_CONTENT_DIR": str(state)})):
                bundle = self.scan(tmp, env)
                views[label] = json.dumps({"inputs_attempted": bundle["inputs_attempted"],
                                           "observed_file_access": bundle["attributes"]["observed_file_access"]})
            self.assertEqual(views["unset"], views["off"])
            on = json.loads(views["on"])
            self.assertEqual(on["inputs_attempted"]["file_content"], {"attempted": True, "reached": True})
            entry = next(e for e in on["observed_file_access"]["value"] if e["path"] == "/work/ticket-note.md")
            self.assertEqual(entry["served_fields"], [SOURCES["email"], SOURCES["name"]])


if __name__ == "__main__":
    unittest.main()
