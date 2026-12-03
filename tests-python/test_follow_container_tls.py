"""`railmon collect` following a container (DR-187): which process and TLS
library it attaches to, and that it re-attaches when the container restarts."""

from __future__ import annotations

import importlib.util
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/collect/follow_container_tls.py"
_spec = importlib.util.spec_from_file_location("follow_container_tls", SCRIPT)
tls = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tls)


class FakeProc:
    """A /proc with just the files the resolver reads."""

    def __init__(self, base: Path):
        self.base = base
        self.rootfs = base / "rootfs"
        self.rootfs.mkdir()

    def process(self, pid: int, exe: str, *, children=(), maps=(), comm="x", session=1,
                threads=None):
        """`maps` paths are inside the root; each becomes a `map_files` link
        to the file in it, as the kernel's links name the mapped inode.
        `threads` maps other thread ids to the children each one forked."""
        d = self.base / "proc" / str(pid)
        for tid, forked in {pid: children, **(threads or {})}.items():
            (d / "task" / str(tid)).mkdir(parents=True)
            (d / "task" / str(tid) / "children").write_text(" ".join(map(str, forked)))
        (d / "map_files").mkdir()
        lines = []
        for i, path in enumerate(maps):
            rng = f"7f{i:02d}00-7f{i:02d}01"
            lines.append(f"{rng} r-xp 00000000 08:01 1 {path}\n")
            real = self.rootfs / path.removesuffix(" (deleted)").lstrip("/")
            os.symlink(real, d / "map_files" / rng)
        (d / "maps").write_text("".join(lines))
        (d / "comm").write_text(comm + "\n")
        (d / "stat").write_text(f"{pid} ({comm}) S 1 {pid} {session} 0 -1\n")
        os.symlink(self.rootfs / exe.lstrip("/"), d / "exe")

    def file(self, path: str, content: bytes = b"\x7fELF") -> None:
        target = self.rootfs / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    @property
    def proc(self) -> str:
        return str(self.base / "proc")


class ResolverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = FakeProc(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_node_child_with_bundled_tls_is_found_below_an_init_without_it(self):
        # OpenClaw's shape: tini as init, node below it with OpenSSL linked in.
        self.fake.file("/sbin/tini")
        self.fake.file("/usr/local/bin/node", b"\x7fELF" + b"\0" * (3 << 20) + b"SSL_write" + b"\0")
        self.fake.process(10, "/sbin/tini", children=[11], comm="tini")
        self.fake.process(11, "/usr/local/bin/node", comm="node")
        pid, path, how = tls.find_tls_target(10, {}, proc=self.fake.proc)
        self.assertEqual(pid, 11)
        self.assertEqual(path, f"{self.fake.proc}/11/exe")
        self.assertIn("built into", how)

    def test_an_agent_forked_by_a_worker_thread_of_init_is_found(self):
        # OpenShell's shape (DR-206): its sandbox runtime is a multi-threaded
        # init that starts the agent's shell from a worker thread, so the
        # main thread lists no children at all.
        self.fake.file("/.openshell/runtime/openshell-sandbox")
        self.fake.file("/bin/sh")
        self.fake.file("/usr/local/bin/python3")
        self.fake.file("/usr/lib/x86_64-linux-gnu/libssl.so.3")
        self.fake.process(1, "/.openshell/runtime/openshell-sandbox", comm="openshell-sandb",
                          threads={7: [], 9: [40]})
        self.fake.process(40, "/bin/sh", children=[41], comm="sh", session=40)
        self.fake.process(41, "/usr/local/bin/python3", comm="my-agent-bin", session=40,
                          maps=["/usr/lib/x86_64-linux-gnu/libssl.so.3"])
        pid, path, how = tls.find_tls_target(1, {}, proc=self.fake.proc)
        self.assertEqual(pid, 41)
        self.assertTrue(path.startswith(f"{self.fake.proc}/41/map_files/"))
        self.assertIn("libssl.so.3", how)

    def test_a_needle_across_a_read_boundary_is_found(self):
        self.fake.file("/bin/agent", b"\0" * (tls.CHUNK - 4) + b"SSL_write")
        self.assertTrue(tls.embeds_tls(str(self.fake.rootfs / "bin/agent"), {}))

    def test_a_mapped_libssl_wins_over_an_executable_that_only_names_ssl_write(self):
        # Linked against libssl, so SSL_write is in its symbol table but the
        # code is in the library: attaching to the executable would hook nothing.
        self.fake.file("/usr/bin/agent", b"\x7fELF SSL_write")
        self.fake.file("/usr/lib/libssl.so.3")
        self.fake.process(10, "/usr/bin/agent", maps=["/usr/lib/libssl.so.3"])
        pid, path, how = tls.find_tls_target(10, {}, proc=self.fake.proc)
        self.assertEqual(path, f"{self.fake.proc}/10/map_files/7f0000-7f0001")
        self.assertIn("loads /usr/lib/libssl.so.3", how)

    def test_a_deleted_mapping_is_attached_through_its_link_not_its_old_name(self):
        # The agent can plant a file under the name a deleted mapping shows;
        # the map_files link still names the inode that is mapped.
        self.fake.file("/usr/bin/agent")
        self.fake.file("/usr/lib/libssl.so.3")
        self.fake.process(10, "/usr/bin/agent", maps=["/usr/lib/libssl.so.3 (deleted)"])
        pid, path, how = tls.find_tls_target(10, {}, proc=self.fake.proc)
        self.assertEqual(path, f"{self.fake.proc}/10/map_files/7f0000-7f0001")

    def test_an_executable_that_is_a_fifo_is_not_read(self):
        # Opening a FIFO for reading blocks until a writer comes; it must not.
        fifo = self.fake.rootfs / "bin/agent"
        fifo.parent.mkdir(parents=True)
        os.mkfifo(fifo)
        self.fake.process(10, "/bin/agent")
        started = time.monotonic()
        self.assertIsNone(tls.find_tls_target(10, {}, proc=self.fake.proc))
        self.assertLess(time.monotonic() - started, 5)

    def test_a_container_with_no_tls_yet_resolves_to_nothing(self):
        self.fake.file("/bin/sh")
        self.fake.process(10, "/bin/sh", children=[11])
        self.fake.process(11, "/bin/sh")
        self.assertIsNone(tls.find_tls_target(10, {}, proc=self.fake.proc))

    def test_a_flag_that_picks_processes_itself_is_refused(self):
        for flag in ("--comm", "--process-tree", "--extra-binary-path"):
            out = subprocess.run([sys.executable, str(SCRIPT), "agent", "--mode", "http", flag, "7"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 2)
            self.assertIn(flag, out.stderr)


class ContainerLibsslTest(unittest.TestCase):
    """DR-339: the container's own libssl, looked up inside its root."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.rootfs = base / "rootfs"
        self.rootfs.mkdir()
        (base / "proc" / "10").mkdir(parents=True)
        os.symlink(self.rootfs, base / "proc" / "10" / "root")
        self.proc = str(base / "proc")
        self.outside = base / "outside.so"
        self.outside.write_bytes(b"\x7fELF host")

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, path: str, content: bytes = b"\x7fELF") -> Path:
        target = self.rootfs / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return target

    def found(self, machine="x86_64") -> list[tuple[str, bytes]]:
        held = tls.container_libssl(10, proc=self.proc, machine=machine)
        try:
            return [(name, os.pread(fd, 64, 0)) for fd, name in held]
        finally:
            for fd, _ in held:
                os.close(fd)

    def test_the_multiarch_libssl_is_found(self):
        self.file("/usr/lib/x86_64-linux-gnu/libssl.so.3", b"\x7fELF ssl3")
        self.assertEqual(self.found(), [("/usr/lib/x86_64-linux-gnu/libssl.so.3", b"\x7fELF ssl3")])

    def test_arm64_looks_in_its_own_multiarch_directory(self):
        self.file("/usr/lib/aarch64-linux-gnu/libssl.so.3")
        self.file("/usr/lib/x86_64-linux-gnu/libssl.so.1.1")
        self.assertEqual([n for n, _ in self.found("aarch64")], ["/usr/lib/aarch64-linux-gnu/libssl.so.3"])

    def test_one_file_reached_by_two_names_is_held_once(self):
        # Alpine's /usr/lib/libssl.so.3 is a link to /lib/libssl.so.3.
        self.file("/lib/libssl.so.3")
        (self.rootfs / "usr/lib").mkdir(parents=True)
        os.symlink("/lib/libssl.so.3", self.rootfs / "usr/lib/libssl.so.3")
        self.assertEqual(len(self.found()), 1)

    def test_an_absolute_link_resolves_inside_the_container(self):
        # A link the agent planted naming a host file reaches the container's
        # own file of that name, or nothing; never the host's.
        (self.rootfs / "usr/lib").mkdir(parents=True)
        os.symlink(str(self.outside), self.rootfs / "usr/lib/libssl.so.3")
        self.assertEqual(self.found(), [])
        os.symlink("../../../../../../../../" + str(self.outside).lstrip("/"),
                   self.rootfs / "usr/lib/libssl.so.1.1")
        self.assertEqual(self.found(), [])
        self.file(str(self.outside), b"\x7fELF inside")
        self.assertEqual({c for _, c in self.found()}, {b"\x7fELF inside"})

    def test_a_fifo_or_directory_is_not_held(self):
        (self.rootfs / "lib").mkdir()
        os.mkfifo(self.rootfs / "lib/libssl.so.3")
        (self.rootfs / "lib/libssl.so.1.1").mkdir()
        self.assertEqual(self.found(), [])

    def test_identities_follow_a_replaced_file(self):
        # The supervisor holds the old file while it compares, so its inode
        # can't be reused by the new one; hold it here too.
        path = self.file("/usr/lib/libssl.so.3")
        held = tls.container_libssl(10, proc=self.proc)
        try:
            before = tls.libssl_identities(10, proc=self.proc)
            self.assertEqual(before, {tls._fd_identity(fd) for fd, _ in held})
            path.unlink()
            self.file("/usr/lib/libssl.so.3", b"\x7fELF upgraded")
            self.assertNotEqual(tls.libssl_identities(10, proc=self.proc), before)
        finally:
            for fd, _ in held:
                os.close(fd)

    def test_a_container_without_a_root_has_none(self):
        self.assertEqual(tls.container_libssl(99, proc=self.proc), [])


class SummaryFileTest(unittest.TestCase):
    """The destinations summary is one agent's, like the listen and files
    probes' output (DR-296)."""

    def test_the_flag_wins_over_the_environment(self):
        os.environ.pop("RAIL_COLLECT_SUMMARY_FILE", None)
        self.assertIsNone(tls.summary_file(["--mode", "http"]))
        self.assertEqual(tls.summary_file(["--summary-file", "/a"]), "/a")
        self.assertEqual(tls.summary_file(["--summary-file=/b"]), "/b")
        os.environ["RAIL_COLLECT_SUMMARY_FILE"] = "/env"
        self.addCleanup(os.environ.pop, "RAIL_COLLECT_SUMMARY_FILE", None)
        self.assertEqual(tls.summary_file(["--mode", "http"]), "/env")
        self.assertEqual(tls.summary_file(["--summary-file", "/a"]), "/a")

    def test_another_agents_summary_moves_aside(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "observed.json")
            Path(path).write_text("{}")
            self.assertIsNone(tls.claim_output(path, "agent-a"))
            self.assertTrue(os.path.exists(path))
            self.assertIsNone(tls.claim_output(path, "agent-a"))
            self.assertIn("moved", tls.claim_output(path, "agent-b"))
            self.assertFalse(os.path.exists(path))
            self.assertEqual(Path(path + ".previous").read_text(), "{}")


@unittest.skipUnless(Path("/proc/self/maps").exists() and os.geteuid() == 0,
                     "needs Linux /proc, and root to read /proc/<pid>/map_files")
class FollowTest(unittest.TestCase):
    """The supervisor against real processes: a session leader standing in for
    the container's init, a fake `docker` naming it, and a fake collector that
    records the arguments it was started with."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pid_file = self.tmp / "init.pid"
        self.calls = self.tmp / "calls"
        docker = self.tmp / "docker"
        docker.write_text(f"#!/bin/sh\ncat {self.pid_file} 2>/dev/null || exit 1\n")
        collector = self.tmp / "collector"
        collector.write_text(textwrap.dedent(f"""\
            #!/bin/sh
            echo "$*" >> {self.calls}
            trap 'exit 0' TERM
            while :; do sleep 0.1; done
            """))
        for f in (docker, collector):
            f.chmod(f.stat().st_mode | stat.S_IEXEC)
        self.docker, self.collector = docker, collector
        self.agents: list[subprocess.Popen] = []

    def tearDown(self):
        for agent in self.agents:
            agent.kill()
            agent.wait()

    def start_agent(self) -> int:
        # Imports ssl, so its python maps libssl, and leads its own session
        # the way a container's init does.
        agent = subprocess.Popen([sys.executable, "-c", "import ssl, time; time.sleep(120)"],
                                 start_new_session=True)
        self.agents.append(agent)
        for _ in range(100):
            if tls.mapped_libssl(agent.pid):
                break
            time.sleep(0.05)
        self.pid_file.write_text(f"{agent.pid}\n")
        return agent.pid

    def wait_for_calls(self, n: int, seconds: float = 10) -> list[str]:
        for _ in range(int(seconds / 0.05)):
            if self.calls.exists():
                lines = self.calls.read_text().splitlines()
                if len(lines) >= n:
                    return lines
            time.sleep(0.05)
        self.fail(f"collector started fewer than {n} times")

    def test_attaches_to_the_containers_libssl_and_tree_and_follows_a_restart(self):
        first = self.start_agent()
        if tls.mapped_libssl(first) is None:
            self.skipTest("this python's ssl module does not map a libssl.so")
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        sup = subprocess.Popen([sys.executable, str(SCRIPT), "--collector", str(self.collector),
                                "agent", "--mode", "http", "--webhook", "http://x/hook"],
                               env=env, stderr=subprocess.PIPE, text=True)
        try:
            call = self.wait_for_calls(1)[0].split()
            self.assertEqual(call[:4], ["--mode", "http", "--webhook", "http://x/hook"])
            path = call[call.index("--binary-path") + 1]
            # DR-325: the supervisor's own descriptor on the file, not the
            # agent's /proc/<pid> link, which ends with the agent's process.
            self.assertTrue(path.startswith(f"/proc/{sup.pid}/fd/"), path)
            self.assertIn("libssl.so", os.readlink(path))
            self.assertEqual(call[call.index("--process-tree") + 1], str(first))
            self.assertNotIn("--session", call)

            gone = self.agents.pop(0)
            gone.kill()
            gone.wait()
            second = self.start_agent()
            call = self.wait_for_calls(2)[1].split()
            self.assertEqual(call[call.index("--process-tree") + 1], str(second))
        finally:
            sup.send_signal(signal.SIGTERM)
            _, err = sup.communicate(timeout=30)
        self.assertEqual(sup.returncode, 0, err)
        self.assertIn("restarted; re-attaching", err)

    def test_a_short_lived_process_stays_attached_after_it_exits(self):
        # DR-325: Claude Code in print mode lives a few seconds under a
        # long-lived init with no TLS of its own. The file it was found in
        # stays attachable after it exits, and the supervisor keeps the
        # attach rather than re-attaching.
        init = subprocess.Popen(["/bin/sh", "-c", f"{sys.executable} -c 'import ssl, time; time.sleep(4)'; sleep 120"],
                                start_new_session=True)
        self.agents.append(init)
        task = None
        for _ in range(100):
            kids = tls.children(init.pid)
            if kids and tls.mapped_libssl(kids[0]):
                task = kids[0]
                break
            time.sleep(0.05)
        if task is None:
            self.skipTest("this python's ssl module does not map a libssl.so")
        self.pid_file.write_text(f"{init.pid}\n")
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        sup = subprocess.Popen([sys.executable, str(SCRIPT), "--collector", str(self.collector), "agent"],
                               env=env, stderr=subprocess.PIPE, text=True)
        try:
            call = self.wait_for_calls(1)[0].split()
            path = call[call.index("--binary-path") + 1]
            self.assertEqual(call[call.index("--process-tree") + 1], str(init.pid))
            before = os.stat(path)
            for _ in range(200):
                if not tls.alive(task):
                    break
                time.sleep(0.05)
            self.assertFalse(tls.alive(task))
            time.sleep(tls.POLL_SECONDS * 2)
            after = os.stat(path)  # still names the file the task ran
            self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
            self.assertEqual(len(self.calls.read_text().splitlines()), 1)
        finally:
            sup.send_signal(signal.SIGTERM)
            _, err = sup.communicate(timeout=30)
        self.assertEqual(sup.returncode, 0, err)

    def start_builtin_agent(self) -> tuple[Path, list[str]]:
        """Claude Code's shape: an executable with TLS built in, under a
        "container" whose root is this host's. Returns it and the libssl
        names the host has."""
        held = tls.container_libssl(os.getpid())
        names = [name for _, name in held]
        for fd, _ in held:
            os.close(fd)
        if not names:
            self.skipTest("this host has no libssl in the library directories")
        agent_exe = self.tmp / "agent"
        shutil.copyfile("/bin/sleep", agent_exe)
        with open(agent_exe, "ab") as f:
            f.write(b"\0SSL_write\0")
        agent_exe.chmod(0o755)
        agent = subprocess.Popen([str(agent_exe), "120"], start_new_session=True)
        self.agents.append(agent)
        self.pid_file.write_text(f"{agent.pid}\n")
        return agent_exe, names

    def test_a_libssl_the_collector_fails_with_is_left_out_not_the_agent(self):
        # The agent controls the file at the libssl path; a probe that can't
        # attach it must not stop the capture of the agent's own TLS.
        self.start_builtin_agent()
        picky = self.tmp / "picky"
        picky.write_text(textwrap.dedent(f"""\
            #!/bin/sh
            echo "$*" >> {self.calls}
            case "$*" in *--extra-binary-path*) exit 3;; esac
            trap 'exit 0' TERM
            while :; do sleep 0.1; done
            """))
        picky.chmod(0o755)
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        sup = subprocess.Popen([sys.executable, str(SCRIPT), "--collector", str(picky), "agent"],
                               env=env, stderr=subprocess.PIPE, text=True)
        try:
            # Each fast exit backs off (POLL_SECONDS * (1 + fast_exits)).
            calls = self.wait_for_calls(3, seconds=30)
            self.assertIn("--extra-binary-path", calls[0])
            self.assertIn("--extra-binary-path", calls[1])  # once more: may be transient
            self.assertNotIn("--extra-binary-path", calls[2])
            time.sleep(tls.POLL_SECONDS * 2)
            self.assertIsNone(sup.poll())
            self.assertEqual(len(self.calls.read_text().splitlines()), 3)
        finally:
            sup.send_signal(signal.SIGTERM)
            _, err = sup.communicate(timeout=30)
        self.assertEqual(sup.returncode, 0, err)
        self.assertIn("leaving out container agent's libssl", err)

    def test_an_agent_with_built_in_tls_also_gets_its_containers_libssl(self):
        # DR-339: the curl Claude Code's Bash tool runs uses the container's
        # libssl, a second file to attach.
        agent_exe, names = self.start_builtin_agent()
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        sup = subprocess.Popen([sys.executable, str(SCRIPT), "--collector", str(self.collector), "agent"],
                               env=env, stderr=subprocess.PIPE, text=True)
        try:
            call = self.wait_for_calls(1)[0].split()
            self.assertEqual(os.readlink(call[call.index("--binary-path") + 1]), str(agent_exe))
            extras = [call[i + 1] for i, a in enumerate(call) if a == "--extra-binary-path"]
            self.assertEqual(len(extras), len(names))
            for path in extras:
                self.assertTrue(path.startswith(f"/proc/{sup.pid}/fd/"), path)
                self.assertIn("libssl.so", os.readlink(path))
            self.assertLess(call.index("--extra-binary-path"), call.index("--process-tree"))
            time.sleep(tls.POLL_SECONDS * 2)
            self.assertEqual(len(self.calls.read_text().splitlines()), 1)
        finally:
            sup.send_signal(signal.SIGTERM)
            _, err = sup.communicate(timeout=30)
        self.assertEqual(sup.returncode, 0, err)
        self.assertIn("as --extra-binary-path", err)

    def test_an_agent_that_loads_libssl_gets_no_second_target(self):
        self.start_agent()
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        sup = subprocess.Popen([sys.executable, str(SCRIPT), "--collector", str(self.collector), "agent"],
                               env=env, stderr=subprocess.PIPE, text=True)
        try:
            call = self.wait_for_calls(1)[0].split()
            self.assertNotIn("--extra-binary-path", call)
        finally:
            sup.send_signal(signal.SIGTERM)
            sup.communicate(timeout=30)

    def test_hold_keeps_a_file_whose_process_has_exited(self):
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            fd = tls.hold(f"/proc/{proc.pid}/exe")
        finally:
            proc.kill()
            proc.wait()
        self.assertIsNotNone(fd)
        try:
            self.assertFalse(os.path.exists(f"/proc/{proc.pid}/exe"))
            link = tls.held_path(fd)
            self.assertTrue(os.path.realpath(link).startswith("/"))
            with open(link, "rb") as f:
                self.assertEqual(f.read(4), b"\x7fELF")
        finally:
            os.close(fd)

    def test_a_collector_that_keeps_failing_ends_the_supervisor_with_its_status(self):
        self.start_agent()
        failing = self.tmp / "failing"
        failing.write_text("#!/bin/sh\nexit 3\n")
        failing.chmod(0o755)
        env = dict(os.environ, RAIL_DOCKER=str(self.docker))
        out = subprocess.run([sys.executable, str(SCRIPT), "--collector", str(failing), "agent"],
                             env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("giving up", out.stderr)


if __name__ == "__main__":
    unittest.main()
