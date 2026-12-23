#!/usr/bin/env python3
"""Keep the TLS collector attached to one agent container (DR-187).

`railmon collect` with RAIL_COLLECT_CONTAINER set runs this instead of the
collector directly. It sits in the host PID namespace and, each round:

1. asks Docker for the container's init PID (for `openshell:<sandbox>`,
   the sandbox's current workload container's, DR-247);
2. finds the TLS library the agent uses, the way AgentSight's `docker://`
   reference does: the first process in the container's tree that maps a
   `libssl.so`, or whose executable has TLS built in (Node, Bun, and other
   runtimes that bundle OpenSSL or BoringSSL, so no libssl is loaded for a
   `--comm` filter to hook). A mapped libssl is checked first, because a
   program linked against libssl names `SSL_write` without containing it;
3. opens that file through the kernel's own link to it
   (`/proc/<pid>/map_files/<range>` or `/proc/<pid>/exe`), holds it open,
   and runs the collector with `--binary-path` naming the held descriptor
   (`/proc/<supervisor pid>/fd/<n>`) and `--process-tree` set to the
   container's init. The descriptor outlives the process it was found in: a
   short-lived process (Claude Code in print mode, which has TLS built into
   its binary) is gone before the collector attaches, and its `/proc/<pid>`
   links go with it (DR-325). A uprobe is set on the file itself, so every
   later process that runs the same file is captured.
   Every process descending from it that uses that file is captured, a
   worker that starts a session of its own included (OpenClaw's, on every
   turn, datrail/railmon#70); others, the host's and `docker exec`
   processes (the scanner's) included, are not, unless one exits before
   the collector reads its first record (see src/process_tree.rs);
4. when that TLS is built into the agent's executable, also holds the
   container's own libssl and passes it as `--extra-binary-path` (DR-339):
   the tools such an agent runs (curl, git, python through Claude Code's Bash
   tool) use the system libssl, not the agent's built-in TLS, and AgentSight
   attaches one file per probe. The library is looked up where the
   container's loader looks (`libssl_dirs`), with `openat2` resolving every
   link inside the container's root, so a link the agent planted can't name
   a file outside it. A library the probe can't attach (the agent can put
   any file there) costs only itself: after the collector fails fast with it
   twice running, the supervisor attaches without it until that library
   changes;
5. stops the collector (which flushes what it holds) and starts again when
   the container is recreated or restarted, when the agent's process is
   replaced by one using a different TLS library file, or when the
   container's libssl appears or is replaced (a tool installed or upgraded
   while the agent runs).

The paths are never re-walked from text the agent controls. A path read out
of `maps` or `readlink(exe)` is resolved again by whoever opens it, and a
symlink planted in the agent's filesystem then resolves in ours: a host file,
a FIFO that blocks the open, `/dev/zero` that never ends. The `map_files` and
`exe` links name the inode the process actually has mapped.

If the collector keeps failing straight after it starts, the supervisor exits
with its status instead of retrying for ever, so Docker sees the failure.

Needs: `--pid host`, eBPF privilege (`map_files` needs CAP_SYS_ADMIN), and
the Docker socket.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
import signal
import stat
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "listen"))
from follow_container import claim_output, container_pid, container_ref, preflight, waiting_reason  # noqa: E402

POLL_SECONDS = 2.0
PROC = "/proc"
# What AgentSight's `binary_embeds_ssl` looks for in an executable.
TLS_NEEDLES = (b"SSL_write", b"BoringSSLError", b"OPENSSL_internal", b"grok-cli")
CHUNK = 1 << 20
# No real executable is near this; it bounds a read the agent can lengthen.
SCAN_LIMIT = 1 << 30
# Under Docker's 10 s stop grace, so the collector's flush is not SIGKILLed.
STOP_WAIT = 8.0
# A collector that exits this soon after starting, this many times running,
# is failing, not being restarted with the agent.
FAST_EXIT_SECONDS = 15.0
FAST_EXITS = 3
# Fast exits running with the same container libssl before it is left out.
LIBSSL_TRIES = 2
# The libssl sonames a container's tools load (OpenSSL 3, then 1.1), and the
# directories its loader searches, relative to the container's root: the
# multiarch ones (Debian, Ubuntu), lib64 (Fedora, RHEL), plain (Alpine,
# Arch), and /usr/local/lib for one built from source. A library elsewhere
# (a Conda or venv-bundled one) is not found.
LIBSSL_NAMES = ("libssl.so.3", "libssl.so.1.1")
MULTIARCH = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu"}
# openat2(2): the same number on x86-64 and arm64.
SYS_OPENAT2 = 437
RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_IN_ROOT = 0x10


def log(message: str) -> None:
    print(f"[railmon collect] {message}", file=sys.stderr, flush=True)


def embeds_tls(path: str, cache: dict) -> bool:
    """Whether the file contains one of TLS_NEEDLES. Only a regular file is
    read, without blocking and at most SCAN_LIMIT bytes. Cached by inode,
    since a Node binary is ~100 MB and the tree is walked again and again."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if key in cache:
            return cache[key]
        keep = max(len(n) for n in TLS_NEEDLES) - 1
        found, tail, read = False, b"", 0
        while read < SCAN_LIMIT and (chunk := os.read(fd, CHUNK)):
            read += len(chunk)
            window = tail + chunk
            if any(n in window for n in TLS_NEEDLES):
                found = True
                break
            tail = window[-keep:]
    except OSError:
        return False
    finally:
        os.close(fd)
    cache[key] = found
    return found


def mapped_libssl(pid: int, proc: str = PROC) -> tuple[str, str] | None:
    """(the kernel's link to it, its path inside the process's root) for the
    libssl this process has mapped. The link names the mapped inode even when
    the file was since deleted or replaced, so the name is only for the log."""
    try:
        with open(f"{proc}/{pid}/maps") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                path = parts[5].rstrip("\n")
                if not path.startswith("/") or "libssl.so" not in os.path.basename(path):
                    continue
                # `maps` pads addresses to 8 digits; `map_files` names do not.
                start, _, end = parts[0].partition("-")
                link = f"{proc}/{pid}/map_files/{int(start, 16):x}-{int(end, 16):x}"
                try:
                    if stat.S_ISREG(os.stat(link).st_mode):
                        return link, path
                except OSError:
                    continue
    except OSError:
        pass
    return None


def hold(path: str) -> int | None:
    """An open descriptor on the regular file `path` names (a kernel link to
    the inode a process has mapped or runs), or None. Opened without
    blocking and close-on-exec: the collector reads it by its
    /proc/<supervisor pid>/fd/<n> path, never inherits it."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def held_path(fd: int) -> str:
    """The path the collector attaches by: this process's link to the held
    file, which stays valid while the supervisor holds it, whatever becomes
    of the process the file was found in."""
    return f"{PROC}/{os.getpid()}/fd/{fd}"


def libssl_dirs(machine: str | None = None) -> list[str]:
    triplet = MULTIARCH.get(machine or os.uname().machine)
    multiarch = [f"usr/lib/{triplet}", f"lib/{triplet}"] if triplet else []
    return [*multiarch, "usr/lib64", "lib64", "usr/lib", "lib", "usr/local/lib"]


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


_libc = None
_openat2_problem: str | None = None


def open_in_root(root_fd: int, path: str) -> int | None:
    """A descriptor on the regular file `path` names inside the directory
    `root_fd`, every link resolved as if that directory were `/` (an absolute
    link or `..` can't leave it, and no /proc magic link is followed), or
    None. Opened with O_PATH first, so a device node or FIFO the agent planted
    is never opened for reading (opening some devices has effects of its
    own); only a regular file is then reopened, without blocking and
    close-on-exec, like `hold`. Raises
    OSError when openat2 itself is unavailable (before Linux 5.6, or refused
    by a seccomp profile), so the caller can say so once."""
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    how = _OpenHow(os.O_PATH | os.O_CLOEXEC, 0, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)
    pathfd = _libc.syscall(SYS_OPENAT2, ctypes.c_int(root_fd), path.encode(),
                           ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if pathfd < 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EPERM):
            raise OSError(err, os.strerror(err))
        return None
    try:
        if not stat.S_ISREG(os.fstat(pathfd).st_mode):
            return None
        # The kernel's link to the inode just checked, not a path walk again.
        return hold(f"/proc/self/fd/{pathfd}")
    except OSError:
        return None
    finally:
        os.close(pathfd)


def container_libssl(init_pid: int, proc: str = PROC,
                     machine: str | None = None) -> list[tuple[int, str]]:
    """(held descriptor, path inside the container) for each distinct libssl
    file in the container's library directories, found through its init's
    root. Empty when there is none, or openat2 is unavailable (said once)."""
    global _openat2_problem
    try:
        root = os.open(f"{proc}/{init_pid}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return []
    found: list[tuple[int, str]] = []
    seen: set[tuple[int, int]] = set()
    try:
        for directory in libssl_dirs(machine):
            for name in LIBSSL_NAMES:
                try:
                    fd = open_in_root(root, f"{directory}/{name}")
                except OSError as exc:
                    if _openat2_problem is None:
                        _openat2_problem = str(exc)
                        log(f"cannot look up the container's libssl safely (openat2: {exc}); "
                            "tools that an agent with built-in TLS runs are not captured")
                    for held, _ in found:
                        os.close(held)
                    return []
                if fd is None:
                    continue
                identity = _fd_identity(fd)
                if identity is None or identity in seen:
                    os.close(fd)
                    continue
                seen.add(identity)
                found.append((fd, f"/{directory}/{name}"))
    finally:
        os.close(root)
    return found


def libssl_identities(init_pid: int, proc: str = PROC) -> set[tuple[int, int]]:
    """The (device, inode) of each libssl `container_libssl` would hold now."""
    ids = set()
    for fd, _ in container_libssl(init_pid, proc):
        identity = _fd_identity(fd)
        os.close(fd)
        if identity:
            ids.add(identity)
    return ids


def children(pid: int, proc: str = PROC) -> list[int]:
    """Every thread's children: the kernel lists a child under the thread
    that forked it, and a multi-threaded init (OpenShell's sandbox, DR-206)
    starts the agent from a worker thread, not its main one."""
    try:
        tasks = sorted((t for t in os.listdir(f"{proc}/{pid}/task") if t.isdigit()),
                       key=lambda t: (int(t) != pid, int(t)))
    except OSError:
        return []
    found: list[int] = []
    for task in tasks:
        try:
            with open(f"{proc}/{pid}/task/{task}/children") as f:
                found.extend(int(p) for p in f.read().split())
        except (OSError, ValueError):
            continue
    return found


def comm_of(pid: int, proc: str = PROC) -> str:
    try:
        with open(f"{proc}/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return "?"


def find_tls_target(init_pid: int, cache: dict, proc: str = PROC) -> tuple[int, str, str] | None:
    """(pid, attach path, how it was found) for the first process in the
    container's tree, breadth first, that uses TLS."""
    queue, seen = [init_pid], set()
    while queue:
        pid = queue.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        lib = mapped_libssl(pid, proc)
        if lib:
            return pid, lib[0], f"loads {lib[1]}"
        exe = f"{proc}/{pid}/exe"
        if embeds_tls(exe, cache):
            try:
                name = os.readlink(exe)
            except OSError:
                name = "its executable"
            return pid, exe, f"has TLS built into {name}"
        queue.extend(children(pid, proc))
    return None


def no_target_reason(container: str, init: int, proc: str = PROC) -> str:
    """Why no TLS user was found: the agent's processes aren't visible, or
    their memory maps can't be read (DR-301), or truly none uses TLS yet."""
    return (preflight.pid_problem(init, proc) or preflight.maps_problem(init, proc)
            or f"no process in container {container} loads libssl or has TLS built in yet; "
               f"nothing to capture until one does (checking every {POLL_SECONDS:.0f}s)")


def file_identity(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _fd_identity(fd: int) -> tuple[int, int] | None:
    try:
        st = os.fstat(fd)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def alive(pid: int, proc: str = PROC) -> bool:
    return os.path.exists(f"{proc}/{pid}")


def stop(child: subprocess.Popen) -> int:
    """SIGTERM is the collector's stop-and-flush (DR-130)."""
    if child.poll() is None:
        child.send_signal(signal.SIGTERM)
    try:
        return child.wait(timeout=STOP_WAIT)
    except subprocess.TimeoutExpired:
        child.kill()
        return child.wait()


def summary_file(collector_args: list[str]) -> str | None:
    """The collector's `--summary-file`, else RAIL_COLLECT_SUMMARY_FILE, as
    the collector itself resolves it."""
    for i, arg in enumerate(collector_args):
        if arg == "--summary-file" and i + 1 < len(collector_args):
            return collector_args[i + 1] or None
        if arg.startswith("--summary-file="):
            return arg.split("=", 1)[1] or None
    return os.environ.get("RAIL_COLLECT_SUMMARY_FILE") or None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--collector", default=os.environ.get("RAIL_COLLECTOR", "/usr/local/bin/railmon"),
                        help="collector binary")
    parser.add_argument("container", help="agent container name or id, or openshell:<sandbox>")
    parser.add_argument("collector_args", nargs=argparse.REMAINDER,
                        help="arguments passed to the collector, e.g. --mode http --webhook URL")
    args = parser.parse_args()
    passthrough = [a for a in args.collector_args if a != "--"]
    for flag in ("--pid", "--uid", "--comm", "--binary-path", "--extra-binary-path", "--session",
                 "--process-tree", "--target-manifest"):
        if any(a == flag or a.startswith(flag + "=") for a in passthrough):
            log(f"{flag} chooses the processes itself; unset RAIL_COLLECT_CONTAINER to use it")
            return 2

    problem = container_ref.invalid(args.container)
    if problem:
        log(problem)
        return 2
    # The destinations summary (DR-296) outlives the collector, like the
    # listen and files probes' output: started for another agent, it moves
    # to `<path>.previous` and a fresh one begins.
    summary = summary_file(passthrough)
    if summary:
        try:
            moved = claim_output(summary, args.container)
        except OSError as exc:
            moved = f"cannot mark {summary} as {args.container}'s, keeping it: {exc}"
        if moved:
            log(moved)
    # The same for the served values (DR-337): another agent's are not this
    # one's, so a file it wrote is never matched against them.
    content_dir = os.environ.get("RAIL_FILE_CONTENT_DIR") or ""
    for i, arg in enumerate(passthrough):
        if arg == "--file-content-dir" and i + 1 < len(passthrough):
            content_dir = passthrough[i + 1]
        elif arg.startswith("--file-content-dir="):
            content_dir = arg.split("=", 1)[1]
    if (os.environ.get("RAIL_FILE_CONTENT") or "").strip().lower() == "on" and content_dir:
        served = os.path.join(content_dir, "served.json")
        try:
            os.makedirs(content_dir, mode=0o700, exist_ok=True)
            moved = claim_output(served, args.container)
        except OSError as exc:
            moved = f"cannot mark {served} as {args.container}'s, keeping it: {exc}"
        if moved:
            log(moved)
    docker = os.environ.get("RAIL_DOCKER", "docker")
    cache: dict = {}
    child: subprocess.Popen | None = None
    stopping = False

    def on_signal(_signo, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    waiting = preflight.Waiting(log)
    fast_exits = 0
    # The container libssl identities a fast-failing collector was given
    # last, and how many times running; after LIBSSL_TRIES, attached without
    # them until the container's libssl changes. Twice, so one transient
    # probe failure doesn't drop a good library for the container's life.
    failed_libssl: set = set()
    libssl_failures = 0
    while not stopping:
        init = container_pid(docker, args.container, log)
        if not init:
            waiting.wait("container", lambda: waiting_reason(docker, args.container))
            time.sleep(POLL_SECONDS)
            continue
        target = find_tls_target(init, cache)
        if not target:
            waiting.wait("tls", lambda: no_target_reason(args.container, init))
            time.sleep(POLL_SECONDS)
            continue
        waiting.clear()
        if stopping:  # a signal that landed during docker inspect
            break
        pid, found_path, how = target
        held = hold(found_path)
        if held is None:
            # The process it was found in exited before it could be opened.
            time.sleep(POLL_SECONDS)
            continue
        identity = _fd_identity(held)
        path = held_path(held)
        # DR-339: an agent whose TLS is built into its executable runs its
        # tools over the container's libssl, a file of its own to attach.
        builtin = found_path == f"{PROC}/{pid}/exe"
        extras = []
        for fd, name in container_libssl(init) if builtin else []:
            if _fd_identity(fd) == identity:
                os.close(fd)
            else:
                extras.append((fd, name))
        extra_ids = {i for fd, _ in extras if (i := _fd_identity(fd))}
        if extra_ids and extra_ids == failed_libssl and libssl_failures >= LIBSSL_TRIES:
            log(f"leaving out container {args.container}'s libssl, which the collector "
                "failed with; only the agent's own TLS is captured until it changes")
            for fd, _ in extras:
                os.close(fd)
            extras = []
        extra_args = [a for fd, _ in extras for a in ("--extra-binary-path", held_path(fd))]
        log(f"attaching to {args.container}: pid {pid} ({comm_of(pid)}) {how}; "
            f"--binary-path {path} (held from {found_path}) --process-tree {init}"
            + "".join(f"; its tools' {name} as --extra-binary-path {held_path(fd)}"
                      for fd, name in extras))
        if builtin and not extra_ids:
            log(f"container {args.container} has no libssl in its library directories; "
                "only the agent's own TLS is captured until one appears")
        started = time.monotonic()
        agent_gone = False
        child = subprocess.Popen([args.collector, *passthrough, "--binary-path", path,
                                  *extra_args, "--process-tree", str(init)])
        reason = None
        while not stopping and reason is None:
            time.sleep(POLL_SECONDS)
            if stopping:
                break
            if child.poll() is not None:
                reason = f"collector exited ({child.returncode})"
                # An attach that failed because the container's init exited
                # while the collector started is the agent's restart, not a
                # failure. The process the file was found in may be gone
                # (a short-lived one usually is), but the held file isn't, so
                # its exit says nothing about why the collector failed.
                agent_gone = not alive(init)
                break
            now = container_pid(docker, args.container)
            # 0 is Docker not answering, or for openshell:<sandbox> no single
            # running container (a recreate's overlap), which is not a restart;
            # a dead init is.
            if (now and now != init) or not alive(init):
                reason = f"container {args.container} restarted"
            elif not alive(pid):
                replaced = find_tls_target(init, cache)
                if replaced is None:
                    pass  # keep the attach; the agent may start again in this container
                elif file_identity(replaced[1]) != identity:
                    reason = f"pid {pid} was replaced by one using another TLS library"
                else:
                    pid = replaced[0]
            if reason is None and builtin and libssl_identities(init) != extra_ids:
                # Both sides are what this attach found, used or left out.
                reason = f"container {args.container}'s libssl appeared or was replaced"
        code = stop(child)
        child = None
        os.close(held)
        for fd, _ in extras:
            os.close(fd)
        if stopping:
            return code
        if (reason.startswith("collector exited") and not agent_gone
                and time.monotonic() - started < FAST_EXIT_SECONDS):
            if extras:
                libssl_failures = libssl_failures + 1 if extra_ids == failed_libssl else 1
                failed_libssl = extra_ids
            fast_exits += 1
            if fast_exits >= FAST_EXITS:
                log(f"the collector exited {fast_exits} times within {FAST_EXIT_SECONDS:.0f}s "
                    f"of starting; giving up (exit {code})")
                return code or 1
        else:
            fast_exits = 0
            if extras:  # it ran with the libssl, so the library is fine
                libssl_failures = 0
        log(f"{reason}; re-attaching (collector exit {code})")
        time.sleep(POLL_SECONDS * (1 + fast_exits))
    return 0


if __name__ == "__main__":
    sys.exit(main())
