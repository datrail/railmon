"""Pod mode (RC-509): read the agent's own process, not the sidecar's.

With spec.shareProcessNamespace the sidecar sees every process in the pod
under /proc. It picks the agent's main process and reads it there: its
environment (names reach the bundle, never values), its user, its command
line, its runtimes and its /etc/os-release, all through the process's own
root (/proc/<pid>/root). Nothing is executed in the agent's container.

Reading another process's environ and root needs the same user and no more
capabilities than the sidecar has, which a sidecar given the agent's
securityContext meets. When no such process can be read (no shared process
namespace, different UIDs, the agent restarting mid-scan), the caller
reports the fields that come from it BLIND rather than falling back to the
sidecar's own values.

Like pod_mode.py, this module imports nothing of railmon's.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

PROC_DIR = Path("/proc")
ENVIRON_MAX_BYTES = 256_000
SMALL_FILE_MAX_BYTES = 64_000
# Where an OpenClaw install keeps its build stamp, under the agent's root.
OPENCLAW_PACKAGE_DIRS = (
    "/usr/local/lib/node_modules/openclaw",
    "/usr/lib/node_modules/openclaw",
    "/opt/openclaw",
    "/app",
)
# Claude Code's npm package, under the agent's root.
CLAUDE_PACKAGE_DIRS = (
    "/usr/local/lib/node_modules/@anthropic-ai/claude-code",
    "/usr/lib/node_modules/@anthropic-ai/claude-code",
)


def _read(path: Path, max_bytes: int = SMALL_FILE_MAX_BYTES) -> str | None:
    """A kernel file under /proc/<pid> (environ, cmdline, status). Files in
    the agent's own filesystem go through read_in_root instead."""
    try:
        with path.open("rb") as handle:
            return handle.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return None


def _json(root: Path, path: str) -> Any | None:
    text = read_in_root(root, path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        # A deeply nested document raises RecursionError, not ValueError.
        # Only top-level keys are read from it, so depth short of that is safe.
        return None


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _parse_environ(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for item in text.split("\x00"):
        key, sep, value = item.partition("=")
        if sep and key:
            env[key] = value
    return env


def _ids(status: str | None) -> tuple[int | None, int | None]:
    """The real uid and gid from /proc/<pid>/status."""
    uid = gid = None
    for line in (status or "").splitlines():
        name, _, rest = line.partition(":")
        fields = rest.split()
        if name == "Uid" and fields and fields[0].isdigit():
            uid = int(fields[0])
        elif name == "Gid" and fields and fields[0].isdigit():
            gid = int(fields[0])
    return uid, gid


def _passwd_name(root: Path, uid: int | None) -> str | None:
    """The user name for `uid` in the agent's own /etc/passwd."""
    if uid is None:
        return None
    for line in (read_in_root(root, "/etc/passwd") or "").splitlines():
        fields = line.split(":")
        if len(fields) > 2 and fields[2] == str(uid):
            return fields[0] or None
    return None


# Directories are opened only to walk through them: O_PATH (Linux) needs
# search permission alone, and O_NOFOLLOW refuses a link swapped in after it
# was checked.
_DIR_FLAGS = (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
              | getattr(os, "O_PATH", 0))
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
# A directory opened to be listed needs read permission, so no O_PATH.
_LIST_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


_MOUNTINFO_ESCAPE = re.compile(r"\\([0-7]{3})")


def mount_points(root: Path) -> frozenset[str] | None:
    """The mount points of the process whose root is `root` (a
    /proc/<pid>/root), as paths within that root, from the kernel's
    /proc/<pid>/mountinfo beside it; None when there is none to read, and the
    guard then compares st_dev alone."""
    # Only a process's root: a config volume the sidecar mounts at /root is
    # read under its own path, and has no mountinfo beside it.
    if root.name != "root" or not root.parent.name.isdigit():
        return None
    try:
        with open(root.parent / "mountinfo", encoding="utf-8", errors="replace") as handle:
            text = handle.read(1_000_000)
    except OSError:
        return None
    points = set()
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) > 4 and fields[4].startswith("/"):
            points.add(_MOUNTINFO_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), fields[4]))
    return frozenset(points) or None


def _on_root_filesystem(info: os.stat_result, root_dev: int, where: str, mounts: frozenset[str] | None) -> bool:
    """Whether the object `info` describes, at `where` in the agent's root,
    is on the root's own filesystem.

    An overlay root whose image layers are filesystems of their own (GKE
    image streaming's gcfs snapshots, gVisor's overlay) reports a file from
    a lower layer with that layer's st_dev, though the file is part of the
    root; its directories report the overlay's. So a directory must share
    the root's st_dev, as before. A file or link may differ when the agent's
    mountinfo is read and no mount sits at its path: its directory is the
    root's, so only a mount at the file itself (a subPath or /etc/hosts bind)
    could put it elsewhere, and those are listed there."""
    if info.st_dev == root_dev:
        return True
    if mounts is None or stat.S_ISDIR(info.st_mode):
        return False
    return where not in mounts


def _walk_in_root(root: Path, path: str, open_file: bool, same_device: bool = True,
                  hops: int = 32, open_dir: bool = False,
                  refuse: tuple[str, ...] = ()) -> tuple[list[str], int | None] | None:
    """Resolve `path` inside the container whose root is `root`, one
    component at a time from a handle on that root.

    The kernel resolves an absolute link found under /proc/<pid>/root
    against the *reader's* root, so a plain open of <root>/etc/os-release
    that the agent pointed at /proc/self/environ reads the sidecar's own
    environment. Here every link is read and followed by hand, an absolute
    target restarts at the agent's root, and `..` never climbs above it.
    With `same_device`, no component may leave the root's filesystem: the
    agent's own /proc is the sidecar's too (one process namespace), so a
    relative link into it would reach the sidecar the same way. A component
    is on it when `_on_root_filesystem` says so: by st_dev, and for a file
    from an image layer by the agent's mount points.

    Returns the resolved components and, with `open_file`, a descriptor of
    the regular file (opened without blocking, so a FIFO can't hang the
    scan), or None when there is no such path or it is refused. `refuse`
    names top-level folders the path may never pass through, checked as
    each component is reached, so no link can lead into them afterwards."""
    try:
        root_fd = os.open(root, _DIR_FLAGS & ~os.O_NOFOLLOW)  # /proc/<pid>/root is a link to follow
    except OSError:
        return None
    stack, names = [root_fd], []
    pending = [part for part in path.split("/") if part]
    mounts = mount_points(root) if same_device else None
    try:
        root_dev = os.fstat(root_fd).st_dev
        while pending:
            part = pending.pop(0)
            if part == ".":
                continue
            if part == "..":
                if len(stack) > 1:
                    os.close(stack.pop())
                    names.pop()
                continue
            if len(stack) == 1 and part in refuse:
                return None
            info = os.stat(part, dir_fd=stack[-1], follow_symlinks=False)
            if same_device and not _on_root_filesystem(info, root_dev, "/" + "/".join(names + [part]), mounts):
                return None
            if stat.S_ISLNK(info.st_mode):
                hops -= 1
                if hops < 0:
                    return None
                target = os.readlink(part, dir_fd=stack[-1])
                if target.startswith("/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                    names = []
                pending = [t for t in target.split("/") if t] + pending
                continue
            if pending:
                if not stat.S_ISDIR(info.st_mode):
                    return None
                stack.append(os.open(part, _DIR_FLAGS, dir_fd=stack[-1]))
                names.append(part)
                continue
            names.append(part)
            if open_dir:
                # A directory to list, opened as one: never a link swapped in.
                if not stat.S_ISDIR(info.st_mode):
                    return None
                fd = os.open(part, _LIST_FLAGS, dir_fd=stack[-1])
                opened = os.fstat(fd)
                # The same object as the one checked above, so on the root too.
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    os.close(fd)
                    return None
                return names, fd
            if not open_file:
                return names, None
            if not stat.S_ISREG(info.st_mode):
                return None
            fd = os.open(part, _FILE_FLAGS, dir_fd=stack[-1])
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                os.close(fd)
                return None
            return names, fd
        return (names, None) if not open_file else None
    except OSError:
        return None
    finally:
        for fd in stack:
            os.close(fd)


def read_bytes_in_root(root: Path, path: str, max_bytes: int = SMALL_FILE_MAX_BYTES,
                       same_device: bool = True, refuse: tuple[str, ...] = ()) -> bytes | None:
    """A regular file's bytes inside the agent's root, at most `max_bytes`,
    read as `_walk_in_root` resolves it: never the sidecar's own file, never a
    FIFO or device."""
    walked = _walk_in_root(root, path, open_file=True, same_device=same_device, refuse=refuse)
    if walked is None or walked[1] is None:
        return None
    fd = walked[1]
    try:
        chunks, size = [], 0
        while size < max_bytes:
            chunk = os.read(fd, max_bytes - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


DIGEST_CHUNK_BYTES = 1 << 20


def digest_in_root(root: Path, path: str, max_bytes: int, same_device: bool = True,
                   refuse: tuple[str, ...] = ()) -> tuple[str, int] | None:
    """The SHA-256 of a regular file's first `max_bytes` inside the agent's
    root, and how many bytes that was, read as read_bytes_in_root reads it
    but a chunk at a time, so a large database is hashed without being held
    in memory. None when it can't be read there (missing, not a regular
    file, out of the root)."""
    walked = _walk_in_root(root, path, open_file=True, same_device=same_device, refuse=refuse)
    if walked is None or walked[1] is None:
        return None
    fd = walked[1]
    digest, size = hashlib.sha256(), 0
    try:
        while size < max_bytes:
            chunk = os.read(fd, min(DIGEST_CHUNK_BYTES, max_bytes - size))
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
        return digest.hexdigest(), size
    except OSError:
        return None
    finally:
        os.close(fd)


def mtime_in_root(root: Path, path: str, same_device: bool = True,
                  refuse: tuple[str, ...] = ()) -> float | None:
    """A regular file's modification time inside the agent's root, resolved
    and opened as read_bytes_in_root opens it (RC-530: the newest
    transcripts are read first). None when it can't be read there."""
    walked = _walk_in_root(root, path, open_file=True, same_device=same_device, refuse=refuse)
    if walked is None or walked[1] is None:
        return None
    try:
        return os.fstat(walked[1]).st_mtime
    except OSError:
        return None
    finally:
        os.close(walked[1])


def read_in_root(root: Path, path: str, max_bytes: int = SMALL_FILE_MAX_BYTES,
                 same_device: bool = True, refuse: tuple[str, ...] = ()) -> str | None:
    """A regular file's text inside the agent's root (read_bytes_in_root)."""
    data = read_bytes_in_root(root, path, max_bytes, same_device=same_device, refuse=refuse)
    return None if data is None else data.decode("utf-8", errors="replace")


def list_in_root(root: Path, path: str, same_device: bool = True,
                 refuse: tuple[str, ...] = ()) -> list[str] | None:
    """The names in a directory inside the agent's root, resolved as
    `_walk_in_root` resolves a path, or None when it isn't a directory there."""
    if not [part for part in path.split("/") if part not in ("", ".")]:
        try:  # the root itself (/proc/<pid>/root is a link to follow)
            fd = os.open(root, _LIST_FLAGS & ~os.O_NOFOLLOW)
        except OSError:
            return None
    else:
        walked = _walk_in_root(root, path, open_file=False, same_device=same_device, open_dir=True,
                               refuse=refuse)
        if walked is None or walked[1] is None:
            return None
        fd = walked[1]
    try:
        return sorted(os.listdir(fd))
    except OSError:
        return None
    finally:
        os.close(fd)


def resolve_under_root(root: Path, path: str, same_device: bool = True,
                       refuse: tuple[str, ...] = ()) -> str | None:
    """`path` as the agent's container resolves it, as an absolute path
    inside that container, or None when it doesn't exist or is refused."""
    walked = _walk_in_root(root, path, open_file=False, same_device=same_device, refuse=refuse)
    return None if walked is None else "/" + "/".join(walked[0])


_PYTHON_NAME = re.compile(r"python(\d+(?:\.\d+)*)?")
_VERSION_IN_PATH = {"python": re.compile(r"python-?(\d+\.\d+\.\d+)"),
                    "node": re.compile(r"node-?v?(\d+\.\d+\.\d+)")}


def _process_link(process: Path, name: str) -> str | None:
    """/proc/<pid>/<name> (cwd, exe) as the agent's root names it, or None."""
    try:
        target = os.readlink(process / name)
    except OSError:
        return None
    if not target.startswith("/") or target.endswith(" (deleted)") or len(target) > CWD_MAX_CHARS or "\x00" in target:
        return None
    return target


def _pyvenv_version(root: Path, interpreter: str) -> str | None:
    """The version a venv's pyvenv.cfg records, for an interpreter started
    as <venv>/bin/python: "Python 3.14.9", or "PyPy 7.3.17" for another
    implementation."""
    head, _, _ = interpreter.rpartition("/bin/")
    if not head:
        return None
    text = read_in_root(root, f"{head}/pyvenv.cfg", 4096)
    if not text:
        return None
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().lower()] = value.strip()
    version = values.get("version_info") or values.get("version")
    if not version or not re.fullmatch(r"\d+(?:\.\d+){1,3}[\w.+-]*", version) or len(version) > 40:
        return None
    implementation = values.get("implementation") or "CPython"
    return f"{'Python' if implementation == 'CPython' else implementation[:20]} {version}"


def executable_runtime(root: Path, cmdline: str) -> tuple[str, str] | None:
    """("python", "Python 3.14.9") or ("node", "v22.1.0") from the
    interpreter the agent's process runs, read rather than run: the
    executable /proc/<pid>/exe names, a version in its path (a standalone
    build's python-3.14.9+.../bin/python3.14), the venv's pyvenv.cfg beside
    the interpreter the command line starts. None when it isn't Python or
    Node, or no version is written down."""
    exe = _process_link(root.parent, "exe")
    if exe is None:
        return None
    name = exe.rsplit("/", 1)[-1]
    python = _PYTHON_NAME.fullmatch(name)
    if python:
        argv0 = (cmdline.split() or [""])[0]
        venv = _pyvenv_version(root, argv0) if argv0.startswith("/") else None
        if venv:
            return "python", venv
        in_path = _VERSION_IN_PATH["python"].search(exe)
        if in_path:
            return "python", f"Python {in_path.group(1)}"
        return ("python", f"Python {python.group(1)}") if python.group(1) and "." in python.group(1) else None
    if name in ("node", "nodejs"):
        in_path = _VERSION_IN_PATH["node"].search(exe)
        return ("node", f"v{in_path.group(1)}") if in_path else None
    return None


def runtime_versions(root: Path, env: dict[str, str], cmdline: str = "") -> dict[str, str]:
    """The agent's runtimes, read rather than run: OpenClaw's build stamp
    (dist/build-info.json, else package.json) for the openclaw on the agent's
    PATH or in a usual install folder, and the base image's NODE_VERSION and
    PYTHON_VERSION, and Claude Code's version from its npm package or the
    native installer's versions/<version> file the `claude` on PATH links
    to. The same strings `openclaw --version`, `claude --version`,
    `node --version` and `python3 --version` print. Without a variable for
    it, the interpreter the process runs gives Python's or Node's
    (executable_runtime): an image that ships its own sets neither."""
    versions: dict[str, str] = {}
    package_dirs: list[str] = []
    for directory in (env.get("PATH") or "").split(":"):
        relative = resolve_under_root(root, f"{directory.rstrip('/')}/openclaw") if directory else None
        if relative is None:
            continue
        # A link into the package, or npm's node_modules/.bin wrapper beside it.
        for marker in ("/node_modules/openclaw/", "/node_modules/.bin/"):
            if marker in relative:
                package_dirs.append(relative.split(marker, 1)[0] + "/node_modules/openclaw")
                break
        break
    for directory in dict.fromkeys(package_dirs + list(OPENCLAW_PACKAGE_DIRS)):
        package_dir = resolve_under_root(root, directory)
        if package_dir is None:
            continue
        info = _json(root, f"{package_dir}/dist/build-info.json")
        package = _json(root, f"{package_dir}/package.json")
        if isinstance(package, dict) and package.get("name") not in (None, "openclaw"):
            continue
        info = info if isinstance(info, dict) else {}
        package = package if isinstance(package, dict) else {}
        version = info.get("version") or package.get("version")
        if version:
            commit = str(info.get("commit") or "")[:7]
            versions["openclaw"] = f"OpenClaw {version}" + (f" ({commit})" if commit else "")
            break
    claude = _claude_version(root, env)
    if claude:
        versions["claude"] = f"{claude} (Claude Code)"
    if env.get("NODE_VERSION"):
        versions["node"] = "v" + env["NODE_VERSION"].lstrip("v")
    if env.get("PYTHON_VERSION"):
        versions["python"] = "Python " + env["PYTHON_VERSION"]
    executable = executable_runtime(root, cmdline) if "python" not in versions or "node" not in versions else None
    if executable and executable[0] not in versions:
        versions[executable[0]] = executable[1]
    return versions


def _claude_version(root: Path, env: dict[str, str]) -> str | None:
    """Claude Code's version, read rather than run."""
    package_dirs: list[str] = []
    for directory in (env.get("PATH") or "").split(":"):
        resolved = resolve_under_root(root, f"{directory.rstrip('/')}/claude") if directory else None
        if resolved is None:
            continue
        marker = "/node_modules/@anthropic-ai/claude-code/"
        if marker in resolved:
            package_dirs.append(resolved.split(marker, 1)[0] + marker.rstrip("/"))
        else:
            # The native installer: ~/.local/bin/claude -> .../claude/versions/<version>
            parts = resolved.rsplit("/", 3)
            if len(parts) == 4 and parts[1:3] == ["claude", "versions"] and parts[3][:1].isdigit():
                return parts[3]
        break
    for directory in dict.fromkeys(package_dirs + list(CLAUDE_PACKAGE_DIRS)):
        package = _json(root, f"{directory}/package.json")
        if isinstance(package, dict) and package.get("name") == "@anthropic-ai/claude-code" and package.get("version"):
            return str(package["version"])
    return None


def _is_pause(cmdline: str) -> bool:
    return cmdline.split()[0].rsplit("/", 1)[-1] == "pause"


def find_agent_process(config_paths: list[Path], proc: Path | None = None,
                       own_pid: int | None = None) -> tuple[dict[str, Any] | None, str]:
    """The agent's main process, and why none was found when it wasn't.

    Candidates are processes whose root isn't the sidecar's own (so not the
    sidecar's processes), leaving out the pod's pause process. Of those whose
    environment can be read, one whose root holds the agent's config wins,
    then the lowest-numbered. Called on every scan, so a restarted agent,
    which comes back under a new pid, is found again.
    """
    proc = proc or PROC_DIR
    own_pid = os.getpid() if own_pid is None else own_pid
    try:
        own_root = os.stat(proc / "self" / "root")
        entries = list(proc.iterdir())
    except OSError:
        return None, "no /proc to read"
    seen_other = False
    candidates: list[tuple[int, int, dict[str, Any]]] = []
    # Each container has its own root; an agent's own children share its root.
    containers: set[tuple[int, int]] = set()
    for entry in entries:
        if not entry.name.isdigit() or int(entry.name) == own_pid:
            continue
        cmdline = (_read(entry / "cmdline") or "").replace("\x00", " ").strip()
        try:
            root_stat = os.stat(entry / "root")
        except PermissionError:
            # Another user's process, so another container's: the pod does
            # share its process namespace, and this one can't be read.
            # (cmdline stays world-readable, which leaves out the pause process.)
            if cmdline and not _is_pause(cmdline):
                seen_other = True
            continue
        except OSError:
            continue  # gone since the listing
        if _same_file(root_stat, own_root):
            continue
        if not cmdline or _is_pause(cmdline):
            continue
        seen_other = True
        environ = _read(entry / "environ", ENVIRON_MAX_BYTES)
        if environ is None:
            continue
        root = entry / "root"
        # The config is on its own volume, so this check may cross devices;
        # it only ranks the agent's own processes and reads nothing.
        holds_config = any(resolve_under_root(root, str(path), same_device=False) is not None
                           for path in config_paths)
        containers.add((root_stat.st_dev, root_stat.st_ino))
        candidates.append((0 if holds_config else 1, int(entry.name),
                           {"pid": int(entry.name), "root": root, "cmdline": cmdline,
                            "env": _parse_environ(environ)}))
    if candidates:
        rank, _, agent = min(candidates, key=lambda c: c[:2])
        # How sure the choice is, for the caller to say: an agent that can run
        # code in its container can also start a decoy beside itself.
        agent["holds_config"] = rank == 0
        agent["containers"] = len(containers)
        return agent, "found"
    if seen_other:
        return None, "the agent's process can't be read (a different user, or it is restarting)"
    return None, "no other container's process is visible (the pod doesn't share its process namespace)"


def container_processes(container_id: str, proc: Path | None = None) -> list[dict[str, Any]]:
    """Every process of one container whose environment can be read, lowest
    pid first, for a docker-mode scan's harness reader (DR-324): `pid`,
    `root`, `cmdline`, `env` and `cwd`, each read as read_subject reads the
    pod's agent. A process belongs to the container when its cgroup names
    the container's id, as container_root checks the main process; the scan
    shares the host's process namespace and has CAP_SYS_PTRACE for it."""
    proc = proc or PROC_DIR
    if not container_id:
        return []
    try:
        entries = sorted((entry for entry in proc.iterdir() if entry.name.isdigit()), key=lambda e: int(e.name))
    except OSError:
        return []
    found: list[dict[str, Any]] = []
    for entry in entries:
        cgroup = _read(entry / "cgroup")
        if not cgroup or container_id not in cgroup:
            continue
        cmdline = (_read(entry / "cmdline") or "").replace("\x00", " ").strip()
        environ = _read(entry / "environ", ENVIRON_MAX_BYTES)
        if not cmdline or environ is None:
            continue  # a zombie, or gone since the listing
        found.append({"pid": int(entry.name), "root": str(entry / "root"), "cmdline": cmdline,
                      "env": _parse_environ(environ), "cwd": _working_dir(entry)})
    return found


CWD_MAX_CHARS = 4096


def _working_dir(process: Path) -> str | None:
    """The agent's working directory, as /proc/<pid>/cwd names it: the path
    inside the agent's own root (a sidecar reads another mount namespace's
    folder by its path there). None when it can't be read, isn't an absolute
    path, or was deleted. It finds files only, as the environment does."""
    try:
        cwd = os.readlink(process / "cwd")
    except OSError:
        return None
    if not cwd.startswith("/") or cwd.endswith(" (deleted)") or len(cwd) > CWD_MAX_CHARS or "\x00" in cwd:
        return None
    return cwd


def read_subject(config_paths: list[Path], proc: Path | None = None,
                 own_pid: int | None = None) -> tuple[dict[str, Any] | None, str]:
    """What the scan describes in place of the sidecar: the agent process's
    environment, command line, user, runtimes and system files, read through
    /proc/<pid>. None, with the reason, when there is no readable agent."""
    agent, reason = find_agent_process(config_paths, proc, own_pid)
    if agent is None:
        return None, reason
    root: Path = agent["root"]
    env: dict[str, str] = agent["env"]
    uid, gid = _ids(_read(root.parent / "status"))
    cgroup = _read(root.parent / "cgroup")
    return {
        "pid": agent["pid"],
        "root": str(root),
        "env": env,
        "cmdline": agent["cmdline"],
        "cwd": _working_dir(root.parent),
        "cgroup": cgroup,
        "holds_config": agent.get("holds_config", False),
        "containers": agent.get("containers", 1),
        "uid": uid,
        "gid": gid,
        "username": _passwd_name(root, uid) or env.get("USER") or env.get("LOGNAME"),
        "home": env.get("HOME"),
        "runtimes": runtime_versions(root, env, agent["cmdline"]),
        "os_release": read_in_root(root, "/etc/os-release"),
        "machine_id": read_in_root(root, "/etc/machine-id", 256),
    }, "found"
