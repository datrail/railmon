#!/usr/bin/env python3
"""Which served fields a file the agent wrote holds (DR-337 part 2).

`railmon files` runs this beside its probe when RAIL_FILE_CONTENT is `on`.
`railmon collect` keeps a keyed digest of each value worth matching in the
responses the agent was served, with the field it came from
(`served.json`, src/served.rs). Here, each file the probe saw opened for
writing is read through the agent's root about two seconds after the first
write-open by a process, and again whenever its modification or change time
moved (checked every RAIL_FILE_CONTENT_RESCAN seconds). Every run of 1 to 8
tokens is digested the same way and intersected with the served digests;
the content is dropped after the match. What is kept, per path, is the
sources whose values were found (`served_fields`, which only grows) and the
latest read's outcome (`content_read`), in `file-content.json` beside the
collector's file, which `railmon scan` reads.

Nothing here logs or writes a value, a digest of the file, its size or its
content.

`tokens()` is the one normalization both sides use (`normalize_tokens` in
src/served.rs), pinned by `schemas/vectors/content-tokens.json`.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import threading
import time
import unicodedata
from typing import Any, Callable, Iterable

# ── the switch and the files ──────────────────────────────────────────────

SERVED_FILE = "served.json"
RESULTS_FILE = "file-content.json"
KEY_FILE = "content.key"
SERVED_SCHEMA = "railmon-served/1"
RESULTS_SCHEMA = "railmon-file-content/1"


def enabled(env: dict[str, str] | None = None) -> bool:
    """RAIL_FILE_CONTENT=on; anything else (the default `off`) is off."""
    env = os.environ if env is None else env
    return (env.get("RAIL_FILE_CONTENT") or "off").strip().lower() == "on"


def directory(env: dict[str, str] | None = None) -> str | None:
    env = os.environ if env is None else env
    return (env.get("RAIL_FILE_CONTENT_DIR") or "").strip() or None


# ── §4.2 tokens and normalization ─────────────────────────────────────────

# Unicode's White_Space property, which Rust's char::is_whitespace is.
# Spelled out rather than str.isspace, which also splits on U+001C..U+001F.
WHITESPACE = (
    "\t\n\x0b\x0c\r \x85\xa0 "
    + "".join(chr(c) for c in range(0x2000, 0x200B))
    + "    　"
)
_SPLIT = re.compile("[" + re.escape(WHITESPACE) + "]+")
_PUNCTUATION: str | None = None

# A value is matched when it is this long after normalization, in
# characters, and this many tokens.
MIN_CHARS, MAX_CHARS = 6, 256
MAX_TOKENS = 8


def _punctuation() -> str:
    """Every code point of general category P*, once."""
    global _PUNCTUATION
    if _PUNCTUATION is None:
        _PUNCTUATION = "".join(
            chr(c) for c in range(0x110000) if unicodedata.category(chr(c))[0] == "P"
        )
    return _PUNCTUATION


def tokens(text: str) -> list[str]:
    """NFKC, lower case, split on whitespace, punctuation stripped from each
    token's ends; a token that was only punctuation is gone."""
    text = unicodedata.normalize("NFKC", text).lower()
    punctuation = _punctuation()
    out = []
    for word in _SPLIT.split(text):
        word = word.strip(punctuation)
        if word:
            out.append(word)
    return out


def numeric(token: str) -> bool:
    """Only digits and separators (punctuation or symbols), with a digit."""
    digit = False
    for ch in token:
        category = unicodedata.category(ch)
        if category == "Nd":
            digit = True
        elif category[0] not in "PS":
            return False
    return digit


def digits(token: str) -> str:
    return "".join(ch for ch in token if unicodedata.category(ch) == "Nd")


def matchable(text: str) -> bool:
    return MIN_CHARS <= len(text) <= MAX_CHARS


def value_messages(value: str) -> list[str]:
    """What a served value is stored under: its normalized tokens, and for a
    value made only of digits and separators, its digits alone. Empty when
    the value is too short, too long or too many tokens to match."""
    words = tokens(value)
    if not 1 <= len(words) <= MAX_TOKENS:
        return []
    out = []
    joined = " ".join(words)
    if matchable(joined):
        out.append(joined)
    if all(numeric(word) for word in words):
        number = "".join(digits(word) for word in words)
        if matchable(number) and number not in out:
            out.append(number)
    return out


def text_messages(text: str) -> Iterable[str]:
    """Every run of 1..8 tokens of a file's text, as `value_messages` spells
    a served value, so a value written anywhere in it is found."""
    words = tokens(text)
    flags = [numeric(word) for word in words]
    numbers = [digits(word) if flag else "" for word, flag in zip(words, flags)]
    for start in range(len(words)):
        joined = ""
        number = ""
        all_numeric = True
        for end in range(start, min(start + MAX_TOKENS, len(words))):
            joined = words[end] if end == start else joined + " " + words[end]
            all_numeric = all_numeric and flags[end]
            if all_numeric:
                number += numbers[end]
            if matchable(joined):
                yield joined
            if all_numeric and matchable(number) and number != joined:
                yield number
            if len(joined) > MAX_CHARS and (not all_numeric or len(number) > MAX_CHARS):
                break


def digest(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


# ── reading inside the agent's root (§4.3) ────────────────────────────────

MAX_READ = 1024 * 1024
OUTCOMES = ("read", "gone", "too_large", "not_regular", "not_text", "unreadable", "no_tap",
            "served_truncated")

_SYS_OPENAT2 = 437  # the same number on x86-64 and arm64 (asm-generic)
_RESOLVE_NO_MAGICLINKS = 0x02
_RESOLVE_IN_ROOT = 0x10
_MAX_LINKS = 40


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64),
                ("resolve", ctypes.c_uint64)]


_libc = None
# Whether openat2 is there; None until the first call says.
_openat2_works: bool | None = None


def _openat2(root_fd: int, path: str, flags: int) -> int:
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    how = _OpenHow(flags | os.O_CLOEXEC, 0, _RESOLVE_IN_ROOT | _RESOLVE_NO_MAGICLINKS)
    fd = _libc.syscall(_SYS_OPENAT2, ctypes.c_int(root_fd), os.fsencode(path),
                       ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if fd < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), path)
    return fd


def _walk_in_root(root_fd: int, path: str, flags: int) -> int:
    """openat2's RESOLVE_IN_ROOT by hand, for a kernel or seccomp profile
    without it: one component at a time with O_NOFOLLOW, a link read and
    resolved from the root (absolute) or where it is (relative), `..`
    never above the root, at most 40 links. The last open is O_NOFOLLOW,
    so a link swapped in after it was looked at fails rather than leaves."""
    stack = [os.dup(root_fd)]
    pending = [part for part in path.split("/") if part]
    pending.reverse()
    links = 0
    try:
        while pending:
            part = pending.pop()
            if part == ".":
                continue
            if part == "..":
                if len(stack) > 1:
                    os.close(stack.pop())
                continue
            last = not pending
            fd = os.open(part, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stack[-1])
            info = os.fstat(fd)
            if stat.S_ISLNK(info.st_mode):
                os.close(fd)
                links += 1
                if links > _MAX_LINKS:
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
                target = os.readlink(part, dir_fd=stack[-1])
                if target.startswith("/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                parts = [p for p in target.split("/") if p]
                pending.extend(reversed(parts))
                continue
            if last:
                os.close(fd)
                return os.open(part, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=stack[-1])
            if not stat.S_ISDIR(info.st_mode):
                os.close(fd)
                raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
            stack.append(fd)
        # The path named the root itself.
        return os.open(".", flags | os.O_CLOEXEC, dir_fd=stack[-1])
    finally:
        for fd in stack:
            os.close(fd)


def open_in_root(root_fd: int, path: str, flags: int, use_openat2: bool | None = None) -> int:
    """`path` opened as the agent sees it, resolved inside `root_fd`."""
    global _openat2_works
    if use_openat2 is None:
        use_openat2 = _openat2_works is not False
    if use_openat2:
        try:
            fd = _openat2(root_fd, path, flags)
            _openat2_works = True
            return fd
        except OSError as exc:
            if exc.errno != errno.ENOSYS:
                raise
            _openat2_works = False
        except (AttributeError, TypeError):
            _openat2_works = False
    return _walk_in_root(root_fd, path, flags)


def read_text(root_fd: int, path: str, use_openat2: bool | None = None
              ) -> tuple[str, str | None, tuple[int, int] | None]:
    """(outcome, text, (mtime_ns, ctime_ns)) of one bounded read. The path
    is resolved to an O_PATH handle and its type checked first, so a FIFO
    or device is never opened for reading; a regular file is then reopened
    through that handle (/proc/self/fd), the same inode, for the read."""
    try:
        handle = open_in_root(root_fd, path, os.O_PATH, use_openat2)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return "gone", None, None
        return "unreadable", None, None
    try:
        info = os.fstat(handle)
        times = (info.st_mtime_ns, info.st_ctime_ns)
        if not stat.S_ISREG(info.st_mode):
            return "not_regular", None, times
        if info.st_size > MAX_READ:
            return "too_large", None, times
        try:
            fd = os.open(f"/proc/self/fd/{handle}",
                         os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
        except OSError:
            return "unreadable", None, times
    finally:
        os.close(handle)
    try:
        again = os.fstat(fd)
        if (again.st_dev, again.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(again.st_mode):
            return "unreadable", None, times
        chunks = []
        size = 0
        while size <= MAX_READ:
            chunk = os.read(fd, MAX_READ + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > MAX_READ:
            return "too_large", None, times
        data = b"".join(chunks)
        if b"\x00" in data:
            return "not_text", None, times
        try:
            return "read", data.decode("utf-8"), times
        except UnicodeDecodeError:
            return "not_text", None, times
    except OSError:
        return "unreadable", None, None
    finally:
        os.close(fd)


def stat_in_root(root_fd: int, path: str) -> tuple[int, int] | None:
    """(mtime_ns, ctime_ns), or None when the path is gone or unreadable."""
    try:
        fd = open_in_root(root_fd, path, os.O_PATH)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        return info.st_mtime_ns, info.st_ctime_ns
    finally:
        os.close(fd)


# ── the collector's served digests ───────────────────────────────────────


# How long after the newest evicted value was last served a file's
# modification still makes its read `served_truncated`.
TRUNCATION_HORIZON = 24 * 3600


class Served:
    """served.json as the collector wrote it, with the install key."""

    def __init__(self, key: bytes, sources: list[dict[str, str]],
                 values: dict[bytes, list[int]], evicted_through: int = 0) -> None:
        self.key = key
        self.sources = sources
        self.values = values
        self.evicted_through = evicted_through

    def truncates(self, times: tuple[int, int] | None) -> bool:
        """Whether a read may miss a field the collector dropped: something
        was evicted, and the file was modified less than TRUNCATION_HORIZON
        after the newest evicted value was last served. A file modified
        later would hold an evicted value only from a response a day or more
        before it, which this rule doesn't count (documented limit)."""
        if not self.evicted_through:
            return False
        if times is None:
            return True
        return times[0] // 1_000_000_000 < self.evicted_through + TRUNCATION_HORIZON

    def match(self, text: str) -> set[str]:
        """The sources, as canonical JSON, whose values `text` holds."""
        found: set[int] = set()
        base = hmac.new(self.key, digestmod=hashlib.sha256)
        for message in text_messages(text):
            h = base.copy()
            h.update(message.encode("utf-8"))
            hit = self.values.get(h.digest())
            if hit:
                found.update(hit)
        return {source_key(self.sources[i]) for i in found if 0 <= i < len(self.sources)}


def source_key(source: dict[str, str]) -> str:
    return json.dumps(source, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def load_served(folder: str) -> Served | None:
    """None when the collector has written nothing here (no tap)."""
    try:
        with open(os.path.join(folder, KEY_FILE), "rb") as stream:
            key = stream.read(65)
        with open(os.path.join(folder, SERVED_FILE), "rb") as stream:
            document = json.loads(stream.read())
    except (OSError, ValueError):
        return None
    if len(key) != 32 or not isinstance(document, dict) \
            or document.get("schema_version") != SERVED_SCHEMA:
        return None
    sources = [s for s in document.get("sources") or [] if isinstance(s, dict)]
    values: dict[bytes, list[int]] = {}
    for row in document.get("values") or []:
        try:
            values[bytes.fromhex(row[0])] = [int(i) for i in row[1]]
        except (TypeError, ValueError, IndexError):
            continue
    through = document.get("evicted_through")
    return Served(key, sources, values,
                  through if isinstance(through, int) and not isinstance(through, bool) else 0)


# ── the reader `railmon files` runs ───────────────────────────────────────


def new_entry() -> dict[str, Any]:
    return {"served": set(), "content_read": None, "times": None, "matched": 0}

READ_DELAY = 2.0
RESCAN_SECONDS = 10.0
# Paths followed, each as a few hundred bytes. A new written path past it
# frees TRACKED // 16 others first: ones holding no served field (gone ones
# first), then the least recently modified (`_make_room`).
TRACKED = 16384
# A value is in served.json only after the collector's next write (5 s or
# more after it was served), so a file read before then is matched again
# when served.json changes, if it was changed (ctime) after (less this
# slack) the served.json it was last matched against: only then can it hold
# a value the newer one adds.
SERVED_SLACK_NS = 2 * 1_000_000_000
REMATCHED = ("read", "served_truncated", "no_tap")
# Writers' roots held apart from the followed container's (a chroot in a
# tool call), each an open descriptor.
WRITER_ROOTS = 64


def _write_private(path: str, data: bytes) -> None:
    """Written to a sibling temporary file, 0600, and renamed over `path`."""
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


class ContentReader:
    """Follows the paths the probe saw written and keeps what each holds."""

    def __init__(self, folder: str, container: str | None = None, root: str | None = None,
                 log: Callable[[str], None] = lambda message: None,
                 delay: float = READ_DELAY, rescan: float = RESCAN_SECONDS,
                 clock: Callable[[], float] = time.monotonic, writer_roots: bool = False,
                 proc: str = "/proc") -> None:
        self.folder = folder
        self.container = container
        self.log = log
        self.delay = delay
        self.rescan_every = rescan
        self.clock = clock
        self.writer_roots = writer_roots
        self.proc = proc
        self.lock = threading.Lock()
        self.root_fd: int | None = None
        self.root_id: tuple[int, int] | None = None
        self.roots: dict[tuple[int, int], int] = {}
        self.path_root: dict[str, tuple[int, int]] = {}
        self.due: dict[str, float] = {}
        self.files: dict[str, dict[str, Any]] = {}
        self.dirty = False
        self.last_rescan = clock()
        self._served: Served | None = None
        self._served_stamp: tuple[int, int, int] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self._restore()
        if root:
            self.set_root(root)

    # What was found before a restart stays found: served_fields only grows.
    def _restore(self) -> None:
        try:
            with open(os.path.join(self.folder, RESULTS_FILE), "rb") as stream:
                document = json.loads(stream.read())
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            self.log(f"{RESULTS_FILE} is not one this reader wrote; starting it over")
            return
        if not isinstance(document, dict) or document.get("schema_version") != RESULTS_SCHEMA:
            return
        if document.get("container") != self.container:
            self.log(f"{RESULTS_FILE} was written for another agent; starting it over")
            self.dirty = True
            return
        for path, row in (document.get("files") or {}).items():
            if not isinstance(row, dict) or len(self.files) >= TRACKED:
                continue
            fields = row.get("served_fields") or []
            self.files[path] = {
                "served": {source_key(s) for s in fields if isinstance(s, dict)},
                "content_read": row.get("content_read") if row.get("content_read") in OUTCOMES
                else "unreadable",
                "times": tuple(row["times"]) if isinstance(row.get("times"), list)
                and len(row["times"]) == 2 else None,
                "matched": row["matched"] if isinstance(row.get("matched"), int)
                and not isinstance(row.get("matched"), bool) else 0,
            }

    def set_root(self, path: str) -> None:
        """The followed agent's root (`/proc/<pid>/root`), held open."""
        try:
            fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError as exc:
            self.log(f"cannot open the agent's root {path}: {exc.strerror}")
            return
        info = os.fstat(fd)
        with self.lock:
            if self.root_fd is not None:
                os.close(self.root_fd)
            self.root_fd = fd
            self.root_id = (info.st_dev, info.st_ino)

    def note_line(self, line: bytes | str) -> None:
        """One filesnoop line from the probe: a write-open schedules a read."""
        if isinstance(line, str):
            line = line.encode()
        if b'"open"' not in line or b'"write":true' not in line.replace(b" ", b""):
            return
        try:
            record = json.loads(line)
        except ValueError:
            return
        if not isinstance(record, dict) or record.get("kind") != "open" \
                or record.get("write") is not True or record.get("layer") is True \
                or record.get("path_error"):
            return
        path, pid = record.get("path"), record.get("pid")
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(pid, int) \
                or isinstance(pid, bool) or pid == 0:
            return
        self.saw_write(path, pid)

    def saw_write(self, path: str, pid: int | None = None) -> None:
        with self.lock:
            if path not in self.files and len(self.files) >= TRACKED:
                self._make_room()
                if len(self.files) >= TRACKED:
                    return
            if self.writer_roots and pid:
                self._take_writer_root(path, pid)
            when = self.clock() + self.delay
            self.due[path] = min(self.due.get(path, when), when)
            self.files.setdefault(path, new_entry())

    def _make_room(self) -> None:
        """Frees TRACKED // 16 followed paths, under the lock: ones holding
        no served field first (gone ones before others), then those
        modified longest ago. A path holding a field goes last, gone or not:
        written, sent and deleted is what this is here to keep. A path
        waiting for its read is kept. A freed path that is written again is
        read again; until then the scan says `unreadable` for it."""
        def rank(item: tuple[str, dict[str, Any]]) -> tuple[bool, bool, int]:
            entry = item[1]
            return (bool(entry["served"]), entry["content_read"] != "gone",
                    max(entry["times"]) if entry["times"] else 0)
        idle = [item for item in self.files.items() if item[0] not in self.due]
        for path, _ in sorted(idle, key=rank)[:TRACKED // 16]:
            del self.files[path]
            self.path_root.pop(path, None)
        self.dirty = True

    def _take_writer_root(self, path: str, pid: int) -> None:
        """A handle on the writer's root when it isn't the agent's, taken
        now, so a process that exits right after writing is still read."""
        try:
            fd = os.open(f"{self.proc}/{pid}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        except OSError:
            return
        info = os.fstat(fd)
        ident = (info.st_dev, info.st_ino)
        if ident == self.root_id or ident in self.roots or len(self.roots) >= WRITER_ROOTS:
            os.close(fd)
        else:
            self.roots[ident] = fd
        if ident != self.root_id and ident in self.roots:
            self.path_root[path] = ident

    def _root_for(self, path: str) -> int | None:
        ident = self.path_root.get(path)
        if ident is not None and ident in self.roots:
            return self.roots[ident]
        return self.root_fd

    def served(self) -> Served | None:
        """served.json, read again only when it changed."""
        try:
            info = os.stat(os.path.join(self.folder, SERVED_FILE))
        except OSError:
            self._served, self._served_stamp = None, None
            return None
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        if stamp != self._served_stamp:
            self._served = load_served(self.folder)
            self._served_stamp = stamp if self._served is not None else None
        return self._served

    def served_mtime(self) -> int:
        """The modification time (ns) of the served.json last loaded, 0
        when there is none."""
        return self._served_stamp[0] if self._served_stamp is not None else 0

    def _examine(self, path: str, root: int | None
                 ) -> tuple[str, set[str], tuple[int, int] | None, int]:
        """One read of `path` and its match, outside the lock: (outcome,
        sources found, times, the served.json matched against). The
        content goes no further than this."""
        if root is None:
            return "unreadable", set(), None, 0
        outcome, text, times = read_text(root, path)
        found: set[str] = set()
        matched = 0
        if outcome == "read":
            served = self.served()
            if served is None:
                outcome = "no_tap"
            else:
                matched = self.served_mtime()
                found = served.match(text or "")
                if served.truncates(times):
                    outcome = "served_truncated"
        return outcome, found, times, matched

    def _fold(self, path: str, outcome: str, found: set[str],
              times: tuple[int, int] | None, matched: int = 0) -> None:
        """A read's result into what is kept, under the lock."""
        entry = self.files.setdefault(path, new_entry())
        if entry["content_read"] != outcome or entry["times"] != times or not found <= entry["served"]:
            self.dirty = True
        entry["served"] |= found
        entry["content_read"] = outcome
        entry["times"] = times
        entry["matched"] = matched

    @staticmethod
    def _stale_match(entry: dict[str, Any], served_mtime: int) -> bool:
        """Whether a newer served.json may hold a value this file has. By
        the file's change time: the agent can set its modification time
        back (`cp -p`) or ahead (`touch -d`), but not the change time, which
        any write or utime moves to now."""
        return (served_mtime > 0 and entry["content_read"] in REMATCHED
                and entry["times"] is not None and entry["matched"] < served_mtime
                and entry["times"][1] >= entry["matched"] - SERVED_SLACK_NS)

    def read(self, path: str) -> None:
        """One read of `path`, folded in (the caller holds no lock)."""
        with self.lock:
            root = self._root_for(path)
            root = os.dup(root) if root is not None else None
        try:
            result = self._examine(path, root)
        finally:
            if root is not None:
                os.close(root)
        with self.lock:
            self._fold(path, *result)

    def tick(self) -> None:
        """Due reads, then a rescan when one is due. Reads and matches run
        outside the lock, so the probe's stream (`note_line`, `saw_write`)
        never waits on a large file; the roots they use are duplicated
        under the lock, so a new attach can't close one mid-read."""
        now = self.clock()
        # served.json is loaded here, outside the lock, so a large one
        # never holds up the probe's stream.
        self.served()
        served_mtime = self.served_mtime()
        with self.lock:
            ready = [path for path, when in self.due.items() if when <= now]
            for path in ready:
                del self.due[path]
            candidates = []
            if now - self.last_rescan >= self.rescan_every:
                self.last_rescan = now
                candidates = [(path, entry["content_read"], entry["times"],
                               self._stale_match(entry, served_mtime))
                              for path, entry in self.files.items()
                              if path not in self.due and path not in ready
                              and entry["content_read"] is not None]
            dups: dict[int, int] = {}
            roots: dict[str, int | None] = {}
            for path in ready + [c[0] for c in candidates]:
                root = self._root_for(path)
                if root is not None and root not in dups:
                    dups[root] = os.dup(root)
                roots[path] = dups.get(root) if root is not None else None
        results: dict[str, tuple[str, set[str], tuple[int, int] | None, int]] = {}
        try:
            for path in ready:
                results[path] = self._examine(path, roots.get(path))
            for path, last_read, last_times, stale in candidates:
                root = roots.get(path)
                if root is None:
                    continue
                times = stat_in_root(root, path)
                if (times is None and last_read != "gone") or (times is not None and times != last_times) \
                        or (stale and times is not None):
                    results[path] = self._examine(path, root)
        finally:
            for fd in dups.values():
                os.close(fd)
        with self.lock:
            for path, result in results.items():
                self._fold(path, *result)
            if self.dirty:
                self._write()

    def document(self) -> dict[str, Any]:
        files = {}
        for path, entry in sorted(self.files.items()):
            if entry["content_read"] is None:
                continue
            files[path] = {
                "served_fields": [json.loads(s) for s in sorted(entry["served"])],
                "content_read": entry["content_read"],
                "times": list(entry["times"]) if entry["times"] else None,
                "matched": entry["matched"],
            }
        return {
            "schema_version": RESULTS_SCHEMA,
            "source": "railmon files",
            "container": self.container,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files": files,
        }

    def _write(self) -> None:
        try:
            _write_private(os.path.join(self.folder, RESULTS_FILE),
                           json.dumps(self.document(), separators=(",", ":")).encode() + b"\n")
            self.dirty = False
        except OSError as exc:
            self.log(f"cannot write {RESULTS_FILE}: {exc.strerror}")

    def start(self, every: float = 0.25) -> None:
        def loop() -> None:
            while not self._stop.wait(every):
                try:
                    self.tick()
                except Exception as exc:  # never take the probe down with it
                    self.log(f"file content reader: {type(exc).__name__}")
        self._thread = threading.Thread(target=loop, name="file-content", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        with self.lock:
            if self.dirty:
                self._write()


def tee(stream: Iterable[bytes], reader: ContentReader | None) -> Iterable[bytes]:
    """The probe's lines, passed on unchanged, each also shown to `reader`."""
    for line in stream:
        if reader is not None:
            reader.note_line(line)
        yield line


def reader_from_env(container: str | None, root: str | None, log: Callable[[str], None],
                    writer_roots: bool = False, env: dict[str, str] | None = None
                    ) -> ContentReader | None:
    """The reader RAIL_FILE_CONTENT asks for, started, or None."""
    env = os.environ if env is None else env
    if not enabled(env):
        return None
    folder = directory(env)
    if not folder:
        log("RAIL_FILE_CONTENT=on needs RAIL_FILE_CONTENT_DIR (shared with railmon collect); "
            "written files are not read")
        return None
    try:
        rescan = float(env.get("RAIL_FILE_CONTENT_RESCAN") or RESCAN_SECONDS)
    except ValueError:
        rescan = RESCAN_SECONDS
    try:
        reader = ContentReader(folder, container=container, root=root, log=log,
                               rescan=max(rescan, 1.0), writer_roots=writer_roots)
    except OSError as exc:
        log(f"cannot use {folder} for file content: {exc.strerror}; written files are not read")
        return None
    reader.start()
    log(f"reading written files for served fields; results in {folder}/{RESULTS_FILE}")
    return reader
