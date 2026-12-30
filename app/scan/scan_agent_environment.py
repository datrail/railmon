#!/usr/bin/env python3
"""Agent environment scanner.

Builds the feature file, the evidence bundle and a registration payload
(rail-center's RegisterAgentRequest shape, kept as a local artifact). With
`--register` it registers with rail-center by sending the evidence bundle to
POST /v1/agents/register (DR-188, RC-387); the payload is no longer sent.
"""

from __future__ import annotations

import argparse
import base64
import copy
import errno
import getpass
import hashlib
import http.client
import ipaddress
import json
import math
import os
import platform
import re
import shlex
import socket
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener, urlopen


def _load_asp_redaction() -> Any:
    """The URL redaction rule, from `python/asp_spelling/asp_redaction.py`.

    The rule lives in the asp_spelling package so Rail Center and the proxy
    import the very rule this scanner applies. It is loaded by path from the
    same tree as this file (the checkout, or /opt/railmon in the image, whose
    Dockerfile copies it to the same place), never from an installed package,
    so a scan always applies the rule its own rule pack was cut with.
    """
    import importlib.util

    path = Path(__file__).resolve().parent.parent.parent / "python" / "asp_spelling" / "asp_redaction.py"
    spec = importlib.util.spec_from_file_location("asp_redaction", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_asp_redaction = _load_asp_redaction()
# Re-exported under the names the scanner, evidence_bundle, pod mode and the
# tests have always used.
SECRET_TOKEN_RES = _asp_redaction.SECRET_TOKEN_RES
REDACTED_SEGMENT = _asp_redaction.REDACTED_SEGMENT
REDACTED_QUERY = _asp_redaction.REDACTED_QUERY
UNPARSEABLE = _asp_redaction.UNPARSEABLE
is_secret_token = _asp_redaction.is_secret_token
looks_like_secret_segment = _asp_redaction.looks_like_secret_segment
redact_path_segment = _asp_redaction.redact_path_segment
normalize_path = _asp_redaction.normalize_path
redact_url = _asp_redaction.redact_url
# DR-366: the evidence bundle's envelope carries it beside rule_pack_version,
# so Rail Center reads which rule a bundle's URLs were redacted by.
REDACTION_VERSION = _asp_redaction.REDACTION_VERSION


LOCAL_BASE_HOSTS = (
    "127.0.0.1",
    "0.0.0.0",
    "localhost",
    "host.docker.internal",
    "ollama",
    "llama",
    "llama.cpp",
    "lmstudio",
)

SECRET_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PWD", "CREDENTIAL", "CREDS")

# `PWD` earns its place in SECRET_MARKERS through DB_PWD and friends, but it is
# also the shell's own working-directory variable, present in essentially every
# environment. Without this exception every scan would report two benign
# variables as plaintext passwords, which is noise the scorer would have to
# learn to ignore.
NON_SECRET_KEYS = frozenset({"PWD", "OLDPWD"})
# A web session or cookie handed to the agent (SUPPORT_SESSION, AUTH_COOKIE,
# APP_SESSION_ID) is a bearer credential, but SESSION is no marker: the
# desktop's own XDG_SESSION_TYPE, DBUS_SESSION_BUS_ADDRESS and SESSION_MANAGER
# carry no credential. So a name counts only when SESSION or COOKIE is its
# last word, optionally followed by ID, apart from the desktop's and the
# terminal's own: every XDG_ name (XDG_SESSION_ID, ConsoleKit's
# XDG_SESSION_COOKIE) and the names below.
SESSION_CREDENTIAL_RE = re.compile(r"(?:^|.*_)(?:SESSION|COOKIE)_?ID|(?:^|.*_)(?:SESSION|COOKIE)")
NON_SECRET_SESSION_KEYS = frozenset({
    "DESKTOP_SESSION",           # the login's session name
    "KDE_FULL_SESSION",          # KDE Plasma, `true`
    "GNOME_DESKTOP_SESSION_ID",  # gnome-session, `this-is-deprecated`
    "MATE_DESKTOP_SESSION_ID",
    "TERM_SESSION_ID",           # macOS Terminal
    "ITERM_SESSION_ID",          # iTerm2
    "WT_SESSION",                # Windows Terminal, WSL
})
MODEL_KEYS = {
    "model",
    "llm_model",
    "default_model",
    "defaultModel",
    "model_name",
    "modelName",
}
DEFAULT_REGISTRATION_OUTPUT = Path(".rail") / "railmon" / "registration.json"
DEFAULT_FEATURE_OUTPUT = Path(".rail") / "railmon" / "features.json"
# RailScan-era defaults, still written where that layout is in use; see
# evidence_bundle.default_output.
LEGACY_REGISTRATION_OUTPUT = Path(".datrail") / "rail-guardian" / "registration.json"
LEGACY_FEATURE_OUTPUT = Path(".rail") / "railscan" / "features.json"
# A format identifier, not a path: consumers match on it, so it keeps the name
# the format was published under.
FEATURE_SCHEMA_VERSION = "railscan.features/v1"
DEFAULT_CONTAINER_CONFIG_ROOTS = (
    "/home/node/.openclaw",
    "/home/node/.config/openclaw",
    "/root/.openclaw",
    "/root/.config/openclaw",
)

# rail-center bounds both identity fields to their storage width. Truncating here
# turns what would surface as a database error into a value the control plane
# accepts, and the feature file records that it was truncated.
HOST_ID_MAX = 64
SANDBOX_NAME_MAX = 255

# The label an operator sets to name a sandbox explicitly. Read from the
# container's own metadata, never from an environment variable injected into the
# agent: discovering agents nobody onboarded is the point, and those carry no
# Rail configuration at all.
SANDBOX_NAME_LABEL = "rail.sandbox_name"

# Client-side credential modes, matching rail-center's RAIL_AUTH_MODES_ACCEPTED.
# Note the deliberate near-miss in the names: the server takes a list
# (RAIL_AUTH_MODES_ACCEPTED), a component takes one (RAIL_AUTH_MODE).
AUTH_MODES = ("none", "bearer", "gcp")

CANONICAL_LLM_HOSTS = (
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.cohere.com",
    "bedrock-runtime.amazonaws.com",
)

SECRET_TYPE_MARKERS = (
    ("api_key", ("API_KEY", "APIKEY")),
    ("access_token", ("ACCESS_TOKEN",)),
    ("refresh_token", ("REFRESH_TOKEN",)),
    ("token", ("TOKEN",)),
    ("password", ("PASSWORD", "PASSWD", "PWD")),
    ("credential", ("CREDENTIAL", "CREDS")),
    ("secret", ("SECRET",)),
    ("key", ("KEY",)),
    ("session", ("SESSION",)),
    ("cookie", ("COOKIE",)),
)

# Values that name a secret elsewhere rather than carrying it. Matching these is
# what separates "this agent holds a plaintext key" from "this agent holds a
# pointer", which is the whole point of the secrets-hygiene dimension.
SECRET_REFERENCE_PREFIXES = (
    "projects/",
    "sm://",
    "vault:",
    "gcpsecret://",
    "arn:aws:secretsmanager:",
    "azurekeyvault://",
    "${",
    # OpenShell's provider placeholder (openshell:resolve:env:KEY): the
    # sandbox's supervisor swaps in the real value on the way out, so the
    # agent never holds it (DR-194 §4.6; Daniel, 2026-10-28).
    "openshell:",
)


class ScannerError(RuntimeError):
    """Raised for user-correctable scanner errors."""


class SanitizationError(ScannerError):
    """The evidence bundle could not pass the sanitization policy in force.
    A scope of a collection that fails any other way is sent FAILED beside
    the rest. This failure is the policy's or the host's and not the
    scope's, so a collection with such a scope is not written or sent."""


def run_command(cmd: list[str], timeout: float = 2.0) -> str | None:
    """Run a command and return stdout, tolerating missing commands/failures."""
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def open_regular_file(path: Path) -> Any:
    """`path` opened for binary reading only if it is a regular file, and
    without blocking: a FIFO or device someone planted at a config path
    raises OSError like a missing file, instead of hanging the scan."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def read_text(path: Path, max_bytes: int = 64_000) -> str | None:
    try:
        with open_regular_file(path) as f:
            return f.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return None


def hash_identifier(value: str | None) -> str | None:
    if not value:
        return None
    return hashlib.sha256(value.strip().encode()).hexdigest()[:16]


def parse_env_lines(text: str | None) -> dict[str, str]:
    env: dict[str, str] = {}
    if not text:
        return env
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        env[key] = value
    return env


# Names the markers flag whose value, when it has a known harmless shape, is
# not credential material (DR-218). Held to both the name and the value, so a
# key under one of these names is still counted.
# The official Python images set GPG_KEY to the public fingerprint their build
# checks Python's release signature against: 40 hex digits (16 for a long id).
GPG_FINGERPRINT_RE = re.compile(r"(?:0x)?(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{16})")
# A token budget: MAX in the name, TOKENS last (MAX_TOKENS, MAX_OUTPUT_TOKENS,
# CLAUDE_CODE_MAX_OUTPUT_TOKENS), no other marker, and a decimal count.
TOKEN_BUDGET_RE = re.compile(r"(?:[A-Z0-9]+_)*MAX(?:_[A-Z0-9]+)*_TOKENS")


def is_benign_secret_name(key: str, value: str) -> bool:
    """Whether a marker-flagged variable is a known non-credential by its shape."""
    upper = key.upper()
    stripped = value.strip()
    if upper == "GPG_KEY":
        return bool(GPG_FINGERPRINT_RE.fullmatch(stripped.replace(" ", "")))
    if TOKEN_BUDGET_RE.fullmatch(upper) and not looks_secret(upper[: -len("_TOKENS")]):
        return stripped.isdigit() and stripped.isascii()
    return False


def looks_secret(key: str) -> bool:
    upper = key.upper()
    if upper in NON_SECRET_KEYS:
        return False
    if (SESSION_CREDENTIAL_RE.fullmatch(upper) and upper not in NON_SECRET_SESSION_KEYS
            and not upper.startswith("XDG_")):
        return True
    return any(marker in upper for marker in SECRET_MARKERS)


def safe_env_keys(env: dict[str, str]) -> list[str]:
    return sorted(key for key in env if not looks_secret(key))


def first_nonempty(*values: str | None) -> str | None:
    for value in values:
        if value:
            stripped = value.strip()
            if stripped:
                return stripped
    return None


def normalize_sandbox_type(value: str | None) -> str | None:
    if not value:
        return None
    compact = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    aliases = {
        "nemo": "nemo_claw",
        "nemoclaw": "nemo_claw",
        "nemo_claw": "nemo_claw",
        "open_shell": "nemo_claw",
        "openshell": "nemo_claw",
        "open_claw": "openclaw",
        "openclaw": "openclaw",
        "baremetal": "bare_metal",
        "bare_metal": "bare_metal",
        "docker": "docker_container",
        "container": "docker_container",
    }
    return aliases.get(compact, compact)


def normalize_provider(value: str | None) -> str | None:
    if not value:
        return None
    compact = value.lower().strip()
    if compact in {"anthropic", "claude"}:
        return "anthropic"
    if compact in {"openai", "chatgpt"}:
        return "openai"
    if compact in {"local", "ollama", "llama", "llama.cpp", "lmstudio"}:
        return "local"
    return compact


def is_local_base_url(url: str | None) -> bool:
    """Whether the URL points at something on this machine or the local network.

    Compares the parsed host, not a substring of the whole URL: `ollama` and
    `localhost` appear inside `ollama.attacker.net` and `notlocalhost.example`,
    and calling those local would silence the egress signal more thoroughly than
    calling them canonical would.
    """
    if not url:
        return False
    host = url_host(url)
    if not host:
        return False
    return any(host == local or host.endswith("." + local) for local in LOCAL_BASE_HOSTS)


def infer_provider_from_model(model: str | None) -> str | None:
    if not model:
        return None
    lowered = model.lower()
    if lowered.startswith("claude"):
        return "anthropic"
    if lowered.startswith(("gpt-", "o1", "o3", "o4", "o5")):
        return "openai"
    if any(name in lowered for name in ("llama", "mistral", "qwen", "gemma", "deepseek", "phi")):
        return "local"
    return None


def detect_provider(env: dict[str, str], model: str | None = None, explicit: str | None = None) -> str:
    provider = normalize_provider(first_nonempty(explicit, env.get("RAIL_LLM_PROVIDER"), env.get("LLM_PROVIDER")))
    if provider:
        return provider

    openai_base = first_nonempty(env.get("OPENAI_BASE_URL"), env.get("OPENAI_API_BASE"))
    if env.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    if env.get("OPENAI_API_KEY"):
        return "local" if is_local_base_url(openai_base) else "openai"
    if openai_base and is_local_base_url(openai_base):
        return "local"
    if env.get("OLLAMA_HOST"):
        return "local"

    return infer_provider_from_model(model) or "unknown"


def collect_candidate_models(value: Any) -> list[str]:
    """Model names under MODEL_KEYS anywhere in a parsed document, including
    inside strings that hold JSON themselves (a transcript's tool arguments).

    Walked with an explicit stack rather than recursion, so no document can
    overflow Python's, and with one depth budget for the whole walk: each
    string parsed on the way spends from it, so stacking JSON inside strings
    can't buy fresh depth (MAX_JSON_DEPTH)."""
    found: list[str] = []
    # (item, depth, whether it is the value of a model key), in visit order.
    pending: list[tuple[Any, int, bool]] = [(value, 0, False)]
    while pending:
        item, depth, model_key = pending.pop()
        if model_key and isinstance(item, str) and item.strip():
            found.append(item.strip())
        if depth >= MAX_JSON_DEPTH:
            continue
        if isinstance(item, dict):
            pending.extend(reversed([(child, depth + 1, key in MODEL_KEYS) for key, child in item.items()]))
        elif isinstance(item, list):
            pending.extend(reversed([(child, depth + 1, False) for child in item]))
        elif isinstance(item, str):
            stripped = item.strip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    pending.append((strict_json_loads(stripped), depth + 1, False))
                except (json.JSONDecodeError, TypeError):
                    pass
    return found


def _refuse_non_json_constant(name: str) -> Any:
    raise json.JSONDecodeError(f"{name} is not a JSON number", name, 0)


def _finite_json_float(text: str) -> float:
    # A number too large for a float (`1e999`) parses to inf, which
    # json.dumps writes back as the literal Infinity (DR-221).
    value = float(text)
    if not math.isfinite(value):
        raise json.JSONDecodeError(f"{text} is not a finite JSON number", text, 0)
    return value


# Deeper than any real config, and shallow enough that the scanner's
# recursive walkers of one parsed document (the harness readers) stay far
# inside Python's recursion limit. collect_candidate_models, which parses
# strings inside a document again, walks without recursion and spends one
# budget of this depth across all of them.
MAX_JSON_DEPTH = 100


def json_depth_exceeds(value: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    """Whether a parsed document nests deeper than `limit`, checked without
    recursion."""
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, (dict, list)):
            if depth > limit:
                return True
            children = item.values() if isinstance(item, dict) else item
            pending.extend((child, depth + 1) for child in children)
    return False


def strict_json_loads(text: str | bytes) -> Any:
    """`json.loads` without the three literals Python accepts and JSON does not.

    `NaN`, `Infinity` and `-Infinity` parse to floats that `json.dumps` writes
    back verbatim, so a config holding one would make a bundle no strict
    reader (Rail Center's, an agent's own JSON.parse) accepts (DR-221). Refused
    as a JSONDecodeError, every caller's existing parse-failure path handles
    it: the file did not parse, as it does not for the agent.
    """
    try:
        value = json.loads(text, parse_constant=_refuse_non_json_constant, parse_float=_finite_json_float)
    except RecursionError:
        value = None
    else:
        if not json_depth_exceeds(value):
            return value
    # Nested past the parser's stack, or past MAX_JSON_DEPTH, where a walker
    # of it would overflow: either way it did not parse, and takes the same
    # JSONDecodeError path every caller has.
    raise json.JSONDecodeError(f"nested deeper than {MAX_JSON_DEPTH} levels", "", 0)


def load_json_file(path: Path) -> Any | None:
    text = read_text(path)
    if not text:
        return None
    try:
        return strict_json_loads(text)
    except json.JSONDecodeError:
        return None


def find_models_in_capture(paths: list[Path]) -> list[str]:
    models: list[str] = []
    for path in paths:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = strict_json_loads(line)
                    except json.JSONDecodeError:
                        continue
                    models.extend(collect_candidate_models(event))
        except OSError:
            continue
    return dedupe(models)


def find_models_in_openclaw_config(paths: list[Path]) -> list[str]:
    models: list[str] = []
    for path in paths:
        if path.is_file():
            data = load_json_file(path)
            if data is not None:
                models.extend(collect_candidate_models(data))
        elif path.is_dir():
            for child in sorted(path.glob("*.json")):
                data = load_json_file(child)
                if data is not None:
                    models.extend(collect_candidate_models(data))
    return dedupe(models)


# Bounds on the config walk, so a tree the agent controls can't stall its scan.
CONTAINER_CONFIG_MAX_ENTRIES = 4_000
CONTAINER_CONFIG_MAX_FILES = 200


# The container's kernel filesystems: never a config file, and a way out of
# its root (its /proc names other processes). Refused as each path is
# walked, so no link can lead into them after a check.
CONTAINER_KERNEL_DIRS = ("proc", "sys", "dev")


def find_container_config_files(root: str | None, roots: list[str]) -> list[str]:
    """The *.json/*.jsonl files up to four levels under each of `roots`, as
    paths inside the agent's container, read through its root (DR-300): no
    exec. As `find` without -L found them: a link is never followed, though
    a root given as a link is. Mounted volumes count (the config folder
    usually is one); the container's /proc, /sys and /dev don't. Each
    folder's files come before its subfolders, so the bounds can't push
    out a config file for its sessions. A root the scan can't read gives none."""
    if not root:
        return []
    reader = _agent_process()
    base = Path(root)
    found: list[str] = []
    budget = [CONTAINER_CONFIG_MAX_ENTRIES]
    walk_options = {"same_device": False, "refuse": CONTAINER_KERNEL_DIRS}

    def walk(directory: str, depth: int) -> None:
        folders = []
        for name in reader.list_in_root(base, directory, **walk_options) or []:
            budget[0] -= 1
            if budget[0] < 0 or len(found) >= CONTAINER_CONFIG_MAX_FILES:
                return
            child = f"{directory.rstrip('/')}/{name}"
            if reader.resolve_under_root(base, child, **walk_options) != child:
                continue  # a link (find's -type f/d test it without following)
            if reader.list_in_root(base, child, **walk_options) is not None:
                folders.append(child)
            elif name.endswith((".json", ".jsonl")):
                found.append(child)
        if depth < 3:
            for folder in folders:
                walk(folder, depth + 1)

    for config_root in roots:
        resolved = reader.resolve_under_root(base, config_root, **walk_options) if config_root else None
        if resolved is None:
            continue
        if reader.list_in_root(base, resolved, **walk_options) is not None:
            walk(resolved, 0)
        else:
            found.append(resolved)
    return dedupe(found)[:CONTAINER_CONFIG_MAX_FILES]


def read_container_file(root: str | None, path: str, max_bytes: int = 256_000) -> str | None:
    """A file in the agent's container, read through its root (DR-300), a
    mounted volume included; never one in its /proc, /sys or /dev."""
    if not root:
        return None
    return _agent_process().read_in_root(Path(root), path, max_bytes, same_device=False,
                                         refuse=CONTAINER_KERNEL_DIRS)


# ELF e_machine values to the name `uname -m` prints for them.
ELF_MACHINES = {0x03: "i686", 0x08: "mips", 0x14: "ppc", 0x15: "ppc64", 0x16: "s390x",
                0x28: "armv7l", 0x3E: "x86_64", 0xB7: "aarch64", 0xF3: "riscv64"}
# Binaries nearly every image carries, read in this order.
MACHINE_PROBE_PATHS = ("/bin/sh", "/usr/bin/env", "/usr/local/bin/node", "/usr/bin/python3")


def container_machine(root: str | None) -> str | None:
    """The machine `uname -m` printed in the agent's container, from the ELF
    header of one of its own binaries, read through its root (DR-300), or
    None when none of them is a known ELF file."""
    if not root:
        return None
    for path in MACHINE_PROBE_PATHS:
        head = _agent_process().read_bytes_in_root(Path(root), path, 20, same_device=False,
                                                   refuse=CONTAINER_KERNEL_DIRS)
        if not head or len(head) < 20 or head[:4] != b"\x7fELF" or head[5] not in (1, 2):
            continue
        machine = ELF_MACHINES.get(int.from_bytes(head[18:20], "little" if head[5] == 1 else "big"))
        if machine == "ppc64" and head[5] == 1:
            machine = "ppc64le"
        if machine:
            return machine
    return None


def find_models_in_container_openclaw_config(root: str | None, roots: list[str]) -> list[str]:
    models: list[str] = []
    for path in find_container_config_files(root, roots):
        text = read_container_file(root, path)
        if not text:
            continue
        for line in text.splitlines() if path.endswith(".jsonl") else [text]:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                models.extend(collect_candidate_models(strict_json_loads(stripped)))
            except json.JSONDecodeError:
                continue
    return dedupe(models)


def detect_model(
    env: dict[str, str],
    capture_files: list[Path],
    config_paths: list[Path],
    explicit: str | None = None,
) -> tuple[str, str]:
    env_model = first_nonempty(
        explicit,
        env.get("RAIL_LLM_MODEL"),
        env.get("LLM_MODEL"),
        env.get("OPENAI_MODEL"),
        env.get("ANTHROPIC_MODEL"),
        env.get("OPENCLAW_MODEL"),
        env.get("MODEL"),
    )
    if env_model:
        return env_model, "env_or_cli"

    config_models = find_models_in_openclaw_config(config_paths)
    if config_models:
        return config_models[-1], "openclaw_config"

    capture_models = find_models_in_capture(capture_files)
    if capture_models:
        return capture_models[-1], "capture_file"

    return "unknown", "not_detected"


def dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def container_id_from_cgroup(cgroup: str | None) -> str | None:
    """The container id in a /proc/<pid>/cgroup file, when it shows one."""
    if not cgroup:
        return None
    matches = re.findall(r"([0-9a-f]{64}|[0-9a-f]{12})(?:\.scope)?", cgroup)
    return matches[-1] if matches else None


def detect_container_id() -> str | None:
    return container_id_from_cgroup(read_text(Path("/proc/self/cgroup")))


def in_container() -> bool:
    return Path("/.dockerenv").exists() or detect_container_id() is not None


def collect_self_context() -> dict[str, Any]:
    env = dict(os.environ)
    cmdline = read_text(Path("/proc/1/cmdline"))
    proc1_cmdline = redact_cmdline(cmdline.replace("\x00", " ").strip()) if cmdline else None
    return {
        "mode": "self",
        "env": env,
        "hostname": socket.gethostname(),
        "image": None,
        "container_name": None,
        "container_id": detect_container_id(),
        "proc1_cmdline": proc1_cmdline,
        "docker_inspect": None,
    }


def _gke(name: str) -> Any:
    """app/scan/gke/sidecar/<name>.py, loaded by path once, when first used:
    everything specific to running as a sidecar in a Kubernetes pod, and
    agent_process's reader of another process's files, which docker mode
    uses too (DR-300)."""
    module = sys.modules.get(f"gke_{name}")
    if module is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            f"gke_{name}", Path(__file__).resolve().parent / "gke" / "sidecar" / f"{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"gke_{name}"] = module
        spec.loader.exec_module(module)
    return module


def _pod_mode() -> Any:
    """The pod's identity and pod mode's own attributes (RC-504)."""
    return _gke("pod_mode")


def probe_network(context: dict[str, Any]) -> Any:
    """Pod mode's probe trust and route (RC-619, gke/sidecar/probe_net.py):
    the agent's CA settings and image bundle, read through its root (a
    mounted volume included, never its /proc, /sys or /dev), its proxy
    variables, and the sidecar's own RAIL_PROBE_CA_FILE (unreadable, a note).
    With no agent process to read, only the override."""
    net = _gke("probe_net")
    root = (context.get("subject") or {}).get("root")
    reader = _agent_process()

    def read_file(path: str) -> bytes | None:
        if not root:
            return None
        return reader.read_bytes_in_root(Path(root), path, net.CA_FILE_MAX_BYTES, same_device=False,
                                         refuse=CONTAINER_KERNEL_DIRS)

    def list_dir(path: str) -> list[str] | None:
        if not root:
            return None
        return reader.list_in_root(Path(root), path, same_device=False, refuse=CONTAINER_KERNEL_DIRS)

    network = net.for_agent(context.get("env") or {}, read_file, list_dir, settings_env(context))
    for note in network.notes:
        print(f"railmon scan: pod mode: probes: {note}", file=sys.stderr)
    return network


class _ThisModule:
    """This module's globals, read live, as the scanner a gke module is handed
    by `register`: the scanner may be loaded by path with no sys.modules entry
    (as the tests load it), and a patched global is seen as patched."""

    def __getattr__(self, name: str) -> Any:
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


_THIS_MODULE = _ThisModule()


def _spec_probe() -> Any:
    """The API spec prober (RC-512), pod mode's http_operations."""
    module = _gke("spec_probe")
    module.register(_THIS_MODULE)
    return module


def _probe_pool() -> Any:
    """Pod mode's probe stage: the probe pool and the scan deadline (RC-512)."""
    module = _gke("probe_pool")
    module.register(_THIS_MODULE)
    return module


def probe_api_specs(mcp_configs: list[Path], env: dict[str, str], mode: str) -> tuple[list[dict[str, Any]], int]:
    """A docker or self scan's API spec probe (DR-376): pod mode's
    (gke/sidecar/spec_probe.py), against the origins of the MCP servers
    `collect_skills` just asked (`mcp_probe_plan`, the same list), from where
    it asked them: the scanner's own network, trust store and proxy
    settings. As in pod mode, no credential is sent (a URL carrying one is
    no destination, and no MCP header goes with a spec path) and only the
    same origin's redirects are followed. The destinations are asked
    PROBE_POOL_WORKERS at a time, each path on its own timeout, with no
    scan deadline, as these modes' MCP probe has none. Returns
    http_operations' destinations, capped, and how many MCP servers were
    planned, for `http_operations_attribute`."""
    spec = _spec_probe()
    pool_module = _probe_pool()
    plan = mcp_probe_plan(mcp_configs, env)
    destinations = spec.spec_destinations(plan)
    mounts = spec.spec_mount_paths(plan)
    with pool_module.ProbePool(pool_module.PROBE_POOL_WORKERS, None) as pool:
        for origin in destinations:
            pool.submit(origin, spec.probe_openapi, origin, spec.OPENAPI_PATH_TIMEOUT_SECONDS,
                        tuple(mounts.get(origin, ())))
        failed = {"status": "BLIND", "reason": "NO_SOURCE_ACCESS", "note": "the spec probe failed"}
        operations = [pool.wait(origin, {"destination": redact_text(origin), **failed}) for origin in destinations]
    for entry in operations:
        print(f"railmon scan: {mode} mode: API spec at {entry['destination']}: {entry['status']}"
              + (f" ({entry['reason']})" if entry.get("reason") else "")
              + (f", {len(entry['operations'])} operations" if "operations" in entry else ""), file=sys.stderr)
    return spec.cap_http_operations(operations), len(plan)


def planned_spec_origins(mcp_configs: list[Path], env: dict[str, str]) -> list[str]:
    """Every HTTP origin among the MCP servers `probe_api_specs` planned,
    as the bundle writes an origin (`redact_text`), those it didn't ask for
    carrying a credential included. Read from the raw URLs: redaction drops
    the userinfo or query that shows a credential. evidence_bundle.py names
    a declared server outside these, one the probe never planned (DR-376)."""
    spec = _spec_probe()
    origins = (spec.http_origin(server.get("url")) for _, server, *_ in mcp_probe_plan(mcp_configs, env))
    return list(dict.fromkeys(redact_text(origin) for origin in origins if origin))


def _agent_process() -> Any:
    """The agent's own process, read through the pod's shared process
    namespace (RC-509)."""
    return _gke("agent_process")


def is_pod_mode(context: dict[str, Any]) -> bool:
    """Whether this scan runs as a sidecar in a Kubernetes pod. The context is
    one dict shape for every mode (self, docker, pod); this names the pod
    checks the generic code makes."""
    return context.get("mode") == "pod"


def settings_env(context: dict[str, Any]) -> dict[str, str]:
    """Where the scan's own settings (RAIL_OWNER, RAIL_DEPLOYMENT,
    RAIL_SANDBOX_TYPE and the like) are read. Normally the scanned environment;
    when the scan describes another process (pod mode), the scanner's own, so
    the subject can't set the settings it is filed under."""
    return context.get("settings_env") or context["env"]


def subject_path_checker(context: dict[str, Any]) -> Callable[[str], bool] | None:
    """Existence of a path a secret's value names, asked of the filesystem the
    scanned process sees: the container's in docker mode, the agent's root
    when the scan describes another process, else the scanner's own."""
    if context.get("mode") == "docker" and context.get("container_name"):
        return container_path_checker(context.get("container_root"))
    root = (context.get("subject") or {}).get("root")
    if root:
        # Resolved as the agent's container would, so a link the agent planted
        # can't make this answer about the sidecar's own filesystem.
        resolve = _agent_process().resolve_under_root
        return lambda path: resolve(Path(root), path, same_device=False) is not None
    return None


# DR-324: what a docker-mode scan reads with the agent's harness profile,
# through the container's root, as pod mode reads every harness field
# (RC-510). An agent whose harness names its MCP tools after its config's
# server names (Claude Code's mcp__<server>__<tool>) needs those servers in
# the bundle, or RailDash can't line the model's tool names up with the
# calls it observes at each server's endpoint. The model endpoint comes from
# the profile only where the container's environment names none (an agent
# started by a script that exports it); the other harness fields stay as a
# docker scan has read them.
# DR-389: skills_inventory too. A docker scan lists SKILL.md skills only from
# a --skills-file, which nothing in the stack passes, so an agent's own
# skills (the profile's skill folders: OpenClaw's skills and workspace/skills,
# Claude Code's ~/.claude/skills and the project's) were missing. They are
# merged into the MCP skills the scan lists, as pod mode merges them.
DOCKER_HARNESS_FIELDS = ("mcp_servers_declared", "inference_endpoint", "skills_inventory")


# The harness process last seen in each container (DR-324): its command line,
# environment and working directory, by container id. A harness that runs as
# short-lived processes (Claude Code in print mode, OpenClaw's `agent exec`)
# is running at some scans and not at others; reading only what runs at the
# moment would make the declared fields come and go on an unchanged agent,
# which a locked baseline reads as drift. A recreated container has a new
# id, so it is looked for afresh.
_HARNESS_SEEN: dict[str, dict[str, Any]] = {}
_HARNESS_SEEN_MAX = 64


def docker_harness_subject(container_id: str | None, root: str | None) -> dict[str, Any] | None:
    """What the scan reads the container's harness as (DR-324), or None:
    none when the container's root can't be read (container_root says why),
    or no profile has matched any of its processes yet. The process is the
    one harness_sources.harness_subject picks now, else the one it picked at
    an earlier scan of the same container; a command-line match, now or
    earlier, outranks an environment-only match now. Its files are always read through
    `root`, the container's main process's root that container_root checked
    this scan, never through the chosen process's own pid, which may have
    exited and been reused since. A failure to read leaves the bundle as a
    docker scan had it, never fails the scan."""
    if not root or not container_id:
        return None
    try:
        processes = _agent_process().container_processes(container_id)
        chosen = _pod_mode()._harness_sources().harness_subject(processes)
    except Exception as exc:  # the scan goes on without the harness's fields
        print(f"railmon scan: the agent's harness was not read: {exc}", file=sys.stderr)
        chosen = None
    seen = _HARNESS_SEEN.get(container_id)
    # A process whose command line names the harness, now or at an earlier
    # scan, outranks one matched now by its environment alone (a script that
    # inherits the image's CLAUDE_CONFIG_DIR between two tasks).
    if chosen is not None and (chosen.get("by_command_line") or not (seen and seen.get("by_command_line"))):
        if container_id not in _HARNESS_SEEN and len(_HARNESS_SEEN) >= _HARNESS_SEEN_MAX:
            _HARNESS_SEEN.pop(next(iter(_HARNESS_SEEN)))
        _HARNESS_SEEN[container_id] = {key: chosen.get(key)
                                       for key in ("pid", "cmdline", "env", "cwd", "by_command_line")}
    seen = _HARNESS_SEEN.get(container_id)
    return {**seen, "root": root} if seen else None


def mode_attributes(
    context: dict[str, Any],
    payload: dict[str, Any],
    answered: Callable[..., dict[str, Any]],
    blind: Callable[..., dict[str, Any]],
    existing: dict[str, Any] | None = None,
    **builders: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """The bundle attributes a scan mode fills its own way, replacing the
    generic ones: pod mode's deployment, owner and agent_instance, and the
    harness fields its profile fills; a docker scan's DOCKER_HARNESS_FIELDS.
    `existing` is the bundle's attributes so far: a harness profile's value
    fills a field only where the scanner observed nothing itself, and is
    merged into what it declared. A self scan's is skills_inventory alone,
    with the SKILL.md skills in its own environment."""
    shapers = {"mcp_inventory_entries": mcp_inventory_entries, "normalize_skill": normalize_skill,
               "merge_skill_lists": merge_skill_lists, "url_host": url_host, "redact_url": redact_url}
    if context.get("mode") == "docker":
        # DR-324: the MCP servers and model endpoint the agent's harness
        # declares, and (DR-389) its SKILL.md skills, read with its profile
        # through the container's root.
        subject = context.get("harness_subject")
        if not subject:
            return {}
        return _pod_mode().harness_attributes(
            {**context, "subject": subject, "config_paths": []},
            {"answered": answered, "blind": blind, **builders},
            existing=existing or {}, shapers=shapers, only=DOCKER_HARNESS_FIELDS,
            keep_answered=("inference_endpoint",))
    if context.get("mode") == "self":
        # DR-389: before this a self scan listed SKILL.md skills only from
        # --skills-file, so one run before the agent starts had fewer skills
        # than the docker or pod scan of the same agent afterwards.
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = None
        return _pod_mode().self_skills_attribute(
            context, cwd, {"answered": answered, "blind": blind, **builders}, existing or {}, shapers)
    if not is_pod_mode(context):
        return {}
    return _pod_mode().bundle_attributes(context, payload, answered, blind, existing=existing or {},
                                         shapers=shapers, **builders)


def docker_inspect(container: str) -> dict[str, Any]:
    output = run_command(["docker", "inspect", container], timeout=5.0)
    if not output:
        raise ScannerError(f"docker inspect failed for container: {container}")
    try:
        data = strict_json_loads(output)
    except json.JSONDecodeError as exc:
        raise ScannerError("docker inspect returned invalid JSON") from exc
    if not data:
        raise ScannerError(f"container not found: {container}")
    return data[0]


def _docker_inspect_json(cmd: list[str]) -> dict[str, Any] | None:
    """One `docker inspect`-shaped object, or None when Docker can't answer."""
    output = run_command(cmd, timeout=5.0)
    try:
        data = strict_json_loads(output) if output else None
    except json.JSONDecodeError:
        return None
    return data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else None


def docker_host_socket() -> tuple[str, ...]:
    """The host socket this scan talks to Docker through, when it's a Unix
    one: a container that mounts it can drive the same daemon (DR-207)."""
    host = os.environ.get("DOCKER_HOST") or ""
    if host.startswith("unix://"):
        path = re.sub(r"/+", "/", host[len("unix://"):]).rstrip("/")
        return (path,) if path.startswith("/") else ()
    return ()


def collect_egress_containment(inspect: dict[str, Any]) -> dict[str, Any]:
    """The inspect output `egress_containment.classify` reads beyond the
    target's own: the network-namespace owner, each attached network, and
    each internal network's other containers (DR-207)."""
    import evidence_bundle  # lazy: breaks the import cycle

    egress = evidence_bundle._sibling("egress_containment")
    inputs = egress.collect_inputs(
        inspect,
        lambda ref: _docker_inspect_json(["docker", "container", "inspect", ref]),
        lambda ref: _docker_inspect_json(["docker", "network", "inspect", ref]),
    )
    # DR-266: the sandbox's allow-list, as `railmon openshell` last read it
    # from OpenShell (its RAIL_OPENSHELL_POLICY_FILE); none without one.
    inputs["openshell_policy"] = egress.read_policy_file(os.environ.get("RAIL_OPENSHELL_POLICY_FILE"))
    inputs["now"] = time.time()
    return inputs


# What `docker exec` puts in front of the container's own Env (moby's
# CreateDaemonEnvironment), and the HOME runc adds from the exec user's
# passwd entry when Env has none.
DOCKER_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def container_root(container_id: str | None, pid: Any) -> tuple[str | None, str | None]:
    """/proc/<pid>/root of the container's main process, the way the scan
    reads the agent's files without running anything in its container
    (DR-300), or None and why not.

    The pid is the host's (State.Pid), so it names the container only when
    the scan shares the host's process namespace (compose's `pid: host`);
    the process's cgroup must name the container, or the scan would read
    some other process's files. Reading another user's root also takes
    CAP_SYS_PTRACE."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None, "the container is not running"
    proc = _agent_process().PROC_DIR / str(pid)
    cgroup = read_text(proc / "cgroup")
    if not container_id or not cgroup or container_id not in cgroup:
        return None, ("the container's process is not visible here "
                      "(the scan needs the host's process namespace)")
    root = proc / "root"
    try:
        os.listdir(root)
    except OSError:
        return None, "the container's root can't be read (the scan needs CAP_SYS_PTRACE)"
    return str(root), None


def _passwd_entries(root: str, path: str) -> list[list[str]]:
    text = _agent_process().read_in_root(Path(root), path) or ""
    return [line.split(":") for line in text.splitlines() if line and not line.startswith("#")]


def exec_user(root: str | None, spec: str | None) -> dict[str, Any] | None:
    """The user `docker exec` runs as: Config.User resolved in the
    container's own /etc/passwd and /etc/group, as runc resolves it (name or
    uid, then an optional group). None when the root can't be read, or when
    runc would refuse the user (a name or group the container doesn't know)."""
    if not root:
        return None
    user_part, _, group_part = (spec or "").partition(":")
    user: dict[str, Any] = {"name": None, "uid": 0, "gid": 0, "home": "/"}
    if not user_part:
        user_part = "0"
    entry = next((e for e in _passwd_entries(root, "/etc/passwd")
                  if len(e) >= 6 and (e[0] == user_part or (user_part.isdigit() and e[2] == user_part))), None)
    if entry is not None:
        user.update(name=entry[0], uid=int(entry[2]) if entry[2].isdigit() else 0,
                    gid=int(entry[3]) if entry[3].isdigit() else 0, home=entry[5] or "/")
    elif user_part.isdigit():
        user["uid"] = int(user_part)
    else:
        return None
    if group_part:
        group = next((e for e in _passwd_entries(root, "/etc/group")
                      if len(e) >= 3 and (e[0] == group_part or (group_part.isdigit() and e[2] == group_part))), None)
        if group is not None and group[2].isdigit():
            user["gid"] = int(group[2])
        elif group_part.isdigit():
            user["gid"] = int(group_part)
        else:
            return None
    return user


def exec_environment(config: dict[str, Any], user: dict[str, Any] | None) -> dict[str, str]:
    """The environment `docker exec <container> env` printed, built from
    inspect and the exec user instead of running it (DR-300)."""
    env = {"PATH": DOCKER_DEFAULT_PATH}
    if config.get("Hostname"):
        env["HOSTNAME"] = str(config["Hostname"])
    env.update(parse_env_lines("\n".join(config.get("Env") or [])))
    if "HOME" not in env and user is not None:
        env["HOME"] = user["home"]
    return env


def collect_docker_context(container: str) -> dict[str, Any]:
    inspect = docker_inspect(container)
    config = inspect.get("Config") or {}
    state = inspect.get("State") or {}
    name = str(inspect.get("Name") or "").lstrip("/") or container
    # Nothing is run in the agent's container (DR-300): what `docker exec`
    # used to print comes from inspect and the container's own files, read
    # through its root, so the scan needs no write access to Docker.
    root, root_problem = container_root(inspect.get("Id"), state.get("Pid"))
    user = exec_user(root, config.get("User"))
    env = exec_environment(config, user)
    hostname = first_nonempty(config.get("Hostname"), name)
    cmd_parts = [str(config.get("Entrypoint") or ""), str(config.get("Cmd") or ""), str(inspect.get("Path") or "")]
    return {
        "mode": "docker",
        "env": env,
        "hostname": hostname,
        "image": config.get("Image"),
        "container_name": name,
        "container_id": inspect.get("Id"),
        "proc1_cmdline": redact_cmdline(" ".join(cmd_parts)),
        "docker_inspect": inspect,
        "docker_state_pid": state.get("Pid"),
        "container_root": root,
        "container_root_problem": root_problem,
        "exec_user": user,
        "egress_inputs": collect_egress_containment(inspect),
        "harness_subject": docker_harness_subject(inspect.get("Id"), root),
    }


def detect_sandbox_type(context: dict[str, Any], explicit: str | None = None) -> str:
    env = settings_env(context)
    sandbox = normalize_sandbox_type(
        first_nonempty(
            explicit,
            env.get("RAIL_SANDBOX_TYPE"),
            env.get("SANDBOX_TYPE"),
        )
    )
    if sandbox:
        return sandbox

    markers = " ".join(
        str(value or "")
        for value in (
            context.get("image"),
            context.get("container_name"),
            context.get("hostname"),
            context.get("proc1_cmdline"),
            env.get("NEMOCLAW_HOME"),
            env.get("OPENCLAW_HOME"),
        )
    ).lower()

    if is_pod_mode(context):
        # The runtime (gVisor or not) is the manifest's to say through
        # RAIL_SANDBOX_TYPE; without it, all a pod is known to be is a pod.
        return "kubernetes"
    if "nemoclaw" in markers or "openshell" in markers:
        return "nemo_claw"
    if "openclaw" in markers or Path("/home/node/.openclaw").exists():
        return "openclaw"
    if context["mode"] == "docker" or in_container():
        return "docker_container"
    return "bare_metal"


def parse_os_release(text: str | None = None) -> dict[str, str]:
    if text is None:
        text = read_text(Path("/etc/os-release"))
    if not text:
        return {}
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.lower()] = value.strip().strip('"')
    return result


def runtime_versions() -> dict[str, str]:
    """The scanner's own runtimes, for a scan of the environment it runs in.
    A scan of a container or another process reads them from its files
    instead (agent_process.runtime_versions), never running them there."""
    commands = {
        "python": ["python3", "--version"],
        "node": ["node", "--version"],
        "openclaw": ["openclaw", "--version"],
        "claude": ["claude", "--version"],
    }
    versions: dict[str, str] = {}
    for name, cmd in commands.items():
        output = run_command(cmd, timeout=3.0)
        if output:
            versions[name] = output.splitlines()[0]
    return versions


def primary_runtime(runtimes: dict[str, str]) -> str | None:
    for name in ("openclaw", "claude", "node", "python"):
        if name in runtimes:
            return runtimes[name]
    return None


def collect_system_info(context: dict[str, Any], model_source: str, capture_files: list[Path]) -> dict[str, Any]:
    uname = None
    if context["mode"] == "docker":
        # A container runs on the host's kernel: `uname -srm` in it printed
        # the scanner's own sysname and release. The machine is the image's:
        # an emulated amd64 agent on an arm64 host printed x86_64.
        own = os.uname()
        machine = container_machine(context.get("container_root")) or own.machine
        uname = f"{own.sysname} {own.release} {machine}"
    if not uname:
        uname = " ".join(platform.uname())

    if context["mode"] == "docker":
        # Read through the container's root, never run there (DR-300). No
        # root, no values: "" rather than None, which reads the scanner's own.
        root = context.get("container_root")
        os_release_text = read_container_file(root, "/etc/os-release") or ""
        machine_id_hash = hash_identifier(read_container_file(root, "/etc/machine-id", 256))
        runtimes = _agent_process().runtime_versions(Path(root), context["env"]) if root else {}
    elif "subject" in context:
        # The scan describes another process: its own files, read through its
        # root, never the scanner's, and its runtimes read rather than run.
        subject = context["subject"] or {}
        # "" rather than None: parse_os_release(None) reads the scanner's own.
        os_release_text = subject.get("os_release") or ""
        machine_id_hash = hash_identifier(subject.get("machine_id"))
        runtimes = dict(subject.get("runtimes") or {})
    else:
        os_release_text = None
        machine_id_hash = hash_identifier(read_text(Path("/etc/machine-id"), max_bytes=256))
        runtimes = runtime_versions()
    info: dict[str, Any] = {
        "os": platform.system(),
        "os_release": parse_os_release(os_release_text),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "uname": uname,
        "runtime": primary_runtime(runtimes),
        "runtimes": runtimes,
        "hostname": context.get("hostname"),
        "fqdn": socket.getfqdn(),
        "machine_id_sha256": machine_id_hash,
        "container": {
            # A pod's agent is in a container by definition: no need to ask the
            # scanner's own cgroup.
            "is_container": context["mode"] == "docker" or is_pod_mode(context) or in_container(),
            "id": context.get("container_id"),
            "name": context.get("container_name"),
            "image": context.get("image"),
            "host_pid": context.get("docker_state_pid"),
        },
        # The scanned process's, not the scanner's: in pod mode the agent's pid,
        # and no cwd (the sidecar's own would be a false fact about the agent).
        "process": {
            "pid": (context.get("subject") or {}).get("pid") if "subject" in context else os.getpid(),
            "proc1_cmdline": context.get("proc1_cmdline"),
            "cwd": None if "subject" in context else str(Path.cwd()),
        },
        "model_source": model_source,
        "capture_files": [str(path) for path in capture_files],
        "environment_keys": safe_env_keys(context["env"]),
    }
    return drop_none(info)


def git_config_value(key: str) -> str | None:
    return run_command(["git", "config", "--global", "--get", key], timeout=1.0)


def collect_user_info(context: dict[str, Any], owner: str, owner_source: str) -> dict[str, Any]:
    env = context["env"]
    username = first_nonempty(env.get("USER"), env.get("LOGNAME"))
    if not username:
        try:
            username = getpass.getuser()
        except Exception:
            username = None

    user_info: dict[str, Any] = {
        "owner": owner,
        "owner_source": owner_source,
        "username": username,
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "gid": os.getgid() if hasattr(os, "getgid") else None,
        "home": env.get("HOME"),
    }
    if "subject" in context:
        # The user the scanned process runs as, not the scanner's.
        subject = context["subject"] or {}
        user_info.update(username=subject.get("username"), uid=subject.get("uid"),
                         gid=subject.get("gid"), home=subject.get("home"))
    # The sidecar's own git identity says nothing about the agent beside it.
    if not is_pod_mode(context):
        user_info["git_user_name"] = git_config_value("user.name")
        user_info["git_user_email"] = git_config_value("user.email")

    if context["mode"] == "docker" and context.get("container_name"):
        # Who `docker exec` ran as: Config.User in the container's own
        # passwd and group files (DR-300). `id -un` printed nothing for a uid
        # with no name.
        user = context.get("exec_user")
        if user is not None:
            user_info["container_username"] = user["name"]
            user_info["container_uid"] = str(user["uid"])
            user_info["container_gid"] = str(user["gid"])

    return drop_none(user_info)


def detect_owner(
    env: dict[str, str], explicit: str | None = None, pod: bool = False, sanitized: bool = False,
) -> tuple[str, str]:
    candidates = [
        ("cli", explicit),
        ("RAIL_OWNER", env.get("RAIL_OWNER")),
        ("GIT_AUTHOR_EMAIL", env.get("GIT_AUTHOR_EMAIL")),
        ("git user.email", git_config_value("user.email")),
        ("USER", env.get("USER")),
        ("LOGNAME", env.get("LOGNAME")),
    ]
    if pod or sanitized:
        # Only the flag and RAIL_OWNER. In a pod the rest name the sidecar
        # image's user. With sanitization on, which it is unless
        # RAIL_SANITIZE=off, the rest name a person, by a git email or a
        # login, and the owner is the one label that would carry that off
        # the host.
        candidates = candidates[:2]
    for source, value in candidates:
        if value and value.strip():
            return value.strip(), source
    return "unknown", "fallback"


def default_config_paths(env: dict[str, str]) -> list[Path]:
    paths: list[Path] = []
    home = env.get("HOME")
    if home:
        paths.append(Path(home) / ".openclaw")
        paths.append(Path(home) / ".config" / "openclaw")
    paths.append(Path("/home/node/.openclaw"))
    paths.append(Path.cwd() / ".openclaw")
    return paths


def read_mcp_inventory(path: Path) -> list[dict[str, Any]]:
    """MCP servers as inventory: name, how it is reached, and the transport.

    The skills view of the same file describes what an agent can *do*; this one
    describes what it can *reach*, which is the dimension the scorer weighs.
    """
    data = load_json_file(path)
    if not isinstance(data, dict):
        return []
    return mcp_inventory_entries(data.get("mcpServers"), path.name)


def mcp_inventory_entries(servers: Any, source: str) -> list[dict[str, Any]]:
    """An mcpServers object as inventory entries (read_mcp_inventory's shape),
    for any reader that has one: a .mcp.json, or a harness's own config read
    by its profile (gke/sidecar/harness/)."""
    if not isinstance(servers, dict):
        return []
    inventory: list[dict[str, Any]] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        # An operator-chosen nickname, but this file is persisted and shipped
        # to a scorer the same as a skill's name/description, so it gets the
        # treatment `normalize_skill` gives those and a skill's `server`:
        # redacted, then stripped. Spelled alike, a declared server and its
        # skills join (Rail Center's capture plan joins them, DR-295); a key
        # that is empty once stripped names nothing and is left out, as a
        # skill with no name is.
        declared = first_nonempty(redact_text(str(name)))
        if not declared:
            continue
        url = spec.get("url")
        command = spec.get("command")
        inventory.append(
            {
                "name": declared,
                # The executable, not its arguments: an MCP server is routinely
                # launched with `--token …` on the command line, and this file is
                # persisted and shipped to a scorer.
                "command": command_basename(command),
                "url": redact_url(url) if isinstance(url, str) else None,
                "transport": "http" if url else ("stdio" if command else "unknown"),
                "source": source,
                # Which of the server's tools the agent may use (DR-218):
                # widening the allow list changes what it can do.
                "include_tools": mcp_tool_list(server_tool_rule(spec, "include")),
                "exclude_tools": mcp_tool_list(server_tool_rule(spec, "exclude")),
            }
        )
    return inventory


# How an MCP server's config spells its tool allow and deny lists: Claude
# Code's and Gemini CLI's includeTools/excludeTools, Codex CLI's
# enabled_tools/disabled_tools, and Hermes Agent's tools: {include, exclude}.
SERVER_TOOL_RULE_KEYS = {
    "include": ("includeTools", "include_tools", "enabled_tools", "enabledTools"),
    "exclude": ("excludeTools", "exclude_tools", "disabled_tools", "disabledTools"),
}


def server_tool_rule(spec: dict[str, Any], rule: str) -> Any:
    """A server's include or exclude list as its config spells it (the first
    of SERVER_TOOL_RULE_KEYS present, else tools.include/tools.exclude), or
    None when it has none."""
    for key in SERVER_TOOL_RULE_KEYS[rule]:
        if key in spec:
            return spec[key]
    tools = spec.get("tools")
    return tools.get(rule) if isinstance(tools, dict) else None


def mcp_tool_list(value: Any) -> list[str] | None:
    """A server's include or exclude list (server_tool_rule), as a sorted set of tool names.

    None when the config has no such list, which means no restriction and is
    not the same as an empty one; a value that is not a list of names is not
    turned into one. The order and repeats in the file are not part of what
    the agent may call, so they are not kept: reordering is not drift. A name
    is shipped like the server's, so key-shaped text is redacted.
    """
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return sorted({redact_text(item) for item in value})


# The per-server env convention confirmed by Kyle Liwanag for the GCP estate
# behind DR-123 (`compose.agent-zone.yml`): one MCP server per agent, named and
# located by a pair of env vars rather than a `.mcp.json` on disk.
ENV_MCP_NAME_KEY = "AGENT_MCP_NAME"
ENV_MCP_URL_KEY = "AGENT_MCP_URL"


def read_mcp_inventory_from_env(env: dict[str, str]) -> list[dict[str, Any]]:
    """The single env-declared MCP server as inventory, mirroring `read_mcp_inventory`.

    An estate with no `.mcp.json` at all still declares its one server this way
    (`AGENT_MCP_NAME`/`AGENT_MCP_URL`); without this the file-derived inventory is
    silently empty and a scan reports the agent as having no tools.
    """
    # Spelled as mcp_inventory_entries spells a config's key (DR-295).
    name = first_nonempty(redact_text(env.get(ENV_MCP_NAME_KEY) or ""))
    url = env.get(ENV_MCP_URL_KEY)
    if not name or not url:
        return []
    return [
        {
            "name": name,
            "command": None,
            "url": redact_url(url),
            "transport": "http",
            "source": "environment",
            "include_tools": None,
            "exclude_tools": None,
        }
    ]


def collect_mcp_inventory(mcp_configs: list[Path], env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Every declared MCP server, config-file and env sources combined.

    Deduped on (name, url) rather than name alone: DR-106 already fixed a
    silent-drop-on-name-collision bug one function over (`collect_skills`,
    where two independent servers commonly share a tool name) by merging
    instead of dropping. An inventory entry has no comparable merge — but
    keying on (name, url) means a real duplicate (same server, same URL,
    seen twice — e.g. an onboarded agent whose env vars and `.mcp.json` both
    describe it) still collapses to one entry, while two servers that only
    happen to share a name keep both, instead of one silently vanishing.
    """
    inventory: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    entries = [entry for path in mcp_configs if path.exists() for entry in read_mcp_inventory(path)]
    for entry in [*entries, *read_mcp_inventory_from_env(env or {})]:
        key = (entry["name"], entry["url"])
        if key in seen:
            continue
        seen.add(key)
        inventory.append(entry)
    return inventory


def read_mcp_config(
    path: Path,
    *,
    send_headers: bool = True,
    schemas: list[dict[str, Any]] | None = None,
    skip: frozenset[str] = frozenset(),
    home: str | None = None,
) -> list[dict[str, Any]]:
    """Skills for each server in an MCP config's mcpServers; a server named
    in `skip` is left to whoever probes it instead (RC-531: the harness
    profile's declaration of the same name). Its tool_schemas entries name
    the file itself (`config_origin`), `home` read as `~`."""
    data = load_json_file(path)
    if not isinstance(data, dict):
        return []
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return []

    skills: list[dict[str, Any]] = []
    origin = config_origin(path, home)
    for name, spec in servers.items():
        if isinstance(spec, dict) and str(name) not in skip:
            skills.extend(mcp_server_skills(str(name), spec, path.name, send_headers=send_headers, schemas=schemas,
                                            origin=(origin, "file")))
    return skills


def config_origin(path: Path, home: str | None) -> str:
    """Where an MCP config file is, as tool_schemas names a copy's origin
    (DR-294): the path, with the agent's HOME as `~`, so `./.mcp.json` and
    `~/.mcp.json` are two sources rather than one `.mcp.json`, and a home
    folder's user name isn't shipped with it. A path outside that HOME
    (--mcp-config, or the scan's own working directory) is shipped as it is,
    as scanned_roots already ships it. Redacted like a server's name."""
    text = str(path)
    if home and home.strip("/"):
        prefix = home.rstrip("/")
        if text == prefix or text.startswith(prefix + "/"):
            text = "~" + text[len(prefix):]
    return redact_text(text)


# A query parameter whose name says it carries a credential (RC-531).
CREDENTIAL_PARAM_RE = re.compile(r"key|token|secret|passw|auth|sig|session|credential|code", re.IGNORECASE)


def url_carries_credential(url: str) -> bool:
    """Whether an MCP server's URL holds something the sidecar must not
    send (RC-531): userinfo, a query parameter named like a credential or
    holding a key-shaped value, or a path segment that could be a key (as
    redact_url judges it, or already `[redacted]`). Pod mode doesn't probe
    such a URL: the agent's credential would go out in it, which the sidecar
    never sends, so the server is reported as needing one. A harness
    profile's URLs arrive whole too (read_declared_mcp_servers), so both
    are judged the same way."""
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return False  # the probe can't ask it either way; it reads as unreachable
    if parts.username or parts.password:
        return True
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if CREDENTIAL_PARAM_RE.search(key) or REDACTED_SEGMENT in value or is_secret_token(value) \
                or looks_like_secret_segment(value):
            return True
    # The key test reads the path as redact_url does (DR-334), so a key spelled
    # with escapes is caught; the marker test reads it as written.
    return REDACTED_SEGMENT in parts.path or any(
        redact_path_segment(segment) == REDACTED_SEGMENT
        for segment in normalize_path(parts.path).split("/") if segment
    )


def read_mcp_config_from_env(
    env: dict[str, str], *, send_headers: bool = True, schemas: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Skills for the single env-declared MCP server, mirroring `read_mcp_config`.
    `send_headers` False (pod mode) applies the same credential check to its
    URL: in pod mode `env` is the agent's own environment."""
    name = env.get(ENV_MCP_NAME_KEY)
    url = env.get(ENV_MCP_URL_KEY)
    if not name or not url:
        return []
    return mcp_server_skills(name, {"url": url}, "environment", send_headers=send_headers, schemas=schemas,
                             origin=("environment", "environment"))


def mcp_server_skills(
    name: str,
    spec: dict[str, Any],
    source_label: str,
    *,
    send_headers: bool = True,
    schemas: list[dict[str, Any]] | None = None,
    origin: tuple[str, str] | None = None,
    probe: Callable[..., tuple[Any, ...]] | None = None,
) -> list[dict[str, Any]]:
    """One skill per tool a reachable MCP server declares.

    The scanner never asked a server what it exposes before this; it
    synthesized one skill per *configured* server instead. That makes the
    comparison DSC.G2 exists for impossible later without re-scanning an
    estate that has already changed, so a server that declares three tools
    now arrives as three skills, each carrying the tool's own description —
    and a server this cannot reach or authenticate to is still recorded, as
    unreachable, rather than dropped from the inventory silently.

    Every skill says how its server answered, in `reachability` (DR-293):
    a reader of the inventory can then tell a tool the server doesn't have
    from a server RailMon couldn't ask. A tool is `reached`; a server entry
    is why its tools aren't listed. `tools_truncated` marks the tools of a
    server whose list was cut at MCP_TOOLS_MAX or MCP_TOOLS_PAGES.

    `send_headers` False (pod mode, RC-511) probes without the config's
    `headers`: the sidecar never presents the agent's credential, and a
    server that needs one answers 401 or 403, `auth_refused`. `schemas`, when
    given, gets this server's `tool_schema_server` entry from the same probe,
    under `origin` (its source and TOOL_SCHEMA_SOURCE_KINDS kind, DR-294;
    `source_label` as a file when not given). `probe` (RC-512) asks the
    server in place of `probe_mcp_server`: pod mode's ProbePool
    (gke/sidecar/probe_pool.py), which runs the scan's probes four at a time.
    """
    schema_source, schema_kind = origin or (str(source_label), "file")
    endpoints = dedupe(
        redact_url(value) or UNPARSEABLE for value in collect_strings(spec) if value.startswith(("http://", "https://"))
    )
    url = spec.get("url")
    if isinstance(url, str) and url:
        request = mcp_probe_request(spec, send_headers=send_headers)
        deadline_exceeded = False
        if request is None:
            # RC-531: a credential in the URL is still the agent's credential.
            tools, reachability, truncated = None, "auth_refused", False
        else:
            # RC-512: `probe` is the scan's probe pool in pod mode, which
            # answers a probe still running at the scan's deadline as
            # unreachable, with a fourth element saying so.
            result = (probe or probe_mcp_server)(*request)
            tools, reachability, truncated = result[:3]
            deadline_exceeded = len(result) > 3 and bool(result[3])
        if schemas is not None:
            schemas.append(tool_schema_server(name, schema_source, endpoints, reachability, tools, truncated,
                                              source_kind=schema_kind, deadline_exceeded=deadline_exceeded))
        if tools is None:
            return [unreachable_mcp_skill(name, source_label, endpoints, "unreachable", reachability)]
        result: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tool_name = first_nonempty(str(tool.get("name") or ""))
            if not tool_name:
                continue
            description = first_nonempty(redact_text(str(tool.get("description") or "")))
            result.append(
                {
                    "name": tool_name,
                    # Not the config's path: Rail Center keys its cache and
                    # its model prompt on the description, so the same tool
                    # read from two paths would be two (DR-295).
                    "description": description or f"tool declared by {name}",
                    "destination_endpoints": endpoints,
                    "source_type": "mcp_config",
                    "entry": "tool",
                    "server": name,
                    "reachability": "reached",
                    **({"tools_truncated": True} if truncated else {}),
                    **tool_schema_fields(tool),
                }
            )
        return result or [
            unreachable_mcp_skill(name, source_label, endpoints, "reachable, declares no tools", "declares_none")
        ]

    command = spec.get("command")
    reached = command_basename(command)
    if schemas is not None:
        schemas.append(tool_schema_server(
            name, schema_source, endpoints, "not_probed_stdio" if reached else "unreachable", None, False,
            source_kind=schema_kind,
        ))
    if not reached:
        return [unreachable_mcp_skill(name, source_label, endpoints, "unreachable", "unreachable")]
    return [
        {
            "name": name,
            "description": f"MCP server configured via {source_label}: {reached}",
            "destination_endpoints": endpoints,
            "source_type": "mcp_config",
            "entry": "server",
            "server": name,
            "reachability": "not_probed_stdio",
        }
    ]


def mcp_probe_request(spec: dict[str, Any], *, send_headers: bool = True) -> tuple[str, dict[str, str] | None] | None:
    """What `mcp_server_skills` would send to an MCP server: its URL and the
    headers it carries, or None when it would ask nothing (no URL, or in pod
    mode a URL that carries the agent's credential, RC-531). The probe pool
    (RC-512) starts a server's probe from this, so it asks exactly what the
    sequential probe would."""
    url = spec.get("url")
    if not isinstance(url, str) or not url:
        return None
    if not send_headers and url_carries_credential(url):
        return None
    headers = spec.get("headers") if send_headers else None
    headers = {str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) else None
    return url, headers


def unreachable_mcp_skill(
    name: str, source_label: str, endpoints: list[str], reason: str, reachability: str
) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"MCP server configured via {source_label}: {reason}",
        "destination_endpoints": endpoints,
        "source_type": "mcp_config",
        "entry": "server",
        "server": name,
        "reachability": reachability,
    }


# One JSON-RPC call, connection to last byte of the body.
MCP_PROBE_TIMEOUT_SECONDS = 3.0
MCP_PROTOCOL_VERSION = "2025-06-18"
# How far tools/list's pagination is followed (DR-293). Past either bound the
# rest of the list is not read and the server's tools say tools_truncated.
# The tool bound is Rail Center's default bound on a registration's skills
# (MAX_PAYLOAD_LIST_ITEMS, 200): one server can't usefully declare more.
MCP_TOOLS_PAGES = 20
MCP_TOOLS_MAX = 200
# What a server's answers may cost the sidecar (256 Mi), rail review of RC-512.
# Bytes alone don't bound memory: a body of tiny elements (`[{},{},...]`)
# parses to many times its size (8 MiB of them is about 400 MB of objects).
# So every response is also held to a count of JSON elements, taken from its
# bytes before parsing (json_element_count), per response, per server across
# its pages, and per scan across every server, whose results are all kept
# until the bundle is built. A response past any of them is not parsed: the
# first page so cut makes the server unreachable, a later one cuts its list
# (tools_truncated). Only one JSON body is parsed at a time
# (_JSON_PARSE_LOCK): parsing holds the GIL anyway, so the pool loses no
# speed, and the peak is one parse, not four.
MCP_RESPONSE_MAX_BYTES = 4 * 1024 * 1024
MCP_RESPONSE_MAX_ELEMENTS = 200_000
MCP_SERVER_MAX_ELEMENTS = 300_000
MCP_SCAN_MAX_ELEMENTS = 600_000
_JSON_PARSE_LOCK = threading.Lock()


def json_element_count(body: bytes) -> int:
    """An upper bound on the JSON elements `body` parses to: its `{`, `[`
    and `,` bytes, counted in C. A string holding them counts too, so this
    never undercounts what the parser builds."""
    return body.count(b"{") + body.count(b"[") + body.count(b",")


class JsonElementBudget:
    """A count of JSON elements left to parse, shared between threads."""

    def __init__(self, limit: int) -> None:
        self.remaining = limit
        self._lock = threading.Lock()

    def take(self, count: int) -> bool:
        with self._lock:
            if count > self.remaining:
                self.remaining = 0  # spent: what follows from the same source is not parsed either
                return False
            self.remaining -= count
            return True


def probe_mcp_tools(
    url: str, headers: dict[str, str] | None, timeout: float = MCP_PROBE_TIMEOUT_SECONDS
) -> list[dict[str, Any]] | None:
    """Every tool a live MCP server declares, or `None` if it could not be
    asked: `probe_mcp_server`'s tools alone."""
    return probe_mcp_server(url, headers, timeout)[0]


def probe_mcp_server(
    url: str, headers: dict[str, str] | None, timeout: float = MCP_PROBE_TIMEOUT_SECONDS,
    *, scan_budget: JsonElementBudget | None = None, opener: Any = None,
) -> tuple[list[dict[str, Any]] | None, str, bool]:
    """The tools a live MCP server declares, how it answered, and whether
    the list was cut short: `(tools, reachability, truncated)`.

    `tools` is None when it could not be asked, and `reachability` then says
    why: `auth_refused` for a 401 or 403 (the config's credential, if any,
    was not accepted), else `unreachable`. A listed server is `reached`.

    Speaks only the Streamable HTTP messages this needs: `initialize` to
    open a session (some servers require the session id it returns on every
    later call; stateless ones ignore it either way), then `tools/list`,
    following `nextCursor` for at most MCP_TOOLS_PAGES pages and
    MCP_TOOLS_MAX tools; a list cut at either bound, or by a later page
    failing, is `truncated`. Never raises — an agent's configured MCP server
    is untrusted input the scan must survive, and a probe failure is
    recorded as unreachable, not fatal to the rest of the scan.

    Only ever `http(s)://`. `urllib` also has a handler for `file://`, and it
    does not care that this sends a POST body: a config entry of
    `"url": "file:///etc/shadow"` would otherwise make the scanner read it and
    try to parse it as a tools/list response, which is a local file read this
    function must never become.

    Every response is held to MCP_RESPONSE_MAX_BYTES and to JSON element
    budgets: its own, this server's (MCP_SERVER_MAX_ELEMENTS across its
    pages) and, when given, the scan's (`scan_budget`, shared by every
    server the pool asks), so no server can make the sidecar build more
    objects than those bound.

    `opener` is what it asks through: in pod mode, one under the agent's
    trust and route (gke/sidecar/probe_net.py, RC-619), with _NoRedirect;
    else _MCP_OPENER.

    An `http://` server that gives no usable answer (anything but a 401 or
    403) is asked once more at the same URL over https (DR-378): a proxy
    such as RailGuard's may upgrade the agent's own calls to HTTPS, and
    the server then accepts nothing else. What the https ask reached, or
    refused, is the answer; if it reached nothing either, the http one is.
    """
    if not url.startswith(("http://", "https://")):
        return None, "unreachable", False
    answer = _probe_mcp_server_at(url, headers, timeout, scan_budget, opener)
    if answer[0] is None and answer[1] == "unreachable" and url.startswith("http://"):
        upgraded = _probe_mcp_server_at("https://" + url[len("http://"):], headers, timeout, scan_budget, opener)
        if upgraded[0] is not None or upgraded[1] != "unreachable":
            return upgraded
    return answer


def _probe_mcp_server_at(
    url: str, headers: dict[str, str] | None, timeout: float,
    scan_budget: JsonElementBudget | None, opener: Any,
) -> tuple[list[dict[str, Any]] | None, str, bool]:
    """`probe_mcp_server`'s probe of one http(s) URL, as it is written."""
    budgets = tuple(budget for budget in (JsonElementBudget(MCP_SERVER_MAX_ELEMENTS), scan_budget) if budget)
    base_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **(headers or {}),
    }
    init_result, response_headers, status = mcp_rpc_call(
        url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "datrail-railmon-scanner", "version": "1"},
            },
        },
        base_headers,
        timeout,
        budgets,
        opener,
    )
    if init_result is None:
        return None, mcp_failure_reachability(status), False

    call_headers = dict(base_headers)
    session_id = response_headers.get("Mcp-Session-Id")
    if session_id:
        call_headers["Mcp-Session-Id"] = session_id

    tools: list[Any] = []
    cursor: Any = None
    for page in range(MCP_TOOLS_PAGES):
        params = {"cursor": cursor} if cursor is not None else {}
        list_result, _, status = mcp_rpc_call(
            url, {"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params}, call_headers, timeout,
            budgets, opener,
        )
        page_tools = list_result.get("tools") if list_result is not None else None
        if not isinstance(page_tools, list):
            if page == 0:
                return None, mcp_failure_reachability(status), False
            return tools, "reached", True
        tools.extend(page_tools)
        if len(tools) > MCP_TOOLS_MAX:
            return tools[:MCP_TOOLS_MAX], "reached", True
        cursor = list_result.get("nextCursor")
        if not isinstance(cursor, str) or not cursor:
            return tools, "reached", False
    return tools, "reached", True


def mcp_failure_reachability(status: int | None) -> str:
    return "auth_refused" if status in (401, 403) else "unreachable"


def mcp_rpc_call(
    url: str, body: dict[str, Any], headers: dict[str, str], timeout: float,
    budgets: tuple[JsonElementBudget, ...] = (), opener: Any = None,
) -> tuple[dict[str, Any] | None, Any, int | None]:
    """One JSON-RPC round trip to an MCP endpoint.

    Returns the response's `result` object, its headers and its HTTP status,
    or `(None, {}, status)` on any failure: refused connection, timeout (no
    status), a non-2xx status, a body that isn't JSON or SSE-framed JSON, or
    a response with no `result`; and a body past MCP_RESPONSE_MAX_BYTES,
    past MCP_RESPONSE_MAX_ELEMENTS, or past what is left of any of
    `budgets`, which is never parsed.
    """
    req = Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    started = time.monotonic()
    try:
        # _MCP_OPENER follows no redirect: urllib reads a 3xx's whole body
        # before following it, past every bound below (rail review of RC-512),
        # and a POST it redirects becomes a GET with no body, which no MCP
        # server answers. A redirect is the HTTPError below, its body unread.
        with (opener or _MCP_OPENER).open(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            response_headers = resp.headers
            status = resp.status
            # `timeout` bounds the whole call, body included, not each read
            # alone: a server that drips its answer can't hold the probe past it.
            chunks: list[bytes] = []
            size = 0
            while size <= MCP_RESPONSE_MAX_BYTES:
                if time.monotonic() - started > timeout:
                    return None, {}, None
                chunk = resp.read1(min(64 * 1024, MCP_RESPONSE_MAX_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            body = b"".join(chunks)
            del chunks
    except HTTPError as exc:
        exc.close()  # a 3xx or an error status: its body is never read
        return None, {}, exc.code
    except (URLError, TimeoutError, OSError, ValueError, http.client.HTTPException):
        # HTTPException: a garbage status line, a truncated body or a bad
        # port in the URL. The server is untrusted; none of these may abort
        # the scan.
        return None, {}, None

    if len(body) > MCP_RESPONSE_MAX_BYTES:
        return None, {}, status  # not read on, and not parsed
    elements = json_element_count(body)
    if elements > MCP_RESPONSE_MAX_ELEMENTS or not all(budget.take(elements) for budget in budgets):
        return None, {}, status
    with _JSON_PARSE_LOCK:
        payload = parse_mcp_body(body.decode("utf-8", errors="replace"), content_type)
    del body
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        return None, {}, status
    return payload["result"], response_headers, status


def parse_mcp_body(raw: str, content_type: str) -> Any:
    if "text/event-stream" in content_type:
        for line in raw.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:") :].strip()
                break
        else:
            return None
    try:
        return strict_json_loads(raw)
    except json.JSONDecodeError:
        return None


def collect_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            result.extend(collect_strings(item))
        return result
    if isinstance(value, dict):
        result = []
        for item in value.values():
            result.extend(collect_strings(item))
        return result
    return []


def collect_skills(
    mcp_configs: list[Path],
    env: dict[str, str] | None = None,
    *,
    send_headers: bool = True,
    schemas: list[dict[str, Any]] | None = None,
    declared: dict[str, Any] | None = None,
    probe: Callable[..., tuple[Any, ...]] | None = None,
) -> list[dict[str, Any]]:
    """Every MCP skill across every config path, collisions of one server's
    same-named tool merged (two servers' stay apart: `server`, DR-264).

    Used to dedupe on name alone and drop the second match outright — safe
    while `name` was an operator-chosen server nickname, but this now reads
    one skill per *tool*, and two independent servers commonly expose a tool
    of the same name (`search`, `list_files`). Discarding the second would
    silently drop that server's reachability from the inventory. Reuses
    `merge_skill_lists`'s union of `destination_endpoints`, the same merge the
    final registration payload already relies on for the analogous collision
    between mcp- and skills-file-derived skills.

    `send_headers` and `schemas` as in `mcp_server_skills`: one probe per
    server feeds both skills_inventory and tool_schemas.

    `declared` (RC-531, pod mode) is the agent's harness profile's
    mcp_servers_declared result (pod_mode.declared_mcp_servers). Its servers
    are probed too, and a config file's server of the same name is left to
    it, so each is asked once and the harness's own declaration wins. When it
    is `exclusive` (Claude Code's managed-mcp.json), the harness loads those
    servers and no others, so they are the only ones probed. The servers, in
    order, are `mcp_probe_plan`'s; `probe` as in `mcp_server_skills`.
    """
    skills: list[dict[str, Any]] = []
    for name, spec, source_label, origin in mcp_probe_plan(mcp_configs, env, declared):
        skills.extend(mcp_server_skills(name, spec, source_label, send_headers=send_headers, schemas=schemas,
                                        origin=origin, probe=probe))
    return merge_skill_lists(skills)


def mcp_probe_plan(
    mcp_configs: list[Path], env: dict[str, str] | None = None, declared: dict[str, Any] | None = None
) -> list[tuple[str, dict[str, Any], str, tuple[str, str]]]:
    """Every MCP server `collect_skills` asks, in its order, as (name, spec,
    source label, origin), the origin being tool_schemas' source and its
    kind (DR-294: the file as `config_origin` names it, with HOME as `~`;
    `environment`; or the harness profile): each config file's mcpServers, then AGENT_MCP_NAME and
    AGENT_MCP_URL, then the harness profile's servers (RC-531), a file's or
    the environment's server of a profile server's name left to the profile,
    and only the profile's when it is exclusive. The probe pool and the spec
    prober (RC-512) read the same list, so all three ask the same servers."""
    profile_servers, label, exclusive = declared_servers(declared)
    plan: list[tuple[str, dict[str, Any], str, tuple[str, str]]] = []
    home = (env or {}).get("HOME")
    if not exclusive:
        for path in mcp_configs:
            if not path.exists():
                continue
            data = load_json_file(path)
            servers = data.get("mcpServers") if isinstance(data, dict) else None
            if isinstance(servers, dict):
                origin = (config_origin(path, home), "file")
                plan.extend((str(name), spec, path.name, origin) for name, spec in servers.items()
                            if isinstance(spec, dict) and str(name) not in profile_servers)
        name, url = (env or {}).get(ENV_MCP_NAME_KEY), (env or {}).get(ENV_MCP_URL_KEY)
        if name and url and name not in profile_servers:  # else the profile's, below
            plan.append((name, {"url": url}, "environment", ("environment", "environment")))
    # The generic reader's servers (an agent no profile matched) are its own
    # kind: no profile declared them.
    kind = "generic_reader" if label == "generic reader" else "harness_profile"
    plan.extend((name, spec, label, (label, kind)) for name, spec in profile_servers.items())
    return plan


def unread_mcp_config(declared: dict[str, Any] | None) -> dict[str, str] | None:
    """Why the harness profile couldn't read the agent's MCP config, when it
    couldn't (BLIND or FAILED), as {"reason", "note"}: tool_schemas with no
    server is then BLIND with that reason, not ABSENT, since "no server" was
    never established (RC-531, the design's failure-mode table)."""
    if not declared or declared.get("status") not in ("BLIND", "FAILED"):
        return None
    reason = declared.get("reason") or "NO_SOURCE_ACCESS"
    if reason in ("UNKNOWN_HARNESS", "NOT_COLLECTED_BY_PACK"):
        return None
    note = f"the {declared.get('harness') or 'harness'} profile couldn't read the MCP config"
    return {"reason": reason, "note": note + (f": {declared['note']}" if declared.get("note") else "")}


def declared_servers(declared: dict[str, Any] | None) -> tuple[dict[str, dict[str, Any]], str, bool]:
    """A harness profile's mcp_servers_declared result as the servers to
    probe ({name: spec}, only a value the profile found), the source label
    their skills carry, and whether the harness loads those alone."""
    if not declared or declared.get("status") not in ("ANSWERED", "PARTIAL"):
        return {}, "", False
    value = declared.get("value")
    servers = {str(name): spec for name, spec in value.items() if isinstance(spec, dict)} \
        if isinstance(value, dict) else {}
    harness = declared.get("harness") or "harness"
    label = "generic reader" if harness == "generic" else f"{harness} profile"
    return servers, label, bool(declared.get("exclusive"))


# A skill's source_type, a closed set (DR-264, Eason 2026-10-29): an MCP
# config's entry (mcp_config) or a skills file's (skills_config). Anything
# else, a skills file's own spelling included, is skills_config. Rail
# Center stores it in a Postgres enum (skill_source_type: skills_config,
# mcp_config, api_config), so a new value would fail the registration; an
# MCP entry says instead, in `entry`, whether it is a tool the server
# declared or a configured server RailMon could not list tools for (being
# unreachable, declaring none, or run as a command): a server, not a tool.
SKILL_SOURCE_TYPES = frozenset({"mcp_config", "skills_config"})
MCP_ENTRIES = frozenset({"tool", "server"})
# How an MCP skill's server answered the probe (DR-293), a closed set: a
# listed tool is `reached`; a server entry is `unreachable` (no answer, an
# error status, or a body that is not MCP), `auth_refused` (401 or 403),
# `declares_none` (reached, no tools) or `not_probed_stdio` (a `command`
# server, which the scan never starts). Ordered by what a merge of one
# skill read from two configs keeps: the first an entry has.
MCP_REACHABILITY = ("reached", "auth_refused", "unreachable", "declares_none", "not_probed_stdio")
# What an MCP server's skills say to make skills_inventory PARTIAL: some
# server's tools could not be listed.
MCP_UNREACHED = frozenset({"unreachable", "auth_refused"})
# Why a tool's inputSchema is not kept (DR-293), a closed set: past
# SKILL_SCHEMA_BYTES (per_tool_budget), past SKILL_SCHEMAS_BYTES with the
# others (bundle_budget), or nesting past SKILL_SCHEMA_DEPTH or holding a
# value JSON has no form for (unrepresentable). A tool that declares no
# schema carries neither.
SCHEMA_OMITTED_REASONS = frozenset({"per_tool_budget", "bundle_budget", "unrepresentable"})
# An MCP tool's inputSchema as kept, compact JSON with sorted keys: a larger
# one is left out rather than letting one server's tools crowd the bundle.
SKILL_SCHEMA_BYTES = 8192
# And all of them together, as the bundle renders them (pretty-printed, at
# the depth skills_inventory's value puts them: SKILL_SCHEMA_INDENT more
# spaces on each line), so one server with many tools can't push the bundle
# past RailDash's and Rail Center's 1 MiB bound and have every delivery
# refused. Past it, a skill's schema is left out, in merge_skill_lists'
# order, as an oversized one is.
SKILL_SCHEMAS_BYTES = 256 * 1024
SKILL_SCHEMA_INDENT = 12
SKILL_SCHEMA_DEPTH = 16
# The behaviour hints MCP's ToolAnnotations defines, kept when boolean.
MCP_ANNOTATION_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")


# The JSON Schema keywords that hold sample or fixed values, not schema: under
# a property named like a credential, every string in them is concealed.
SCHEMA_VALUE_KEYWORDS = frozenset({"default", "example", "examples", "const", "enum", "x-example"})
# A URL inside free text, any scheme (postgres://, redis://, https://). The
# scheme starts only where a scheme character doesn't precede it and is at
# most 32 characters, so a long run of letters with no :// costs one pass, not
# one pass per starting position (rail review: an unbounded scheme made a few
# hundred KB of letters take minutes, before any size check).
EMBEDDED_URL_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s\"'<>`]+")


# A port kept as written after redaction: a number, or a placeholder such as
# PORT or ${DB_PORT}. Anything else in the port's place is dropped.
URL_PORT_KEPT_RE = re.compile(r"[0-9]{1,5}|\$?\{?[A-Za-z_][A-Za-z0-9_]{0,63}\}?")


def _redact_embedded_url(match: re.Match[str]) -> str:
    """A URL in schema text, with its credential removed if it carries one.
    The check runs with the port set aside: url_carries_credential reads a
    URL whose port doesn't parse (`PORT`, `${DB_PORT}`, 99999) as carrying
    nothing, so a placeholder port must not hide a password. Userinfo
    always counts. A URL that still can't be redacted is concealed whole."""
    url = match.group(0)
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED_SEGMENT
    userinfo, _, hostport = parts.netloc.rpartition("@")
    host, port = hostport, ""
    if not hostport.endswith("]") and ":" in hostport:
        host, _, port = hostport.rpartition(":")
    portless = urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
    if not userinfo and "@" not in parts.netloc and not url_carries_credential(portless):
        return url
    cleaned = redact_url(portless)
    try:
        cleaned_parts = urlsplit(cleaned) if cleaned and cleaned != UNPARSEABLE else None
    except ValueError:
        cleaned_parts = None
    if cleaned_parts is None or not cleaned_parts.netloc:
        return REDACTED_SEGMENT
    netloc = cleaned_parts.netloc + (f":{port}" if port and URL_PORT_KEPT_RE.fullmatch(port) else "")
    return urlunsplit((cleaned_parts.scheme, netloc, cleaned_parts.path, cleaned_parts.query, cleaned_parts.fragment))


# What names a credential in a tool's arguments, beyond the environment's
# SECRET_MARKERS: HTTP auth (an Authorization header, a cookie, a session),
# passphrases and passcodes, and signed tokens. AUTH counts unless it begins
# "author" that isn't "authori(zation|ty)", so an `author` or `authors`
# argument isn't one. Kept apart from SECRET_MARKERS, which also decides how
# the agent's environment variables are classified.
SCHEMA_SECRET_MARKERS = (*SECRET_MARKERS, "COOKIE", "BEARER", "PASSPHRASE", "PASSCODE", "SESSION", "JWT",
                         "SIGNATURE")
SCHEMA_AUTH_MARKER_RE = re.compile(r"AUTH(?!OR(?!I))")
# An HTTP auth scheme and its credential in free text (`Bearer abc…`,
# `Basic dXNlcjpwYXNz`), which no vendor key shape matches: the scheme is
# kept and the credential redacted. Only a value shaped like a credential
# (credential_shaped) counts, so a description's own words after the scheme
# word ("token obtained from", "Basic information about") are kept.
AUTH_SCHEME_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9])(Bearer|Basic|Digest|Token|Negotiate|Bot)(\s{1,8})([A-Za-z0-9._~+/=:-]{8,})", re.IGNORECASE)
CREDENTIAL_SHAPE_RE = re.compile(r"[0-9]|[a-z][A-Z]|=$|^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def credential_shaped(value: str) -> bool:
    """Whether the word after an HTTP auth scheme looks like a credential
    rather than prose: it holds a digit, a lowercase letter followed by an
    uppercase one (base64 and random tokens do; "information" and
    "Information" don't), base64's `=` padding, or a JWT's three
    dot-separated parts. A credential of lowercase letters alone is missed,
    which is rare; a description's every word redacted was not (rail review
    of RC-512)."""
    return bool(CREDENTIAL_SHAPE_RE.search(value))


def schema_name_looks_secret(name: str) -> bool:
    """Whether a schema's property or an example's key names a credential:
    SCHEMA_SECRET_MARKERS and AUTH (authorization, auth, x-auth-token,
    oauth), without looks_secret's environment exemptions (PWD there is the
    working directory; in a tool's arguments `pwd` is a password), except
    that a token budget (max_tokens) is no credential."""
    upper = name.upper()
    if TOKEN_BUDGET_RE.fullmatch(upper) and not looks_secret(upper[: -len("_TOKENS")]):
        return False
    return any(marker in upper for marker in SCHEMA_SECRET_MARKERS) or bool(SCHEMA_AUTH_MARKER_RE.search(upper))


def redact_schema_text(value: str) -> str:
    """`redact_text`, then every URL in the text that carries a credential
    (userinfo, a credential-named or key-shaped query value, a key-shaped path
    segment: `url_carries_credential`) through `redact_url`, whatever its
    scheme: `postgres://u:p@h/db` becomes `postgres://h/db`; and an HTTP auth
    scheme's credential (`Bearer …`, `Basic …`) redacted, the scheme kept."""
    text = AUTH_SCHEME_VALUE_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTED_SEGMENT}"
        if credential_shaped(match.group(3)) else match.group(0),
        redact_text(value))
    return EMBEDDED_URL_RE.sub(_redact_embedded_url, text)


def redact_json(value: Any, depth: int = 0, *, secret: bool = False, conceal: bool = False,
                data: bool = False) -> Any:
    """`value` with every string, keys included, through `redact_schema_text`,
    or None past SKILL_SCHEMA_DEPTH or for a value JSON has no form for: a
    schema's descriptions, defaults and examples are operator text, like the
    tool's own, and a key can end up in any of them (RC-511).

    A shape match alone misses a plain password, so names count too
    (`schema_name_looks_secret`: password, pwd, api_key, token, ...):
    - under a property so named, every string and number in its default,
      example(s), const and enum is concealed;
    - inside sample data (anything under those keywords: `data`), every
      value under a key so named is concealed, whatever its type, so an
      example object's `"password": "hunter2"`, `"passwords": [...]` or
      `"password": {"value": ...}` never reaches the bundle;
    - anywhere else, a value under such a key that isn't an object (a
      schema is one) is data and concealed: a string, a list, a number.
    The schema's own structure (types, formats, descriptions) is kept, and
    booleans and nulls stay as they are."""
    if depth > SKILL_SCHEMA_DEPTH:
        return None
    if isinstance(value, str):
        return REDACTED_SEGMENT if conceal else redact_schema_text(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)) and conceal:
        return REDACTED_SEGMENT
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, list):
        items = [redact_json(item, depth + 1, secret=secret, conceal=conceal, data=data) for item in value]
        return None if any(item is None and raw is not None for item, raw in zip(items, value)) else items
    if isinstance(value, dict):
        kept: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            named_secret = schema_name_looks_secret(name)
            keyword = not data and name in SCHEMA_VALUE_KEYWORDS
            redacted = redact_json(
                item, depth + 1,
                secret=secret or named_secret,
                conceal=conceal or (secret and keyword)
                or (named_secret and (data or not isinstance(item, dict))),
                data=data or keyword,
            )
            if redacted is None and item is not None:
                return None
            kept[redact_schema_text(name)] = redacted
        return kept
    return None


def _too_large_to_redact(value: Any, budget: int) -> bool:
    """Whether `value` is so far past `budget` as written that redacting it
    first would be wasted work an MCP server chooses the size of (rail
    review): past twice the budget, which redaction can't shrink it back
    under in practice. A value json can't write is left to redact_json,
    which bounds its depth and calls it unrepresentable."""
    try:
        return len(json.dumps(value, separators=(",", ":"), default=str)) > 2 * budget
    except (TypeError, ValueError, RecursionError):
        return False


def tool_schema_fields(tool: dict[str, Any]) -> dict[str, Any]:
    """`inputSchema` and `annotations` from one tools/list entry, as a probed
    skill keeps them (DR-264): the schema redacted and within
    SKILL_SCHEMA_BYTES, the annotations' boolean hints and title. What the
    classifier needs to tell an upload (an argument named data, a binary
    format) or a destructive call from a read-looking name. A schema left
    out says why in `schema_omitted` (DR-293), so a reader can tell it from
    a tool that declares none; one already left out stays so."""
    fields: dict[str, Any] = {}
    schema = tool.get("inputSchema")
    if schema is not None and _too_large_to_redact(schema, SKILL_SCHEMA_BYTES):
        fields["schema_omitted"] = "per_tool_budget"
    elif schema is not None:
        redacted = redact_json(schema) if isinstance(schema, dict) else None
        if not isinstance(redacted, dict):
            fields["schema_omitted"] = "unrepresentable"
        elif len(json.dumps(redacted, separators=(",", ":"), sort_keys=True)) > SKILL_SCHEMA_BYTES:
            fields["schema_omitted"] = "per_tool_budget"
        else:
            fields["inputSchema"] = redacted
    elif tool.get("schema_omitted") in SCHEMA_OMITTED_REASONS:
        fields["schema_omitted"] = tool["schema_omitted"]
    annotations = tool.get("annotations")
    if isinstance(annotations, dict):
        kept: dict[str, Any] = {
            hint: annotations[hint] for hint in MCP_ANNOTATION_HINTS if isinstance(annotations.get(hint), bool)
        }
        title = annotations.get("title")
        title = title[:1024] if isinstance(title, str) else None  # cut before redacting; 255 are kept
        if title and first_nonempty(redact_text(title)):
            kept["title"] = first_nonempty(redact_text(title))[:255]
        if kept:
            fields["annotations"] = kept
    return fields


# tool_schemas (RC-511): every MCP tool's input schema, for Data GuardRail's
# before-run rules. Unlike a skill's copy (tool_schema_fields), the schema
# and annotations are kept whole, every string through redact_json, within
# TOOL_SCHEMA_BYTES a tool (compact JSON, sorted keys, as skills' per-tool
# cap) and TOOL_SCHEMAS_BYTES for the whole value as the bundle renders it:
# pretty-printed (render_json's indent=2), each line indented to where the
# value sits. A tool object sits at column TOOL_SCHEMA_TOOL_INDENT at its
# deepest (a v2 bundle's agent scope; 12 in v1) and a server entry at
# TOOL_SCHEMA_SERVER_INDENT. Every server entry and tool name counts, not
# only the schemas, so the attribute can't push the bundle past RailDash's
# and Rail Center's 1 MiB bound beside skills_inventory's own 256 KiB.
TOOL_SCHEMA_BYTES = SKILL_SCHEMA_BYTES
TOOL_SCHEMAS_BYTES = 256 * 1024
TOOL_SCHEMA_SERVER_INDENT = 12
TOOL_SCHEMA_TOOL_INDENT = 16
# Where a tool_schemas copy was read from (DR-294), a closed set: an MCP
# config file (`source` is its path, config_origin), the environment's
# AGENT_MCP_NAME/AGENT_MCP_URL, or a harness profile's own declaration
# (pod mode, RC-531).
TOOL_SCHEMA_SOURCE_KINDS = frozenset({"file", "environment", "harness_profile", "generic_reader"})
# What a tool_schemas tool keeps besides its name, and what the size caps
# leave out first.
TOOL_SCHEMA_DROPPABLE = ("description", "inputSchema", "annotations")


def _compact_size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), sort_keys=True))


def _rendered_size(value: Any, indent: int) -> int:
    """`value`'s bytes as render_json writes it at column `indent` of the
    bundle: its pretty-printed lines, each with `indent` more spaces, plus
    the comma and newline that separate it from the next item."""
    rendered = json.dumps(value, indent=2, sort_keys=True)
    return len(rendered) + indent * (rendered.count("\n") + 1) + 2


def tool_schema_digest(description: str | None, schema: Any, annotations: Any) -> str:
    """A tool_schemas copy's identity (DR-294): SHA-256 of what the client
    is shown, as RailDash's `tool_schemas.schema_hash` spells it (sorted
    keys, compact, UTF-8). record_tool_schema passes what RailDash would
    hash, redacted and before any size cap: the description as the server
    sent it if it is a string (whitespace kept, "" kept), the annotations if
    they are an object (`{}` kept). So a copy keeps its digest when the
    budget leaves its schema out, and with nothing redacted it equals the
    hash RailDash takes of the same tool seen in captured traffic."""
    canonical = json.dumps(
        {"description": description, "input_schema": schema, "annotations": annotations},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()


def record_tool_schema(tool: Any) -> dict[str, Any] | None:
    """One tools/list entry as tool_schemas keeps it, or None for an entry
    with no name: `name`, the server's own `description` (redact_text), the
    raw `inputSchema` and `annotations` with every string redacted
    (redact_json), and `schema_sha256` (tool_schema_digest). A schema that is
    not a JSON object, nests past SKILL_SCHEMA_DEPTH or is past
    TOOL_SCHEMA_BYTES is left out, and `schema_omitted` says why (the closed
    set skills_inventory uses); a description or annotations that would push
    the tool past the cap are left out too."""
    if not isinstance(tool, dict):
        return None
    # Through redact_text, as normalize_skill does skills_inventory's names:
    # a key-shaped tool name never reaches the bundle.
    name = first_nonempty(redact_text(str(tool.get("name") or "")))
    if not name:
        return None
    # What RailDash would hash (tool_schema_digest), redacted: a string
    # description as sent, an object's annotations ({} included), an object
    # schema. Every field the record keeps is taken from these.
    raw_description = tool.get("description")
    description = redact_text(raw_description) if isinstance(raw_description, str) else None
    raw_annotations = tool.get("annotations")
    annotations = redact_json(raw_annotations) if isinstance(raw_annotations, dict) else None
    annotations = annotations if isinstance(annotations, dict) else None
    raw_schema = tool.get("inputSchema")
    schema = redact_json(raw_schema) if isinstance(raw_schema, dict) else None
    schema = schema if isinstance(schema, dict) else None
    # The digest goes in first, so every size check below counts it.
    record: dict[str, Any] = {"name": name, "schema_sha256": tool_schema_digest(description, schema, annotations)}
    if raw_schema is not None:
        if schema is None:
            record["schema_omitted"] = "unrepresentable"
        elif _compact_size({**record, "inputSchema": schema}) > TOOL_SCHEMA_BYTES:
            record["schema_omitted"] = "per_tool_budget"
        else:
            record["inputSchema"] = schema
    if annotations and _compact_size({**record, "annotations": annotations}) <= TOOL_SCHEMA_BYTES:
        record["annotations"] = annotations
    shown = first_nonempty(description or "")
    if shown:
        if _compact_size({**record, "description": shown}) <= TOOL_SCHEMA_BYTES:
            record["description"] = shown
        else:
            record["description_omitted"] = "per_tool_budget"
    return record


def tool_schema_server(
    name: str,
    source_label: str,
    endpoints: list[str],
    reachability: str,
    tools: list[Any] | None,
    truncated: bool,
    *,
    source_kind: str = "file",
    deadline_exceeded: bool = False,
) -> dict[str, Any]:
    """One configured MCP server's entry in tool_schemas, as read from one
    source (DR-294): where (`source`, `source_kind`), how it answered
    (MCP_REACHABILITY) and, when it was listed, each tool's
    `record_tool_schema`. A server that needed a credential is
    `auth_refused`, never retried with one. One still unanswered at the
    scan's deadline (RC-512) is `unreachable` with `deadline_exceeded`."""
    if source_kind not in TOOL_SCHEMA_SOURCE_KINDS:
        raise ValueError(f"unknown tool_schemas source kind {source_kind!r}")
    entry: dict[str, Any] = {
        # The config's key and origin, through redact_text as skills_inventory's
        # `server` is, so the two attributes name a server the same way.
        "server": first_nonempty(redact_text(name)) or REDACTED_SEGMENT,
        "source": first_nonempty(redact_text(source_label)) or source_label,
        "source_kind": source_kind,
        "endpoints": endpoints,
        "reachability": reachability,
        "tools": [record for record in map(record_tool_schema, tools or []) if record is not None],
    }
    if truncated:
        entry["tools_truncated"] = True
    if deadline_exceeded:
        entry["deadline_exceeded"] = True
    return entry


# DR-377: an MCP server that RailMon can't reach on one scan used to arrive
# with no tools, so the ASP, the ticket served from it and the capture plan
# built from it all lost that server's tools until a scan reached it again.
# Each scope keeps the last tools/list reading of every server it reached in
# a file beside its evidence bundle (TOOL_READINGS_SUFFIX), and in memory for
# a run that writes no bundle. While a server is still configured but
# unreachable, its entry carries that reading's tools with `tools_read_at`,
# the time of the scan that read them; a live entry has none. A server taken
# out of the config, or one that now refuses for a credential or is a
# command server, is not carried, and its reading is dropped.
TOOL_READINGS_SUFFIX = ".tool-readings.json"
TOOL_READINGS_VERSION = 1
_tool_readings: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}


def tool_readings_path(bundle_path: Path, agent_key: str | None = None) -> Path:
    """Where a scope's tool readings live: beside its evidence bundle, with
    the bundle's own name (`evidence-bundle.agent-a.json` keeps
    `evidence-bundle.agent-a.tool-readings.json`). An agent scope of a
    manifest-scoped run (`agent_key`, set by run_one_collection) has its own
    file, `evidence-bundle.<key>.tool-readings.json`, whether its bundle is
    the collection's one or its own `_keyed_path` (`evidence-bundle.json.<key>`):
    the scopes of one collection never share readings."""
    name = bundle_path.name
    if agent_key and name.endswith(f".{agent_key}"):
        name = name[: -len(agent_key) - 1]
    stem = Path(name).stem
    return bundle_path.with_name(stem + (f".{agent_key}" if agent_key else "") + TOOL_READINGS_SUFFIX)


def _load_tool_readings(path: Path | None, cache_key: str) -> dict[tuple[str, str], dict[str, Any]]:
    if cache_key in _tool_readings:
        return _tool_readings[cache_key]
    if path is None or not path.is_file():
        return {}
    data = load_json_file(path)
    readings: dict[tuple[str, str], dict[str, Any]] = {}
    if not isinstance(data, dict) or data.get("version") != TOOL_READINGS_VERSION:
        print(f"[railmon scan] ignoring unreadable tool readings {path}", file=sys.stderr)
        return readings
    for item in data.get("servers") or []:
        if (isinstance(item, dict) and isinstance(item.get("server"), str) and isinstance(item.get("source"), str)
                and isinstance(item.get("read_at"), str) and isinstance(item.get("tools"), list)):
            readings[(item["server"], item["source"])] = item
    return readings


def carry_unreachable_tools(
    servers: list[dict[str, Any]], path: Path | None, read_at: str, *, cache_key: str | None = None
) -> list[dict[str, Any]]:
    """tool_schemas' uncapped server entries, with an unreachable server's
    tools carried from the last scan of this scope that reached it (DR-377).

    A server is one (`server`, `source`) pair, as `cap_tool_schemas` keys
    it. An entry `reached` or `declares_none` on this scan is the new
    reading, at `read_at`. An `unreachable` entry with no reachable twin
    gets the previous reading's tools, `tools_read_at` and `tools_truncated`,
    and the reading is kept as it was. Every other server's reading is
    dropped. The readings are saved to `path` (owner-only, as the bundle is)
    when it is given; a write that fails is reported and the scan goes on."""
    key_of = lambda entry: (entry["server"], entry["source"])  # noqa: E731
    cache_key = cache_key or (str(path) if path is not None else "")
    previous = _load_tool_readings(path, cache_key)
    readings: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in servers:
        if entry["reachability"] in ("reached", "declares_none") and key_of(entry) not in readings:
            readings[key_of(entry)] = {
                "server": entry["server"], "source": entry["source"], "read_at": read_at,
                "tools": entry["tools"], **({"tools_truncated": True} if entry.get("tools_truncated") else {}),
            }
    result = []
    for entry in servers:
        key = key_of(entry)
        reading = previous.get(key)
        if (entry["reachability"] == "unreachable" and not entry["tools"] and key not in readings
                and reading is not None and reading["tools"]):
            entry = {**entry, "tools": [dict(tool) for tool in reading["tools"]], "tools_read_at": reading["read_at"]}
            if reading.get("tools_truncated"):
                entry["tools_truncated"] = True
            readings[key] = reading
        result.append(entry)
    _tool_readings[cache_key] = readings
    if path is not None and readings != previous:
        try:
            store_json(path, {"version": TOOL_READINGS_VERSION,
                              "servers": [readings[key] for key in sorted(readings)]}, True)
        except ScannerError as exc:
            print(f"railmon scan: tool readings not saved: {exc}", file=sys.stderr)
    return result


def cap_tool_schemas(servers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """tool_schemas' servers, one per server and source (DR-294: a server
    read from two configs is two copies, each with its own tools, never
    merged; the same server and source read twice keeps the entry that
    reached it), sorted by server then source, and within TOOL_SCHEMAS_BYTES
    as the bundle renders them (`_rendered_size`): every server entry and
    tool counts, and past the budget a tool keeps its name and
    `schema_sha256` but its description, schema and annotations are left
    out, the schema as `bundle_budget`, in order. Names alone are bounded by
    MCP_TOOLS_MAX a server."""
    kept: dict[tuple[str, str], dict[str, Any]] = {}
    for server in servers:
        key = (server["server"], server["source"])
        current = kept.get(key)
        if current is None or MCP_REACHABILITY.index(server["reachability"]) < MCP_REACHABILITY.index(
            current["reachability"]
        ):
            kept[key] = server
    result = [kept[key] for key in sorted(kept)]
    # Room for what every entry keeps whatever happens (the server entries,
    # and each tool as it reads with its schema and annotations left out) is
    # set aside first, so the tools past the budget still fit in it; then
    # each schema, in order, takes what it adds over that.
    def without_schema(tool: dict[str, Any]) -> dict[str, Any]:
        stripped = {key: value for key, value in tool.items() if key not in TOOL_SCHEMA_DROPPABLE}
        if "inputSchema" in tool:
            stripped["schema_omitted"] = "bundle_budget"
        if "description" in tool:
            stripped["description_omitted"] = "bundle_budget"
        return stripped

    used = sum(_rendered_size({**server, "tools": []}, TOOL_SCHEMA_SERVER_INDENT) for server in result)
    used += sum(_rendered_size(without_schema(tool), TOOL_SCHEMA_TOOL_INDENT)
                for server in result for tool in server["tools"])
    for server in result:
        for index, tool in enumerate(server["tools"]):
            if not any(key in tool for key in TOOL_SCHEMA_DROPPABLE):
                continue
            stripped = without_schema(tool)
            extra = _rendered_size(tool, TOOL_SCHEMA_TOOL_INDENT) - _rendered_size(stripped, TOOL_SCHEMA_TOOL_INDENT)
            if used + extra > TOOL_SCHEMAS_BYTES:
                server["tools"][index] = stripped
                continue
            used += extra
    return result


def normalize_skill(value: Any, source_hint: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ScannerError(f"invalid skill in {source_hint}: expected object")

    # Redacted alongside the endpoints below, and for the same reason: these are
    # operator-written free-text fields that reach the feature file and the POST,
    # and a pasted key is exactly what lands in a description.
    name = first_nonempty(redact_text(str(value.get("name") or "")))
    description = first_nonempty(redact_text(str(value.get("description") or "")))
    if not name:
        raise ScannerError(f"invalid skill in {source_hint}: missing name")
    if not description:
        raise ScannerError(f"invalid skill in {source_hint}: missing description")

    endpoints_value = value.get("destination_endpoints", [])
    if endpoints_value is None:
        endpoints: list[str] = []
    elif isinstance(endpoints_value, list):
        # Redacted here rather than only where MCP configs are read: a skills
        # file is operator-supplied and its endpoints reach both the feature file
        # and the registration POST, so a gateway URL carrying its key in the
        # path would otherwise be persisted and shipped verbatim.
        endpoints = [redact_endpoint(str(item)) for item in endpoints_value if item is not None]
    else:
        raise ScannerError(f"invalid skill {name!r} in {source_hint}: destination_endpoints must be a list")

    source_type = first_nonempty(str(value.get("source_type") or ""))
    if source_type not in SKILL_SOURCE_TYPES:
        source_type = "skills_config"
    skill = {
        "name": name,
        "description": description,
        "destination_endpoints": dedupe(endpoints),
        "source_type": source_type,
    }
    if source_type == "mcp_config":
        # Tool or server, and which server it came from (DR-264): two
        # servers' same-named tools stay two skills. A probed tool's schema
        # and annotations, which tool_schema_fields made, are put through it
        # again here, so this stays the one place a skill's shape is decided.
        entry = value.get("entry")
        if entry in MCP_ENTRIES:
            skill["entry"] = entry
        server = first_nonempty(redact_text(str(value.get("server") or "")))
        if server:
            skill["server"] = server
        if value.get("reachability") in MCP_REACHABILITY:
            skill["reachability"] = value["reachability"]
        if entry == "tool":
            if value.get("tools_truncated") is True:
                skill["tools_truncated"] = True
            skill.update(tool_schema_fields(value))
    return skill


def read_skills_file(path: Path) -> list[dict[str, Any]]:
    data = load_json_file(path)
    if data is None:
        raise ScannerError(f"skills file is not readable JSON: {path}")
    if isinstance(data, dict) and isinstance(data.get("skills"), list):
        raw_skills = data["skills"]
    elif isinstance(data, list):
        raw_skills = data
    else:
        raise ScannerError(f"skills file must be a SkillInput list or payload object with skills: {path}")
    # A skills file's entry is skills_config whatever it says (DR-264): it
    # cannot pass for an MCP server's tool.
    return [
        normalize_skill({**skill, "source_type": "skills_config"} if isinstance(skill, dict) else skill, str(path))
        for skill in raw_skills
    ]


def collect_skills_from_files(paths: list[Path]) -> list[dict[str, Any]]:
    skills: list[dict[str, Any]] = []
    for path in paths:
        skills.extend(read_skills_file(path))
    return skills


def merge_skill_lists(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for group in groups:
        for raw_skill in group:
            skill = normalize_skill(raw_skill, "generated skills")
            key = (skill["source_type"], skill.get("server", ""), skill.get("entry", ""), skill["name"])
            if key not in merged:
                merged[key] = skill
                continue
            merged[key]["destination_endpoints"] = dedupe(
                [*merged[key]["destination_endpoints"], *skill["destination_endpoints"]]
            )
            if len(skill["description"]) > len(merged[key]["description"]):
                merged[key]["description"] = skill["description"]
            if "reachability" in skill and (
                "reachability" not in merged[key]
                or MCP_REACHABILITY.index(skill["reachability"]) < MCP_REACHABILITY.index(merged[key]["reachability"])
            ):
                merged[key]["reachability"] = skill["reachability"]
            if skill.get("tools_truncated"):
                merged[key]["tools_truncated"] = True
    skills = [merged[key] for key in sorted(merged)]
    used = 0
    for skill in skills:
        schema = skill.get("inputSchema")
        if schema is None:
            continue
        rendered = json.dumps(schema, indent=2)
        size = len(rendered) + SKILL_SCHEMA_INDENT * (rendered.count("\n") + 1)
        if used + size > SKILL_SCHEMAS_BYTES:
            del skill["inputSchema"]
            skill["schema_omitted"] = "bundle_budget"
            continue
        used += size
    return skills


def mcp_config_paths(args: argparse.Namespace, context: dict[str, Any], config_paths: list[Path]) -> list[Path]:
    """The MCP configs to read: --mcp-config, else the defaults. In pod mode
    the defaults are in the agent's config folders on the config volume,
    never the sidecar's own cwd or HOME, which say nothing about the agent."""
    named = [Path(path).expanduser() for path in getattr(args, "mcp_config", []) or []]
    if named:
        return named
    if is_pod_mode(context):
        return _pod_mode().default_mcp_paths(config_paths)
    return default_mcp_paths(settings_env(context))


def default_mcp_paths(env: dict[str, str]) -> list[Path]:
    paths = [Path.cwd() / ".mcp.json", Path("/workdir/.mcp.json")]
    home = env.get("HOME")
    if home:
        paths.append(Path(home) / ".mcp.json")
    return paths


HOST_ID_KEYS = ("RAIL_HOST_ID",)


def detect_host_id(context: dict[str, Any], explicit: str | None = None) -> tuple[str | None, str]:
    """The host's shared identity, and where it came from.

    Deliberately does not derive a fallback. The value's whole purpose is that
    every Rail component on a host reports the *same* one, so a locally invented
    id would be worse than none: it would look like identity while quietly
    disagreeing with the proxy and the collector. rail-center treats the field
    as optional and falls back to the container hostname, so reporting nothing
    is the honest answer when nobody set it.

    The scanner's own environment is read before the scanned container's. In
    `--mode docker` the container's environment is the *subject* of the scan, not
    a source of truth about the host it runs on, so a container that sets
    `RAIL_HOST_ID` must not be able to relabel the host out from under the
    components that actually share it. It is still read — an onboarded agent
    legitimately carries the value — but last, and the source says so.
    """
    candidates: list[tuple[str, str | None]] = [("flag", explicit)]
    candidates += [("env", os.environ.get(key)) for key in HOST_ID_KEYS]
    if "settings_env" not in context:
        candidates += [("container_env", context["env"].get(key)) for key in HOST_ID_KEYS]
    for source, candidate in candidates:
        value = first_nonempty(candidate)
        if value:
            return value[:HOST_ID_MAX], source
    return None, "unset"


def container_labels(context: dict[str, Any]) -> dict[str, str]:
    inspect = context.get("docker_inspect") or {}
    labels = (inspect.get("Config") or {}).get("Labels")
    return labels if isinstance(labels, dict) else {}


def detect_sandbox_name(context: dict[str, Any], explicit: str | None = None) -> tuple[str | None, str]:
    """What this sandbox is called, and how we learned it.

    Never read from a Rail environment variable: an agent that was never
    onboarded carries no Rail configuration, and those are exactly the ones
    worth discovering, so the name has to come from metadata the operator or
    the runtime owns. (Pod mode's POD_NAME and POD_NAMESPACE are the
    kubelet's, through the downward API.)
    """
    flag = first_nonempty(explicit)
    if flag:
        return flag[:SANDBOX_NAME_MAX], "flag"
    if is_pod_mode(context):
        return _pod_mode().sandbox_name(context.get("pod") or {})
    label = first_nonempty(container_labels(context).get(SANDBOX_NAME_LABEL))
    if label:
        return label[:SANDBOX_NAME_MAX], "label"
    # `--container openshell:<sandbox>` (DR-247): the sandbox's name, which a
    # recreate keeps, where its container's generated name changes.
    sandbox = first_nonempty(context.get("openshell_sandbox"))
    if sandbox:
        return sandbox[:SANDBOX_NAME_MAX], "openshell_sandbox"
    name = first_nonempty(context.get("container_name"))
    if name:
        return name[:SANDBOX_NAME_MAX], "container_name"
    hostname = first_nonempty(context.get("hostname"))
    if hostname:
        return hostname[:SANDBOX_NAME_MAX], "hostname"
    return None, "unset"


def detect_host_class(context: dict[str, Any]) -> str:
    """What kind of machine this is: a cloud VM, bare metal, or a container."""
    vendor = (read_text(Path("/sys/class/dmi/id/sys_vendor"), 256) or "").strip().lower()
    product = (read_text(Path("/sys/class/dmi/id/product_name"), 256) or "").strip().lower()
    marker = f"{vendor} {product}"
    if "google" in marker:
        return "gce_vm"
    if "amazon" in marker or "ec2" in marker:
        return "ec2_vm"
    if "microsoft" in marker and "virtual" in marker:
        return "azure_vm"
    if any(hint in marker for hint in ("qemu", "kvm", "vmware", "virtualbox", "xen", "bochs")):
        return "virtual_machine"
    if context["mode"] == "docker":
        # We are inspecting a sibling container, so the DMI we just read is the
        # host's. Nothing matched, so say what we can stand behind.
        return "bare_metal" if marker.strip() else "unknown"
    if in_container():
        return "container"
    return "bare_metal" if marker.strip() else "unknown"


def classify_secret_type(key: str) -> str:
    upper = key.upper()
    for name, markers in SECRET_TYPE_MARKERS:
        if any(marker in upper for marker in markers):
            return name
    return "unknown"


# A directory and a file, not a blob that happens to start with a slash. Base64
# encodes plenty of keys to a leading `/`, and calling one of those a mount would
# report a plaintext key as a pointer — understating risk on the one dimension
# this classification exists to measure.
PATH_RE = re.compile(r"(?:/[A-Za-z0-9._@%~-]+){2,}/?")


def looks_like_path(value: str) -> bool:
    return bool(PATH_RE.fullmatch(value))


def local_path_exists(path: str) -> bool:
    # Secret material commonly sits in a directory the scanner cannot stat —
    # /etc/ssl/private is the usual one — and being unable to look is not a
    # reason to crash a scan. Treat it as present: something is mounted there.
    try:
        return Path(path).exists()
    except OSError:
        return True


def container_path_checker(root: str | None) -> Callable[[str], bool]:
    """Existence, asked of the filesystem the value actually refers to.

    A secret mounted into the scanned container is not present on the machine
    running the scanner, so checking locally would report every mount in a
    `--mode docker` scan as a dangling reference. The path is resolved inside
    the container's root, as the container would (DR-300), and only the
    verdict is kept; the secret it points at is never read. Without the root
    nothing exists, as when `test -e` couldn't run.
    """
    cache: dict[str, bool] = {}

    def exists(path: str) -> bool:
        if path not in cache:
            cache[path] = bool(root) and _agent_process().resolve_under_root(
                Path(str(root)), path, same_device=False) is not None
        return cache[path]

    return exists


def classify_secret_class(value: str, path_exists: Callable[[str], bool] | None = None) -> str:
    """Whether the value is the secret itself or a pointer to it.

    Only the shape of the value is examined, and only the verdict is reported —
    the value never leaves this function.
    """
    stripped = value.strip()
    if not stripped:
        return "empty"
    lowered = stripped.lower()
    if any(lowered.startswith(prefix) for prefix in SECRET_REFERENCE_PREFIXES):
        return "reference"
    if looks_like_path(stripped):
        # A path that exists is a mounted file; one that does not is still a
        # pointer, just a broken one, and either way it is not a plaintext key.
        return "mount" if (path_exists or local_path_exists)(stripped) else "reference"
    return "plaintext"


def collect_secret_hygiene(
    env: dict[str, str],
    path_exists: Callable[[str], bool] | None = None,
) -> list[dict[str, Any]]:
    """One entry per secret-looking variable: name, type, class. Never a value."""
    entries = []
    for key in sorted(env):
        if not looks_secret(key) or is_benign_secret_name(key, env[key]):
            continue
        entries.append(
            {
                "key": key,
                "secret_type": classify_secret_type(key),
                "secret_class": classify_secret_class(env[key], path_exists),
            }
        )
    return entries


def url_host(url: str) -> str:
    """The parsed host, for a URL with or without a scheme.

    A bare `127.0.0.1:11434` is how `OLLAMA_HOST` and friends are normally
    written, so the scheme-less form is parsed rather than compared whole —
    otherwise the port would be part of the "host" and no local address with one
    would ever match.
    """
    text = url.strip()
    if not text:
        return ""
    try:
        return destination_host((urlsplit(text if "://" in text else f"//{text}").hostname or "").lower())
    except ValueError:
        return ""


def destination_host(host: str) -> str:
    """A host as a destination is spelled, without one trailing dot.

    `api.example.com.` is the same DNS name as `api.example.com` (RFC 1034
    §3.1), and a proxy that records the agent's calls drops the dot too, so
    with it kept a declared host and the same host observed would read as two
    destinations, and `api.anthropic.com.` as an unknown proxy.
    `schemas/vectors/destination-hosts.json` holds the spelling.
    """
    return host[:-1] if host.endswith(".") else host


# A host as an operator writes one: dotted with an alphabetic TLD, or a short
# single label like `ollama` or `localhost`. Long single labels are excluded on
# purpose — that is the shape a pasted key has.
BARE_HOST_RE = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"|[a-z0-9](?:[a-z0-9-]{0,17}[a-z0-9])?",
    re.IGNORECASE,
)


def looks_like_bare_host(value: str) -> bool:
    host, _, port = value.partition(":")
    if port and not port.isdigit():
        return False
    return bool(BARE_HOST_RE.fullmatch(host))


def redact_endpoint(value: str) -> str:
    """An endpoint recorded for its reach, not for replay.

    Endpoints arrive as bare hosts as well as URLs, and running a bare host
    through `redact_url` would report every one of them as `[unparseable]`,
    throwing away the reach the field exists to record. So a host keeps its
    shape — but only if it actually has one. A skills file is operator-supplied,
    and nothing stops a key being pasted where a host belongs, so anything that
    is not host-shaped still faces the key-shape test.
    """
    text = value.strip()
    if "://" in text:
        return redact_url(text) or UNPARSEABLE
    # The vendor shape is checked before the host shape, not after: `sk-live-abc12`
    # is a perfectly legal DNS label, so a host test that ran first would wave
    # through every short hyphenated key there is.
    if is_secret_token(text):
        return "[redacted]"
    if looks_like_bare_host(text):
        return text
    return "[redacted]" if looks_like_secret_segment(text) else text


# The same shapes, found inside free text. The lookbehind is what keeps
# `risk-management-dashboard` from being read as an `sk-` key; the cost is that a
# token glued directly to a preceding word is not matched, which is the right way
# round — a missed match on `xsk-live…` is rarer than a mangled ordinary word.
SECRET_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(pattern.pattern for pattern in SECRET_TOKEN_RES) + r")"
)

# `--api-key=…`, `--token …`, and the `api_key=…` an entrypoint sets inline.
CMDLINE_SECRET_RES = (
    re.compile(r"(--?[A-Za-z0-9_-]*(?:key|token|secret|password|passwd|credential|auth)[A-Za-z0-9_-]*[= ])\S+", re.I),
    re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|CREDS)=)\S+", re.I),
)


def redact_text(value: str) -> str:
    """Free text with anything vendor-key-shaped removed.

    A skill's name and description are operator-written and reach both the
    feature file and the registration POST, so they get the same treatment as
    the endpoints beside them. Free text cannot be parsed into fields, so this
    is a shape match rather than a structural one: it catches a pasted key from
    a vendor whose format is recognised, not every conceivable secret.
    """
    return SECRET_TEXT_RE.sub("[redacted]", value)


def redact_cmdline(value: str | None) -> str | None:
    """A command line with its credential-naming arguments removed.

    A container's entrypoint routinely carries `--api-key=…`, and the command
    line is reported in `system_info` — which is POSTed to rail-center and
    printed to stdout. Recording it verbatim would ship the key with it.

    What is removed is the argument that *names* a credential, plus anything of
    a recognised vendor shape wherever it appears. A single-letter flag names
    nothing (`-k` is curl's insecure switch as often as it is a key), so those
    are left alone rather than swallowing the token after them.
    """
    if not value:
        return value
    redacted = value
    for pattern in CMDLINE_SECRET_RES:
        redacted = pattern.sub(r"\1[redacted]", redacted)
    return redact_text(redacted)


def command_basename(command: Any) -> str | None:
    """The executable alone, with any arguments dropped.

    MCP configs split argv into `command` and `args`, but they also inline the
    whole invocation into `command`, and `Path(...).name` only cuts at the last
    slash — it would carry `--token sk-…` straight into a file that is persisted
    and POSTed.
    """
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        # Non-POSIX so a backslash stays a path separator: an MCP config on
        # Windows spells the executable `C:\...\node.exe`, and POSIX splitting
        # would read those separators as escapes and hand back `C:Usersnode.exe`.
        parts = shlex.split(command, posix=False)
    except ValueError:
        parts = command.split()
    if not parts:
        return None
    return re.split(r"[\\/]", parts[0].strip("\"'"))[-1] or None


def classify_base_url(url: str | None) -> str:
    if not url:
        return "unset"
    if is_local_base_url(url):
        return "local"
    host = url_host(url)
    if not host:
        return "unknown_proxy"
    # Match on the host, not on a substring of the whole URL: `api.anthropic.com`
    # appears inside `evil-api.anthropic.com.attacker.net`, and calling that
    # canonical would silence the exact signal this field exists to raise.
    if any(host == canonical or host.endswith("." + canonical) for canonical in CANONICAL_LLM_HOSTS):
        return "canonical"
    return "unknown_proxy"


def collect_model_egress(env: dict[str, str]) -> dict[str, Any]:
    """The base URL the agent's model calls go to, and whether we recognise it.

    An unknown host is the signal worth surfacing: it means the agent's traffic
    is being routed somewhere the provider does not own.
    """
    base_url = first_nonempty(
        env.get("ANTHROPIC_BASE_URL"),
        env.get("OPENAI_BASE_URL"),
        env.get("OPENAI_API_BASE"),
        env.get("RAIL_LLM_BASE_URL"),
        env.get("LLM_BASE_URL"),
    )
    return {"base_url": redact_url(base_url), "base_url_class": classify_base_url(base_url)}


# The destinations summary `railmon collect --summary-file` writes (DR-296):
# AgentSight's `network_targets` shape, host names and counts only.
OBSERVED_SUMMARY_SCHEMA = "railmon-observed/1"


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def observed_window_seconds(snapshot: dict[str, Any]) -> int | None:
    """Seconds from the summary's `started_at` to its `generated_at`, or
    None when either is missing or unreadable, or they run backwards."""
    def when(name: str) -> datetime | None:
        text = snapshot.get(name)
        if not isinstance(text, str):
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else None
    start, end = when("started_at"), when("generated_at")
    if start is None or end is None or end < start:
        return None
    return int((end - start).total_seconds())


def summarize_observed(snapshot: dict[str, Any], declared_hosts: set[str]) -> dict[str, Any]:
    """Turn an AgentSight snapshot into the behaviour dimension.

    AgentSight has already done the parsing and the aggregation — `network_targets`
    arrives grouped by host with counts — so this only classifies, redacts and
    diffs. Deliberately takes names and counts and nothing else: `tool_calls`
    carries `input`/`output` and `process_nodes` carries full argv, which are
    conversation and command-line contents, not metadata, and must never reach a
    file that is persisted and handed to a scorer.

    Produce it with:  agentsight report export -o snapshot.json
    """
    destinations = []
    observed_hosts = set()
    for target in snapshot.get("network_targets") or []:
        host = destination_host(str(target.get("host") or "").lower())
        if not host:
            continue
        observed_hosts.add(host)
        destinations.append(
            {
                "host": host,
                "class": classify_base_url(f"https://{host}"),
                "path": redact_url(f"https://{host}{target.get('path') or '/'}"),
                "count": target.get("count"),
                "error_count": target.get("error_count"),
            }
        )

    summary = snapshot.get("summary") or {}
    collected = snapshot.get("schema_version") == OBSERVED_SUMMARY_SCHEMA
    return {
        "source": "railmon-collect" if collected else "agentsight",
        "snapshot_schema_version": snapshot.get("schema_version"),
        "generated_at": snapshot.get("generated_at"),
        # `railmon collect --summary-file` (DR-296) says when its window
        # began, and how many requests went to hosts past its cap.
        **({"window_seconds": observed_window_seconds(snapshot),
            "uncounted_requests": _count(snapshot.get("uncounted_requests"))} if collected else {}),
        "sessions": summary.get("sessions"),
        "llm_calls": summary.get("llm_calls"),
        "destinations": sorted(destinations, key=lambda d: -(d["count"] or 0)),
        # The signal the configuration alone cannot give: reached, but never
        # declared. RC-159 computes the same drift centrally; this is the local
        # answer, so the feature file still means something without a control
        # plane.
        "undeclared_destinations": sorted(observed_hosts - declared_hosts),
        "tools_used": sorted({str(call.get("tool_name")) for call in (snapshot.get("tool_calls") or []) if call.get("tool_name")}),
        "models": sorted({str(row.get("group")) for row in (snapshot.get("token_summary") or []) if row.get("group")}),
    }


def declared_hosts(identity: dict[str, Any], env: dict[str, str]) -> set[str]:
    """Every host the configuration says this agent is meant to talk to."""
    hosts = {url_host(server["url"]) for server in identity["mcp_servers"] if server.get("url")}
    base_url = collect_model_egress(env)["base_url"]
    if base_url:
        hosts.add(url_host(base_url))
    return {host for host in hosts if host}


# Distinct listeners kept in the bundle. More are counted, not listed: the
# events come from every process in the sandbox, and a value this size is
# compared field by field on every scan.
LISTENER_CAP = 256
LISTEN_KINDS = {"listen", "bind", "autobind"}
# Distinct (listener, peer) pairs kept, for the same reason. A listener the
# whole internet can reach meets a new peer on every scan; past the cap the
# list says so (PARTIAL) rather than growing without bound.
PEER_CAP = 256
# A line of this many characters or more is not one listensnoop wrote (its
# lines are ~250); it is skipped without being read into memory whole.
MAX_LISTEN_LINE = 4096


def _printable(value: str, limit: int) -> str:
    return "".join(c if c.isprintable() else "?" for c in value[:limit])


# Named, not ipaddress's is_private: that also covers documentation,
# benchmarking and reserved space, which are not "inside the network".
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def peer_scope(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Where a peer connected from, in the words of the ASP requirement's
    "internal only" threshold: loopback, link-local, private (RFC 1918, ULA),
    public (globally routable), or other (CGNAT, documentation, reserved...)."""
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if any(address in net for net in PRIVATE_NETWORKS if net.version == address.version):
        return "private"
    if address.is_global:
        return "public"
    return "other"


def _peer_address(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    # listensnoop never writes a zone ("fe80::1%eth0"), and ipaddress keeps
    # one verbatim, control characters and all: refuse it.
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        return None
    # listensnoop already writes an IPv4 client of a dual-stack listener as
    # IPv4; normalise anyway, so one client is one peer whatever wrote it.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


# A heartbeat older than this many intervals means the probe stopped.
HEARTBEAT_GRACE = 3


def _probe_beat(event: dict[str, Any], kind: str) -> tuple[datetime, int] | None:
    """A `start` or `alive` record's time and interval, or None when it is
    malformed. listensnoop and filesnoop write them the same way."""
    try:
        seen = datetime.strptime(str(event.get("time")), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    interval = event.get("every")
    if not isinstance(interval, int) or isinstance(interval, bool) or interval < (kind == "alive"):
        return None
    return seen, interval


# The probes a start record may name as its `probe` (DR-170): AgentSight's
# process probe, as `railmon listen`/`files` run it through
# app/listen/agentsight_adapter.py, or ebpf-tls-tap's listensnoop or
# filesnoop. Anything else, or none, is the file's default probe: a file
# from before DR-170 names none, and its lines are listensnoop's/filesnoop's.
PROBE_NAMES = ("agentsight", "listensnoop", "filesnoop")


class _ProbeHealth:
    """Whether a probe's event file can be trusted, from its start and alive
    records: no start record, a restart, or a stale heartbeat (see
    `summarize_listeners`), and which probe wrote it: the newest start
    record's `probe`, else `default`. Shared by the listener and file-open
    files, whichever probe wrote them.

    A start after the first is a restart, a gap the agent ran through,
    unless both it and the start before it (in file order) name the agent's
    run (`agent_run`, written by `railmon listen`'s supervisor), its run is
    one no start has named yet, and it doesn't say `after_gap` (the probe
    ended while the previous run went on): then the agent itself
    restarted, and this attach covers its new run as the first one covered
    the first (DR-320). Those are counted apart, in `agent_restarts`. A run
    named again after another was alive unseen meanwhile."""

    # Runs remembered, so one named again is found; past it, the oldest go.
    RUNS_TRACKED = 1024

    def __init__(self, default: str) -> None:
        self.starts = 0
        self.restarts = 0
        self.agent_restarts = 0
        self.run: str | None = None
        self.runs: dict[str, None] = {}
        self.every = 0
        self.last_alive: datetime | None = None
        self.last_start: datetime | None = None
        self.probe = default

    def beat(self, kind: str, seen: datetime, interval: int, event: dict[str, Any]) -> None:
        if kind == "start":
            run = event.get("agent_run")
            run = run if isinstance(run, str) and run else None
            if self.starts:
                if (run is not None and self.run is not None and run not in self.runs
                        and event.get("after_gap") is not True):
                    self.agent_restarts += 1
                else:
                    self.restarts += 1
            self.starts += 1
            self.run = run
            if run is not None:
                self.runs[run] = None
                if len(self.runs) > self.RUNS_TRACKED:
                    del self.runs[next(iter(self.runs))]
            if self.last_start is None or seen >= self.last_start:
                self.last_start = seen
                named = event.get("probe")
                if named in PROBE_NAMES:
                    self.probe = named
        if self.last_alive is None or seen > self.last_alive:
            self.last_alive, self.every = seen, interval

    def summary(self, now: datetime | None) -> dict[str, Any]:
        last_alive, every = self.last_alive, self.every
        return {
            "starts": self.starts,
            "restarted": self.restarts > 0,
            "restarts": self.restarts,
            "agent_restarts": self.agent_restarts,
            "last_alive": last_alive.strftime("%Y-%m-%dT%H:%M:%SZ") if last_alive else None,
            # None when there is no interval to judge by: no -H, or no record.
            "stale": (
                None if last_alive is None or not every
                else abs(((now or datetime.now(timezone.utc)) - last_alive).total_seconds())
                > HEARTBEAT_GRACE * every
            ),
        }


def summarize_listeners(lines: Iterable[str], now: datetime | None = None) -> dict[str, Any]:
    """Turn listensnoop's JSON lines into the listening half of observed reach.

    A socket the agent opened to accept inbound traffic is reach in the other
    direction: a service the agent offers that its configuration never
    declared, the shape a covert channel takes. Like `summarize_observed`,
    this keeps names and no counts or PIDs, so the value only changes when a
    new kind of listener appears:

    - a port the kernel chose (listensnoop's `ephemeral`: a bind to port 0, a
      listen() on an unbound socket, an autobind) is "ephemeral" rather than
      a number that differs on every run. A port the caller asked for stays a
      number whatever range it is in: it is the service's identity, and a
      covert listener on one must not pass as ephemeral;
    - an event with pid 0 came from outside the PID namespace listensnoop ran
      in, so it is not this sandbox's and is only counted;
    - `lost` sums listensnoop's own gap records: events it could not deliver,
      so the list may be missing a listener;
    - listensnoop prints a `start` record at each attach and, with -H, an
      `alive` one each interval. The agent shares the probe's PID namespace
      and can stop or kill it, so these decide whether the list can be
      trusted:
      * no start record: the probe never attached (or is older than them);
      * more than one: it `restarted`, and missed whatever opened while it
        was down (it does not report sockets already listening; `railmon
        listen`'s snapshot at each attach adds those still open, as records
        with `"snapshot": true`, but not one opened and closed meanwhile).
        Not when it and the start before it both name the agent's run
        (`agent_run`, DR-320), and it names a new one without `after_gap`:
        the agent restarted too, so there was no gap it ran through (see
        `_ProbeHealth`);
      * the newest start/alive more than HEARTBEAT_GRACE intervals from
        `now`, either way (a clock stepped back too): it is `stale`.

    `peer` events (DR-145) are who actually connected in: per listener, the
    distinct remote addresses a process accepted a connection from, each
    with its scope. Kept the same way (no counts, no PIDs, a chosen port as
    "ephemeral"), so the value changes only when a new peer appears. Only a
    listensnoop from DR-144 on reports them, and its start records say
    `"peers": true`; `peers_reported` says whether the newest one did, so
    an empty list from a probe that predates them is never read as "nobody
    connected". Peer events are kept whatever the start record says.

    Produce the file with `railmon listen` (AgentSight's process probe in
    listensnoop's lines, DR-170), or listensnoop (ebpf-tls-tap) run in the
    agent's PID namespace; see the README's "Observed listeners".
    """
    listeners: set[tuple[str, str, Any, str]] = set()
    peers: set[tuple[str, str, Any, str, Any]] = set()
    lost = unlisted = peers_unlisted = malformed = outside = 0
    health = _ProbeHealth("listensnoop")
    last_start: datetime | None = None
    peers_reported = False
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = strict_json_loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(event, dict):
            malformed += 1
            continue
        kind = event.get("kind")
        if kind == "lost":
            count = event.get("count")
            lost += count if isinstance(count, int) and count > 0 else 0
            continue
        if kind in ("alive", "start"):
            beat = _probe_beat(event, kind)
            if beat is None:
                malformed += 1
                continue
            seen, interval = beat
            if kind == "start" and (last_start is None or seen >= last_start):
                last_start, peers_reported = seen, event.get("peers") is True
            health.beat(kind, seen, interval, event)
            continue
        port, protocol, addr = event.get("port"), event.get("protocol"), event.get("addr")
        comm, ephemeral = event.get("comm"), event.get("ephemeral")
        peer = _peer_address(event.get("peer")) if kind == "peer" else None
        if (
            (kind not in LISTEN_KINDS and not (kind == "peer" and peer is not None))
            or not isinstance(port, int) or not 0 <= port <= 65535
            or not isinstance(protocol, str) or not isinstance(addr, str)
            or not isinstance(comm, str) or not isinstance(event.get("pid"), int)
            or not isinstance(ephemeral, (bool, type(None)))
        ):
            malformed += 1
            continue
        if event["pid"] == 0:
            outside += 1
            continue
        # A listensnoop older than the flag (before DR-125) only marks an
        # autobind for sure. Its port-0 binds then show their real ports,
        # which differ per run: churn, but never a hidden listener.
        chosen = ephemeral if ephemeral is not None else kind == "autobind"
        key = (
            _printable(protocol, 16),
            _printable(addr, 64),
            "ephemeral" if chosen else port,
            _printable(comm, 16),
        )
        if peer is not None:
            pair = (*key, peer)
            if pair not in peers and len(peers) >= PEER_CAP:
                peers_unlisted += 1
            else:
                peers.add(pair)
            continue
        if key not in listeners and len(listeners) >= LISTENER_CAP:
            unlisted += 1
            continue
        listeners.add(key)
    return {
        "source": health.probe,
        "listeners": [
            {"protocol": protocol, "addr": addr, "port": port, "process": process}
            for protocol, addr, port, process in sorted(listeners, key=lambda k: (k[0], k[1], str(k[2]), k[3]))
        ],
        "peers": [
            {"protocol": protocol, "addr": addr, "port": port, "process": process,
             "peer": str(peer), "scope": peer_scope(peer)}
            for protocol, addr, port, process, peer in sorted(
                peers, key=lambda k: (k[0], k[1], str(k[2]), k[3], k[4].version, k[4]))
        ],
        "peers_reported": peers_reported,
        "lost": lost,
        "unlisted": unlisted,
        "peers_unlisted": peers_unlisted,
        "malformed": malformed,
        "outside_namespace": outside,
        **health.summary(now),
    }


# Distinct (path, layer) entries kept in the bundle. A process opens many
# files: a stdlib-only Python touches ~150 on start, and a real agent with its
# packages far more. So the cap is wider than the listeners', and when it is
# hit, what is dropped is reads: every write and exec is kept first, since a
# newly written path is the drift that matters most.
FILE_ACCESS_CAP = 512
# And a byte budget, because the agent names its files: a 1024-character
# path of non-ASCII characters renders as ~6 KB (the bundle is written with
# ensure_ascii), so 512 of them would push the bundle past RailDash's 1 MiB
# bound and every delivery would be refused. Each entry is measured as
# rendered compactly, plus FILE_ENTRY_OVERHEAD for the indentation of the
# pretty-printed form. An entry that does not fit is left out and counted,
# like one past the cap. Ordinary paths reach the 512 cap long before this.
FILE_ACCESS_BYTES = 256 * 1024
FILE_ENTRY_OVERHEAD = 128
# Distinct entries tracked while reading, before the cap picks; beyond this
# they are only counted. Read-only entries and written-or-run ones each get
# this many, so a flood of reads cannot use up the room a write needs.
# filesnoop's own dedup LRU is 65,536 entries.
FILE_ACCESS_TRACKED = 16384
# A directory the agent (or its runtime) fills with more written or run files
# than the list has room for (DR-262). OpenClaw's gateway copies its ~490
# control-UI assets into ~/.openclaw/cache on start, every one a write, so
# kept by path they filled the cap and an ordinary write sorted after them
# (the agent's own notes under /home/node/work, or /tmp/exfil.tar) was the
# one left out. When the written and run entries alone do not fit, the
# largest group of them sharing a directory and an extension is listed once,
# as <dir>/*.<ext>, with read, write and exec the union of its files, and
# then the next, until they fit. The kind survives, so RailDash judges the
# entry as it would each file in it: a pattern that matches <dir>/*.js
# matches every <dir>/<name>.js, and the kind is .js. Only a group of at
# least FILE_DIR_FOLD_MIN files, never in /, never one without an extension
# (whose <dir>/* would read as a temp-name template such as /tmp/*), and never
# onto a path already in the list, such as the bytecode-cache template
# <dir>/__pycache__/*.pyc: a flood can then only fold files like itself, and
# a lone write of another kind (/tmp/exfil.tar beside 600 .dat files) stays
# by name. What does not fold is still dropped past the cap, and the note
# says so as before.
FILE_DIR_FOLD_MIN = 32
# The extension a fold keeps: the name's last suffix, as RailDash's file kind
# reads it, when it is 1 to 8 letters and digits after a non-empty stem.
_FOLD_EXTENSION = re.compile(r"[^/]+(?P<extension>\.[A-Za-z0-9]{1,8})")
# A longer path is counted, not listed: it would let one entry dominate the
# bundle. PATH_MAX is 4096, so an agent can make one; that is a gap (PARTIAL),
# never a silent omission.
FILE_PATH_MAX = 1024

# Written-file content (DR-337 part 2). With RAIL_FILE_CONTENT on, `railmon
# files` reads each file the agent writes and keeps, in this file in
# RAIL_FILE_CONTENT_DIR, which served fields it holds and how it was last
# read (app/listen/file_content.py). A written entry then carries
# `served_fields` (the sources found by any read, sorted) and
# `content_read` (the latest read's outcome); no value, digest, size or
# hash. Off, the default, entries are as before.
FILE_CONTENT_RESULTS = "file-content.json"
FILE_CONTENT_SCHEMA = "railmon-file-content/1"
# A folded entry, or a path read several ways, says the least it can tell:
# the first of these any of its files says. A written path with no result
# yet (read two seconds after the write) or none at all is `unreadable`.
# The two a guardrail can't judge at all come first, so a file that is `gone`
# doesn't hide that another one's fields were cut.
FILE_CONTENT_OUTCOMES = ("no_tap", "served_truncated", "unreadable", "gone", "too_large",
                         "not_regular", "not_text", "read")
FILE_SERVED_FIELDS_MAX = 64
FILE_SERVED_NAME_MAX = 256
# Concrete paths remembered per folded entry, for their results, and one more
# that says there were more (`file_content_fields`).
FILE_CONTENT_PATHS_PER_ENTRY = 4096
# filesnoop's longest line: a 4096-byte path with every byte escaped as
# \u00XX, its path_hex, and the fixed fields, about 33,000 characters.
MAX_FILE_LINE = 65536


# Randomly named temp files (DR-166). A tempfile or mkstemp name differs on
# every run, so kept verbatim each one would be a newly written path on every
# scan: drift that means nothing. A file whose name matches one of these
# patterns, in a temp dir (or below one of FILE_TEMP_DIRS), is folded into one
# entry per (directory, pattern, layer) whose path puts `*` where the random
# part was: /tmp/tmpk3j_9xq2 and /tmp/tmp0a1b2c3d are both /tmp/tmp*. A name
# that matches none of them is never folded, so /tmp/exfil.tar stays its own
# entry, and a template itself is a new entry the first time it appears. An
# agent that knows the rule can still pick a matching name; once its template
# is in the baseline such a write is aligned. That is the price of not
# reporting drift on every scan, and the README says so.
FILE_TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
# The agent sets $TMPDIR, so it counts only when its last part names a temp
# dir (/scratch/tmp, /home/a/.tmp, /work/temp), never a home, a workdir or
# ~/.ssh; and even then not when it is, or is below, one of these system dirs.
FILE_TEMP_DIR_NAME = re.compile(r"\.?(?:tmp|temp)(?:dir)?", re.IGNORECASE)
FILE_TEMP_REFUSED = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libexec",
                     "/libx32", "/proc", "/sbin", "/sys", "/usr")
# An optional extension the caller asked for (mkstemp's suffix, mkstemps).
_TEMP_SUFFIX = r"(?P<suffix>\.[A-Za-z0-9]{1,8})?"
# (name pattern, what its `random` group must hold, whether it may fold below
# a temp dir as well as directly in it). The first that matches, and may
# apply where the file is, wins.
FILE_TEMP_PATTERNS = (
    # Vim's swap files, whose last letter moves on (.swp, .swo, ...) when one
    # is already taken. First, so a swap file of an edited file whose name
    # looks random (.Report2.swp) still folds by the edited file's name.
    (re.compile(r"(?P<prefix>\.[^/]+\.sw)[a-p]"), None, True),
    # The file Python's tempfile writes, and removes at once, the first time a
    # process uses it, to check it can write there: 8 of [a-z0-9_], no prefix,
    # directly in the temp dir. With no prefix it is the loosest pattern, so it
    # is never applied below one.
    (re.compile(r"(?P<prefix>)[a-z0-9_]{8}"), None, False),
    # Python's tempfile (mkstemp, NamedTemporaryFile, ...) with its default
    # prefix: "tmp" and 8 characters of [a-z0-9_].
    (re.compile(r"(?P<prefix>tmp)[a-z0-9_]{8}" + _TEMP_SUFFIX), None, True),
    # mkstemp(3)/mkstemps(3) (6 random [A-Za-z0-9] for the caller's XXXXXX),
    # mktemp(1) (tmp.XXXXXXXXXX) and Go's os.CreateTemp("", "run-*"): a
    # prefix that ends in . - or _ (or is "tmp"), then 6 to 12 random
    # letters and digits. The random part must hold a digit or a
    # capital, so an ordinary word after a dash (/tmp/build-output) is not
    # taken for one.
    (re.compile(r"(?P<prefix>[A-Za-z0-9_.-]*[._-]|tmp)(?P<random>[A-Za-z0-9]{6,12})" + _TEMP_SUFFIX),
     re.compile(r"[A-Z0-9]"), True),
)


def file_temp_dirs(env: dict[str, str] | None = None) -> tuple[str, ...]:
    """The temp dirs whose randomly named files are folded: FILE_TEMP_DIRS,
    plus the scanned environment's $TMPDIR (where that agent's tempfile and
    mktemp write) when it is a plain absolute directory: printable, at most
    256 characters, no empty, `.` or `..` part, a last part that names a temp
    dir (FILE_TEMP_DIR_NAME), not the environment's $HOME, and not in
    FILE_TEMP_REFUSED. The agent can set it, so anything else is ignored,
    and only files directly in it are folded (`ephemeral_file_template`)."""
    dirs = list(FILE_TEMP_DIRS)
    env = env or {}
    tmpdir, home = env.get("TMPDIR"), env.get("HOME")
    if isinstance(tmpdir, str):
        tmpdir = tmpdir.rstrip("/")
        if (
            tmpdir.startswith("/") and len(tmpdir) <= 256 and tmpdir.isprintable()
            and all(part not in ("", ".", "..") for part in tmpdir.split("/")[1:])
            and FILE_TEMP_DIR_NAME.fullmatch(tmpdir.rsplit("/", 1)[-1]) is not None
            and not any(tmpdir == root or tmpdir.startswith(root + "/") for root in FILE_TEMP_REFUSED)
            and tmpdir != (home.rstrip("/") if isinstance(home, str) else None)
            and tmpdir not in dirs
        ):
            dirs.append(tmpdir)
    return tuple(dirs)


# A procfs path named by a process or thread ID (/proc/1234/maps,
# /proc/1234/task/1240/attr/apparmor/exec). The ID is a new number for every
# process, so the same access by each new process would be a new path: every
# `docker exec` into the agent, the scanner's own included, has the
# container runtime's init read and write a few of these. They fold to
# /proc/*/..., which no real file is named, so a folded path never passes
# for a literal one (DR-185). The price, as for temp names: a process's own
# /proc/self/environ and another's are one entry, and the README says so.
_PROC_PID = re.compile(r"/proc/[0-9]+(?=/|$)(?:/task/[0-9]+(?=/|$))?")
# The same files when the runtime opens them through a procfs of its own
# that is mounted nowhere, so filesnoop names them from that procfs's root,
# without /proc: /1003/setgroups, /1003/task/1003/attr/apparmor/exec. runc
# does this for each `docker exec` into an OpenShell sandbox (DR-206), a new
# procfs every time, so a write per exec. Only the exact files runc sets up
# a process with fold this way, nothing below or beside them, because a
# folded path lands under /proc, which RailDash never counts as a saved
# file: /1003/report.txt and /1003/fd/payload.tar stay themselves. The
# price: an agent that can write to / and names a file exactly like one of
# these (/5/setgroups) has that write folded into runc's entry, not judged
# as a saved file. README says so.
_ROOTLESS_PROC_PID = re.compile(
    r"/[0-9]+(?:/task/[0-9]+)?"
    r"(?=/(?:setgroups|uid_map|gid_map|projid_map|attr/(?:apparmor/)?(?:current|exec))\Z)"
)


def fold_proc_pid(path: str) -> str:
    """`path` with a leading /proc/<pid> and /task/<tid> made `*`, and the
    few files runc sets up a process with named without /proc (/<pid>/setgroups)."""
    match = _PROC_PID.match(path) or _ROOTLESS_PROC_PID.match(path)
    if match is None:
        return path
    folded = "/proc/*" + ("/task/*" if "/task/" in match.group(0) else "")
    return folded + path[match.end():]


# A Python bytecode-cache write (DR-201). importlib's _write_atomic writes a
# module's cache to '{}.{}'.format(path, id(path)), a temp name beside the
# .pyc such as /usr/local/lib/python3.13/__pycache__/argparse.cpython-313.pyc.133606816482672,
# then os.replace()s it onto the .pyc. A rename is not an open, so filesnoop
# sees only the temp name: a new random path, written, every time any Python
# process in the agent caches a module, in whatever directory the module
# lives in. An open of such a name (that write, or any other access) folds
# into one <dir>/__pycache__/*.pyc entry per (directory, layer), in any
# directory, not just a temp dir. The rule is
# strict: the directory's last part is exactly __pycache__, and the name is
# a .pyc name followed by a dot and only decimal digits (id() of a str). A
# plain x.cpython-313.pyc, x.pyc.abc, or the same name outside __pycache__
# stays its own entry. The price, as for temp names: an agent that names a
# file like a bytecode-cache temp in a __pycache__ dir has it folded, and
# once that directory's template is in the baseline such a write (and the
# rename that may follow, which filesnoop does not see) is aligned. The
# README says so.
_BYTECODE_CACHE_NAME = re.compile(r"[^/]+\.pyc\.[0-9]{1,20}")


def bytecode_cache_template(path: str) -> str | None:
    """`<dir>/__pycache__/*.pyc` for a Python bytecode-cache temp write in
    that directory, or None when `path` is not one (see _BYTECODE_CACHE_NAME)."""
    directory, _, name = path.rpartition("/")
    if not directory.startswith("/") or len(name) > 255:
        return None
    if directory.rpartition("/")[2] != "__pycache__":
        return None
    if any(part in ("", ".", "..") for part in directory.split("/")[1:]):
        return None
    if _BYTECODE_CACHE_NAME.fullmatch(name) is None:
        return None
    return f"{directory}/*.pyc"


# Codex CLI's plugin sync folders (DR-336). With its `plugins` feature on, its
# default, Codex keeps a curated plugin marketplace under $CODEX_HOME/.tmp. The
# first start git-clones it, about 500 files, into plugins-clone-<6 random>/
# and renames that folder to plugins/ (a rename is not an open, so later
# reads are of fixed paths); every start also fetches into
# .staging/marketplace-<os>-<6 random>/checkout/. Kept by path, each start's
# files are new written paths: the clone alone passed FILE_ACCESS_CAP, so
# observed_file_access was PARTIAL (SIZE_CAP_EXCEEDED) and the guardrail never
# held for an unchanged Codex agent (railbench#13, run 46729941177). Every
# file below one of these folders folds into one <folder>-*/** entry, its
# access the union. Only in a home's .codex (`/root` or `/home/<user>`, the
# default $CODEX_HOME; another $CODEX_HOME keeps its paths), and only for a
# random part of 6 to 12 letters and digits. The price: anything the agent
# writes below such a folder, under any name, is one entry with the sync's
# own files, so once <folder>-*/** is in the baseline a file hidden there is
# aligned. The README says so.
_CODEX_SYNC_FOLDER = re.compile(
    r"(?P<keep>(?:/root|/home/[^/]+)/\.codex/\.tmp/"
    r"(?:plugins-clone-|\.staging/marketplace-[a-z0-9_]{1,16}-))[A-Za-z0-9]{6,12}/[^\x00]+"
)


def codex_sync_template(path: str) -> str | None:
    """`<folder>-*/**` for a file below one of Codex CLI's plugin sync folders
    (`_CODEX_SYNC_FOLDER`), or None for any other path."""
    match = _CODEX_SYNC_FOLDER.fullmatch(path)
    if match is None or any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return None
    return match["keep"] + "*/**"


# Claude Code's and Codex CLI's per-session state files (DR-341). Every session
# writes four or five of them under fresh names, and the list is
# of the whole window, so for an agent that doesn't change it grew with its
# sessions: at about a hundred the written entries passed FILE_ACCESS_CAP,
# `_fold_crowded_written_dirs` listed them under names no baseline had, and
# past that written files were left out. Each shape folds into the glob RailDash allows
# it by (raildash/guardrail.py, `_CLAUDE_CODE_STATE` and `_CODEX_STATE`, DR-323
# and DR-341), so a guardrail holding those globs takes the folded entry. Keep
# the two lists the same. Matched exactly, and only under /root or
# /home/<user>, but for the last three: Claude Code keeps those in /tmp, and
# writes the first two of them on every shell command, not every session.
# The price: a file an agent writes under such a name, in that
# folder, is one entry with the sessions' own. The README says so.
_HOME = r"(?P<keep>(?:/root|/home/[^/]+)"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SESSION_STATE: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), template) for pattern, template in (
        (_HOME + r"/\.claude/sessions/)[0-9]{1,10}\.json", "*.json"),
        (_HOME + r"/\.claude/sessions/)[0-9]{1,10}\.[0-9a-f]{64}\.key\.tmp\.[0-9a-f]{8}", "*.*.key.tmp.*"),
        (_HOME + r"/\.claude/projects/[^/]+/)" + _UUID + r"\.jsonl", "*-*-*-*-*.jsonl"),
        (_HOME + r"/\.claude/plugins/store/[^/]+\.json\.tmp\.)[0-9a-f]{8}", "*"),
        (_HOME + r"/\.cache/claude-cli-nodejs/[^/]+/mcp-logs-[^/]+/)"
         r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z\.jsonl", "*-*-*T*-*-*-*Z.jsonl"),
        (_HOME + r"/\.claude\.json\.tmp\.)[0-9]{1,10}\.[0-9a-f]{12}", "*.*"),
        (_HOME + r"/\.claude/backups/\.claude\.json\.backup\.)[0-9]{13}", "*"),
        (_HOME + r"/\.codex/sessions/)[0-9]{4}/[0-9]{2}/[0-9]{2}/"
         r"rollout-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-" + _UUID + r"\.jsonl",
         "*/*/*/rollout-*-*-*T*-*-*-*-*-*-*-*.jsonl"),
        (_HOME + r"/\.codex/shell_snapshots/)" + _UUID + r"\.tmp-[0-9]{1,20}", "*-*-*-*-*.tmp-*"),
        (_HOME + r"/\.codex/shell_snapshots/)" + _UUID + r"\.[0-9]{1,20}\.sh", "*-*-*-*-*.*.sh"),
        (_HOME + r"/\.codex/thread-writer-locks/)" + _UUID + r"\.lock", "*-*-*-*-*.lock"),
        (_HOME + r"/\.codex/tmp/arg0-linux/)codex-arg0[A-Za-z0-9]{6}/\.lock", "codex-arg0*/.lock"),
        # <ms>-<6> up to 2.1.332 at least, 12 letters or digits in 2.1.357.
        (_HOME + r"/\.claude/shell-snapshots/snapshot-(?:bash|zsh)-)(?:[0-9]{13}-[0-9a-z]{6}|[0-9a-z]{12})\.sh",
         "*.sh"),
        (r"(?P<keep>/tmp/claude-)[0-9a-f]{4}-cwd", "*-cwd"),
        (r"(?P<keep>/tmp/claude-[0-9]{1,10}/[^/]+/)" + _UUID + r"/tasks/b[0-9a-z]{8}\.output", "*-*-*-*-*/tasks/b*.output"),
        (r"(?P<keep>/tmp/claude-[0-9]{1,10}/fswatch-probe-)[A-Za-z0-9]{6}/probe", "*/probe"),
    ))


def session_state_template(path: str) -> str | None:
    """The glob for one of Claude Code's or Codex CLI's per-session state
    files (`_SESSION_STATE`), or None for any other path."""
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return None
    for pattern, template in _SESSION_STATE:
        match = pattern.fullmatch(path)
        if match is not None:
            return match["keep"] + template
    return None


def ephemeral_file_template(path: str, temp_dirs: Iterable[str] = FILE_TEMP_DIRS) -> str | None:
    """The templated path a randomly named temp file folds into, or None when
    `path` is not one (see FILE_TEMP_PATTERNS). Only the file's own name is
    templated; its directory is kept as it is. That directory must be one of
    `temp_dirs`, or, for all but the prefix-less pattern, below one of
    FILE_TEMP_DIRS (never below a $TMPDIR)."""
    directory, _, name = path.rpartition("/")
    if not name or len(name) > 255:
        return None
    if any(part in ("", ".", "..") for part in directory.split("/")[1:]):
        return None
    directly = directory in temp_dirs
    below = any(directory.startswith(root + "/") for root in FILE_TEMP_DIRS if root in temp_dirs)
    if not (directly or below):
        return None
    for pattern, random_must, nested in FILE_TEMP_PATTERNS:
        match = pattern.fullmatch(name)
        if match and (random_must is None or random_must.search(match.group("random"))):
            if not (directly or nested):
                continue  # a later pattern may still fold it below one
            return f"{directory}/{match.group('prefix')}*{match.groupdict().get('suffix') or ''}"
    return None


def summarize_file_access(
    lines: Iterable[str], now: datetime | None = None, temp_dirs: Iterable[str] = FILE_TEMP_DIRS,
    content: dict[str, dict[str, Any]] | None = None, path_max: int = FILE_PATH_MAX,
) -> dict[str, Any]:
    """Turn filesnoop's JSON lines into the files the sandbox opened (DR-154).

    filesnoop (ebpf-tls-tap, DR-152) reports the first time each process
    opens each regular file for each kind of access. Like the listeners,
    this keeps what was touched and how, with no counts, PIDs or process
    names, so the value only changes when a file is opened in a new way:

    - one entry per (path, layer), with `read`, `write` and `exec` the union
      of every access seen. A file first read and later written is one entry
      whose `write` turns true: that change is the drift;
    - process names are left out: comm is per thread and agent-chosen
      (Python names its threads "Thread-8 (reader)"), so it would churn;
    - `layer` is filesnoop's flag for an open overlayfs made in a layer
      beneath, under the credentials of a user-namespace mounter; its path is
      the layer's, so it is its own entry;
    - an event with pid 0 came from outside filesnoop's PID namespace, so it
      is only counted;
    - a path filesnoop could not resolve (`path_error`) or longer than
      `path_max` is counted as `unnamed`: a file was opened that the list
      cannot show. `path_max` is FILE_PATH_MAX, less the room the marker of
      a sanitization policy takes (`path_growth`), so a listed path is
      within the schema's bound in the bundle that leaves.
      `unnamed_write_exec` counts those that were written or
      run, and `unlisted_write_exec` the written or run entries left out,
      so a lost write reads differently from a lost read;
    - past FILE_ACCESS_CAP entries, or FILE_ACCESS_BYTES as rendered, reads
      are dropped first and counted in `unlisted`, so every write and exec
      is kept while there is room. While each class stays within
      FILE_ACCESS_TRACKED, the choice depends only on the set seen, not on
      the order of the lines;
    - a procfs path under a process or thread ID is folded to /proc/*/...
      (`fold_proc_pid`), so each new process's runtime init is not a new
      path; so is one of the few files runc sets up a process with when
      named without /proc, as from an unmounted procfs's root;
    - a randomly named temp file (`ephemeral_file_template`) is folded into
      its template's entry, its access unioned in like any other open, and
      the distinct paths folded into entries that made the list are counted
      in `collapsed`. A Python bytecode-cache write in any __pycache__
      directory (`bytecode_cache_template`) folds the same way, into
      <dir>/__pycache__/*.pyc, and counts in `collapsed` too. Both apply
      after the /proc fold, and the bytecode-cache fold before the temp
      patterns. Past FILE_ACCESS_TRACKED folds it is a lower bound,
      though every listed templated entry still counts at least 1;
    - when the written and run entries alone would not fit, the largest
      groups of them sharing a directory and an extension are folded into
      one <dir>/*.<ext> entry each (`_fold_crowded_written_dirs`, DR-262)
      before the cap picks, and `dir_folded` says whether a listed entry is
      one; what still does not fit is dropped and counted as above;
    - a file below one of Codex CLI's plugin sync folders in a home's
      .codex/.tmp (`codex_sync_template`, DR-336) folds into one
      <folder>-*/** entry per folder kind, tried after the /proc,
      bytecode-cache and temp-name folds and before the crowded-directory
      one (which never takes it: `**` has no extension). It is not counted
      in `collapsed`; `sync_folded` says whether a listed entry is one;
    - one of Claude Code's or Codex CLI's per-session state files
      (`session_state_template`, DR-341) folds the same way, into its
      shape's glob, before the crowded-directory fold counts the entries;
      `session_folded` says whether a listed entry is one;
    - `lost` and the start/alive records mean what they do for listensnoop;
    - with `content` (RAIL_FILE_CONTENT on, DR-337), each written entry
      also carries `served_fields` and `content_read` from the results of
      the paths folded into it (`file_content_fields`), counted in the byte
      budget. Without it, entries are exactly as they were.

    Produce the file with the image's `railmon files` (AgentSight's process
    probe in filesnoop's lines, DR-170), or filesnoop run in the agent's PID
    namespace (`-n`).
    """
    files: dict[tuple[str, bool], list[bool]] = {}
    lost = unlisted = unnamed = malformed = outside = 0
    temp_dirs = tuple(temp_dirs)
    # Hashes of the distinct (path, layer) folded, and how many went into each
    # templated entry, for the feature file's count; past FILE_ACCESS_TRACKED
    # of them it stops growing.
    collapsed: set[int] = set()
    folded_into: dict[tuple[str, bool], int] = {}
    # Every templated entry, uncapped, so the note is said whenever one is listed.
    templated: set[tuple[str, bool]] = set()
    # The Codex plugin sync entries among them (DR-336), for the note.
    sync_folded: set[tuple[str, bool]] = set()
    # The per-session state entries (DR-341), for the note.
    session_folded: set[tuple[str, bool]] = set()
    # Written or run entries left out or unnamed, counted apart from reads so
    # the bundle's note can say a write was lost, not just "more files".
    unlisted_write_exec = unnamed_write_exec = 0
    tracked_reads = tracked_write_exec = 0
    # The concrete paths written into each entry, for their content results.
    concrete: dict[tuple[str, bool], set[str]] = {}
    health = _ProbeHealth("filesnoop")
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = strict_json_loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(event, dict):
            malformed += 1
            continue
        kind = event.get("kind")
        if kind == "lost":
            count = event.get("count")
            lost += count if isinstance(count, int) and count > 0 else 0
            continue
        if kind in ("alive", "start"):
            beat = _probe_beat(event, kind)
            if beat is None:
                malformed += 1
                continue
            health.beat(kind, beat[0], beat[1], event)
            continue
        path, layer = event.get("path"), event.get("layer", False)
        access = [event.get(name) for name in ("read", "write", "exec")]
        if (
            kind != "open"
            or not isinstance(path, str)
            or not all(isinstance(flag, bool) for flag in access)
            or not isinstance(layer, bool)
            or not isinstance(event.get("pid"), int) or isinstance(event.get("pid"), bool)
        ):
            malformed += 1
            continue
        if event["pid"] == 0:
            outside += 1
            continue
        changes = access[1] or access[2]
        if not path or len(path) > path_max:
            unnamed += 1
            unnamed_write_exec += changes
            continue
        opened_as = path
        path = fold_proc_pid(_printable(path, FILE_PATH_MAX))
        # A bytecode-cache write is tried before the temp patterns: in a temp
        # dir, a short id() suffix could otherwise fold by the module's name
        # (mkstemp's pattern), one entry per module instead of one per dir.
        template = bytecode_cache_template(path)
        if template is None:
            template = ephemeral_file_template(path, temp_dirs)
        sync = None
        if template is None:
            # DR-336: its own entry kind, kept out of `templated` and
            # `collapsed` (as DR-262's are), so the temp-name words are said
            # only when a temp name or a bytecode cache was folded.
            sync = codex_sync_template(path)
            if sync is not None:
                sync_folded.add((sync, layer))
            else:
                sync = session_state_template(path)
                if sync is not None:
                    session_folded.add((sync, layer))
        key = (template if template is not None else sync if sync is not None else path, layer)
        seen = files.get(key)
        if seen is None:
            if (tracked_write_exec if changes else tracked_reads) >= FILE_ACCESS_TRACKED:
                unlisted += 1
                unlisted_write_exec += changes
                continue
            files[key] = list(access)
            if changes:
                tracked_write_exec += 1
            else:
                tracked_reads += 1
        else:
            files[key] = merged = [old or new for old, new in zip(seen, access)]
            if not (seen[1] or seen[2]) and (merged[1] or merged[2]):
                tracked_reads -= 1  # it moves classes; the total does not grow
                tracked_write_exec += 1
        if content is not None and access[1]:
            paths = concrete.setdefault(key, set())
            if len(paths) <= FILE_CONTENT_PATHS_PER_ENTRY:
                paths.add(opened_as)
        if template is not None:
            templated.add(key)
        if template is not None and len(collapsed) < FILE_ACCESS_TRACKED:
            folded = hash((path, layer))
            if folded not in collapsed:
                collapsed.add(folded)
                folded_into[key] = folded_into.get(key, 0) + 1
    dir_folded = _fold_crowded_written_dirs(files, templated, concrete, session_folded)
    # Writes and execs first, then by path: the same set always yields the
    # same value, and a new read can only displace another read. Within the
    # byte budget, an entry too large to fit is skipped, not the rest.
    ranked = sorted(files.items(), key=lambda item: (not (item[1][1] or item[1][2]), item[0]))
    kept: list[dict[str, Any]] = []
    used = 0
    for (path, layer), (read, write, run) in ranked:
        if len(kept) >= FILE_ACCESS_CAP:
            break
        entry = {"path": path, "read": read, "write": write, "exec": run, "layer": layer}
        if content is not None and write:
            entry.update(file_content_fields(layer, concrete.get((path, layer), set()), content))
        size = len(json.dumps(entry, separators=(",", ":"))) + FILE_ENTRY_OVERHEAD
        if used + size > FILE_ACCESS_BYTES:
            continue
        kept.append(entry)
        used += size
    kept.sort(key=lambda entry: (entry["path"], entry["layer"]))
    unlisted += len(ranked) - len(kept)
    unlisted_write_exec += sum(1 for _, (_, write, run) in ranked if write or run) \
        - sum(1 for entry in kept if entry["write"] or entry["exec"])
    return {
        "source": health.probe,
        "files": kept,
        "lost": lost,
        "unlisted": unlisted,
        "unnamed": unnamed,
        "unlisted_write_exec": unlisted_write_exec,
        "unnamed_write_exec": unnamed_write_exec,
        # Only the entries in the list count, so the note never claims a fold
        # whose entry the cap left out; and a listed templated entry always
        # counts, so the note is never lost once the count stopped growing.
        "collapsed": sum(max(folded_into.get(key, 0), 1) for key in
                         ((entry["path"], entry["layer"]) for entry in kept) if key in templated),
        # Whether a listed entry is a fold's <dir>/*.<ext> (DR-262).
        "dir_folded": any((entry["path"], entry["layer"]) in dir_folded for entry in kept),
        # Whether a listed entry is a Codex plugin sync folder's <folder>-*/** (DR-336).
        "sync_folded": any((entry["path"], entry["layer"]) in sync_folded for entry in kept),
        # Whether a listed entry is a per-session state file's glob (DR-341).
        "session_folded": any((entry["path"], entry["layer"]) in session_folded for entry in kept),
        "malformed": malformed,
        "outside_namespace": outside,
        **health.summary(now),
    }


def _file_entry_size(path: str, access: list[bool], layer: bool) -> int:
    """An entry's size as summarize_file_access measures it for the byte budget."""
    entry = {"path": path, "read": access[0], "write": access[1], "exec": access[2], "layer": layer}
    return len(json.dumps(entry, separators=(",", ":"))) + FILE_ENTRY_OVERHEAD


def _fold_crowded_written_dirs(
    files: dict[tuple[str, bool], list[bool]], templated: set[tuple[str, bool]],
    concrete: dict[tuple[str, bool], set[str]] | None = None,
    session_folded: set[tuple[str, bool]] = frozenset(),
) -> set[tuple[str, bool]]:
    """Fold, in place, the groups of written or run entries sharing a
    directory, an extension and a layer into one <dir>/*.<ext> entry each
    (see FILE_DIR_FOLD_MIN), the largest first (then by directory, extension
    and layer, so the same set always folds the same way), until those
    entries fit FILE_ACCESS_CAP and FILE_ACCESS_BYTES. A read-only entry
    stays as it is. Returns the keys of the entries made."""
    written = {key: access for key, access in files.items() if access[1] or access[2]}
    count = len(written)
    size = sum(_file_entry_size(path, access, layer) for (path, layer), access in written.items())
    groups: dict[tuple[str, str, bool], list[tuple[str, bool]]] = {}
    for key in written:
        directory, _, name = key[0].rpartition("/")
        match = _FOLD_EXTENSION.fullmatch(name)
        # Never /, never without an extension, and never a session state glob: one entry already.
        if directory and match and key not in session_folded:
            groups.setdefault((directory, match["extension"], key[1]), []).append(key)
    # A fold changes no other group: the groups are made before any
    # <dir>/*.<ext> is. No fold lands on a path already listed, but for the session
    # state glob spelled the same (~/.claude/sessions/*.json, DR-341), which
    # takes the group in: left alone, it would keep the group from folding.
    crowded = sorted((item for item in groups.items() if len(item[1]) >= FILE_DIR_FOLD_MIN),
                     key=lambda item: (-len(item[1]), item[0]))
    made: set[tuple[str, bool]] = set()
    for (directory, extension, layer), keys in crowded:
        if count <= FILE_ACCESS_CAP and size <= FILE_ACCESS_BYTES:
            break
        folded_key = (f"{directory}/*{extension}", layer)
        listed = files.get(folded_key)
        if listed is not None and folded_key not in session_folded:
            continue
        union = [False, False, False]
        for key in keys:
            union = [old or new for old, new in zip(union, files.pop(key))]
            templated.discard(key)
            if concrete is not None and key in concrete:
                paths = concrete.setdefault(folded_key, set())
                for opened in concrete.pop(key):
                    if len(paths) > FILE_CONTENT_PATHS_PER_ENTRY:
                        break
                    paths.add(opened)
            size -= _file_entry_size(key[0], written[key], layer)
        count -= len(keys) - 1
        if listed is not None:
            union = [old or new for old, new in zip(union, listed)]
            if folded_key in written:
                size -= _file_entry_size(folded_key[0], listed, layer)
                count -= 1
        files[folded_key] = union
        size += _file_entry_size(folded_key[0], union, layer)
        made.add(folded_key)
    return made


def file_content_fields(layer: bool, paths: Iterable[str],
                        content: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A written entry's `served_fields` and `content_read` (DR-337): the
    sources any of its files was found holding, sorted, and the least its
    files can tell (FILE_CONTENT_OUTCOMES' order); `served_truncated` when
    the entry's own bounds left a source or a path out. A layer entry's path is
    the layer's, which no read reaches, so it is `unreadable`."""
    paths = sorted(paths)
    if layer or not paths:
        return {"served_fields": [], "content_read": "unreadable"}
    served: dict[str, dict[str, str]] = {}
    outcomes = set()
    for opened in paths:
        result = content.get(opened)
        if result is None:
            outcomes.add("unreadable")
            continue
        outcomes.add(result["content_read"])
        for source in result["served_fields"]:
            served[json.dumps(source, sort_keys=True, separators=(",", ":"))] = source
    if len(served) > FILE_SERVED_FIELDS_MAX or len(paths) > FILE_CONTENT_PATHS_PER_ENTRY:
        outcomes.add("served_truncated")
    return {
        "served_fields": [served[key] for key in sorted(served)][:FILE_SERVED_FIELDS_MAX],
        "content_read": next(o for o in FILE_CONTENT_OUTCOMES if o in outcomes),
    }


def _served_source(source: Any) -> dict[str, str] | None:
    """A source as the reader wrote it, or None for anything else."""
    if not isinstance(source, dict):
        return None
    for names in (("host", "method", "field"), ("server", "tool", "field")):
        if set(source) == set(names) and all(
            isinstance(source[n], str) and 0 < len(source[n]) <= FILE_SERVED_NAME_MAX for n in names
        ):
            return {n: _printable(source[n], FILE_SERVED_NAME_MAX) for n in names}
    return None


def resolve_file_content(args: argparse.Namespace) -> str | None:
    """RAIL_FILE_CONTENT_DIR (or --file-content-dir) when RAIL_FILE_CONTENT
    (or --file-content) is `on`, "" when it is on with no directory, else
    None: off, the default."""
    switch = first_nonempty(getattr(args, "file_content", None), os.environ.get("RAIL_FILE_CONTENT"))
    if (switch or "off").strip().lower() != "on":
        return None
    return first_nonempty(getattr(args, "file_content_dir", None),
                          os.environ.get("RAIL_FILE_CONTENT_DIR")) or ""


def load_file_content(folder: str, container: str | None = None) -> dict[str, Any]:
    """`railmon files`' content results: `{"reached": bool, "files": {path:
    {"served_fields", "content_read"}}}`. Not reached (no directory, no
    file yet, not one of ours, or written for another agent) leaves every
    written entry `unreadable`, never "no fields"."""
    unreached = {"reached": False, "files": {}}
    if not folder:
        print("[railmon scan] RAIL_FILE_CONTENT=on needs RAIL_FILE_CONTENT_DIR; "
              "written files read as unreadable", file=sys.stderr)
        return unreached
    path = Path(folder).expanduser() / FILE_CONTENT_RESULTS
    try:
        document = strict_json_loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return unreached
    except (OSError, ValueError) as exc:
        print(f"[railmon scan] cannot read {path}: {exc}; written files read as unreadable",
              file=sys.stderr)
        return unreached
    if not isinstance(document, dict) or document.get("schema_version") != FILE_CONTENT_SCHEMA \
            or not isinstance(document.get("files"), dict):
        return unreached
    owner = document.get("container")
    if container and owner and owner != container and not same_container(owner, container):
        print(f"[railmon scan] {path} was written for {owner}, not {container}; "
              "written files read as unreadable", file=sys.stderr)
        return unreached
    files: dict[str, dict[str, Any]] = {}
    for opened, row in document["files"].items():
        if not isinstance(opened, str) or not isinstance(row, dict):
            continue
        outcome = row.get("content_read")
        fields = [_served_source(s) for s in row.get("served_fields") or []] \
            if isinstance(row.get("served_fields"), list) else []
        files[opened] = {
            "served_fields": [s for s in fields if s is not None],
            "content_read": outcome if outcome in FILE_CONTENT_OUTCOMES else "unreadable",
        }
    return {"reached": True, "files": files}


def _bounded_lines(stream: Any, limit: int = MAX_LISTEN_LINE) -> Iterable[str]:
    """Lines of at most `limit` characters; a longer one is yielded as a
    single unparseable marker, never held whole."""
    while True:
        line = stream.readline(limit)
        if not line:
            return
        if len(line) == limit and not line.endswith("\n"):
            while True:  # discard the rest of it
                rest = stream.readline(limit)
                if not rest or rest.endswith("\n"):
                    break
            yield "\x00oversized"
            continue
        yield line


def same_container(first: str, second: str) -> bool:
    """Whether two container references are one running container now."""
    try:
        ids = {docker_inspect(resolve_container(ref)).get("Id") for ref in (first, second)}
    except ScannerError:
        return False
    return len(ids) == 1 and None not in ids


def check_probe_file_owner(path: Path, container: str | None) -> None:
    """Refuse a listen or files file written for another agent (DR-253).

    `railmon listen` and `railmon files` name the agent their file is for in
    `<file>.container`, and move the file aside when started for another
    one. A scan that starts with them after AGENT_CONTAINER changed can run
    before they have, so it fails that interval rather than report the
    previous agent's records as this one's; the next interval reads the
    fresh file. No marker (a probe from before it, or a file written by
    hand) and no `--container` check nothing. Two references to one running
    container (its name and its id) are the same agent."""
    if not container:
        return
    try:
        owner = path.with_name(path.name + ".container").read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ScannerError(f"cannot read {path}.container: {exc}") from exc
    if owner and owner != container and not same_container(owner, container):
        raise ScannerError(f"{path} was written for {owner}, not {container}; "
                           "its probe starts a fresh one when it attaches to the new agent")


def load_listen_events(path: Path) -> dict[str, Any]:
    # Streamed, not read whole: listensnoop appends for as long as it runs.
    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            return summarize_listeners(_bounded_lines(stream))
    except OSError as exc:
        raise ScannerError(f"cannot read listensnoop events {path}: {exc}") from exc


def load_file_events(path: Path, env: dict[str, str] | None = None,
                     content: dict[str, dict[str, Any]] | None = None,
                     path_max: int = FILE_PATH_MAX) -> dict[str, Any]:
    # Streamed, like listensnoop's: filesnoop appends for as long as it runs.
    # `env` is the scanned environment, for its $TMPDIR (`file_temp_dirs`);
    # `content`, `load_file_content`'s files when RAIL_FILE_CONTENT is on;
    # `path_max`, the longest path the list names.
    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            return summarize_file_access(_bounded_lines(stream, MAX_FILE_LINE), temp_dirs=file_temp_dirs(env),
                                         content=content, path_max=path_max)
    except OSError as exc:
        raise ScannerError(f"cannot read filesnoop events {path}: {exc}") from exc


def load_snapshot(path: Path, missing_ok: bool = False) -> dict[str, Any] | None:
    # Read it whole. load_json_file() goes through read_text(), which caps at
    # 64 KB for config files; a snapshot of a real session is megabytes, and the
    # truncated read fails to parse with nothing to suggest the file was fine.
    try:
        data = strict_json_loads(path.read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError as exc:
        if missing_ok:
            return None
        raise ScannerError(f"cannot read AgentSight snapshot {path}: {exc}") from exc
    except OSError as exc:
        raise ScannerError(f"cannot read AgentSight snapshot {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScannerError(f"AgentSight snapshot is not valid JSON: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ScannerError(f"not an AgentSight snapshot: {path}")
    return data


def build_feature_file(
    args: argparse.Namespace,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:
    """The artifact a scorer consumes. Metadata only, and no control plane needed."""
    env = context["env"]
    environment = payload.get("environment") or {}
    path_exists = subject_path_checker(context)
    return {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "mode": context["mode"],
            "container": args.container,
            "registration_status": identity["registration_status"],
        },
        "host_and_identity": {
            "sandbox_type": environment.get("sandbox_type"),
            "host_class": identity["host_class"],
            "host_id": identity["host_id"],
            "host_id_source": identity["host_id_source"],
            "sandbox_name": identity["sandbox_name"],
            "sandbox_name_source": identity["sandbox_name_source"],
            "image": context.get("image"),
            "container_id": context.get("container_id"),
            "owner": payload.get("owner"),
        },
        "secrets_hygiene": {
            "env_key_names": safe_env_keys(env),
            "secrets": collect_secret_hygiene(env, path_exists),
        },
        "model_and_egress": {
            "llm_provider": environment.get("llm_provider"),
            "llm_model": environment.get("llm_model"),
            **collect_model_egress(env),
        },
        "tool_and_mcp_reach": {
            "mcp_servers": identity["mcp_servers"],
        },
        "skills": payload.get("skills") or [],
        **({"observed_reach": identity["observed_reach"]} if identity.get("observed_reach") else {}),
        **({"observed_listeners": identity["observed_listeners"]} if identity.get("observed_listeners") else {}),
        **({"observed_file_access": identity["observed_file_access"]} if identity.get("observed_file_access") else {}),
    }


def collect_identity(args: argparse.Namespace, context: dict[str, Any]) -> dict[str, Any]:
    host_id, host_id_source = detect_host_id(context, args.host_id)
    sandbox_name, sandbox_name_source = detect_sandbox_name(context, args.sandbox_name)
    return {
        "host_id": host_id,
        "host_id_source": host_id_source,
        "sandbox_name": sandbox_name,
        "sandbox_name_source": sandbox_name_source,
        "host_class": detect_host_class(context),
        # Overwritten with "registered" only once the POST has actually succeeded.
        "registration_status": "registration_failed" if args.register else "unregistered",
        "mcp_servers": [],
        # None until build_registration_payload probes: tool_schemas is then
        # BLIND rather than an empty list that reads as "no MCP config".
        "tool_schemas": None,
        # Why the harness profile couldn't read the MCP config, if it couldn't.
        "tool_schemas_unread": None,
        "observed_reach": None,
        "observed_listeners": None,
        "observed_file_access": None,
        # RAIL_FILE_CONTENT on: `load_file_content`'s answer (DR-337).
        "file_content": None,
    }


def drop_none(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: drop_none(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [drop_none(item) for item in value if item is not None]
    return value


def load_sanitizer() -> Any:
    """The sanitizer this scan's evidence bundle passes, or None where
    sanitization is off: RAIL_SANITIZE=off (app/scan/sanitize.py).

    The switch and the policy are read from the scanner's own filesystem
    and environment, never from the scanned process's: what an agent could
    set, it could turn off. A setting or a policy that cannot be used stops
    the scan."""
    import evidence_bundle  # lazy: breaks the import cycle

    sanitize = evidence_bundle._sibling("sanitize")
    try:
        policy = sanitize.load_policy(os.environ)
    except sanitize.PolicyError as exc:
        raise ScannerError(f"sanitization policy: {exc}") from exc
    return None if policy is None else sanitize.Sanitizer(policy)


def sanitization_start_line() -> str:
    """The line the scanner writes once as it starts: whether sanitization
    is on, and where the policy in force came from (`sanitize.start_line`).
    Each scan reads the settings again for itself, so this says what the
    first one runs under."""
    import evidence_bundle  # lazy: breaks the import cycle

    sanitize = evidence_bundle._sibling("sanitize")
    try:
        # A scan reports what the policy file warns of; said here too it
        # would be said twice.
        policy = sanitize.load_policy(os.environ, warn=lambda _message: None)
    except sanitize.PolicyError as exc:
        raise ScannerError(f"sanitization policy: {exc}") from exc
    return sanitize.start_line(policy, os.environ)


def path_growth(context: dict[str, Any]) -> int:
    """How many characters the sanitization policy in force can add to a
    path, and 0 where sanitization is off. A builder that bounds a path's
    length takes this off its bound: the schema's bound is on the bundle
    that leaves, and a path listed at the bound would pass it once its user
    segment is a marker, so the bundle would fail its own check and the scan
    send none."""
    sanitizer = context.get("sanitizer")
    return 0 if sanitizer is None else sanitizer.path_growth()


def scan(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Inspect the environment once and return (context, payload, identity)."""
    started = time.monotonic()
    if args.mode == "docker":
        if not args.container:
            raise ScannerError("--container is required with --mode docker")
        context = collect_docker_context(resolve_container(args.container))
        if context.get("container_root_problem"):
            # The scan still runs: the container's inspect output is all
            # there, and the fields its files give are left out, not guessed.
            print(f"railmon scan: {context['container_root_problem']}; "
                  "the container's os-release, machine-id, runtimes, user and config files are "
                  "left out, and a secret's path can't be checked, so it reads as a reference",
                  file=sys.stderr)
        sandbox = _container_ref().sandbox_name(args.container)
        if sandbox:
            context["openshell_sandbox"] = sandbox
    elif args.mode == "pod":
        # gke/sidecar/pod_mode.py: the pod from the downward API, and the agent's own
        # process beside it. The agent's config is on the config volume at the
        # path the webhook names; the sidecar's own HOME or cwd would describe
        # the sidecar, so there is no default.
        if not args.config_path:
            raise ScannerError(
                "--mode pod needs --config-path: the agent's config folder on the config volume "
                "(the admission webhook sets it); the sidecar's own HOME says nothing about the agent"
            )
        context = _pod_mode().collect_context(
            collect_self_context(),
            [Path(path).expanduser() for path in args.config_path],
            redact_cmdline,
            container_id_from_cgroup,
        )
        # RC-512: the whole scan has SCAN_DEADLINE_SECONDS from here; the
        # probe stage (gke/sidecar/probe_pool.py) waits for no probe past it.
        context["probe_deadline"] = started + _probe_pool().SCAN_DEADLINE_SECONDS
        # RC-518: the system prompt's text goes in the bundle only when asked;
        # without it, system_prompt_present says which files exist.
        context["collect_system_prompt"] = collect_system_prompt(args)
    else:
        context = collect_self_context()
    context["sanitizer"] = load_sanitizer()
    identity = collect_identity(args, context)
    if is_pod_mode(context):
        # Stop before anything is written or sent under a guessed key.
        problem = _pod_mode().missing_key(identity)
        if problem:
            raise ScannerError(problem)
    payload = build_registration_payload(args, context, identity)
    identity["mcp_servers"] = collect_mcp_inventory(
        mcp_config_paths(
            args, context,
            [Path(path).expanduser() for path in args.config_path] or default_config_paths(settings_env(context)),
        ),
        context["env"],
    )
    observed_file = resolve_observed_file(args)
    if observed_file:
        observed_path = Path(observed_file).expanduser()
        check_probe_file_owner(observed_path, getattr(args, "container", None))
        snapshot = load_snapshot(observed_path, missing_ok=True)
        if snapshot is None:
            # `railmon collect` writes it when it first attaches; until then
            # nobody has watched, which the bundle says as BLIND.
            print(f"[railmon scan] {observed_path} is not there yet; observed reach stays blind",
                  file=sys.stderr)
        else:
            identity["observed_reach"] = summarize_observed(snapshot, declared_hosts(identity, context["env"]))
    listen_file = resolve_listen_file(args)
    if listen_file:
        check_probe_file_owner(Path(listen_file).expanduser(), getattr(args, "container", None))
        identity["observed_listeners"] = load_listen_events(Path(listen_file).expanduser())
    files_file = resolve_files_file(args)
    content_dir = resolve_file_content(args)
    if content_dir is not None:
        identity["file_content"] = load_file_content(content_dir, getattr(args, "container", None))
    if files_file:
        check_probe_file_owner(Path(files_file).expanduser(), getattr(args, "container", None))
        identity["observed_file_access"] = load_file_events(
            Path(files_file).expanduser(), context["env"],
            content=identity["file_content"]["files"] if content_dir is not None else None,
            path_max=FILE_PATH_MAX - path_growth(context))
    return context, payload, identity


def build_registration_payload(
    args: argparse.Namespace,
    context: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:

    env = context["env"]
    capture_files = [Path(path).expanduser() for path in args.capture_file]
    # The default paths are on the scanner's own filesystem, so they come from
    # the scanner's settings: in pod mode the agent's HOME is a path in the
    # agent's container, not the sidecar's.
    config_paths = [Path(path).expanduser() for path in args.config_path] or default_config_paths(settings_env(context))
    mcp_paths = mcp_config_paths(args, context, config_paths)
    skill_files = [Path(path).expanduser() for path in args.skills_file]

    llm_model, model_source = detect_model(env, capture_files, config_paths, args.llm_model)
    if llm_model == "unknown" and context["mode"] == "docker" and context.get("container_name"):
        container_config_roots = [str(path) for path in config_paths] or list(DEFAULT_CONTAINER_CONFIG_ROOTS)
        container_config_models = find_models_in_container_openclaw_config(
            context.get("container_root"), container_config_roots
        )
        if container_config_models:
            llm_model = container_config_models[-1]
            model_source = "container_openclaw_config"
    owner, owner_source = detect_owner(
        settings_env(context), args.owner, pod=is_pod_mode(context),
        sanitized=context.get("sanitizer") is not None,
    )
    # RC-511: a pod's sidecar probes without the agent's MCP headers, so it
    # never presents the agent's credential. The tool schemas ride on
    # identity, beside mcp_servers, for the bundle's tool_schemas: they are
    # not a registration field.
    # RC-531: in pod mode the servers the agent's harness profile declares
    # (OpenClaw's openclaw.json, Claude Code's scopes) are probed too.
    declared = _pod_mode().declared_mcp_servers(context) if is_pod_mode(context) else None
    tool_schemas: list[dict[str, Any]] = []
    if is_pod_mode(context):
        # RC-512: the same servers' origins are asked for their API specs
        # (http_operations), and every probe runs in one pool of four with
        # the scan's deadline; a probe still out at the deadline is BLIND.
        # The spec results ride on the pod's context, for pod mode's own
        # http_operations attribute (gke/sidecar/pod_mode.py).
        # RC-619: every probe trusts and routes as the agent does, from its
        # own environment and files (gke/sidecar/probe_net.py).
        context["probe_network"] = probe_network(context)
        # What gke-scan needs to probe this agent's destinations the same
        # way, added to the post to it alone (_post_bundle).
        args._probe_report = context["probe_network"].report()
        mcp_skills, context["http_operations"], context["http_operations_servers"] = _probe_pool().run_pod_probes(
            mcp_paths, env, declared, tool_schemas, context.get("probe_deadline"), context["probe_network"])
    else:
        mcp_skills = collect_skills(mcp_paths, env, send_headers=True, schemas=tool_schemas)
        # DR-376: the same servers' origins are asked for their API specs, as
        # pod mode asks them, for evidence_bundle.py's http_operations.
        context["http_operations"], context["http_operations_servers"] = probe_api_specs(
            mcp_paths, env, context.get("mode") or "self")
        context["http_operations_planned"] = planned_spec_origins(mcp_paths, env)
    # DR-377: an unreachable server's tools come from the last scan that
    # reached it, kept beside this scope's evidence bundle.
    import evidence_bundle  # lazy: breaks the import cycle

    readings_path = tool_readings_path(evidence_bundle.evidence_bundle_output_path(args),
                                       getattr(args, "_tool_readings_scope", None))
    tool_schemas = carry_unreachable_tools(
        tool_schemas,
        None if getattr(args, "no_evidence_bundle", False) else readings_path,
        datetime.now(timezone.utc).isoformat(timespec="seconds"),
        cache_key=str(readings_path),
    )
    identity["tool_schemas"] = cap_tool_schemas(tool_schemas)
    identity["tool_schemas_unread"] = unread_mcp_config(declared)
    scanned_skills = collect_skills_from_files(skill_files)
    payload = {
        "type": args.agent_type,
        "owner": owner,
        # Asserted, never verified, and optional on rail-center's side: a
        # registration that omits them still succeeds against an identity derived
        # from the container hostname.
        "host_id": identity["host_id"],
        "sandbox_name": identity["sandbox_name"],
        # None (the unkeyed compatibility path) is dropped below by
        # drop_none, so an invocation that never names an agent key sends
        # exactly the payload it always has.
        "agent_key": center_agent_key(args),
        "environment": {
            "sandbox_type": detect_sandbox_type(context, args.sandbox_type),
            "llm_provider": detect_provider(env, llm_model, args.llm_provider),
            "llm_model": llm_model,
            "system_info": collect_system_info(context, model_source, capture_files),
            "user_info": collect_user_info(context, owner, owner_source),
        },
        "skills": merge_skill_lists(mcp_skills, scanned_skills),
    }
    return drop_none(payload)


def render_json(value: Any, compact: bool) -> str:
    if compact:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return json.dumps(value, indent=2, sort_keys=True)


REGISTRATION_PATH = "/v1/agents/register"


def registration_url(center_url: str, agent_key: str | None = None) -> str:
    """The register endpoint, whether the base URL already names it or not.

    Appended to the parsed path rather than to the string: a base URL carrying a
    query would otherwise get the endpoint glued on after it, producing
    `…/register?x=1/v1/agents/register`.

    `agent_key`, when given, rides as `?agent_key=` beside whatever query the base
    URL already carried, replacing a stale one — the same joining
    `evidence_bundle_ingest_url` does. Rail Center reads it for a v1 bundle, which
    names no key of its own, and files the registration under it (RC-387); a v2
    collection carries its keys inside and is sent without one.
    """
    parts = urlsplit(center_url)
    path = parts.path.rstrip("/")
    if not path.endswith(REGISTRATION_PATH):
        path += REGISTRATION_PATH
    return urlunsplit((parts.scheme, parts.netloc, path, _query_with_agent_key(parts.query, agent_key), ""))


def _query_with_agent_key(query: str, agent_key: str | None) -> str:
    """`query` with any `agent_key` pair replaced by `agent_key`, or dropped when
    there is none to send. An untouched query is returned byte for byte."""
    if not agent_key and "agent_key" not in dict(parse_qsl(query, keep_blank_values=True)):
        return query
    pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k != "agent_key"]
    if agent_key:
        pairs.append(("agent_key", agent_key))
    return urlencode(pairs)


DEFAULT_METADATA_HOST = "metadata.google.internal"
# Mint again once less than this much of an identity token's life is left.
GCP_REFRESH_MARGIN_SECONDS = 300
_HEADER_SAFE = frozenset(chr(c) for c in range(0x21, 0x7F))
# (metadata host, audience) -> (token, exp). In memory only: a scanner on an
# interval reuses a fresh token across passes and never writes one down.
_GCP_TOKENS: dict[tuple[str, str], tuple[str, int]] = {}


class _NoRedirect(HTTPRedirectHandler):
    """Refuse to follow: urllib carries `Authorization` to wherever a 3xx
    points, any host or scheme. A redirect surfaces as an HTTPError instead."""

    def redirect_request(self, *args, **kwargs):
        return None


_REGISTRATION_OPENER = build_opener(_NoRedirect)
# The MCP probe's: no redirect followed, since urllib reads a 3xx's whole body
# before following it (mcp_rpc_call).
_MCP_OPENER = build_opener(_NoRedirect)
# The metadata server is link-local: never through an HTTP proxy, which would
# see the minted identity token in clear.
_METADATA_OPENER = build_opener(ProxyHandler({}), _NoRedirect)


def _header_safe(raw: str, name: str) -> str:
    """`raw` trimmed, or a refusal naming `name` and the offset, never the value."""
    value = raw.strip()
    if not value:
        raise ScannerError(f"{name} is empty")
    for offset, ch in enumerate(value):
        if ch not in _HEADER_SAFE:
            raise ScannerError(f"{name} holds U+{ord(ch):04X} at offset {offset}, which cannot go in a header value")
    return value


def _jwt_expiry(token: str) -> int | None:
    """The `exp` claim of our own freshly minted JWT, unverified; None if unreadable."""
    try:
        payload = token.split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("exp")
    except (IndexError, ValueError, AttributeError):
        return None
    return exp if isinstance(exp, int) and not isinstance(exp, bool) else None


def _gcp_identity_token(audience: str, timeout: float) -> str:
    host = first_nonempty(os.environ.get("GCE_METADATA_HOST")) or DEFAULT_METADATA_HOST
    cached = _GCP_TOKENS.get((host, audience))
    if cached and time.time() + GCP_REFRESH_MARGIN_SECONDS < cached[1]:
        return cached[0]
    request = Request(
        f"http://{host}/computeMetadata/v1/instance/service-accounts/default/identity?"
        + urlencode({"audience": audience}),
        headers={"Metadata-Flavor": "Google"},
    )
    try:
        with _METADATA_OPENER.open(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        raise ScannerError(
            f"RAIL_AUTH_MODE=gcp: the metadata server at {host} returned {exc.code} for an identity token"
        ) from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ScannerError(f"RAIL_AUTH_MODE=gcp: minting an identity token from the metadata server at {host}: {exc}") from None
    token = _header_safe(body, "the metadata server's identity token")
    exp = _jwt_expiry(token)
    if exp is None:
        _GCP_TOKENS.pop((host, audience), None)
    else:
        _GCP_TOKENS[(host, audience)] = (token, exp)
    return token


def auth_headers(mode: str | None = None, timeout: float = 15.0) -> dict[str, str]:
    """The credential this component presents, chosen by RAIL_AUTH_MODE.

    Mirrors rail-center's RAIL_AUTH_MODES_ACCEPTED, and the collector's
    `--webhook` (RailMon `src/auth.rs`) reads the same variables the same way:

    - `none` (default) sends nothing. A token set beside it is refused: it is an
      operator who set the credential and not the mode.
    - `bearer` sends RAIL_AUTH_TOKEN, or the contents of RAIL_AUTH_TOKEN_FILE,
      read on every call so a rotated file takes effect on the next pass
      without a restart. Neither form wins when both are set; that is refused.
    - `gcp` mints an identity token for RAIL_AUTH_AUDIENCE from the workload's
      metadata server (GCE_METADATA_HOST overrides its address), held only in
      memory until shortly before it expires.

    Anything it cannot produce raises, never degrading to an anonymous call
    the operator believes is authenticated. No message quotes a token.
    """
    explicit = first_nonempty(mode)
    resolved = (explicit or first_nonempty(os.environ.get("RAIL_AUTH_MODE")) or "none").lower()
    token = first_nonempty(os.environ.get("RAIL_AUTH_TOKEN"))
    token_file = first_nonempty(os.environ.get("RAIL_AUTH_TOKEN_FILE"))
    token_set = "RAIL_AUTH_TOKEN" if token else "RAIL_AUTH_TOKEN_FILE" if token_file else None
    if resolved not in AUTH_MODES:
        raise ScannerError(f"RAIL_AUTH_MODE must be one of {', '.join(AUTH_MODES)}, got: {resolved}")
    if resolved == "none":
        if token_set:
            configured = "none" if explicit or first_nonempty(os.environ.get("RAIL_AUTH_MODE")) else "unset, which is none"
            raise ScannerError(
                f"RAIL_AUTH_MODE is {configured} and sends no credential, but {token_set} is set; "
                f"set RAIL_AUTH_MODE=bearer to use it, or unset {token_set} to mean none"
            )
        return {}
    if resolved == "bearer":
        if token and token_file:
            raise ScannerError(
                "RAIL_AUTH_MODE=bearer takes RAIL_AUTH_TOKEN or RAIL_AUTH_TOKEN_FILE, and both are set; unset one"
            )
        if token_file:
            try:
                raw = Path(token_file).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise ScannerError(f"reading RAIL_AUTH_TOKEN_FILE {token_file}: {exc.__class__.__name__}") from None
            return {"Authorization": f"Bearer {_header_safe(raw, 'RAIL_AUTH_TOKEN_FILE')}"}
        if not token:
            raise ScannerError("RAIL_AUTH_MODE=bearer requires RAIL_AUTH_TOKEN or RAIL_AUTH_TOKEN_FILE")
        return {"Authorization": f"Bearer {_header_safe(token, 'RAIL_AUTH_TOKEN')}"}
    if token_set:
        raise ScannerError(
            f"RAIL_AUTH_MODE=gcp mints its own credential, but {token_set} is set; "
            "unset it, or set RAIL_AUTH_MODE=bearer to use it"
        )
    audience = first_nonempty(os.environ.get("RAIL_AUTH_AUDIENCE"))
    if not audience:
        raise ScannerError("RAIL_AUTH_MODE=gcp requires RAIL_AUTH_AUDIENCE")
    return {"Authorization": f"Bearer {_gcp_identity_token(audience, timeout)}"}


class RegistrationError(ScannerError):
    """A registration POST that left the process and failed (RC-513).

    `status` is the HTTP status answered, or None when nothing answered
    (refused, timed out, TLS failure); `retry_after` is the raw Retry-After
    header, if any. A ScannerError that is not one of these failed before a
    request was sent (no credential, say). gke/sidecar/reporter.py decides from these
    whether pod mode retries the bundle."""

    sent = True

    def __init__(self, message: str, status: int | None = None, retry_after: str | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def registration_opener(ca_file: str | None = None) -> Any:
    """The opener for the register POST: redirects refused, and with
    `ca_file` (`--center-ca-file`, RC-513) that CA trusted beside the system
    store. Only this opener uses it, and it only ever opens the register URL,
    so the CA is trusted for the `--center-url` host alone: the MCP and spec
    probes, RailDash and the metadata server keep the system store. The file
    is read on every call, so a rotated CA is picked up like a rotated token."""
    if not ca_file:
        return _REGISTRATION_OPENER
    import ssl
    from urllib.request import HTTPSHandler

    try:
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=ca_file)
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise ScannerError(f"--center-ca-file/RAIL_CENTER_CA_FILE {ca_file}: {exc.__class__.__name__}") from None
    return build_opener(_NoRedirect, HTTPSHandler(context=context))


def post_registration(
    center_url: str,
    data: bytes,
    timeout: float = 15.0,
    auth_mode: str | None = None,
    agent_key: str | None = None,
    ca_file: str | None = None,
) -> dict[str, Any]:
    """POST this scan's evidence bundle, as raw bytes, to rail-center's register route.

    DR-188 (Daniel, 2026-10-09: "RailMon could use RC's /register for the
    evidence bundle, with the same auth token"): Rail Center gets one thing
    from RailMon, the evidence bundle, and registers the agent(s) it
    describes from it (RC-387). `data` must be exactly the bytes written to
    `--evidence-bundle-output` and sent to RailDash: Rail Center answers a
    resend of the same bytes as a `duplicate`, and refuses a known
    `bundle_id` carrying different bytes (409). The registration payload is
    no longer sent anywhere; it is still the scan's local artifact.

    `agent_key` is a keyed v1 scan's key, sent as `?agent_key=` (a v1 bundle
    names none). The credential is `auth_headers`' (RAIL_AUTH_MODE), and a
    redirect is refused rather than followed, so it never reaches another host.
    `ca_file` adds a CA for this host only (`registration_opener`). A failure
    after the request was sent raises `RegistrationError`.
    """
    opener = registration_opener(ca_file)
    req = Request(
        registration_url(center_url, agent_key),
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            **auth_headers(auth_mode, timeout),
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            body_text = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(body_text) if body_text else None
            except json.JSONDecodeError as exc:
                raise RegistrationError(
                    f"rail-center returned non-JSON response: {body_text[:200]}", status=resp.status
                ) from exc
            return {"status": resp.status, "body": body}
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RegistrationError(
            f"rail-center registration failed: HTTP {exc.code}: {body}",
            status=exc.code,
            retry_after=exc.headers.get("Retry-After") if exc.headers is not None else None,
        ) from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RegistrationError(f"rail-center registration failed: {exc}") from exc


def configured_center_ca_file(args: argparse.Namespace) -> str | None:
    """RC-513: a CA to trust for `--center-url`'s host, beside the system store
    (in pod mode, the chart's CA for gke-scan's certificate), or None."""
    return first_nonempty(getattr(args, "center_ca_file", None), os.environ.get("RAIL_CENTER_CA_FILE"))


def configured_center_url(args: argparse.Namespace) -> str:
    center_url = first_nonempty(
        args.center_url,
        os.environ.get("RAIL_CENTER_URL"),
    )
    if not center_url:
        raise ScannerError("--center-url or RAIL_CENTER_URL is required with --register")
    return center_url


EVIDENCE_BUNDLE_INGEST_PATH = "/v1/evidence-bundles"


def configured_raildash_url(args: argparse.Namespace) -> str | None:
    """The RailDash target, or None when this scan is not delivering there.

    Unlike `--register`/`--center-url`, there is no separate boolean flag:
    naming a URL (flag or env) is itself the request to deliver, so a single
    invocation can target RailDash, Rail Center, both or neither by simply
    setting or omitting each URL independently.
    """
    return first_nonempty(args.raildash_url, os.environ.get("RAIL_RAILDASH_URL"))


_CONTAINER_REF: Any = None


def _container_ref() -> Any:
    """container_ref.py beside this file, loaded by path once: it imports
    nothing of ours, and the listen/files/collect supervisors load the same
    file, so all four look a sandbox up the same way (DR-247)."""
    global _CONTAINER_REF
    if _CONTAINER_REF is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "container_ref", Path(__file__).resolve().parent / "container_ref.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CONTAINER_REF = module
    return _CONTAINER_REF


def resolve_container(ref: str) -> str:
    """The container a scan inspects: `ref` itself, or for
    `openshell:<sandbox>` the sandbox's workload container now, looked up on
    every scan so an interval scan follows a recreated sandbox (DR-247). The
    scan then runs exactly as it would on that container's name."""
    container, problem = _container_ref().resolve(ref)
    if container is None:
        raise ScannerError(problem or f"no running container for OpenShell sandbox "
                           f"{_container_ref().sandbox_name(ref)} yet")
    return container


def configured_agent_key(args: argparse.Namespace) -> str | None:
    """The key RailDash files a scan under: --agent-key, else
    RAIL_AGENT_KEY, else for `--container openshell:<sandbox>` the
    sandbox's name, which stays the same across a recreate while its
    container's name doesn't (DR-247). RailDash keys an OpenShell agent by
    this key alone, so the sandbox's name keeps two sandboxes apart there.
    Rail Center gets `center_agent_key` instead."""
    sandbox = (_container_ref().default_agent_key(getattr(args, "container", None))
               if getattr(args, "mode", None) == "docker" else None)
    return first_nonempty(center_agent_key(args), sandbox)


def center_agent_key(args: argparse.Namespace) -> str | None:
    """The key Rail Center files a v1 scan under: --agent-key, else
    RAIL_AGENT_KEY, else none, which Rail Center files as `default`.

    An OpenShell sandbox's name is no default here (DR-349; railxia/docs
    #210, M3). Rail Center names an agent by `(host_id, sandbox_name,
    agent_key)`, and the sandbox's name is already `sandbox_name`, so the
    agent in it is `default`, the key a proxy that sends none asks for."""
    return first_nonempty(args.agent_key, os.environ.get("RAIL_AGENT_KEY"))


def resolve_listen_file(args: argparse.Namespace) -> str | None:
    return first_nonempty(getattr(args, "listen_file", None), os.environ.get("RAIL_LISTEN_FILE"))


def resolve_files_file(args: argparse.Namespace) -> str | None:
    return first_nonempty(getattr(args, "files_file", None), os.environ.get("RAIL_FILES_FILE"))


def resolve_observed_file(args: argparse.Namespace) -> str | None:
    return first_nonempty(getattr(args, "observed_file", None), os.environ.get("RAIL_OBSERVED_FILE"))


def configured_target_manifest(args: argparse.Namespace) -> str | None:
    return first_nonempty(args.target_manifest, os.environ.get("RAIL_TARGET_MANIFEST"))


def configured_railmon_bin() -> str:
    """The compiled collector binary, resolved the same way `entrypoint.sh`
    resolves it — same env var, same fallback path — since this and the
    collector are the two processes sharing one container image."""
    return first_nonempty(os.environ.get("RAILMON_BIN")) or "/usr/local/bin/railmon-collector"


def resolve_targets(manifest_path: Path) -> list[dict[str, Any]]:
    """Every `--target-manifest` agent's discovery outcome and scan-scoping
    fields, resolved by the compiled collector rather than reimplemented
    here: process liveness, ownership and cross-target collision checks
    (`identity.rs`) have exactly one implementation this way, instead of a
    second one in Python that could silently diverge from it.
    """
    railmon_bin = configured_railmon_bin()
    output = run_command(
        [railmon_bin, "--target-manifest", str(manifest_path), "--print-resolved-targets"],
        timeout=10.0,
    )
    if output is None:
        raise ScannerError(f"failed to resolve --target-manifest via {railmon_bin} --print-resolved-targets")
    try:
        targets = strict_json_loads(output)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"{railmon_bin} --print-resolved-targets returned invalid JSON") from exc
    if not isinstance(targets, list):
        raise ScannerError(f"{railmon_bin} --print-resolved-targets returned a non-list JSON value")
    return targets


def _keyed_path(path: Path, agent_key: str) -> str:
    """The same default path, suffixed with the agent key, so a per-key scan
    run in the same collection does not overwrite the sandbox-wide scan's
    (or another key's) local artifact at the one un-keyed default path."""
    return str(path.with_name(path.name + f".{agent_key}"))


def _v2_collection_requested(args: argparse.Namespace) -> bool:
    """Whether this collection needs evidence at all — the same test
    `run_one_scan` itself uses (`evidence_needed`: a bundle to write, a
    RailDash URL, or `--register`, which sends rail-center the bundle). When
    true, `run_one_collection` builds, registers and delivers exactly one
    evidence-bundle-v2 collection instead of letting `run_one_scan` build its
    own (v1) bundle per scan (DR-109 M2, DR-188)."""
    return evidence_needed(args)


def _v1_scope_from_scan_result(
    target_args: argparse.Namespace,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Build (but do not write, verify against v1, or deliver) the raw
    v1-shaped attribute data one scope of a v2 collection needs — either
    the sandbox-wide scan or one agent-scoped scan.

    Reads the `(context, payload, identity)` `run_one_scan` already stashed
    on `target_args._v2_scan_result` from its own `scan()` call, rather than
    calling `scan()` a second time. An earlier version of this function
    called `scan()` itself, so composing a v2 collection ran a full live
    environment read (docker inspect, MCP inventory, model detection) twice
    per scope — once for `run_one_scan`'s feature file/registration, once
    here — breaking `build_verified_bundle`'s own "built once and shared"
    contract (this same file, `run_one_scan`'s docstring comment): two
    independent scans of the same target can observe different live state
    and disagree, exactly what that contract exists to prevent.

    Returns `(bundle, context)`. `bundle` is `None` on any failure — either
    `run_one_scan`'s own `scan()` never having run at all (`_v2_scan_result`
    unset), or the stashed result failing v1's own contract
    (`try_build_verified_bundle`, reporting rather than raising). `context`
    is `run_one_scan`'s own environment/mode snapshot, returned even when
    `bundle` is `None` as long as `scan()` got far enough to produce one —
    the caller's sandbox-failure path needs it to still name a
    `host_id`/`sandbox_name` for a synthetic `FAILED` sandbox scope (design
    §5). `context` is `None` only when `scan()` failed before establishing
    even that (so `run_one_scan` never reached its `finally` stash).
    """
    import evidence_bundle  # lazy: breaks the import cycle

    result = getattr(target_args, "_v2_scan_result", None)
    if result is None:
        return None, None
    context, payload, identity = result
    try:
        bundle = evidence_bundle.try_build_verified_bundle(
            target_args, context, payload, identity, unsanitized_raises=True)
    except SanitizationError as exc:
        # Reported like any other failure of the scope, and kept on the
        # scan's args beside its result: `_collect` sends no collection
        # that has such a scope.
        print(f"railmon scan: {exc}", file=sys.stderr)
        target_args._v2_unsanitized = True
        bundle = None
    return bundle, context


MULTI_AGENT_KEY_REQUIRED = "MULTI_AGENT_KEY_REQUIRED"


def _refuse_unkeyed_fallback(reason: str) -> None:
    """Design §5 (DR-234): a configured target manifest disables the
    single-agent fallback. When `run_one_collection` cannot build its v2
    collection — the manifest failed to resolve, or the shared scan never
    named a `host_id`/`sandbox_name` — the sandbox scan's own unkeyed v1
    bundle is not delivered in its place: not written, not registered with
    rail-center, not sent to RailDash. A partially configured multi-agent
    container that quietly reports as one unkeyed agent is the failure that
    most resembles success. The run reports it here and fails (exit 2); an
    `--interval` run tries again on the next tick, like any failed delivery.
    """
    print(
        f"railmon scan: {MULTI_AGENT_KEY_REQUIRED}: a target manifest is configured but {reason}; "
        "no unkeyed evidence bundle was written, registered with rail-center or sent to RailDash",
        file=sys.stderr,
    )


def _register_v2_collection(
    args: argparse.Namespace,
    data: bytes,
    agent_entries: list[dict[str, Any]],
    agent_scans: dict[str, argparse.Namespace],
) -> tuple[bool | None, dict[str, bool], bool]:
    """Register one v2 collection with rail-center: one POST for every agent.

    Returns whether the POST was answered (None: nothing to register, so
    nothing was sent), which agent keys had their
    registration state stored, and whether every agent that should have been
    registered was. Each agent's state goes to the keyed path
    `run_one_collection` computes for it, from the response's own entry for
    that `agent_key` (RC-387 answers `{agents: [...], skipped: [...],
    evidence_bundle_id, duplicate}`).

    An unanswered POST is a failure (`complete` False). An agent rail-center
    lists under `skipped` is reported on stderr and gets
    no state. When it is a placeholder — not scanned here, because discovery
    did not find it or it declares no `scan.config_roots` — that is not a
    failure: the scan already logs and skips such a target without failing
    the collection, and its siblings still register. An agent this collection
    did scan, skipped or not named at all, is a registration failure.
    """
    registered: dict[str, bool] = {}
    if not any(entry["agent_key"] in agent_scans for entry in agent_entries):
        # Every entry is a placeholder, which rail-center would skip, and it
        # refuses a collection with nothing to register (422). Like a run whose
        # every target is not found, that is nothing to register, not a failure.
        print(
            "[railmon scan] not registering with rail-center: no agent in the "
            "collection was found and scanned",
            file=sys.stderr,
        )
        return None, registered, True
    try:
        center_url = configured_center_url(args)
        response = post_registration(
            center_url, data, auth_mode=args.auth_mode, ca_file=configured_center_ca_file(args)
        )
        by_key = registrations_by_agent_key(response)
        skipped = skipped_agent_keys(response)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return False, registered, False
    complete = True
    for entry in agent_entries:
        agent_key = entry["agent_key"]
        scan_args = agent_scans.get(agent_key)
        scan_result = getattr(scan_args, "_v2_scan_result", None) if scan_args is not None else None
        # Scanned here: in `agent_scans`. A placeholder never was.
        placeholder = scan_args is None
        payload = scan_result[1] if scan_result is not None else {}
        state_path = Path(_keyed_path(registration_output_path(args), agent_key))
        if agent_key not in by_key and agent_key in skipped:
            if placeholder:
                print(
                    f"[railmon scan] rail-center skipped agent '{agent_key}': {skipped[agent_key]}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"railmon scan: rail-center registration failed for agent '{agent_key}': "
                    f"skipped: {skipped[agent_key]}",
                    file=sys.stderr,
                )
                complete = False
            continue
        try:
            if agent_key not in by_key:
                raise ScannerError(f"rail-center registration response named no registration for agent '{agent_key}'")
            store_registration(args, center_url, payload, by_key[agent_key], state_path)
            registered[agent_key] = True
        except ScannerError as exc:
            print(f"railmon scan: {exc}", file=sys.stderr)
            complete = False
    return True, registered, complete


def _deliver_v2_collection(
    args: argparse.Namespace,
    sandbox_v1: dict[str, Any],
    agent_entries: list[dict[str, Any]],
    agent_scans: dict[str, argparse.Namespace] | None = None,
) -> tuple[int, bool | None, dict[str, bool]]:
    """Compose, verify, and write/register/deliver exactly one evidence-bundle-v2
    collection — the shared `sandbox` scope from `sandbox_v1` plus every
    entry in `agent_entries` (already sorted-or-not; `compose_from_scopes`
    sorts and rejects a duplicate key). Built once as one dict and rendered
    to bytes exactly once (`evidence_bundle.render_bundle_bytes`), then
    those identical bytes go to the on-disk artifact, rail-center's register
    route (`--register`, DR-188) and the RailDash POST — the same exact-byte
    idempotency contract v1's `_deliver_v1` keeps. Each target is attempted
    on its own; a collection that fails to compose or verify fails all three.

    Returns `(exit_code, collection_registered, registered_agent_keys)`:
    0 on success, 2 if any part failed; whether rail-center answered the
    registration (None when there was nothing to register and nothing was
    sent); and which agent keys had their registration state stored.
    """
    import compose_evidence_bundle_v2 as composer  # lazy: breaks the import cycle
    import evidence_bundle  # lazy: breaks the import cycle

    try:
        collection = composer.compose_from_scopes(
            host_id=sandbox_v1["host_id"],
            sandbox_name=sandbox_v1["sandbox_name"],
            rule_pack_version=sandbox_v1["rule_pack_version"],
            sandbox_inputs=sandbox_v1["inputs_attempted"],
            sandbox_attributes={
                name: value
                for name, value in sandbox_v1["attributes"].items()
                if name in composer.SANDBOX_ATTRIBUTES
            },
            agent_entries=agent_entries,
            attestations=sandbox_v1.get("attestations"),
            redaction_version=REDACTION_VERSION,
            rule_pack_compatible_from=evidence_bundle.RULE_PACK_COMPATIBLE_FROM,
        )
        # Each scope was sanitized where its scan built it. The collection
        # passes the policy once more, whole, so a scope put together here
        # leaves under the same rules as one a scan built, and the check
        # below reads what leaves the host.
        collection = evidence_bundle.sanitized(collection, load_sanitizer())
        evidence_bundle.verify_bundle_v2(collection)
    except (ValueError, ScannerError) as exc:
        print(f"railmon scan: evidence bundle v2 composition failed: {exc}", file=sys.stderr)
        if args.register:
            print(
                "railmon scan: rail-center registration failed: no verified evidence bundle v2 to send",
                file=sys.stderr,
            )
        return 2, False, {}
    # DR-157: an interval scan whose collection has not changed re-sends the
    # previous one, so RailDash and rail-center record a duplicate rather than
    # a new copy.
    collection = evidence_bundle.reuse_unchanged_bundle(collection)

    exit_code = 0
    # Built once above; every consumer below shares these exact bytes.
    data = evidence_bundle.render_bundle_bytes(collection, args.compact)

    collection_registered: bool | None = False
    registered: dict[str, bool] = {}
    _delivering(args, True)
    if args.register:
        collection_registered, registered, complete = _register_v2_collection(
            args, data, agent_entries, agent_scans or {}
        )
        if not complete:
            exit_code = 2

    if not args.no_evidence_bundle:
        bundle_path = evidence_bundle.evidence_bundle_output_path(args)
        try:
            store_bytes(bundle_path, data)
            print(f"[railmon scan] evidence bundle v2: {bundle_path}", file=sys.stderr)
        except ScannerError as exc:
            print(f"railmon scan: {exc}", file=sys.stderr)
            exit_code = 2

    raildash_url = configured_raildash_url(args)
    if raildash_url:
        try:
            raildash_token = configured_raildash_token(args)
            response = post_evidence_bundle(raildash_url, data, raildash_token=raildash_token)
            body = response.get("body")
            body = body if isinstance(body, dict) else {}
            print(
                f"[railmon scan] delivered evidence bundle v2 to raildash: "
                f"HTTP {response['status']} {bundle_outcome(body)} id={body.get('asp_id')}",
                file=sys.stderr,
            )
        except ScannerError as exc:
            print(f"railmon scan: {exc}", file=sys.stderr)
            exit_code = 2
    _delivering(args, False)
    return exit_code, collection_registered, registered


def run_one_collection(args: argparse.Namespace) -> int:
    """DR-109 M2: sandbox scanning once per collection (the existing
    single-target scan), plus agent-scoped scanning once per resolved agent
    key — scoped to that key's `scan.config_roots` and carrying its
    `agent_key` into its feature file, its evidence entry and its
    registration (below). A declared agent that does not currently resolve
    is logged and skipped for scanning/feature-file purposes, matching the collector's own `run_multi_target` (never drop a
    declared agent's siblings over one bad target) — but it still gets an
    `agents[]` entry in the evidence collection below, with its real
    `discovery_status`, instead of silently vanishing from what a scorer
    reads (design §4.3).

    Evidence: when this collection is configured to build, register or
    deliver evidence at all (`_v2_collection_requested`), exactly one
    evidence-bundle-v2 collection is produced — one shared `sandbox` scope
    from the sandbox-wide scan plus a sorted `agents[]` array — not the N
    separate v1 bundles an earlier version of this function wrote one per
    key. Every `run_one_scan` call this function drives is told to suppress
    its own v1 evidence-bundle handling (`_v2_collection`) so that is the
    only evidence artifact/delivery a manifest-scoped run produces.

    Registration (DR-188): with `--register`, that one collection is what
    rail-center registers every keyed agent from, in one POST; no scan here
    registers on its own. Each agent's registration state lands at its keyed
    path, and every deferred feature file is written after that attempt, so
    its `registration_status` reports the outcome.
    """
    build_v2 = _v2_collection_requested(args)

    sandbox_scan_args = args
    if build_v2:
        sandbox_scan_args = copy.copy(args)
        sandbox_scan_args._v2_collection = True
    exit_code = run_one_scan(sandbox_scan_args)
    # Agent-scoped scans whose feature file waits for the collection's
    # registration attempt, by agent key; the sandbox-wide scan's waits too.
    agent_scans: dict[str, argparse.Namespace] = {}
    collection_registered: bool | None = False
    registered: dict[str, bool] = {}
    try:
        exit_code, collection_registered, registered = _collect(
            args, build_v2, sandbox_scan_args, agent_scans, exit_code
        )
    finally:
        # Every deferred feature file is written here, after whatever
        # registration attempt was made (none, when the collection failed
        # closed: then it reports the registration as not done).
        if not _write_deferred_feature_file(sandbox_scan_args, collection_registered):
            exit_code = 2
        for agent_key, target_args in agent_scans.items():
            if not _write_deferred_feature_file(target_args, registered.get(agent_key, False)):
                exit_code = 2
    return exit_code


def _collect(
    args: argparse.Namespace,
    build_v2: bool,
    sandbox_scan_args: argparse.Namespace,
    agent_scans: dict[str, argparse.Namespace],
    exit_code: int,
) -> tuple[int, bool | None, dict[str, bool]]:
    """`run_one_collection`'s body after the sandbox-wide scan. Returns the
    exit code, whether rail-center answered the v2 collection's registration,
    and which agent keys it registered. A scan whose feature file waits for
    that attempt is added to `agent_scans`."""

    manifest_path = Path(configured_target_manifest(args)).expanduser()
    try:
        targets = resolve_targets(manifest_path)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        if build_v2:
            # The sandbox scan above already ran with its own v1 delivery
            # suppressed; a broken manifest means no key, so it stays
            # suppressed (design §5, DR-234).
            _refuse_unkeyed_fallback("it failed to resolve")
        return 2, False, {}

    sandbox_v1: dict[str, Any] | None = None
    if build_v2:
        import evidence_bundle  # lazy: breaks the import cycle

        sandbox_v1, sandbox_context = _v1_scope_from_scan_result(sandbox_scan_args)
        if sandbox_v1 is None:
            # Design §5, "Shared evidence collection fails": agent-scoped
            # scanning/registration below still runs (never drop a sibling
            # agent over this). A v2 collection still needs a non-empty
            # `host_id`/`sandbox_name` (schema `minLength: 1` on both) even
            # when nothing else about the sandbox could be collected — when
            # `scan()` got far enough to know those, synthesize a sandbox
            # scope whose every source is FAILED instead of omitting the
            # sandbox scope (and so the whole collection) outright.
            host_id = sandbox_name = None
            if sandbox_context is not None:
                host_id, _ = detect_host_id(sandbox_context, args.host_id)
                sandbox_name, _ = detect_sandbox_name(sandbox_context, args.sandbox_name)
            if host_id and sandbox_name:
                sandbox_v1 = {
                    "host_id": host_id,
                    "sandbox_name": sandbox_name,
                    "rule_pack_version": evidence_bundle.RULE_PACK_VERSION,
                    "inputs_attempted": evidence_bundle.failed_inputs(
                        "PARSE_FAILED", file_content_on=resolve_file_content(args) is not None),
                    # No scan built this scope, so nothing has said which
                    # sanitization policy it passed. It is built saying
                    # none, as a scan's bundle is, and the collection's
                    # pass through the policy writes the statement.
                    "attributes": {"sanitization": evidence_bundle.sanitization_attribute()},
                    "attestations": [],
                }
                print(
                    "railmon scan: shared evidence collection failed; "
                    "sandbox scope marked FAILED, agent-scoped scanning still runs",
                    file=sys.stderr,
                )
            else:
                # `scan()` failed before even a host_id/sandbox_name could be
                # named — no schema-legal v2 collection can be built at all,
                # since both are required non-empty fields at the bundle's
                # top level, not just inside the sandbox scope. The sandbox
                # scope's unkeyed v1 bundle is refused, as for a broken
                # manifest (design §5, DR-234); each scanned agent below
                # still delivers under its own key.
                print(
                    "railmon scan: shared evidence collection failed before "
                    "host_id/sandbox_name could be determined; no evidence-bundle-v2 will "
                    "be produced for this run",
                    file=sys.stderr,
                )
                _refuse_unkeyed_fallback("the shared scan named no host_id/sandbox_name")
            exit_code = 2

    agent_entries: list[dict[str, Any]] = []
    for target in targets:
        agent_key = target["agent_key"]
        status = target.get("status")
        self_asserted_agent_key = target.get("self_asserted_agent_key")
        if self_asserted_agent_key and self_asserted_agent_key != agent_key:
            # Design doc §4.1: self-asserted, diagnostic only -- this never
            # changes discovery_status, config_roots, or which key the scan
            # below runs under; it only tells an operator their manifest and
            # the process's own RAIL_AGENT_KEY have drifted apart.
            print(
                f"[railmon scan] '{agent_key}' resolved to a process whose own "
                f"RAIL_AGENT_KEY is '{self_asserted_agent_key}' (manifest and process disagree; "
                "the manifest's declared key is authoritative)",
                file=sys.stderr,
            )
        if status != "available":
            print(
                f"[railmon scan] skipping agent-scoped scan for '{agent_key}': "
                f"{status} ({target.get('reason')})",
                file=sys.stderr,
            )
            if build_v2 and sandbox_v1 is not None:
                import evidence_bundle  # lazy: breaks the import cycle

                agent_entries.append(
                    {
                        "agent_key": agent_key,
                        "discovery_status": status,
                        "inputs_attempted": evidence_bundle.unattempted_inputs("NO_SOURCE_ACCESS"),
                        "attributes": {},
                    }
                )
            continue
        config_roots = target.get("config_roots") or []
        if not config_roots:
            # No declared scan.config_roots means nothing agent-specific to
            # scope this scan to. Running it anyway would fall through to
            # build_registration_payload's own `or default_config_paths(env)`
            # fallback — the same paths the sandbox-wide scan above already
            # covers — and register that duplicate, un-scoped data under this
            # agent's key as if it had been observed specifically for it.
            print(
                f"[railmon scan] skipping agent-scoped scan for '{agent_key}': "
                "no scan.config_roots declared, nothing agent-specific to scope it to",
                file=sys.stderr,
            )
            if build_v2 and sandbox_v1 is not None:
                import compose_evidence_bundle_v2 as composer  # lazy: breaks the import cycle
                import evidence_bundle  # lazy: breaks the import cycle

                agent_entries.append(
                    {
                        "agent_key": agent_key,
                        # Discovery *did* resolve this agent to a live
                        # process; it is the scan-scoping the collector
                        # cannot isolate, so discovery_status stays
                        # "available" and each would-be agent-scoped
                        # attribute is individually BLIND instead (design
                        # §4.3's MULTI_AGENT_SCOPE_UNRESOLVED).
                        "discovery_status": "available",
                        "inputs_attempted": evidence_bundle.unattempted_inputs(
                            "MULTI_AGENT_SCOPE_UNRESOLVED"
                        ),
                        "attributes": evidence_bundle.scope_unresolved_attributes(
                            sandbox_v1["attributes"], composer.SANDBOX_ATTRIBUTES
                        ),
                    }
                )
            continue
        target_args = copy.copy(args)
        target_args.agent_key = agent_key
        # DR-377: this agent's MCP tool readings are its own, not the
        # sandbox scope's or another agent's.
        target_args._tool_readings_scope = agent_key
        target_args.config_path = config_roots
        target_args.feature_output = _keyed_path(feature_output_path(args), agent_key)
        target_args.registration_output = _keyed_path(registration_output_path(args), agent_key)
        # Only suppress this agent's own v1 write when a v2 collection can
        # actually receive its data (`sandbox_v1 is not None`) — otherwise
        # the earlier sandbox-scope failure already means no v2 collection
        # will ever be composed, and suppressing this agent's v1 bundle too
        # would drop a successfully-scanned agent's evidence entirely for
        # no gain. Falls through to the same keyed v1 path a non-v2 run uses.
        if build_v2 and sandbox_v1 is not None:
            target_args._v2_collection = True
            agent_scans[agent_key] = target_args
        elif evidence_needed(target_args):
            import evidence_bundle  # lazy: breaks the import cycle

            target_args.evidence_bundle_output = _keyed_path(
                evidence_bundle.evidence_bundle_output_path(args), agent_key
            )
        target_exit = run_one_scan(target_args)
        exit_code = target_exit if target_exit != 0 else exit_code

        if build_v2 and sandbox_v1 is not None:
            agent_v1, _ = _v1_scope_from_scan_result(target_args)
            import compose_evidence_bundle_v2 as composer  # lazy: breaks the import cycle
            import evidence_bundle  # lazy: breaks the import cycle

            if agent_v1 is None:
                # Design §5, "One agent collector fails": other keyed agents
                # still continue (the loop keeps going); this entry is still
                # present in `agents[]`, with every attribute the sandbox
                # scope's own template names marked FAILED, rather than
                # silently missing as if the agent had never been declared.
                exit_code = 2
                agent_entries.append(
                    {
                        "agent_key": agent_key,
                        "discovery_status": "available",
                        "inputs_attempted": evidence_bundle.failed_inputs(
                            "PARSE_FAILED", file_content_on=resolve_file_content(args) is not None),
                        "attributes": evidence_bundle.failed_attributes(
                            sandbox_v1["attributes"], composer.SANDBOX_ATTRIBUTES
                        ),
                    }
                )
                continue

            agent_entries.append(
                {
                    "agent_key": agent_key,
                    "discovery_status": "available",
                    "inputs_attempted": agent_v1["inputs_attempted"],
                    "attributes": composer.agent_scoped_attributes(agent_v1["attributes"]),
                }
            )

    if build_v2 and sandbox_v1 is not None:
        if any(getattr(scan, "_v2_unsanitized", False) for scan in (sandbox_scan_args, *agent_scans.values())):
            # A scope the policy could not pass stands FAILED in the
            # collection, like one whose scan failed (design §5), and the
            # policy has nothing left in it to refuse. Sent, it would stand
            # downstream in place of the last good collection, for a fault
            # that is the policy's or the host's. So the run ends as a
            # single-agent scan does: every scope was still scanned and has
            # its feature file, and no bundle is written, registered or sent.
            print(
                "railmon scan: a scope could not pass the sanitization policy; "
                "no evidence bundle v2 is written or sent",
                file=sys.stderr,
            )
            if args.register:
                print(
                    "railmon scan: rail-center registration failed: no evidence bundle v2 to send",
                    file=sys.stderr,
                )
            exit_code = 2
        elif not agent_entries:
            print(
                "railmon scan: no agent entries to compose into evidence bundle v2 "
                "(the v2 schema requires at least one)",
                file=sys.stderr,
            )
            if args.register:
                print(
                    "railmon scan: rail-center registration failed: no evidence bundle v2 to send",
                    file=sys.stderr,
                )
            exit_code = 2
        else:
            delivery_exit, collection_registered, registered = _deliver_v2_collection(
                args, sandbox_v1, agent_entries, agent_scans
            )
            exit_code = delivery_exit if delivery_exit != 0 else exit_code
            return exit_code, collection_registered, registered

    return exit_code, False, {}


def configured_raildash_token(args: argparse.Namespace) -> str | None:
    """`RAIL_RAILDASH_TOKEN` only, deliberately no `--raildash-token` flag —

    same reasoning as `RAIL_AUTH_TOKEN`: a CLI flag lands in `ps` output on a
    shared host, an env var does not.
    """
    del args  # kept for call-site symmetry with the other `configured_*` helpers
    return os.environ.get("RAIL_RAILDASH_TOKEN")


def evidence_bundle_ingest_url(raildash_url: str, agent_key: str | None = None) -> str:
    """RailDash's evidence-bundle ingest endpoint for this base URL.

    Mirrors `registration_url`'s query-safe joining: the endpoint is appended
    to the parsed path, never glued onto a raw string that might already
    carry a query. `agent_key`, when given, rides as a `?agent_key=` query
    parameter alongside (not replacing) whatever query the base URL already
    carried.

    DR-120 (RailDash's ingest route) had not landed a PR when this was
    written, so the query-string placement — the more conventional choice —
    is a best guess rather than a confirmed contract; if DR-120 lands with
    `agent_key` as a header instead, this is the one place to change.
    """
    parts = urlsplit(raildash_url)
    path = parts.path.rstrip("/")
    if not path.endswith(EVIDENCE_BUNDLE_INGEST_PATH):
        path += EVIDENCE_BUNDLE_INGEST_PATH
    return urlunsplit((parts.scheme, parts.netloc, path, _query_with_agent_key(parts.query, agent_key), ""))


def post_evidence_bundle(
    raildash_url: str,
    data: bytes,
    timeout: float = 15.0,
    raildash_token: str | None = None,
    agent_key: str | None = None,
) -> dict[str, Any]:
    """POST the evidence bundle's raw bytes to RailDash, unchanged.

    `data` must be exactly what would be written to `--evidence-bundle-output`
    for this scan — RailDash dedupes by the content digest of the bytes it
    receives, so re-serializing (different key order, whitespace, or a second
    build with a fresh `bundle_id`) here would defeat that.

    RailDash's own write-route guard (DR-120) rejects this endpoint without a
    valid `X-RailDash-Token`, regardless of loopback — this is not rail-center's
    `RAIL_AUTH_MODE`/bearer scheme (`auth_headers`), which RailDash does not
    understand at all. Delivery silently 403ing here was the actual, discovered
    failure mode DR-110's runtime acceptance ran into (see needs-yusheng history):
    the two features landed in the order that made this codepath dead on arrival.
    """
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if raildash_token:
        headers["X-RailDash-Token"] = raildash_token
    req = Request(
        evidence_bundle_ingest_url(raildash_url, agent_key),
        data=data,
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            body_text = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(body_text) if body_text else None
            except json.JSONDecodeError as exc:
                raise ScannerError(f"raildash returned non-JSON response: {body_text[:200]}") from exc
            return {"status": resp.status, "body": body}
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ScannerError(f"raildash evidence-bundle delivery failed: HTTP {exc.code}: {body}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise ScannerError(f"raildash evidence-bundle delivery failed: {exc}") from exc


# DR-316: after a host reboot the container runtime starts RailDash and
# railmon-scan together (compose's `depends_on` only orders the first `up`), so
# the first delivery of an `--interval` scanner used to fail with "Connection
# refused" while RailDash was still starting, and a user reading the logs saw an
# error for something that fixed itself one tick later. Before its first scan,
# an interval scanner waits for RailDash to answer at all: any HTTP response
# counts (the ingest route answers a GET with 405), through the same urlopen and
# proxy settings delivery uses. A RailDash still silent after the budget is
# reported once and the scan goes ahead, so a deployment that never brings
# RailDash up still fails its delivery the way it always did.
RAILDASH_START_WAIT_SECONDS = 120.0
RAILDASH_START_POLL_SECONDS = 2.0


def wait_for_raildash(
    raildash_url: str,
    budget: float = RAILDASH_START_WAIT_SECONDS,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> bool:
    """True once RailDash answers; False when it still hasn't after `budget`."""
    url = evidence_bundle_ingest_url(raildash_url, None)
    deadline = clock() + budget
    waiting = False
    while True:
        try:
            with urlopen(Request(url, method="GET"), timeout=5):
                pass
            answered = True
        except HTTPError:
            answered = True
        except (URLError, TimeoutError, OSError):
            answered = False
        except ValueError:
            # A URL urlopen can't use: waiting won't fix it, and the delivery
            # reports it.
            return True
        if answered:
            if waiting:
                print("[railmon scan] RailDash is up", file=sys.stderr)
            return True
        if clock() >= deadline:
            print(
                f"[railmon scan] RailDash at {raildash_url} still isn't answering after "
                f"{budget:.0f}s; scanning anyway",
                file=sys.stderr,
            )
            return False
        if not waiting:
            print(
                f"[railmon scan] RailDash at {raildash_url} isn't up yet; waiting up to "
                f"{budget:.0f}s before the first delivery",
                file=sys.stderr,
            )
            waiting = True
        sleep(RAILDASH_START_POLL_SECONDS)


def collect_system_prompt(args: argparse.Namespace) -> bool:
    """--collect-system-prompt, or RAIL_COLLECT_SYSTEM_PROMPT set to 1, true or yes."""
    if getattr(args, "collect_system_prompt", False):
        return True
    return (os.environ.get("RAIL_COLLECT_SYSTEM_PROMPT") or "").strip().lower() in ("1", "true", "yes")


def registration_output_path(args: argparse.Namespace) -> Path:
    configured = first_nonempty(
        args.registration_output,
        os.environ.get("RAIL_REGISTRATION_OUTPUT"),
    )
    if configured:
        return Path(configured).expanduser()
    import evidence_bundle  # lazy: breaks the import cycle

    return evidence_bundle.default_output(DEFAULT_REGISTRATION_OUTPUT, LEGACY_REGISTRATION_OUTPUT)


def feature_output_path(args: argparse.Namespace) -> Path:
    configured = first_nonempty(args.feature_output, os.environ.get("RAIL_FEATURE_OUTPUT"))
    if configured:
        return Path(configured).expanduser()
    import evidence_bundle  # lazy: breaks the import cycle

    return evidence_bundle.default_output(DEFAULT_FEATURE_OUTPUT, LEGACY_FEATURE_OUTPUT)


def build_registration_state(
    center_url: str,
    payload: dict[str, Any],
    response: dict[str, Any],
    agent_key: str | None = None,
) -> dict[str, Any]:
    """What we keep from a registration: the agent id, and nothing that is a ticket.

    Rail Center's answer carries no ticket (RC-435): an agent's ticket comes out
    of its ASP pipeline after the scan, and the proxy fetches it from
    `GET /v1/tickets` itself. Only named keys are kept, so a credential a later
    answer adds is not stored; the scanner is the registrar, and a registrar
    holds no credentials.

    `response` is one agent's registration: a v1 bundle's whole answer, or one
    entry of a v2 collection's `agents` with the collection's
    `evidence_bundle_id`/`duplicate` beside it (`registrations_by_agent_key`).
    `payload` is this scan's local registration payload, kept only as a summary
    of what the bundle Rail Center registered from was scanned from.
    """
    body = response.get("body")
    if not isinstance(body, dict):
        raise ScannerError("rail-center registration response did not contain an object body")
    agent = body.get("agent")
    if not isinstance(agent, dict):
        raise ScannerError("rail-center registration response did not contain agent object")

    return {
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "center_url": center_url.rstrip("/"),
        "registration_url": registration_url(center_url, agent_key),
        "status": response.get("status"),
        "agent_id": agent.get("id"),
        "sandbox_id": agent.get("sandbox_id"),
        "host_id": agent.get("host_id"),
        "sandbox_name": agent.get("sandbox_name"),
        "environment_fingerprint": agent.get("environment_fingerprint"),
        # DR-188: the stored evidence bundle Rail Center registered this agent from,
        # and whether this send was a resend of bytes it already held.
        "evidence_bundle_id": body.get("evidence_bundle_id"),
        "duplicate": body.get("duplicate"),
        "request_summary": request_summary(payload),
        "response": strip_ticket(body),
    }


def request_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """What a registration state keeps of the scan's local payload."""
    return {
        "type": payload.get("type"),
        "owner": payload.get("owner"),
        "host_id": payload.get("host_id"),
        "sandbox_name": payload.get("sandbox_name"),
        "environment": payload.get("environment"),
        "skills_count": len(payload.get("skills") or []),
    }


def build_report_state(center_url: str, payload: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
    """What pod mode keeps when gke-scan took its bundle (RC-555).

    gke-scan keeps the bundle as the pod's latest report and answers 202
    `{"status": "accepted"}`. Rail Center hears of the agent only from
    gke-scan's merged bundle for the workload, so there is no agent id to
    keep here: only that gke-scan has the report, and when.
    """
    body = response.get("body")
    if not isinstance(body, dict):
        raise ScannerError("gke-scan's answer did not contain an object body")
    return {
        "reported_at": datetime.now(timezone.utc).isoformat(),
        "gke_scan_url": center_url.rstrip("/"),
        "status": response.get("status"),
        "outcome": body.get("status") if isinstance(body.get("status"), str) else None,
        "request_summary": request_summary(payload),
    }


RESPONSE_KEYS_KEPT = ("agent", "evidence_bundle_id", "duplicate")
AGENT_KEYS_KEPT = ("id", "sandbox_id", "host_id", "sandbox_name", "agent_key", "environment_fingerprint")


def strip_ticket(body: dict[str, Any]) -> dict[str, Any]:
    """The response reduced to the keys we know are not credentials.

    An allowlist at both levels, not a denylist: dropping the field names a
    ticket used before RC-435 (`token`, `expires_at`) would let a renamed or
    newly added credential field ride along the next time rail-center's
    response grows. `agent` grows
    the same way, so keeping it whole would reopen the identical hole one level
    down.
    """
    kept = {key: body[key] for key in RESPONSE_KEYS_KEPT if key in body}
    agent = kept.get("agent")
    if isinstance(agent, dict):
        kept["agent"] = {key: agent[key] for key in AGENT_KEYS_KEPT if key in agent}
    return kept


def bundle_outcome(body: Any) -> str:
    """`duplicate` when the receiver already held these exact bytes, else `accepted`."""
    return "duplicate" if isinstance(body, dict) and body.get("duplicate") else "accepted"


def registrations_by_agent_key(response: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """A v2 collection's answer split into one v1-shaped registration per agent key.

    Rail Center answers a v2 collection with `{agents: [registration...],
    evidence_bundle_id, duplicate}` (RC-387), one registration per keyed agent.
    Each is matched to its agent by `agent.agent_key`, not by position, and
    given the collection's `evidence_bundle_id`/`duplicate`, so
    `build_registration_state` reads it exactly as it reads a v1 answer.
    """
    body = response.get("body")
    agents = body.get("agents") if isinstance(body, dict) else None
    if not isinstance(agents, list):
        raise ScannerError("rail-center registration response did not contain an agents list")
    found: dict[str, dict[str, Any]] = {}
    for entry in agents:
        agent = entry.get("agent") if isinstance(entry, dict) else None
        key = agent.get("agent_key") if isinstance(agent, dict) else None
        if isinstance(key, str):
            found[key] = {
                "status": response.get("status"),
                "body": {
                    **entry,
                    "evidence_bundle_id": body.get("evidence_bundle_id"),
                    "duplicate": body.get("duplicate"),
                },
            }
    return found


def skipped_agent_keys(response: dict[str, Any]) -> dict[str, str]:
    """The agents a v2 collection's answer says rail-center did not register,
    with its reason for each: `skipped: [{agent_key, reason}]` (RC-387). A
    placeholder entry — an agent discovery did not find, or one with nothing
    scoped to scan — answers no `agent_type`, so it is skipped rather than
    refusing its siblings."""
    body = response.get("body")
    skipped = body.get("skipped") if isinstance(body, dict) else None
    found: dict[str, str] = {}
    for entry in skipped if isinstance(skipped, list) else []:
        key = entry.get("agent_key") if isinstance(entry, dict) else None
        if isinstance(key, str):
            # Rail Center's words, printed to stderr: made printable and bounded,
            # so a response cannot forge a log line.
            reason = entry.get("reason")
            reason = _printable(reason, 120) if isinstance(reason, str) and reason else "no reason given"
            detail = entry.get("attribute_reason")
            found[key] = f"{reason} ({_printable(detail, 120)})" if isinstance(detail, str) and detail else reason
    return found


def store_registration(
    args: argparse.Namespace,
    center_url: str,
    payload: dict[str, Any],
    response: dict[str, Any],
    state_path: Path,
    agent_key: str | None = None,
) -> None:
    """Keep one agent's registration state (never a ticket) and report it.

    In pod mode the answer is gke-scan's (RC-555): it keeps the bundle as the
    pod's latest report and names no agent, so what is kept is that report's
    state. An answer that does name one, from a gke-scan that still relays
    Rail Center's answer, is kept as any registration is.
    """
    body = response.get("body")
    if args.mode == "pod" and not (isinstance(body, dict) and isinstance(body.get("agent"), dict)):
        state = build_report_state(center_url, payload, response)
        store_json(state_path, state, args.compact)
        if args.output_register_response:
            print(render_json(state, args.compact))
        else:
            print(
                f"[railmon scan] reported to gke-scan: HTTP {response.get('status')} "
                f"{state['outcome'] or 'accepted'}, kept as the pod's latest report; state_file={state_path}",
                file=sys.stderr,
            )
        return
    state = build_registration_state(center_url, payload, response, agent_key)
    store_json(state_path, state, args.compact)
    if args.output_register_response:
        print(render_json(state, args.compact))
    else:
        print(
            f"[railmon scan] registered with rail-center: HTTP {response.get('status')} "
            f"agent_id={state['agent_id']} bundle={bundle_outcome(state)} state_file={state_path}",
            file=sys.stderr,
        )


def register_bundle(args: argparse.Namespace, data: bytes | None, payload: dict[str, Any]) -> bool:
    """Register this scan's v1 bundle with rail-center; report, never raise.

    `data` is None when the bundle failed to build or verify (already
    reported): with nothing to send, the registration fails too.

    A v1 bundle names no agent key, so a keyed scan (`--agent-key`) sends its
    key as `?agent_key=`, and rail-center files the registration under it
    (RC-387), as the registration payload's `agent_key` used to. A key outside
    the manifest key rule (which Rail Center applies) is refused, nothing sent.
    """
    try:
        if data is None:
            raise ScannerError("rail-center registration failed: no verified evidence bundle to send")
        agent_key = center_agent_key(args)
        if agent_key is not None:
            import compose_evidence_bundle_v2 as composer  # lazy: breaks the import cycle

            if composer.KEY.fullmatch(agent_key) is None:
                # Rail Center holds `?agent_key=` to the payload's own rule, the
                # one manifest keys already follow. Not lowercased here: RailDash
                # gets the key as given, and the two would file it differently.
                raise ScannerError(
                    "rail-center registration failed: --agent-key/RAIL_AGENT_KEY must match "
                    f"{composer.KEY.pattern} (lowercase letters, digits, '.', '_', '-') to register; "
                    f"got {_printable(agent_key, 80)!r}"
                )
        center_url = configured_center_url(args)
        response = _post_bundle(args, center_url, data, payload, agent_key)
        store_registration(args, center_url, payload, response, registration_output_path(args), agent_key)
        return True
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return False


def with_probe_report(data: bytes, report: dict[str, Any] | None) -> bytes:
    """The bundle posted to gke-scan, with the agent's `probe_trust` and
    `probe_route` beside it (RC-619, gke/sidecar/probe_net.py): gke-scan
    probes the same destinations under the same trust and route, and strips
    both before anything goes on to Rail Center. Only that post carries
    them: the bundle written to disk or sent to RailDash is unchanged."""
    if not report:
        return data
    bundle = json.loads(data)
    if not isinstance(bundle, dict):
        return data
    bundle.update(report)
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _post_bundle(
    args: argparse.Namespace,
    center_url: str,
    data: bytes,
    payload: dict[str, Any],
    agent_key: str | None,
) -> dict[str, Any]:
    """POST a v1 bundle, the one attempt self and docker modes make.

    RC-513: pod mode posts through gke/sidecar/reporter.py instead, with a 30-second
    timeout: 429, 5xx and no answer are retried in the background of an
    `--interval` sidecar with backoff, keeping only the latest bundle, and
    any other answer is final for that bundle. A retry that gets through
    stores its registration state as this scan would have.
    """
    ca_file = configured_center_ca_file(args)
    if args.mode != "pod":
        return post_registration(center_url, data, auth_mode=args.auth_mode, agent_key=agent_key, ca_file=ca_file)
    data = with_probe_report(data, getattr(args, "_probe_report", None))
    reporter = _gke("reporter")
    state_path = registration_output_path(args)

    def send() -> dict[str, Any]:
        return post_registration(
            center_url,
            data,
            timeout=reporter.POST_TIMEOUT_SECONDS,
            auth_mode=args.auth_mode,
            agent_key=agent_key,
            ca_file=ca_file,
        )

    def on_success(response: dict[str, Any]) -> None:
        store_registration(args, center_url, payload, response, state_path, agent_key)

    background = configured_scan_interval(args) is not None
    return reporter.reporter(ScannerError, background).report(send, on_success)


def store_json(path: Path, value: dict[str, Any], compact: bool) -> None:
    """`store_bytes` of the value rendered as JSON (`render_json` plus a newline)."""
    store_bytes(path, (render_json(value, compact) + "\n").encode("utf-8"))


def store_bytes(path: Path, data: bytes) -> None:
    """Write owner-only, and owner-only from the moment the file exists.

    The inventory names an agent's tools, endpoints and which of its secrets sit
    in plaintext — a map worth reading for anyone who wants to attack the agent,
    so it should not be world-readable by default. The mode is settled before any
    content is written rather than by a chmod afterwards: creating the file under
    the umask and tightening it later leaves the map readable for the length of
    the write. O_CREAT only carries a mode for a file that does not exist yet, so
    a file an earlier, looser run left at 0644 is tightened through its own
    descriptor before the first byte goes in.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            try:
                os.fchmod(handle.fileno(), 0o600)
            except (AttributeError, OSError):
                # No fchmod (Windows) or a filesystem that refuses it. A file we
                # created is already 0600; one we inherited stays as it was.
                pass
            handle.write(data)
    except OSError as exc:
        raise ScannerError(f"could not write {path}: {exc}") from exc


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan the local agent environment and emit a rail-center registration payload."
    )
    parser.add_argument("--mode", choices=["self", "docker", "pod"], default="self",
                        help="pod: a sidecar in a Kubernetes pod (app/scan/gke/sidecar/README.md)")
    parser.add_argument("--container", help="Docker container name/id to scan when --mode docker is used, "
                        "or openshell:<sandbox> for an OpenShell sandbox's current container. Several, "
                        "comma-separated, are each scanned in one run, every output file named with the "
                        "container before its extension (DR-375)")
    parser.add_argument("--output", "-o", help="Write JSON payload to this file instead of stdout")
    parser.add_argument("--agent-type", default="personal", choices=["personal", "service"])
    parser.add_argument("--owner", help="Owner identity override")
    parser.add_argument("--sandbox-type", help="Sandbox type override, e.g. kubernetes, gvisor or docker")
    parser.add_argument("--llm-provider", help="LLM provider override, e.g. anthropic, openai, local")
    parser.add_argument("--llm-model", help="LLM model override")
    parser.add_argument(
        "--capture-file",
        action="append",
        default=[],
        help="JSONL capture file to inspect for request body model fields. Can be passed multiple times.",
    )
    parser.add_argument(
        "--config-path",
        action="append",
        default=[],
        help="OpenClaw/NemoClaw config file or directory to scan for model fields.",
    )
    parser.add_argument(
        "--mcp-config",
        action="append",
        default=[],
        help="MCP config file to scan for skills. Defaults to .mcp.json, /workdir/.mcp.json, and ~/.mcp.json.",
    )
    parser.add_argument(
        "--skills-file",
        action="append",
        default=[],
        help="JSON skills list or RegisterAgentRequest payload to merge into the generated registration payload.",
    )
    parser.add_argument(
        "--observed-file",
        help="AgentSight snapshot (agentsight report export -o snapshot.json) to summarise "
        "into the observed-reach dimension. Names and counts only; no prompts, tool "
        "arguments or command lines are read from it. Defaults to RAIL_OBSERVED_FILE.",
    )
    parser.add_argument(
        "--listen-file",
        help="`railmon listen` JSON lines (AgentSight's process probe in listensnoop's lines, scoped to the agent's PID namespace) to "
        "summarise into the observed listening sockets. Protocol, address, port and process "
        "name only. Defaults to RAIL_LISTEN_FILE.",
    )
    parser.add_argument(
        "--files-file",
        help="`railmon files` JSON lines (AgentSight's process probe in filesnoop's lines, scoped to the agent's PID namespace) to "
        "summarise into the observed file access. Path and read/write/exec only; no file "
        "content. Defaults to RAIL_FILES_FILE.",
    )
    parser.add_argument(
        "--file-content", choices=["on", "off"],
        help="on: each written file in the observed file access also names the served fields "
        "`railmon files` found in it and how it was last read (served_fields, content_read), "
        "never its content (DR-337). Defaults to RAIL_FILE_CONTENT, else off.",
    )
    parser.add_argument(
        "--file-content-dir",
        help="RailMon's state directory `railmon files` keeps its content results in, read "
        "only. Defaults to RAIL_FILE_CONTENT_DIR.",
    )
    parser.add_argument("--host-id", help="Host identity override. Defaults to RAIL_HOST_ID.")
    parser.add_argument(
        "--sandbox-name",
        help=f"Sandbox name override. Otherwise the {SANDBOX_NAME_LABEL} label, then the container name "
        "(in pod mode, namespace/workload).",
    )
    parser.add_argument(
        "--feature-output",
        help=f"Write the feature file here. Defaults to {DEFAULT_FEATURE_OUTPUT}.",
    )
    parser.add_argument(
        "--collect-system-prompt",
        action="store_true",
        help="Pod mode: put the text of the agent's system prompt files in the bundle (system_prompt_text), "
        "each bounded in size. Without it only which files exist is reported (system_prompt_present). "
        "RAIL_COLLECT_SYSTEM_PROMPT=1, true or yes also works.",
    )
    parser.add_argument(
        "--no-feature-file",
        action="store_true",
        help="Skip writing the feature file (it is the scanner's primary output).",
    )
    parser.add_argument(
        "--evidence-bundle-output",
        help="Write the evidence bundle (the profile brain's input) here. "
        "Defaults to .rail/railmon/evidence-bundle.json; RAIL_EVIDENCE_BUNDLE_OUTPUT also works.",
    )
    parser.add_argument(
        "--no-evidence-bundle",
        action="store_true",
        help="Skip writing the evidence bundle.",
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="Register with rail-center by POSTing this scan's evidence bundle (the same bytes written "
        "locally and sent to RailDash) to its /v1/agents/register. The registration payload is no longer sent.",
    )
    parser.add_argument("--center-url", help="rail-center base URL or /v1/agents/register URL.")
    parser.add_argument(
        "--center-ca-file",
        help="RC-513: a PEM CA to trust for --center-url's host, beside the system store (in pod mode, "
        "the chart's CA for gke-scan). Nothing else the scan connects to trusts it. Also read from "
        "RAIL_CENTER_CA_FILE.",
    )
    parser.add_argument(
        "--auth-mode",
        choices=list(AUTH_MODES),
        help="Credential to present when registering. Defaults to RAIL_AUTH_MODE, then none.",
    )
    parser.add_argument(
        "--registration-output",
        help=f"Store the rail-center agent id and identity here (never a ticket). "
        f"Defaults to {DEFAULT_REGISTRATION_OUTPUT}.",
    )
    parser.add_argument(
        "--output-register-response",
        action="store_true",
        help="Print the stored rail-center registration state (never a ticket) instead of only storing it "
        "when --register is used.",
    )
    parser.add_argument(
        "--raildash-url",
        help="RailDash base URL to POST the evidence bundle to, as raw bytes, at "
        f"<url>{EVIDENCE_BUNDLE_INGEST_PATH}. Also read from RAIL_RAILDASH_URL. Independent of "
        "--register/--center-url: use either, both, or neither in one scan.",
    )
    parser.add_argument(
        "--agent-key",
        help="Local agent key RailDash uses to resolve identity when the evidence bundle carries no "
        "deployment pair (mirrors `raildash asp load --agent-key`). Sent as the RailDash delivery's "
        "?agent_key= query parameter. Also read from RAIL_AGENT_KEY.",
    )
    parser.add_argument(
        "--target-manifest",
        help="DR-109 M2: the collector's multi-agent target manifest (same schema, same file). When "
        "given, each collection also runs one agent-scoped scan+registration per resolved agent "
        "key, scoped to that key's scan.config_roots, in addition to (not instead of) the existing "
        "sandbox-wide scan above. A declared agent that does not currently resolve is logged and "
        "skipped, not treated as a failure. Also read from RAIL_TARGET_MANIFEST.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="DR-83: seconds between scans. When set (or RAIL_SCAN_INTERVAL_IN_SECONDS is), the scanner "
        "stays running and scans again on this interval instead of exiting after one scan. Omit both for "
        "the existing single-scan-and-exit behavior.",
    )
    parser.add_argument(
        "--health-check",
        action="store_true",
        help="RC-523: exit 0 if pod mode's watcher scanned within the last two intervals, else 1, from its "
        "health file (RAIL_HEALTH_FILE, default /tmp/railmon-health.json). For the sidecar's exec liveness probe; "
        "scans nothing.",
    )
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    return parser


DEFAULT_SCAN_INTERVAL_SECONDS = 3600.0


def configured_scan_interval(args: argparse.Namespace) -> float | None:
    """DR-83: `None` means the existing single-scan-and-exit behavior — an
    existing invocation that names neither `--interval` nor the env var is
    unaffected. Naming either (a bare `RAIL_SCAN_INTERVAL_IN_SECONDS=1`, say)
    opts in to interval mode; `--interval`'s own value, when given, wins over
    the env var's. `RAIL_SCAN_INTERVAL_IN_SECONDS` set to something that isn't
    a number falls back to the 3600s default rather than failing the scan —
    a malformed interval should not be worse than the default one.
    """
    if args.interval is not None:
        return args.interval
    raw = os.environ.get("RAIL_SCAN_INTERVAL_IN_SECONDS")
    if raw is None:
        return None
    try:
        return float(raw)
    except ValueError:
        return DEFAULT_SCAN_INTERVAL_SECONDS


def write_feature_file(
    args: argparse.Namespace,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> bool:
    """Write the feature file, reporting failure rather than raising.

    It runs from a `finally`, so raising here would replace whatever error is
    already on its way out — and a registration failure is the one the operator
    needs to read. The failure is still reported and still fails the run; it just
    does not overwrite the diagnosis, which is printed after it as the exception
    finishes unwinding.
    """
    feature_path = feature_output_path(args)
    try:
        store_json(feature_path, build_feature_file(args, context, payload, identity), args.compact)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return False
    print(f"[railmon scan] feature file: {feature_path}", file=sys.stderr)
    return True


def evidence_needed(args: argparse.Namespace) -> bool:
    """Whether this scan builds an evidence bundle at all: to write it, to send
    it to RailDash, or to register with rail-center, which takes the bundle
    as its registration (DR-188)."""
    return not args.no_evidence_bundle or configured_raildash_url(args) is not None or bool(args.register)


def _deliver_v1(
    args: argparse.Namespace,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
    write_feature: bool = True,
) -> int:
    """One scan's v1 evidence bundle, built once and handed to every target.

    Built and verified before anything is sent, rendered to bytes once, and
    those identical bytes go to rail-center's register route (`--register`),
    to `--evidence-bundle-output` and to RailDash: building it twice would mint
    two `bundle_id`s for one scan, and both receivers dedupe on exact bytes.
    DR-157: unchanged content since this process's last scan of the same scope
    reuses that scan's bundle whole, so an interval scan re-sends the same
    bytes and both answer `duplicate` instead of storing a new copy per tick.

    Each target is attempted and reported on its own: a rail-center failure
    does not skip the feature file, the local bundle or RailDash, and the
    other way round. The feature file is written after the registration
    attempt, so its `registration_status` says what happened rather than what
    was asked for — a scorer reading "registered" off an agent that never
    reached the control plane would be reading a lie. The bundle's content
    does not read `registration_status`, so registering after building it
    changes nothing in it.

    A bundle that fails its own contract fails the scan (DR-157), and with
    nothing to send, a requested registration or RailDash delivery fails too.
    A local bundle write failure is reported without changing the exit code
    (the feature file owns that). Returns 0, or 2 if anything failed.
    """
    import evidence_bundle  # lazy: breaks the import cycle

    failed = False
    data: bytes | None = None
    if evidence_needed(args):
        bundle = evidence_bundle.try_build_verified_bundle(args, context, payload, identity)
        if bundle is None:
            # Already reported.
            failed = True
        else:
            bundle = evidence_bundle.reuse_unchanged_bundle(bundle, configured_agent_key(args))
            data = evidence_bundle.render_bundle_bytes(bundle, args.compact)
    _delivering(args, True)
    try:
        if args.register:
            if register_bundle(args, data, payload):
                identity["registration_status"] = "registered"
            else:
                failed = True
    finally:
        if write_feature and not args.no_feature_file:
            failed = not write_feature_file(args, context, payload, identity) or failed
        if data is not None and not args.no_evidence_bundle:
            bundle_path = evidence_bundle.evidence_bundle_output_path(args)
            try:
                store_bytes(bundle_path, data)
                print(f"[railmon scan] evidence bundle: {bundle_path}", file=sys.stderr)
            except ScannerError as exc:
                print(f"railmon scan: {exc}", file=sys.stderr)
        raildash_url = configured_raildash_url(args)
        if raildash_url:
            if data is None:
                # Already reported: the bundle failed to build or verify.
                failed = True
            else:
                try:
                    response = post_evidence_bundle(
                        raildash_url,
                        data,
                        raildash_token=configured_raildash_token(args),
                        agent_key=configured_agent_key(args),
                    )
                    body = response.get("body")
                    body = body if isinstance(body, dict) else {}
                    print(
                        f"[railmon scan] delivered evidence bundle to raildash: "
                        f"HTTP {response['status']} {bundle_outcome(body)} id={body.get('asp_id')}",
                        file=sys.stderr,
                    )
                except ScannerError as exc:
                    print(f"railmon scan: {exc}", file=sys.stderr)
                    failed = True
    _delivering(args, False)
    return 2 if failed else 0


def _delivering(args: argparse.Namespace, active: bool) -> None:
    """RC-523: tell pod mode's watcher when a scan starts and stops writing
    or sending its bundle, so SIGTERM gives a delivery in flight a few
    seconds to finish instead of abandoning it. Nothing in other modes."""
    if args.mode == "pod":
        _gke("watcher").delivering(active)


def run_one_scan(args: argparse.Namespace) -> int:
    """One scan, exactly as `main` always ran it before DR-83 — the loop in
    `main` below is the only new caller; every existing single-shot caller
    (including this module's own tests) goes through this unchanged.

    DR-109 M2: `run_one_collection` sets `_v2_collection` on a scan's args when
    it will itself compose this scan's attribute data into one shared
    evidence-bundle-v2 collection and write, register and deliver *that*
    exactly once. Such a scan only stashes its `(context, payload, identity)`
    on `args._v2_scan_result` — reused by `_v1_scope_from_scan_result`
    rather than scanning the same target twice, since two scans
    could observe different live state and disagree — and leaves its feature
    file to `run_one_collection`, which writes it after the collection's
    registration attempt so `registration_status` reports its outcome.
    """
    try:
        context, payload, identity = scan(args)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return 2

    output_failed = False
    try:
        if args.output:
            # Through store_json like every other artifact: this payload
            # carries the same tool, endpoint and user inventory the feature
            # file does. Its failure is reported and fails the run without
            # skipping any target below. It is a local artifact only: rail-center
            # registers from the evidence bundle (DR-188).
            store_json(Path(args.output).expanduser(), payload, args.compact)
        elif not args.register:
            print(render_json(payload, args.compact))
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        output_failed = True

    if getattr(args, "_v2_collection", False):
        args._v2_scan_result = (context, payload, identity)
        args._feature_deferred = not args.no_feature_file
        return 2 if output_failed else 0

    try:
        code = _deliver_v1(args, context, payload, identity)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return 2
    return 2 if output_failed or code else 0


def _write_deferred_feature_file(scan_args: argparse.Namespace, registered: bool | None) -> bool:
    """The feature file `run_one_scan` left for a `_v2_collection` scan, written
    once the collection's registration was attempted. `registered` None means
    there was nothing to register, so nothing was sent: `unregistered`, not a
    failed registration. True when there was nothing to write or it was
    written."""
    if not getattr(scan_args, "_feature_deferred", False):
        return True
    scan_args._feature_deferred = False
    context, payload, identity = scan_args._v2_scan_result
    if scan_args.register and registered:
        identity["registration_status"] = "registered"
    elif scan_args.register and registered is None:
        identity["registration_status"] = "unregistered"
    return write_feature_file(scan_args, context, payload, identity)


def docker_containers(args: argparse.Namespace) -> list[str]:
    """The containers a docker-mode run scans: `--container`, split on commas
    (DR-375). A Docker name can't hold a comma, nor can an OpenShell sandbox's."""
    if args.mode != "docker" or not args.container:
        return []
    names = [name.strip() for name in args.container.split(",")]
    return list(dict.fromkeys(name for name in names if name))


def _container_path(path: Path, container: str) -> str:
    """The same default path with the container's name before its extension,
    `features.json` -> `features.agent-a.json`, so each container's outputs
    keep their file type (DR-375)."""
    return str(path.with_name(f"{path.stem}.{container}{path.suffix}"))


def each_container(run: Callable[[argparse.Namespace], int], containers: list[str]) -> Callable[[argparse.Namespace], int]:
    """`run` once per container, each on its own copy of the arguments, its
    local outputs named with the container so none overwrites
    another's (DR-375). One failing doesn't stop the rest; the run returns the
    last non-zero exit, else 0, as a target manifest's agent scans do."""

    def run_each(args: argparse.Namespace) -> int:
        import evidence_bundle  # lazy: breaks the import cycle

        exit_code = 0
        for container in containers:
            one = copy.copy(args)
            one.container = container
            one.feature_output = _container_path(feature_output_path(args), container)
            one.registration_output = _container_path(registration_output_path(args), container)
            one.evidence_bundle_output = _container_path(evidence_bundle.evidence_bundle_output_path(args), container)
            if args.output:
                one.output = _container_path(Path(args.output).expanduser(), container)
            try:
                code = run(one)
            except ScannerError as exc:
                print(f"railmon scan: {container}: {exc}", file=sys.stderr)
                code = 2
            exit_code = code if code != 0 else exit_code
        return exit_code

    return run_each


def main(argv: list[str] | None = None) -> int:
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.health_check:
        return _gke("watcher").health_check_main()
    try:
        print(f"railmon scan: {sanitization_start_line()}", file=sys.stderr)
    except ScannerError:
        # Every scan stops on the same setting and says which one. Stopping
        # here would end a sidecar that otherwise keeps running and reports
        # each failed scan.
        pass
    interval = configured_scan_interval(args)
    # DR-109 M2: a target manifest turns each collection from one scan into
    # the sandbox-wide scan plus one agent-scoped scan per resolved key.
    # `configured_target_manifest`'s absence preserves the exact legacy
    # single-target call below, for every existing caller that never names one.
    run_collection = run_one_collection if configured_target_manifest(args) else run_one_scan
    containers = docker_containers(args)
    if len(containers) > 1:
        refused = [name for name, value in (
            ("--sandbox-name", args.sandbox_name),
            ("--agent-key or RAIL_AGENT_KEY", first_nonempty(args.agent_key, os.environ.get("RAIL_AGENT_KEY"))),
            ("--target-manifest or RAIL_TARGET_MANIFEST", configured_target_manifest(args)),
            # A probe's file is one agent's: read for each container, it would give
            # every bundle that agent's listeners, files and reach.
            ("--listen-file or RAIL_LISTEN_FILE", resolve_listen_file(args)),
            ("--files-file or RAIL_FILES_FILE", resolve_files_file(args)),
            ("--observed-file or RAIL_OBSERVED_FILE", resolve_observed_file(args)),
            ("--file-content-dir or RAIL_FILE_CONTENT_DIR",
             first_nonempty(args.file_content_dir, os.environ.get("RAIL_FILE_CONTENT_DIR"))),
            ("--capture-file", args.capture_file),
        ) if value]
        if refused:
            parser.error(f"{', '.join(refused)} names one agent; scan one container per run to use it")
        run_collection = each_container(run_collection, containers)
    elif containers:
        args.container = containers[0]  # `a,a` or `a,`: one container
    if interval is None:
        return run_collection(args)
    if args.mode == "pod":
        # RC-523: a sidecar also rescans when the agent's config changes,
        # waits for an agent still starting, and shuts down on SIGTERM
        # without sending a half-built bundle (gke/sidecar/watcher.py). It waits for
        # RailDash (DR-316) too, right before its first scan.
        raildash_url = configured_raildash_url(args)
        return _gke("watcher").run(
            args, run_collection, interval,
            before_first_scan=(lambda: wait_for_raildash(raildash_url)) if raildash_url else None,
            # Its budget, and at most one more attempt (5 s timeout) and poll past it.
            before_first_scan_seconds=RAILDASH_START_WAIT_SECONDS + RAILDASH_START_POLL_SECONDS + 5 if raildash_url else 0.0)

    # DR-83: stays running, scanning again on the interval. An agent that
    # first appears after scan N reaches the control plane on scan N+1
    # without the scanner being re-run by hand; one that changes or
    # disappears between scans is reflected the same way, because every
    # iteration re-delivers (to rail-center and/or RailDash) rather than only
    # diffing locally. An unchanged evidence bundle is re-sent as the same
    # bytes (`evidence_bundle.reuse_unchanged_bundle`), so RailDash keeps one
    # ASP for it instead of one per tick (DR-157). The last exit code is what the process exits with, so
    # a deployment supervisor (systemd, a container restart policy) still
    # sees a failing scan as a failure rather than this loop swallowing it.
    exit_code = 0
    try:
        raildash_url = configured_raildash_url(args)
        if raildash_url:
            wait_for_raildash(raildash_url)
        while True:
            exit_code = run_collection(args)
            time.sleep(interval)
    except KeyboardInterrupt:
        pass
    return exit_code


if __name__ == "__main__":
    # Run as a script, this module is `__main__`, and the helpers that import
    # it lazily (`from scan_agent_environment import ScannerError`) would load
    # a second copy with its own ScannerError class, which no `except` here
    # catches (DR-197). One module under both names keeps it one class.
    sys.modules.setdefault("scan_agent_environment", sys.modules[__name__])
    raise SystemExit(main())
