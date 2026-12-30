"""Pod mode's side of the shared harness reader (RC-510).

The reader (reader.py, beside this file) knows nothing of pods: it asks a
`Sources` object for the agent's files by the paths the agent sees. This
module is that object for a sidecar, and the agent the reader matches profiles
against:

* A path under a --config-path is read from the config volume, which the
  webhook mounts in the sidecar at the same path as in the agent. It is read
  with the volume as the root, so a link the agent planted there can't leave
  the volume or reach the sidecar's own files.
* Any other path is read through the agent's own root (/proc/<pid>/root),
  with agent_process.read_in_root's guards: links resolve in the agent's
  root, no step crosses into another filesystem, only regular files are
  opened, without blocking.
* The agent's command line and environment, for the profile markers and for
  `~` and `$VAR` in a profile's paths, come from the agent's process (RC-509).
  Environment values are used to find files only; none reaches the bundle.

Like the other gke modules, it imports nothing of railmon's: the reader and
agent_process are loaded by path.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _load(name: str, path: Path) -> Any:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def reader() -> Any:
    """reader.py beside this file, the shared harness reader."""
    return _load("harness_reader", HERE / "reader.py")


def _agent_process() -> Any:
    return _load("gke_agent_process", HERE.parent / "agent_process.py")


class PodSources:
    """The agent's files as the sidecar can safely reach them."""

    def __init__(self, agent_root: str | None, config_paths: list[Path]):
        self.agent_root = Path(agent_root) if agent_root else None
        # A --config-path naming a file stands for the folder it's in.
        self.volumes = sorted({str(p if p.suffix != ".json" else p.parent).rstrip("/") or "/" for p in config_paths},
                              key=len, reverse=True)

    def _locate(self, path: str) -> tuple[Path, str] | None:
        """(root to read under, path inside it), or None when out of reach."""
        if not path.startswith("/"):
            return None
        for volume in self.volumes:
            if path == volume or path.startswith(volume + "/"):
                return Path(volume), "/" + path[len(volume):].lstrip("/")
        if self.agent_root is not None:
            return self.agent_root, path
        return None

    def read_text(self, path: str, max_bytes: int) -> str | None:
        located = self._locate(path)
        if located is None:
            return None
        return _agent_process().read_in_root(located[0], located[1], max_bytes)

    def read_bytes(self, path: str, max_bytes: int) -> bytes | None:
        located = self._locate(path)
        if located is None:
            return None
        return _agent_process().read_bytes_in_root(located[0], located[1], max_bytes)

    def list_dir(self, path: str) -> list[str] | None:
        located = self._locate(path)
        if located is None:
            return None
        return _agent_process().list_in_root(*located)

    def mtime(self, path: str) -> float | None:
        """A regular file's modification time, with the same guards as a read
        (RC-530: the newest transcripts are read first)."""
        located = self._locate(path)
        if located is None:
            return None
        return _agent_process().mtime_in_root(*located)

    def digest(self, path: str, max_bytes: int) -> tuple[str, int] | None:
        """The SHA-256 of a regular file's first `max_bytes` and how many
        bytes that was, read a chunk at a time with the same guards (the
        watcher, RC-523)."""
        located = self._locate(path)
        if located is None:
            return None
        return _agent_process().digest_in_root(located[0], located[1], max_bytes)


# What the MCP probe uses from a declared server's spec (RC-531): its
# address or command. Everything else (headers, env, OAuth settings) is
# dropped before the probe sees it.
PROBE_SPEC_KEYS = ("url", "command", "args", "type", "transport")


def read_declared_mcp_servers(context: dict[str, Any], config_paths: list[Path],
                              known_profiles: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """The MCP servers the matched profile settles for mcp_servers_declared
    (RC-531), for the MCP probe: None when no profile matches, else the
    field's result (`status`, `value` as {name: spec}, `reason`, `note`, and
    `exclusive` when the harness loads these servers and no others) and the
    profile's `harness`.

    Only that one field is read, so a scan doesn't copy the transcript
    databases twice, and its value is not redacted: the reader's redaction
    is for the bundle, and it hides a server's whole config when the
    server's name looks like a credential's (secrets-manager, github-token),
    so its URL would reach the probe as `[redacted]`. Each spec keeps only
    PROBE_SPEC_KEYS instead, so headers and env never reach the probe, and
    the probe judges the URL itself (url_carries_credential), as it does a
    .mcp.json server's. This value never reaches the bundle: the bundle's
    mcp_servers_declared is read_agent_harness's, redacted."""
    subject = context.get("subject")
    if not subject:
        return None
    harness_reader = reader()
    agent = agent_view(subject)
    profile = harness_reader.harness_reader_for(profiles() if known_profiles is None else known_profiles, agent)
    if profile is None:
        # The generic reader's servers (RC-558) from the harness's own config
        # files (config.yaml, config.toml), found by discovery. A .mcp.json's
        # are left out: the probe reads those itself (mcp_config_paths).
        generic_module = harness_reader._generic_reader()
        generic = generic_module.GenericReader(
            harness_reader, harness_reader.with_derived({"harness": harness_reader.GENERIC_HARNESS}, agent),
            PodSources(subject.get("root"), config_paths), [str(p) for p in config_paths], False,
            harness_reader.loads_json)
        walk = generic_module._Walk(harness_reader.is_credential_key)
        for shown, path in generic._top_level_json():
            doc = generic._parse(shown, path)
            if doc is not harness_reader._MISSING:
                walk.document(shown, doc)
        merged: dict[str, Any] = {}
        for _, _, servers in reversed(walk.mcp):
            merged.update(servers)
        if not merged:
            return None
        return {"status": "ANSWERED", "harness": harness_reader.GENERIC_HARNESS,
                "source": [f"{shown} ({where})" for shown, where, _ in walk.mcp],
                "value": {str(name): {key: server[key] for key in PROBE_SPEC_KEYS if key in server}
                          for name, server in merged.items() if isinstance(server, dict)}}
    spec = profile.get("fields", {}).get("mcp_servers_declared")
    if spec is None:
        return None
    # read_harness_fields' own steps for one config field, without its
    # redaction of the value.
    ctx = harness_reader.Context(profile, harness_reader.with_derived(profile, agent),
                                 PodSources(subject.get("root"), config_paths), harness_reader.loads_json, False)
    ctx.config_sources = harness_reader._read_sources(ctx)
    result = harness_reader._config_field(ctx, "mcp_servers_declared", spec, ctx.config_sources)
    value = result.get("value")
    if isinstance(value, dict):
        result = {**result, "value": {
            str(name): {key: server[key] for key in PROBE_SPEC_KEYS if key in server}
            for name, server in value.items() if isinstance(server, dict)
        }}
    return {**result, "harness": profile["harness"]}


def profiles() -> list[dict[str, Any]]:
    """The harness profiles shipped with the scanner (gke/sidecar/harness/profiles).
    RAIL_HARNESS_PROFILES=off gives none, so every agent is read by the
    generic reader: a measure of how far discovery reaches without them."""
    import os

    if (os.environ.get("RAIL_HARNESS_PROFILES") or "").strip().lower() in ("off", "0", "false", "no"):
        return []
    return reader().load_profiles()


def agent_view(subject: dict[str, Any]) -> Any:
    return reader().Agent(cmdline=subject.get("cmdline") or "", env=subject.get("env") or {},
                          cwd=subject.get("cwd"))


def harness_subject(processes: list[dict[str, Any]],
                    known_profiles: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Of one container's processes (agent_process.container_processes,
    lowest pid first), the one a docker-mode scan reads the harness of
    (DR-324), or None when no profile matches any. A process whose command
    line names a harness comes first, the lowest pid among them; only when
    none does, the lowest whose environment carries a profile's marker, since
    a container's entrypoint script often inherits a harness's variables
    without running it (harness_reader_for weighs one process the same way).
    A container's entrypoint is often a shell script that starts the agent,
    so its main process alone would match no profile. The process comes back
    with `by_command_line` saying which way it matched."""
    harness_reader = reader()
    known = profiles() if known_profiles is None else known_profiles
    by_env = None
    for process in processes:
        agent = agent_view(process)
        if any(harness_reader._command_line_evidence(agent.cmdline, profile.get("markers", {})) is not None
               for profile in known):
            return {**process, "by_command_line": True}
        if by_env is None and harness_reader.harness_reader_for(known, agent) is not None:
            by_env = {**process, "by_command_line": False}
    return by_env


def read_local_skills(env: dict[str, str], cwd: str | None, sources: Any = None,
                      known_profiles: list[dict[str, Any]] | None = None) -> tuple[list[dict[str, Any]], bool]:
    """The SKILL.md skills in the folders every profile names, from this
    machine's own files, and whether some were left out (DR-389). A self scan
    runs in the agent's environment with no agent process to match a profile
    by (before the agent starts, say), so it reads each profile's folders,
    found by the environment and working directory it has itself. The limits
    are the profile reader's, with SKILL_MAX over all profiles together.
    `sources` is what reads the files, LocalSources when not given."""
    harness_reader = reader()
    agent = harness_reader.Agent(env=env, cwd=cwd)
    skills: list[dict[str, Any]] = []
    cut = False
    for profile in profiles() if known_profiles is None else known_profiles:
        folders = (profile.get("workspace") or {}).get("skills")
        if not folders:
            continue
        ctx = harness_reader.Context(profile, harness_reader.with_derived(profile, agent),
                                     sources or harness_reader.LocalSources(), harness_reader.loads_json, False)
        result = harness_reader._skills_field(ctx, folders)
        skills.extend(result.get("value") or [])
        cut |= result["status"] == "PARTIAL"
    return skills[:harness_reader.SKILL_MAX], cut or len(skills) > harness_reader.SKILL_MAX


def read_agent_harness(context: dict[str, Any], config_paths: list[Path],
                       known_profiles: list[dict[str, Any]] | None = None,
                       redact_url: Any = None) -> tuple[str | None, dict[str, Any]]:
    """The matched profile's name and the harness fields for the agent in
    `context`, read through PodSources. When no profile matches, the generic
    reader (generic.py, RC-520) reads them and the name is
    reader.GENERIC_HARNESS; with no agent process, (None, {}). `redact_url`
    is the scanner's, which also masks a secret in a URL's path (a gateway's
    /mcp/<key>/sse), so a URL a profile reads is redacted as the bundle's own
    are."""
    subject = context.get("subject")
    if not subject:
        return None, {}
    harness_reader = reader()
    agent = agent_view(subject)
    profile = harness_reader.harness_reader_for(profiles() if known_profiles is None else known_profiles, agent)
    results = harness_reader.read_harness_fields(profile, agent, PodSources(subject.get("root"), config_paths),
                                                 redact_url=redact_url, config_paths=[str(p) for p in config_paths],
                                                 collect_prompt=bool(context.get("collect_system_prompt")))
    return (profile or {}).get("harness", harness_reader.GENERIC_HARNESS), results
