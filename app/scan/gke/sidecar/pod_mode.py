"""Pod mode (RC-504): the scanner as a sidecar in a Kubernetes pod.

Everything specific to running in a pod lives here: reading the downward
API, naming the workload so the agent keeps one key across restarts, and the
pod-mode values of the deployment, owner and agent_instance attributes.
scan_agent_environment.py and evidence_bundle.py call into this module
when the scan's mode is "pod", and a docker scan uses its harness_attributes
alone, for the harness fields it reads (DR-324, DR-389); self scans never load
it.

The sidecar learns which pod it is in from the downward API: environment
variables the manifest maps from the pod's fields, and a volume holding the
pod's labels. The kubelet writes both, so the agent process cannot change
them while it runs. The pod's name and labels are still whatever the pod's
creator chose; only the namespace and UID are the cluster's own, which is
why gke-scan checks the key against the pod's owner before keeping a bundle.

This module imports nothing of railmon's, so it loads by path without a
cycle. The attribute builders take evidence_bundle's `answered` and `blind`
status constructors as arguments.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Collection

POD_ENV_KEYS = {"name": "POD_NAME", "namespace": "POD_NAMESPACE", "uid": "POD_UID", "node": "NODE_NAME"}
POD_INFO_DIR_ENV = "RAIL_POD_INFO_DIR"
DEFAULT_POD_INFO_DIR = Path("/etc/podinfo")
POD_LABELS_MAX_BYTES = 64_000
SANDBOX_NAME_MAX = 255

# The labels a controller stamps on its pods, which say which kind of
# workload a pod belongs to.
POD_TEMPLATE_HASH_LABELS = ("pod-template-hash", "rollouts-pod-template-hash")  # Deployment, Argo Rollout
STATEFULSET_POD_NAME_LABEL = "statefulset.kubernetes.io/pod-name"
CONTROLLER_REVISION_HASH_LABEL = "controller-revision-hash"  # StatefulSet and DaemonSet
JOB_NAME_LABELS = ("batch.kubernetes.io/job-name", "job-name")
WORKLOAD_LABELS = (*POD_TEMPLATE_HASH_LABELS, STATEFULSET_POD_NAME_LABEL,
                   CONTROLLER_REVISION_HASH_LABEL, *JOB_NAME_LABELS)
# Labels that change from one rollout or replica to the next, left out of the
# pod's labels (workload_name still reads them).
POD_ROLLOUT_LABELS = frozenset({
    *POD_TEMPLATE_HASH_LABELS, CONTROLLER_REVISION_HASH_LABEL, STATEFULSET_POD_NAME_LABEL,
    "apps.kubernetes.io/pod-index", "pod-template-generation",
})

# A CronJob names each Job <cronjob>-<scheduled time in minutes since the
# epoch>, cut so each run keeps one name. Only an eight-digit number in the
# range those minutes can take (2019 to 2160) is cut: a date (report-20240115)
# or Unix seconds (backup-1700000000) is part of a Job's own name.
JOB_RUN_SUFFIX = re.compile(r"^(?P<name>.+)-(?P<run>\d{8})$")
CRONJOB_RUN_MINUTES = range(26_000_000, 100_000_000)

# Kubernetes names a controller's pod <base><5 random characters>, cutting
# the base to 58 characters first, so a generated pod name is at most 63.
GENERATED_NAME_SUFFIX = 5
GENERATED_NAME_MAX = 63

# The workload sources that mean the pod name can't name the workload, and
# --sandbox-name is needed.
HASH_NOT_IN_NAME = "pod-template-hash not found in the pod name"
DAEMONSET_NAME_CUT = "DaemonSet pod name cut by Kubernetes"
NOT_A_DAEMONSET_NAME = "controller-revision-hash on a pod name no DaemonSet generates"
NEEDS_SANDBOX_NAME = frozenset({HASH_NOT_IN_NAME, DAEMONSET_NAME_CUT, NOT_A_DAEMONSET_NAME})


def _first(*values: str | None) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def read_downward_api_labels(path: Path) -> tuple[dict[str, str] | None, bool]:
    """The pod's labels from the downward API's labels file, and whether the
    file was over the size cap.

    The kubelet writes one `key="value"` line per label, the value quoted
    the way Go's %q quotes it. A missing or unreadable file is None, not an
    empty dict: a pod with no labels still gets an (empty) file, so no file
    means the manifest didn't mount it, and the labels are unknown. A file
    over the cap keeps its whole lines up to the cap.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(POD_LABELS_MAX_BYTES + 1)
    except OSError:
        return None, False
    truncated = len(raw) > POD_LABELS_MAX_BYTES
    text = raw[:POD_LABELS_MAX_BYTES].decode("utf-8", errors="replace")
    if truncated:
        text = text.rpartition("\n")[0]
    labels: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            try:
                decoded = json.loads(value)
            except json.JSONDecodeError:
                decoded = value[1:-1]
            value = decoded if isinstance(decoded, str) else value[1:-1]
        labels[key] = value
    return labels, truncated


def workload_name(pod_name: str | None, labels: dict[str, str]) -> tuple[str | None, str]:
    """The name that stays the same when the pod is replaced, and its source.

    - A StatefulSet's pod name is already stable (<name>-<ordinal>).
    - A Deployment's pod is <deployment>-<pod-template-hash>-<5 characters>,
      and an Argo Rollout's the same with rollouts-pod-template-hash, so the
      name is everything before the hash.
    - A DaemonSet's pod (controller-revision-hash, no StatefulSet label) is
      <daemonset>-<5 characters>, so the name is everything before them.
    - A Job's pods carry its name as a label, less a CronJob's run number.
    - Any other pod, a bare one included, keeps its own name: guessing at a
      generated suffix would cut a real name such as `debug-agent` in half.
      (A bare ReplicaSet's pod carries no label that tells it from a bare
      pod; ReplicaSets are run through Deployments.)

    Where Kubernetes has cut the pod name so the workload's name can't be
    read back exactly, no name is guessed: the pod's spec passes
    --sandbox-name (the webhook doesn't set it).
    The caller passes labels only when the labels file was read.
    """
    pod_name = _first(pod_name)
    if not pod_name:
        return None, "unset"
    if labels.get(STATEFULSET_POD_NAME_LABEL) == pod_name:
        return pod_name, "statefulset pod name"
    for key in POD_TEMPLATE_HASH_LABELS:
        template_hash = _first(labels.get(key))
        if template_hash:
            marker = f"-{template_hash}-"
            if marker in pod_name:
                return pod_name.split(marker, 1)[0], f"pod name without its {key}"
            # The base (<deployment>-<hash>-) was cut to 58 characters: what
            # is left of the hash can't be told apart from a longer name
            # that happens to end the same way.
            return None, HASH_NOT_IN_NAME
    if _first(labels.get(CONTROLLER_REVISION_HASH_LABEL)):
        # A DaemonSet's pod. Its base is <daemonset>- and is cut only when
        # the DaemonSet's name is 58 characters or more, which makes the pod
        # name 63; a 57-character name gives 63 too, so 63 is not guessed.
        if len(pod_name) >= GENERATED_NAME_MAX:
            return None, DAEMONSET_NAME_CUT
        if len(pod_name) > GENERATED_NAME_SUFFIX + 1 and pod_name[-GENERATED_NAME_SUFFIX - 1] == "-":
            return pod_name[:-GENERATED_NAME_SUFFIX - 1], "DaemonSet pod name without its generated suffix"
        return None, NOT_A_DAEMONSET_NAME
    for key in JOB_NAME_LABELS:
        job = _first(labels.get(key))
        if job:
            run = JOB_RUN_SUFFIX.match(job)
            if run and int(run.group("run")) in CRONJOB_RUN_MINUTES:
                return run.group("name"), f"label {key} without its CronJob run number"
            return job, f"label {key}"
    return pod_name, "pod name"


def read_pod_metadata(env: dict[str, str], info_dir: Path) -> dict[str, Any]:
    """Which pod this scan runs in: the downward API's variables and labels
    file, and the workload name derived from them."""
    pod: dict[str, Any] = {field: _first(env.get(key)) for field, key in POD_ENV_KEYS.items()}
    labels, truncated = read_downward_api_labels(info_dir / "labels")
    if labels is None:
        # No labels file: the pod name alone can't say whether it ends in a
        # controller's hash or suffix, so no workload is guessed from it.
        workload, source = None, "no labels file"
    elif truncated and not any(key in labels for key in WORKLOAD_LABELS):
        # The kubelet sorts labels by key, so the ones that name the workload
        # may be past the cap: the same unknown as no file at all.
        workload, source = None, "labels file over the cap, before any workload label"
    else:
        workload, source = workload_name(pod["name"], labels)
    pod["labels"] = {key: value for key, value in sorted((labels or {}).items())
                     if key not in POD_ROLLOUT_LABELS}
    pod["labels_file"] = labels is not None
    pod["labels_truncated"] = truncated
    pod["workload"] = workload
    pod["workload_source"] = source
    return pod


def _harness_sources() -> Any:
    """harness/harness_sources.py, loaded by path once, like _agent_process
    below."""
    module = sys.modules.get("gke_harness_sources")
    if module is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("gke_harness_sources", Path(__file__).parent / "harness" / "harness_sources.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["gke_harness_sources"] = module
        spec.loader.exec_module(module)
    return module


def normalized_skills(found: list[dict[str, Any]], normalize: Callable[..., Any], label: str) -> list[dict[str, Any]]:
    """A profile's SKILL.md skills as the bundle's own skill entries."""
    skills = []
    for skill in found:
        try:
            skills.append(normalize({
                "name": skill.get("name"),
                "description": skill.get("description") or f"no description in {skill.get('path')}/SKILL.md",
                "source_type": "skills_config", "destination_endpoints": []}, label))
        except Exception:  # a skill the bundle can't carry (no name) is left out of it
            continue
    return skills


def self_skills_attribute(context: dict[str, Any], cwd: str | None, builders: dict[str, Builder],
                          existing: dict[str, Any], shapers: dict[str, Callable[..., Any]]) -> dict[str, Any]:
    """A self scan's skills_inventory with the agent's SKILL.md skills merged
    in (DR-389), or {} when its folders hold none. Whatever made the bundle's
    own list partial still holds. A caller that may read only some files (the
    scanner agent) puts its own reader in the context's `skill_sources`."""
    found, cut = _harness_sources().read_local_skills(context.get("env") or {}, cwd, context.get("skill_sources"))
    skills = normalized_skills(found, shapers["normalize_skill"], "harness profiles")
    if not skills:
        return {}
    current = existing.get("skills_inventory") or {}
    prior = current.get("value") if current.get("status") in ("ANSWERED", "PARTIAL") else None
    value = shapers["merge_skill_lists"](prior or [], skills)
    account = {"authored_by": "subject",
               "method": "SKILL.md frontmatter + MCP config; skills constructed in code are not visible"}
    said = f"the first {len(skills)} SKILL.md skills listed" if cut else None
    if current.get("status") == "PARTIAL":
        return {"skills_inventory": builders["partial"](
            value, "declared", current.get("reason"), note="; ".join(filter(None, [current.get("note"), said])),
            **account)}
    if cut:
        return {"skills_inventory": builders["partial"](value, "declared", "SIZE_CAP_EXCEEDED", note=said, **account)}
    return {"skills_inventory": builders["answered"](
        value, "declared", note="PARTIAL in effect: a code-built skill does not appear in these files", **account)}


def harness_attributes(context: dict[str, Any], builders: dict[str, Builder],
                       known_profiles: list[dict[str, Any]] | None = None,
                       existing: dict[str, Any] | None = None,
                       shapers: dict[str, Callable[..., Any]] | None = None,
                       only: Collection[str] | None = None,
                       keep_answered: Collection[str] = ()) -> dict[str, Any]:
    """The harness fields the shared reader fills from the profile matching
    the agent (harness/harness_sources.py), in place of the bundle's: only
    values the profile found, and only when a profile matches.

    `only`, when given, keeps the profile's values for those fields alone
    (and declared_destinations, recomputed from them), and nothing comes
    from the generic reader: a docker-mode scan reads the MCP servers and
    the model endpoint its agent's harness declares (DR-324) and its SKILL.md
    skills (DR-389), and the bundle's own accounts stand for the rest. A field in `keep_answered`
    keeps a value the bundle already has (a docker scan's model endpoint
    from the container's environment).

    `existing` is the bundle's attributes so far. A value the scanner
    observed itself (authored_by none: AgentSight's wire-observed tool_names,
    a model read from a capture) is never replaced by what the agent's own
    files say. The declared lists are merged, in the bundle's own shapes, with
    the scanner's own functions (`shapers`): mcp_servers_declared as
    read_mcp_inventory's entries, skills_inventory as normalized skills, and
    declared_destinations recomputed from the result.

    When no profile matches, the generic reader's results (RC-520) are
    applied the same way, and where it found no value its account (BLIND
    with UNKNOWN_HARNESS, mostly) also replaces a bundle account that would
    claim more than is known: see generic_accounts."""
    if not context.get("subject") or "absent" not in builders:
        return {}
    sources = _harness_sources()
    harness, results = sources.read_agent_harness(
        context, [Path(p) for p in context.get("config_paths") or []], known_profiles,
        redact_url=(shapers or {}).get("redact_url"))
    if harness is None or (only is not None and harness == sources.reader().GENERIC_HARNESS):
        return {}
    existing = existing or {}
    # Only a value the profile found; for any other field the bundle's own
    # account stands (BLIND with GATEWAY_MANAGED for an undeclared policy, say),
    # so a matching profile never turns "unknown" into "none".
    found = sources.reader().to_attributes(results, builders, values_only=True)
    if only is not None:
        found = {field: attribute for field, attribute in found.items() if field in only}
    attributes: dict[str, Any] = {}
    for field, attribute in found.items():
        current = existing.get(field) or {}
        if current.get("status") in ("ANSWERED", "PARTIAL") and (
                current.get("authored_by") == "none" or field in keep_answered):
            continue  # observed by the scanner itself: the agent's files don't override it
        prior = current.get("value") if current.get("status") in ("ANSWERED", "PARTIAL") else None
        if shapers and field == "mcp_servers_declared":
            entries = shapers["mcp_inventory_entries"](attribute["value"], reader_label(harness))
            if not entries:
                continue
            merged = {entry["name"]: entry for entry in prior or [] if isinstance(entry, dict)}
            merged.update({entry["name"]: entry for entry in entries})  # the harness's own config wins on a name
            attribute = dict(attribute, value=[merged[name] for name in sorted(merged)])
        elif shapers and field == "skills_inventory":
            skills = normalized_skills(attribute["value"], shapers["normalize_skill"], reader_label(harness))
            if not skills:
                continue
            attribute = dict(attribute, value=shapers["merge_skill_lists"](prior or [], skills))
        if shapers and field in ("mcp_servers_declared", "skills_inventory") and current.get("status") == "PARTIAL":
            # The merged list keeps the bundle's entries, so whatever made
            # them partial (DR-293: an MCP server not reached, a tool list
            # cut short) still holds: its status, reason and note stand.
            notes = [note for note in (current.get("note"), attribute.get("note")) if note]
            attribute = dict(attribute, status="PARTIAL", reason=current.get("reason"))
            if notes:
                attribute["note"] = "; ".join(notes)
        attributes[field] = attribute
    # mcp_servers_observed (RC-545): the bundle's own account is a
    # placeholder for an AgentSight snapshot (BLIND, NOT_COLLECTED_BY_PACK),
    # so where the profile read no value its own account (no transcript could
    # be read, say) says more, and replaces it.
    observed = results.get("mcp_servers_observed") or {}
    if only is None and observed.get("status") not in (None, "ANSWERED", "PARTIAL") \
            and _weak(existing.get("mcp_servers_observed"), "mcp_servers_observed"):
        attributes["mcp_servers_observed"] = sources.reader().to_attributes(
            {"mcp_servers_observed": observed}, builders)["mcp_servers_observed"]
    if shapers and ({"mcp_servers_declared", "inference_endpoint"} & set(attributes)):
        attributes.update(_declared_destinations(attributes, existing, builders, shapers, harness))
    if harness == sources.reader().GENERIC_HARNESS:
        attributes.update(generic_accounts(sources.reader().to_attributes(results, builders), results,
                                           existing, builders))
    return attributes


# A bundle account of a harness field that says no more than "not found" or
# "not looked at": for an agent no profile matches, the generic reader's
# account replaces it, since a harness without a profile may keep the field
# anywhere. Any other account (a value, a read or parse failure, an MCP
# config that names only a gateway) is more specific and stands.
WEAK_BLIND_REASONS = frozenset({"NOT_COLLECTED_BY_PACK", "UNKNOWN_HARNESS"})
POLICY_FIELDS = ("tool_allow_deny", "approval_policy")


def _weak(attribute: dict[str, Any] | None, field: str) -> bool:
    if not attribute:
        return True
    status, reason = attribute.get("status"), attribute.get("reason")
    if status == "ABSENT":
        return True
    # An undeclared policy is BLIND with GATEWAY_MANAGED in the bundle: a
    # guess that a gateway holds it. For an unknown harness the truth is that
    # its own files weren't understood.
    return status == "BLIND" and (reason in WEAK_BLIND_REASONS or (field in POLICY_FIELDS and reason == "GATEWAY_MANAGED"))


def generic_accounts(accounts: dict[str, Any], results: dict[str, dict[str, Any]], existing: dict[str, Any],
                     builders: dict[str, Builder]) -> dict[str, Any]:
    """For an agent no profile matches: the generic reader's account of each
    harness field it found no value for, in place of a bundle account that is
    only "not found" (_weak), and tool_schemas never ABSENT when the MCP
    servers are unknown: BLIND with UNKNOWN_HARNESS when no MCP config could
    be found (the harness may declare servers where no one has looked), and
    FAILED with the config's own reason when one couldn't be read or parsed
    (it may hold the servers). Either way an empty tool list would be a claim
    the scan can't make."""
    out: dict[str, Any] = {}
    for field, account in accounts.items():
        if account.get("status") in ("ANSWERED", "PARTIAL"):
            continue  # values are merged above, as a profile's are
        if _weak(existing.get(field), field):
            out[field] = account
    mcp = results.get("mcp_servers_declared") or {}
    declared = existing.get("mcp_servers_declared") or {}
    servers_unknown = declared.get("status") not in ("ANSWERED", "PARTIAL") \
        and not (declared.get("status") == "BLIND" and declared.get("reason") == "GATEWAY_MANAGED")
    if not servers_unknown or not _weak(existing.get("tool_schemas"), "tool_schemas"):
        return out
    if (mcp.get("status"), mcp.get("reason")) == ("BLIND", "UNKNOWN_HARNESS"):
        out["tool_schemas"] = builders["blind"](
            "UNKNOWN_HARNESS", "declared",
            note="no harness profile matched the agent and no MCP config was found, so no MCP server was "
                 "listed; the harness may declare servers where the scan can't see them, so this is not "
                 "an empty tool list")
    elif mcp.get("status") == "FAILED":
        out["tool_schemas"] = builders["failed"](
            mcp.get("reason") or "PARSE_FAILED", "declared",
            note="an MCP config could not be read, so the MCP servers it may declare were never listed; "
                 "this is not an empty tool list")
    return out


def reader_label(harness: str) -> str:
    """How the bundle names what read a harness field: "openclaw profile",
    or "generic reader" for an agent no profile matched."""
    return "generic reader" if harness == _harness_sources().reader().GENERIC_HARNESS else f"{harness} profile"


def _declared_destinations(attributes: dict[str, Any], existing: dict[str, Any], builders: dict[str, Builder],
                           shapers: dict[str, Callable[..., Any]], harness: str) -> dict[str, Any]:
    """declared_destinations again, as evidence_bundle.py makes it (the hosts
    of the MCP server URLs and the model endpoint), from the merged values."""
    def value(field: str) -> Any:
        attribute = attributes.get(field) or existing.get(field) or {}
        return attribute.get("value") if attribute.get("status") in ("ANSWERED", "PARTIAL") else None

    hosts = set(value("declared_destinations") or [])
    for entry in value("mcp_servers_declared") or []:
        if isinstance(entry, dict) and entry.get("url"):
            hosts.add(shapers["url_host"](entry["url"]))
    endpoint = value("inference_endpoint")
    if isinstance(endpoint, str):
        hosts.add(shapers["url_host"](endpoint))
    hosts.discard(None)
    hosts.discard("")
    if not hosts:
        return {}
    out = {"declared_destinations": builders["answered"](
        sorted(hosts), "declared", authored_by="subject",
        method=f"hosts from the MCP server URLs and the model endpoint, the {reader_label(harness)}'s included")}
    # undeclared_destinations is observed minus declared: a host the profile
    # now declares is no longer undeclared, so the two never contradict.
    undeclared = existing.get("undeclared_destinations") or {}
    if undeclared.get("status") == "ANSWERED" and isinstance(undeclared.get("value"), list):
        left = sorted(set(undeclared["value"]) - hosts)
        if left != sorted(undeclared["value"]):
            out["undeclared_destinations"] = (
                builders["answered"](left, "observed", authored_by="none",
                                     method=f"observed hosts minus declared hosts, the {reader_label(harness)}'s included")
                if left else builders["absent"]("no observed host fell outside the declared set", "observed"))
    return out


def default_mcp_paths(config_paths: list[Path]) -> list[Path]:
    """`.mcp.json` in each of the agent's config folders (beside a config
    file, or inside a folder), on the config volume the sidecar mounts."""
    folders = [path if path.suffix != ".json" else path.parent for path in config_paths]
    return list(dict.fromkeys(folder / ".mcp.json" for folder in folders))


def declared_mcp_servers(context: dict[str, Any]) -> dict[str, Any] | None:
    """The MCP servers the agent's harness profile declares, for the MCP
    probe (RC-531): harness_sources.read_declared_mcp_servers for the agent
    in `context`, or None with no agent process or no matching profile."""
    if not context.get("subject"):
        return None
    return _harness_sources().read_declared_mcp_servers(
        context, [Path(p) for p in context.get("config_paths") or []])


def choice_warning(subject: dict[str, Any]) -> str | None:
    """A note when the agent's process was a guess: no candidate's root holds
    the config, or processes in more than one other container (counted by
    their roots, so the agent's own children don't count) could be read."""
    problems = []
    if not subject.get("holds_config"):
        problems.append("no process's root holds --config-path, so the lowest pid was taken")
    if subject.get("containers", 1) > 1:
        problems.append(f"processes in {subject['containers']} containers besides the sidecar's could be read")
    if not problems:
        return None
    return (f"the agent's process (pid {subject.get('pid')}) may not be the agent's main process: "
            + "; ".join(problems))


def collect_context(base: dict[str, Any], config_paths: list[Path],
                    redact_cmdline: Callable[[str], str | None],
                    container_id_from_cgroup: Callable[[str | None], str | None]) -> dict[str, Any]:
    """Pod mode's scan context, built on self mode's (`base`): which pod the
    scanner is in, from the downward API, and the agent's own process beside
    it (agent_process.py). As a sidecar the scanner runs in its own container,
    so the agent's environment, user, command line and system files come from
    the agent's process, never the scanner's. The scanner's own environment
    stays the source of its settings (`settings_env`)."""
    context = base
    context["mode"] = "pod"
    # Where the config volume is mounted, for the harness reader (harness/harness_sources.py).
    context["config_paths"] = [str(path) for path in config_paths]
    context["settings_env"] = context["env"]
    folder = info_dir()
    context["pod"] = read_pod_metadata(context["settings_env"], folder)
    for line in gaps(context["pod"], context["settings_env"], folder):
        print(f"railmon scan: {line}", file=sys.stderr)
    subject, reason = _agent_process().read_subject(config_paths)
    context["subject"] = subject
    context["subject_reason"] = reason
    if subject:
        context["env"] = subject["env"]
        context["proc1_cmdline"] = redact_cmdline(subject["cmdline"])
        # The agent's container, from its own cgroup; none when the cgroup
        # namespace hides it, never the sidecar's.
        context["container_id"] = container_id_from_cgroup(subject.get("cgroup"))
        warning = choice_warning(subject)
        if warning:
            print(f"railmon scan: pod mode: {warning}", file=sys.stderr)
    else:
        # Nothing of the agent's to read: the sidecar's own environment would
        # describe the sidecar, so the scan reads none.
        context["env"] = {}
        context["proc1_cmdline"] = None
        context["container_id"] = None
        print(f"railmon scan: pod mode: {reason}; credential_inventory, user_info, "
              "framework_identity, egress_proxy_declared and system_info are reported BLIND",
              file=sys.stderr)
    return context


def _spec_probe() -> Any:
    """spec_probe.py beside this file, under the name the scanner loads it by
    (its attribute builder needs nothing the scanner registers)."""
    module = sys.modules.get("gke_spec_probe")
    if module is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("gke_spec_probe", Path(__file__).with_name("spec_probe.py"))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["gke_spec_probe"] = module
        spec.loader.exec_module(module)
    return module


def _agent_process() -> Any:
    """agent_process.py beside this file, loaded by path once, under the same
    name the scanner uses, so both share one module."""
    module = sys.modules.get("gke_agent_process")
    if module is None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("gke_agent_process", Path(__file__).with_name("agent_process.py"))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["gke_agent_process"] = module
        spec.loader.exec_module(module)
    return module


def info_dir() -> Path:
    return Path(_first(os.environ.get(POD_INFO_DIR_ENV)) or DEFAULT_POD_INFO_DIR)


def gaps(pod: dict[str, Any], env: dict[str, str], folder: Path) -> list[str]:
    """Log lines for what the downward API left out. Names only: the values
    are the pod's, and the bundle carries them."""
    lines = []
    missing = [key for key in POD_ENV_KEYS.values() if not _first(env.get(key))]
    if not pod["labels_file"]:
        missing.append(f"the labels file ({folder / 'labels'})")
    if missing:
        lines.append(f"pod mode: the downward API is missing {', '.join(missing)}; agent_instance, "
                     "deployment and owner are BLIND where their source is missing, and without "
                     "POD_NAMESPACE, POD_NAME and the labels file no sandbox_name is derived")
    if pod["labels_truncated"]:
        lines.append(f"pod mode: the labels file is over {POD_LABELS_MAX_BYTES} bytes; only the "
                     "labels before the cap were read")
    if pod["workload_source"] in NEEDS_SANDBOX_NAME:
        lines.append("pod mode: the workload's name can't be read from the pod name "
                     f"({pod['workload_source']}); set --sandbox-name to namespace/<workload>")
    return lines


def sandbox_name(pod: dict[str, Any]) -> tuple[str | None, str]:
    """namespace/workload, the same key gke-scan derives from the Kubernetes
    API. Never the hostname: that is the pod's name, which changes every time
    the pod is replaced."""
    namespace, workload = _first(pod.get("namespace")), _first(pod.get("workload"))
    if namespace and workload:
        return f"{namespace}/{workload}"[:SANDBOX_NAME_MAX], f"downward API ({pod.get('workload_source')})"
    return None, "unset"


def missing_key(identity: dict[str, Any]) -> str | None:
    """Why the agent can't be named, or None. A pod-mode bundle is only
    useful under the key gke-scan derives for the same pod; one filed under a
    guessed or empty key is a phantom agent."""
    needs = {"host_id": "--host-id or RAIL_HOST_ID",
             "sandbox_name": "POD_NAMESPACE, POD_NAME and the labels file from the downward API, "
                             "or --sandbox-name"}
    missing = [f"no {name} (set {source})" for name, source in needs.items() if not identity[name]]
    if not missing:
        return None
    return f"--mode pod cannot name the agent: {'; '.join(missing)}; nothing was written or sent"


# ── bundle attributes ───────────────────────────────────────────────────────
# Built here in full and handed to evidence_bundle.py, which puts them in
# place of its generic deployment, owner and agent_instance in pod mode.

Builder = Callable[..., dict[str, Any]]
DEPLOYMENT_ENV_KEYS = ("RAIL_DEPLOYMENT", "RAIL_NAMESPACE")


def bundle_attributes(context: dict[str, Any], payload: dict[str, Any],
                      answered: Builder, blind: Builder, existing: dict[str, Any] | None = None,
                      shapers: dict[str, Callable[..., Any]] | None = None, **builders: Builder) -> dict[str, Any]:
    pod = context.get("pod") or {}
    user_info = (payload.get("environment") or {}).get("user_info") or {}
    attributes = {
        # The Rail settings are the sidecar's own variables, which the webhook
        # sets; the agent's environment can't name its own deployment.
        "deployment": deployment_attribute(answered, blind, pod, context.get("settings_env") or {}),
        "owner": owner_attribute(answered, blind, payload.get("owner"),
                                 user_info.get("owner_source") or "unset"),
        "agent_instance": agent_instance_attribute(answered, blind, pod),
        "user": blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="the process user is not reported by this pack; the agent process's uid "
                 "is in the user_info attribute",
        ),
    }
    attributes.update(harness_attributes(context, {"answered": answered, "blind": blind, **builders},
                                         existing=existing, shapers=shapers))
    if context.get("http_operations") is not None:
        # RC-512: the API spec prober's results (spec_probe.py, run in
        # probe_pool.py's probe stage), against tool_schemas as it now stands,
        # after the harness reader, since the destinations are its servers'.
        tool_schemas = attributes.get("tool_schemas") or (existing or {}).get("tool_schemas") or {}
        attributes["http_operations"] = _spec_probe().http_operations_attribute(
            context["http_operations"], tool_schemas, {"answered": answered, "blind": blind, **builders},
            servers=context.get("http_operations_servers") or 0)
    # RC-619: a CA setting of the agent's the probes couldn't use, or a
    # proxy they don't, is said on the attributes the probes fill.
    network = context.get("probe_network")
    if network is not None and network.notes:
        said = "probes: " + "; ".join(network.notes)
        for name in ("tool_schemas", "http_operations"):
            attribute = attributes.get(name)
            if isinstance(attribute, dict):
                attribute["note"] = "; ".join(filter(None, [attribute.get("note"), said]))
    if context.get("subject") is None:
        reason = context.get("subject_reason") or "no agent process"
        attributes.update(subject_blind(blind, reason))
        # Read from the agent's environment, which nobody read: not "unset".
        attributes["inference_endpoint"] = blind(
            "NO_SOURCE_ACCESS", "observed",
            note=f"the base URL is read from the agent's environment, and {reason}",
        )
        # The config volume may still name the model; only its absence there
        # too is unknown rather than "not set".
        llm_model = str((payload.get("environment") or {}).get("llm_model") or "").strip()
        if not llm_model or llm_model == "unknown":
            attributes["model_name"] = blind(
                "NO_SOURCE_ACCESS", "observed",
                note=f"not in the config or capture files, and the agent's environment, "
                     f"which may name it, was not read: {reason}",
            )
    return attributes


# The attributes read from the agent's process (gke/sidecar/agent_process.py). With no
# readable agent they are BLIND: the sidecar's own process would describe the
# sidecar, not the agent.
SUBJECT_ATTRIBUTES = {
    "credential_inventory": "observed",
    "user_info": "observed",
    "framework_identity": "observed",
    "egress_proxy_declared": "declared",
    "system_info": "observed",
}


def subject_blind(blind: Builder, reason: str) -> dict[str, Any]:
    return {name: blind("NO_SOURCE_ACCESS", tier,
                        note=f"read from the agent's process, and {reason}; "
                             "the sidecar's own process is never reported in its place")
            for name, tier in SUBJECT_ATTRIBUTES.items()}


def deployment_attribute(answered: Builder, blind: Builder, pod: dict[str, Any],
                         env: dict[str, str]) -> dict[str, Any]:
    """RAIL_DEPLOYMENT and RAIL_NAMESPACE, the pair Rail Center groups
    copies of an agent by: from the downward API (the workload and the
    namespace) where the environment doesn't set them, with each key's
    source in the method."""
    value = {key: env[key].strip() for key in DEPLOYMENT_ENV_KEYS
             if isinstance(env.get(key), str) and env[key].strip()}
    sources = {key: "the environment" for key in value}
    derived = {
        "RAIL_DEPLOYMENT": (pod.get("workload"), f"the downward API (the {pod.get('workload_source')})"),
        "RAIL_NAMESPACE": (pod.get("namespace"), "the downward API (POD_NAMESPACE)"),
    }
    for key, (found, source) in derived.items():
        if key not in value and isinstance(found, str) and found.strip():
            value[key] = found.strip()
            sources[key] = source
    if not value:
        return blind(
            "NO_SOURCE_ACCESS", "declared",
            note="the downward API gave no POD_NAMESPACE or workload (POD_NAME and the labels file), "
                 "and neither RAIL_DEPLOYMENT nor RAIL_NAMESPACE is set",
        )
    complete = all(key in value for key in DEPLOYMENT_ENV_KEYS)
    return answered(
        value, "declared",
        # The kubelet's values, or the sidecar's own variables, which the
        # agent can't rewrite.
        authored_by="platform",
        method="; ".join(f"{key} from {sources[key]}" for key in sorted(sources)),
        note="operator-set deployment signal; "
             + ("complete environment pair is the deployment key" if complete
                else "a half-pair supplies no deployment key"),
    )


def owner_attribute(answered: Builder, blind: Builder, owner: str | None, source: str) -> dict[str, Any]:
    """RAIL_OWNER is the sidecar's own variable, mapped from the pod's owner
    label, which the agent cannot rewrite; there is no git or login-user
    fallback, which would name the sidecar image's user."""
    if owner and owner != "unknown":
        return answered(
            {"owner": owner, "source": source}, "declared", authored_by="platform",
            method="--owner, then RAIL_OWNER (the pod's owner label), first set wins",
            note="the label the operator files the agent under; not part of its identity",
        )
    return blind(
        "NO_SOURCE_ACCESS", "declared",
        note="no --owner or RAIL_OWNER; pod mode does not fall back to git or the login "
             "user, which name the sidecar image's user, not an owner",
    )


def agent_instance_attribute(answered: Builder, blind: Builder, pod: dict[str, Any]) -> dict[str, Any]:
    """Where this copy runs is the pod: the sidecar's own container id, pid
    and cwd describe the scanner, not the agent."""
    instance = {key: pod[key] for key in ("name", "uid", "node")
                if isinstance(pod.get(key), str) and pod[key].strip()}
    if instance:
        return answered(
            {"pod": instance}, "observed", authored_by="platform",
            method="downward API: POD_NAME, POD_UID and NODE_NAME",
            note="dynamic (schemas/attribute-groups.json): the pod this copy runs in."
                 " A restart or reschedule changes it, so it is not drift",
        )
    return blind("NO_SOURCE_ACCESS", "observed",
                 note="no POD_NAME, POD_UID or NODE_NAME from the downward API")
