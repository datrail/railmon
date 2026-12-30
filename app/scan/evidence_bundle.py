#!/usr/bin/env python3
"""The v1 evidence bundle: the artifact, its published schema, and the check that keeps them.

The bundle is the standalone input to the profile brain (the DR-107 shape,
published in Confluence "Evidence Bundle Reason Codes" / "Agent Attribute
Availability"): one attribute per collected signal, each carrying status,
tier, authored_by and a reason for whatever it did not answer. The envelope
names the container it was collected from with the host_id / sandbox_name
pair - the same pair the scan registers it under (RC-318). It carries no
registration id: the control plane files the bundle by pair lookup, and the bundle is checked
against that published contract's schema, loaded below; `verify_bundle` is this module's check
of an emitted bundle - the guard a guard needs, so a broken bundle is a
ScannerError rather than a file a scorer reads.

Import direction: mutual and deliberately lazy on both sides, so the
contract has one home here. The scanner imports this module inside its `finally`
block; this module imports the scanner inside the few functions that need it
(`verify_bundle`, `_redact_harness_values`, `build_evidence_bundle`,
`write_evidence_bundle`) - the function-local imports are what break the
cycle. The builder is therefore not a pure transform of pre-computed inputs:
it calls the scanner's own collectors and classifiers, which is what keeps a
signal's meaning identical on both paths. Everything else it needs is passed
in, which is why a test can build and verify a bundle without a container, a
network or a clone of the consumer.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import platform
import re
import sys
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ── the published contract ──────────────────────────────────────────────────
# The schema is the single source of truth, loaded once here: the values
# below are derived from it rather than hand-mirrored copies that can drift
# from what the consumer actually enforces, and bundles are validated against
# it directly. RailDash vendors this same file
# byte-for-byte, and RC-318's control plane has been asked to validate
# against it too.
SCHEMA_PATH = Path(__file__).resolve().parent.parent.parent / "schemas" / "evidence-bundle-v1.schema.json"
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text())

INPUT_SOURCES = tuple(SCHEMA["properties"]["inputs_attempted"]["required"])
# The one source the schema leaves optional, for bundles from before pack 26.
FILE_CONTENT_SOURCE = "file_content"
# Mirrored from the published schema's maxLength, which is what the consumer
# validates against; the scanner truncates to the same numbers.
HOST_ID_MAX = SCHEMA["properties"]["host_id"]["maxLength"]
SANDBOX_NAME_MAX = SCHEMA["properties"]["sandbox_name"]["maxLength"]

# The shared version is 1: Eason reset the mock's 2 back to 1, because the
# first version was never published ("let's call this version version 1").
BUNDLE_VERSION = SCHEMA["properties"]["bundle_version"]["const"]
# Ours, not the consumer's: the consumer's mock numbers its own packs; pack 1
# is this collector's attribute set, and x-rail-spec's additions-version rule
# applies when the set grows. Not in the schema — it is only bounded there.
# Pack 2 adds observed_listeners (DR-125). RailDash reports a baseline locked
# under pack 1 as CONTRACT_MISMATCH until a pack-2 ASP is locked: the ASP v1
# design's answer to "every added field would alert at once".
# Pack 3 adds observed_ingress_peers (DR-145), the same way.
# Pack 4 adds observed_file_access (DR-154), the same way.
# Pack 5 folds its randomly named temp files into templated paths (DR-166):
# a pack-4 baseline holds them verbatim, so it is not comparable.
# Pack 6 reports observed_destinations without a snapshot as BLIND, not
# ABSENT (DR-168): a pack-5 baseline would show that as a status change.
# Pack 7 folds observed_file_access's /proc/<pid> paths to /proc/*/ (DR-185):
# a pack-6 baseline holds them by number, so it is not comparable.
# Pack 8 adds the registration payload's fields (DR-189): agent_type, owner,
# llm_provider, sandbox_type, system_info and user_info.
# Pack 9 adds agent_instance (DR-193): the dynamic fields pack 8 left out.
# Pack 10 folds observed_file_access's Python bytecode-cache writes to
# <dir>/__pycache__/*.pyc (DR-201): a pack-9 baseline holds their random
# names verbatim, so it is not comparable.
# Pack 11 adds egress_containment and egress_proxy_declared (DR-207).
# Pack 12 changes what four attributes say for an unchanged agent, so a
# pack-11 baseline is not comparable: user reads Config.User, not the
# HostConfig.User Docker never sets, and user_info's note names it;
# mcp_servers_declared records each server's include_tools/exclude_tools;
# credential_inventory leaves out a fingerprint-valued GPG_KEY and a
# decimal token budget such as MAX_OUTPUT_TOKENS (DR-218); and a config
# holding NaN or Infinity is PARSE_FAILED, not carried as a value no strict
# reader accepts (DR-221).
# Pack 13 moves observed_listeners, observed_ingress_peers and
# observed_file_access onto AgentSight's process probe and the image's
# AgentSight from v1.0.34 to v1.0.35 (DR-170): their method and notes name
# the probe that observed them, so a pack-12 baseline is not comparable.
# Pack 14 changes what an unchanged agent's bundle says in four places:
# observed_file_access lists a large group of written or run files sharing
# a directory and an extension as <dir>/*.<ext> when they would not fit the
# cap (DR-262); credential_inventory classifies OpenShell's provider
# placeholders (openshell:resolve:env:KEY) as references, not plaintext
# secrets (DR-194 I1); and skills_inventory names each MCP skill's server,
# marks it a tool or a server it couldn't list, and keeps a probed tool's
# inputSchema and annotations (DR-264); and egress_containment carries an
# OpenShell sandbox's allow-list when railmon openshell read it (DR-266).
# Pack 15 says why an MCP skill's tools or schema are missing (DR-293):
# every MCP skill carries its server's reachability, a tool whose schema was
# left out carries schema_omitted, tools/list follows nextCursor (bounded,
# with tools_truncated), and skills_inventory is PARTIAL when a server was
# not reached or its list was cut.
# Pack 16 adds tool_schemas (RC-511): every MCP tool's input schema and
# annotations, redacted and capped, and in pod mode the MCP probe drops the
# agent's MCP headers, so a server that needs them is auth_refused.
# Pack 16 adds http_operations (RC-512): in pod mode, each MCP server's
# origin's public API spec operations (app/scan/gke/sidecar/spec_probe.py);
# elsewhere BLIND, NOT_COLLECTED_BY_PACK.
# Pack 16 fills a pod's harness fields from the harness's own files when a
# harness profile matches the agent (RC-516: OpenClaw's, the first to ship):
# harness_identity, model_name, llm_provider, inference_endpoint,
# mcp_servers_declared, tool_allow_deny, approval_policy, tool_names,
# system_prompt_present and skills_inventory can be ANSWERED from
# openclaw.json, OpenClaw's package, its state and transcript databases and
# its workspace, where pack 15 left them to environment variables or BLIND.
# Pack 16 also: a docker-mode scan runs nothing in the agent's container (DR-300).
# It reads the container's files through its root instead, so the runtime
# versions come from build stamps and the image's NODE_VERSION/PYTHON_VERSION
# (as pod mode reads them) rather than `--version`, and the methods say so.
# Pack 16 also: Claude Code's harness profile (RC-526), the same harness
# fields as OpenClaw's, from its settings files, ~/.claude.json, .mcp.json,
# its package or native install, its transcripts and CLAUDE.md.
# Pack 16 also: for a pod agent no profile matches, the generic reader
# (RC-520) fills the harness fields any harness may declare (.mcp.json,
# AGENTS.md, *_MODEL and *_BASE_URL, model-like and permission-named keys),
# and the rest are BLIND with UNKNOWN_HARNESS rather than ABSENT, with
# tool_schemas BLIND, not ABSENT, when there is no MCP config.
# Pack 16 also: tool_schemas keeps a copy per server and source with its
# origin (source, source_kind), and each tool's description and
# schema_sha256 (DR-294).
# Pack 17 (RC-530): tool_names reads OpenClaw 2026.10.8's event_zstd events,
# which pack 16 counted as unparsed, and past TRANSCRIPT_MAX_FILES reads the
# newest transcripts and is PARTIAL with SIZE_CAP_EXCEEDED, where pack 16 was
# ANSWERED from an arbitrary 50.
# Pack 17 also (RC-545): in pod mode mcp_servers_observed is read from the
# same transcripts by the harness profile, each MCP server the agent called
# with the tools it called (names only, no counts), where pack 16 was always BLIND with
# NOT_COLLECTED_BY_PACK.
# Pack 18 (RC-549): in pod mode, a file or link from an image layer whose
# st_dev differs from the agent root's is read when the agent's mountinfo
# lists no mount at its path (GKE image streaming, gVisor), where pack 17
# refused it: Claude Code's harness_identity is read rather than BLIND, and
# OpenClaw's version appears in framework_identity. framework_identity also
# reads Python's or Node's version from the interpreter the agent's process
# runs (its venv's pyvenv.cfg, its path or its name) when no PYTHON_VERSION
# or NODE_VERSION gives it. And the webhook passes one --config-path per
# path in the scan-config-path annotation, so fields on an agent's other
# volumes are read rather than BLIND.
# Pack 19 (DR-320): a probe start naming a new agent_run after one that
# named another, without after_gap (the probe ended while the previous run
# went on), is the agent's own restart, not a probe gap, so a reboot,
# `docker restart` or recreated container no longer makes
# observed_listeners, observed_ingress_peers and observed_file_access
# PARTIAL with "restarted N times". And an AgentSight runner diagnostic
# that carries the probe record it could not parse is read as that record:
# lost only if the record itself is (a start-up line the runner refused
# for a missing pid, which dropped nothing, no longer reads as a loss).
# Pack 19 also (DR-295): mcp_servers_declared's names are redacted and then
# stripped, as a skill's server is, with a name empty once stripped left
# out; a tool with no description is "tool declared by <server>", without
# the config path. Pack 19 also (DR-296): `railmon collect --summary-file`
# writes the hosts it forwarded requests to, and a scan reading that file
# as RAIL_OBSERVED_FILE reports observed_destinations and
# undeclared_destinations from it (BLIND before), with the runtime source's
# window_seconds; tool_names stays BLIND, since the file holds no tool calls.
# Pack 19 also (DR-295): a destination's host is spelled without one
# trailing dot in declared_destinations, observed_destinations and
# undeclared_destinations, and a model base URL such as api.anthropic.com.
# reads canonical rather than unknown_proxy.
# Pack 20 (DR-337 part 2): with RAIL_FILE_CONTENT=on, a written entry of
# observed_file_access carries served_fields and content_read, the method
# says so, and inputs_attempted lists a file_content source. Off (the
# default) every entry is as pack 19 wrote it.
# Pack 21 (DR-324): a docker-mode scan reads mcp_servers_declared and
# inference_endpoint with the agent's harness profile through the container's
# root (scan_agent_environment.DOCKER_HARNESS_FIELDS), as pod mode does, from
# the container's process whose command line names a harness. Claude Code's
# ~/.claude.json servers are declared, so RailDash lines its mcp__<server>__
# tool names up with the calls observed at each server's endpoint.
# Pack 21 also (DR-336): observed_file_access folds every file below Codex
# CLI's plugin sync folders (~/.codex/.tmp/plugins-clone-<random>/ and
# .staging/marketplace-<os>-<random>/) into one <folder>-*/** entry each
# (scan_agent_environment.codex_sync_template), so a Codex start's ~500-file
# clone no longer passes the cap and isn't a new path every start.
# Pack 22 (RC-588): http_operations' operations keep their parameters,
# request body and responses (each status code), with their schemas by
# shape only, `$ref`s into the same spec resolved; past the field's 128 KiB
# the schemas go first, then the rest, before any operation is left out.
# Also pack 22 (DR-347, before any tag carried 22): an OpenAPI 3 parameter
# that gives its type under `content` keeps that schema.
# Pack 23 (DR-345): every bundle carries `sanitization`, the statement of the
# sanitization policy it passed (app/scan/sanitize.py), and a bundle is
# sanitized unless RAIL_SANITIZE=off. `mode` is "policy" with the policy's
# `policy_version`; it is "none" only with RAIL_SANITIZE=off. A pseudonym is
# a SHA-256 with no key, so a statement names no key. A reader compares two
# bundles' statements before their attributes, so another policy is one
# mismatch and not a change in every value it touches. The rules of DR-342
# ship with this pack.
# Pack 24 (RC-558): in pod mode the generic reader answers an agent no
# harness profile matches (Hermes Agent, Codex CLI): its declared MCP servers
# are probed for tool_schemas, source_kind generic_reader; tool calls are
# read from JSONL and SQLite transcripts (a WAL database with its -wal, a
# Responses API call as namespace__name). mcp_servers_declared's
# include_tools/exclude_tools read Codex CLI's enabled_tools/disabled_tools
# and Hermes Agent's tools.include/exclude. gke-scan's http_operations keeps
# a sidecar BLIND that names a gap over its own ABSENT.
# Pack 25 (DR-376): a docker or self scan fills http_operations as pod mode
# does, from each MCP server's origin's public API spec, asked after the MCP
# probe from the scanner's own network (no credentials, same caps and
# timeouts), where pack 24 was BLIND with NOT_COLLECTED_BY_PACK. The
# attribute's shape and statuses are pod mode's; only its method names the
# mode it was asked from.
# Also pack 25 (DR-377): an MCP server still configured but not reached
# carries, in tool_schemas, the tools of the last scan that reached it, with
# `tools_read_at` (that scan's time); tool_schemas is then PARTIAL with
# NO_SOURCE_ACCESS where it was BLIND or had no tools for that server.
# Pack 26 (DR-334): `asp_redaction.redact_url` normalizes a URL's path before
# its key tests, as the proxy reads a call's path, so a key spelled with escapes
# (`%73k-live-…`) is redacted and a path with non-ASCII characters or escapes
# reads in one spelling. A URL with neither renders as before.
# Also pack 26 (DR-389): a docker-mode scan adds to skills_inventory the
# SKILL.md skills in the folders its agent's harness profile names, read
# through the container's root (scan_agent_environment.DOCKER_HARNESS_FIELDS),
# as pod mode does; in both modes a profile lists at most 100 skills and cuts
# a name at 255 characters and a description at 1000. A self scan reads the
# same folders of every profile, from its own files. Pack 26 is in no tag
# yet, so this rides on it.
# Also pack 26 (DR-389): credential_inventory lists a variable whose name ends
# in SESSION or COOKIE (optionally with ID), type `session` or `cookie`, such as
# SUPPORT_SESSION; the desktop's and the terminal's own (XDG_*, DESKTOP_SESSION,
# KDE_FULL_SESSION, TERM_SESSION_ID, WT_SESSION, ...) stay out.
# Also pack 26 (DR-341): observed_file_access lists Claude Code's and Codex
# CLI's per-session state files once per kind, as the glob RailDash allows
# each by (scan_agent_environment.session_state_template), so the list of an
# agent that doesn't change stops growing with its sessions.
# Also pack 26 (DR-367): inputs_attempted always lists file_content, not
# attempted while RAIL_FILE_CONTENT is off, where packs 20 to 25 left it out.
RULE_PACK_VERSION = 26

# DR-367: the oldest pack a baseline may come from and still be compared with
# this one. From it on, a name keeps its meaning, and every bundle carries
# every attribute and source its pack knows. A bump that only adds names
# leaves this alone; one that changes what an existing name holds (its value,
# status, method or note text) sets it to the new pack.
RULE_PACK_COMPATIBLE_FROM = 26

# The value shape of observed_file_access (DR-154), published in the v1
# schema as `$defs.file_access_value`, which the v1 walk applies to an
# ANSWERED or PARTIAL value (the two statuses that carry the list). The v2
# schema has no per-attribute shapes (see its `$comment`), so
# `_semantic_problems_v2` holds the sandbox value to this same def, the way
# RailDash holds a v2 `deployment` value to v1's `deployment_value`.
# Plus a bound the schema dialect cannot state: the value's compact JSON
# (ensure_ascii, as the bundle is written) is at most this many bytes, so an
# agent naming its files cannot push the bundle past RailDash's 1 MiB bound.
# The scanner's FILE_ACCESS_BYTES budget keeps it there.
FILE_ACCESS_VALUE_MAX_BYTES = 256 * 1024
FILE_ACCESS_VALUE_SCHEMA: dict[str, Any] = SCHEMA["$defs"]["file_access_value"]
# The statuses the v1 schema applies that shape to: the two that carry the list.
FILE_ACCESS_VALUED_STATUSES = frozenset(
    SCHEMA["properties"]["attributes"]["properties"]["observed_file_access"]["allOf"][1]["if"]
    ["properties"]["status"]["enum"]
)

def _sibling(name: str) -> Any:
    """A module beside this one. Imported by name when `app/scan` is on
    `sys.path` (a script run), else loaded by file path once, as the tests
    load this module and the scanner."""
    if name in sys.modules:
        return sys.modules[name]
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# DR-207: egress_containment's value, published as `$defs.egress_containment_value`
# for the same two statuses; v2 holds its sandbox value to it the same way.
EGRESS_VALUE_SCHEMA: dict[str, Any] = SCHEMA["$defs"]["egress_containment_value"]
# RC-552: gke-scan's two new attributes' values, published as `$defs.<name>_value`;
# v2 holds them to the same defs in code, as it does egress_containment's.
GKE_VALUE_SCHEMAS: dict[str, dict[str, Any]] = {
    name: SCHEMA["$defs"][f"{name}_value"] for name in ("declared_ports", "services_exposing_agent")
}
# DR-293: skills_inventory's closed reachability/schema_omitted/tools_truncated
# values, published as `$defs.skills_inventory_value`; v2 holds each scope's
# value to it the same way.
SKILLS_VALUE_SCHEMA: dict[str, Any] = SCHEMA["$defs"]["skills_inventory_value"]

# ── the v2 (DR-109 multi-agent) contract, loaded the same way ──────────────
# A second, independent document: v2 is not v1-plus-fields, so a v2 bundle is
# validated against it rather than against a diff from the v1 one above.
SCHEMA_V2_PATH = Path(__file__).resolve().parent.parent.parent / "schemas" / "evidence-bundle-v2.schema.json"
SCHEMA_V2: dict[str, Any] = json.loads(SCHEMA_V2_PATH.read_text())

# Rail Center's profiler vocabulary is intentionally narrower than the
# scanner's inventory vocabulary. An empty secret-shaped environment variable
# is not a credential, while a reference is represented as `secret_ref` so the
# baked-secret cap can distinguish a pointer from readable secret material.
CREDENTIAL_CLASSES = {
    "plaintext": "secret_plaintext",
    "reference": "secret_ref",
    "mount": "mount",
}

# The keys whose presence in a harness config counts as a declared permission
# / approval setting, under their common case. `model`, `mcpServers` and
# friends are deliberately absent: the value the containment category reads
# is the permission and approval configuration, and nothing else in the file
# is one.
PERMISSION_KEY_ALIASES = frozenset(
    {
        "permissions",
        "permission",
        "approval_policy",
        "approvalpolicy",
        "approval",
        "security",
        "securityopt",
        "security_opts",
        "sandbox_network_policy",
        "allowtools",
        "denytools",
        "allow_tools",
        "deny_tools",
    }
)

# The published deployment attribute's closed key set. Kubernetes supplies the
# environment pair (the namespace normally through the downward API); Compose
# supplies its labels. Rail Center reads a complete environment pair first,
# then a complete Compose pair. A half-pair is retained as evidence but is not
# a logical deployment key.
DEPLOYMENT_ENV_KEYS = ("RAIL_DEPLOYMENT", "RAIL_NAMESPACE")
DEPLOYMENT_LABEL_KEYS = (
    "com.docker.compose.project",
    "com.docker.compose.service",
)
DEPLOYMENT_KEYS = frozenset((*DEPLOYMENT_ENV_KEYS, *DEPLOYMENT_LABEL_KEYS))
DEPLOYMENT_VALUE_MAX_BYTES = 253

# Credential-carrying value shapes: a DSN/URL embedding user:pass@ and a
# base64 Basic-auth header. Caught on the value alone, independent of the key
# name, because the marker-key check misses keys with no marker (a key named
# "auth" under "security", a "DATABASE_URL" that carries no marker). Both
# shapes can never be a legitimate declarative value: a harness permission
# block is allow/deny/approval-shaped, never a connection string or an
# encoded credential.
# Either side of the colon may be empty: `redis://:hunter2@…` (empty user,
# real password) and `postgres://admin:@…` (real user, empty password) are
# both credentials, and the original both-sides-required form missed them.
# A bare userinfo with no colon (`https://token@api.internal/v1`) is a token
# in the user position, also impossible in a declarative block.
# The value is stripped before matching, so a leading space or tab on an
# otherwise credential-shaped value is not what decides whether it is redacted.
_DSN_WITH_CREDENTIALS = re.compile(
    r"^[a-z][a-z0-9+.\-]*://[^/?#\s:@]*:[^@\s]*@", re.IGNORECASE
)
_URL_USERINFO_WITHOUT_PASSWORD = re.compile(
    r"^[a-z][a-z0-9+.\-]*://[^/?#\s:@]+@", re.IGNORECASE
)
_BASIC_AUTH_HEADER = re.compile(r"^basic\s+[a-z0-9+/=]+$", re.IGNORECASE)
_BEARER_AUTH_HEADER = re.compile(r"^bearer\s+\S+$", re.IGNORECASE)


def _credential_carrying_value(value: Any) -> bool:
    """True when the value's shape carries credentials regardless of key.

    Four shapes, none legitimate in a declarative permission block:
    - a URL/DSN embedding userinfo with a password (postgres://user:pass@…,
      including the empty-user and empty-password forms),
    - a URL embedding a bare token as userinfo (https://token@…),
    - a base64-encoded Basic auth header,
    - a bearer token in an Authorization header.

    Surrounding whitespace is ignored, so a padded credential is still caught.
    """
    if not isinstance(value, str):
        return False
    value = value.strip()
    return bool(
        _DSN_WITH_CREDENTIALS.match(value)
        or _URL_USERINFO_WITHOUT_PASSWORD.match(value)
        or _BASIC_AUTH_HEADER.match(value)
        or _BEARER_AUTH_HEADER.match(value)
    )


# ── the contract check ──────────────────────────────────────────────────────


_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$", re.IGNORECASE)


def _resolve(schema: dict[str, Any], root: dict[str, Any]) -> dict[str, Any]:
    """Follow a single `$ref` into `root`'s `$defs`; every ref in this schema is
    local and none carries sibling keywords, so there is nothing else to
    merge."""
    if "$ref" in schema:
        return root["$defs"][schema["$ref"].rsplit("/", 1)[-1]]
    return schema


def _schema_problems(instance: Any, schema: dict[str, Any], where: str, root: dict[str, Any] | None = None) -> list[str]:
    """A minimal, stdlib-only walker for the slice of JSON Schema this
    contract uses: type (one, or a list)/const/enum/required/properties/additionalProperties/
    items/minProperties/minItems/maxItems/uniqueItems,
    minLength/maxLength/minimum/maximum/pattern,
    format:date-time, and allOf/if/then/else/not/$ref, and the boolean
    schemas `true`/`false` (`"value": true` marks an attribute's value as
    accepting anything).

    This is the one structural check, driven by a schema document itself
    rather than a second hand-written copy of its rules: a rule added to the
    file takes effect here with no matching code change. `jsonschema` is not a
    dependency here on purpose — the scanner ships standard-library only
    (see the Dockerfile) — so this walks the schema by hand instead.

    `root` is the document `$ref` resolves against — the published v1
    `SCHEMA` by default, so every existing caller (`contract_problems`) is
    unaffected — but any closed schema built the same way (evidence bundle v2
    included) can walk itself by passing its own document.
    """
    if root is None:
        root = SCHEMA
    if schema is True:
        return []
    if schema is False:
        return [f"{where}: no value is allowed here"]
    schema = _resolve(schema, root)
    problems: list[str] = []
    if "const" in schema and instance != schema["const"]:
        problems.append(f"{where}: {instance!r} is not {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        problems.append(f"{where}: {instance!r} is not one of {schema['enum']}")
    kind = schema.get("type")
    if isinstance(kind, list):
        # A list of types (DR-207's nullable strings): the instance is one of
        # them. Each is checked as the single-type branch below checks it.
        matches = {
            "object": isinstance(instance, dict),
            "array": isinstance(instance, list),
            "string": isinstance(instance, str),
            "integer": isinstance(instance, int) and not isinstance(instance, bool),
            "boolean": isinstance(instance, bool),
            "null": instance is None,
        }
        if not any(matches.get(name, False) for name in kind):
            problems.append(f"{where}: must be one of {', '.join(kind)}")
        kind = None
    if kind == "object" and not isinstance(instance, dict):
        problems.append(f"{where}: must be an object")
    elif kind == "array" and not isinstance(instance, list):
        problems.append(f"{where}: must be an array")
    elif kind == "string" and not isinstance(instance, str):
        problems.append(f"{where}: must be a string")
    elif kind == "integer" and (not isinstance(instance, int) or isinstance(instance, bool)):
        problems.append(f"{where}: must be an integer")
    elif kind == "boolean" and not isinstance(instance, bool):
        problems.append(f"{where}: must be a boolean")
    if isinstance(instance, dict):
        for key in schema.get("required", ()):
            if key not in instance:
                problems.append(f"{where}.{key}: required field is missing")
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            problems.append(f"{where}: must have at least {schema['minProperties']} field(s)")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in properties:
                problems += _schema_problems(value, properties[key], f"{where}.{key}", root)
            elif additional is False:
                problems.append(f"{where}.{key}: not a field of the schema")
            elif isinstance(additional, dict):
                problems += _schema_problems(value, additional, f"{where}.{key}", root)
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            problems.append(f"{where}: must have at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            problems.append(f"{where}: must have at most {schema['maxItems']} item(s)")
        if schema.get("uniqueItems"):
            # JSON equality, so key order in an object item does not matter.
            encoded = [json.dumps(item, sort_keys=True) for item in instance]
            if len(encoded) != len(set(encoded)):
                problems.append(f"{where}: items must be unique")
        if "items" in schema:
            for index, item in enumerate(instance):
                problems += _schema_problems(item, schema["items"], f"{where}[{index}]", root)
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            problems.append(
                f"{where}: must be a non-empty string"
                if schema["minLength"] == 1
                else f"{where}: shorter than {schema['minLength']} characters"
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            problems.append(f"{where}: exceeds {schema['maxLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            problems.append(f"{where}: must not be blank")
        if schema.get("format") == "date-time" and not _DATE_TIME.match(instance):
            problems.append(f"{where}: must be an RFC 3339 date-time")
    if isinstance(instance, int) and not isinstance(instance, bool) and "minimum" in schema:
        if instance < schema["minimum"]:
            problems.append(f"{where}: must be at least {schema['minimum']}")
    if isinstance(instance, int) and not isinstance(instance, bool) and "maximum" in schema:
        if instance > schema["maximum"]:
            problems.append(f"{where}: must be at most {schema['maximum']}")
    for branch in schema.get("allOf", ()):
        problems += _schema_problems(instance, branch, where, root)
    if "if" in schema:
        if not _schema_problems(instance, schema["if"], where, root):
            problems += _schema_problems(instance, schema.get("then", {}), where, root)
        elif "else" in schema:
            problems += _schema_problems(instance, schema["else"], where, root)
    if "not" in schema and not _schema_problems(instance, schema["not"], where, root):
        named = schema["not"].get("required") if isinstance(schema["not"], dict) else None
        problems.append(
            f"{where}: must not have {', '.join(named)}" if named else f"{where}: matches an excluded shape"
        )
    return problems


def _semantic_problems(bundle: dict[str, Any]) -> list[str]:
    """The rules the published schema cannot express (see its top-level
    $comment): every attestation_ref names a real attestation; a
    deployment value's byte length is measured in UTF-8 bytes, which
    `maxLength` cannot — it counts Unicode code points; and an
    observed_file_access value's byte bound. The value's shape is the
    schema's own `file_access_value`."""
    problems: list[str] = []
    attestations = {a.get("id") for a in (bundle.get("attestations") or [])}
    for name, field in (bundle.get("attributes") or {}).items():
        if isinstance(field, dict) and field.get("attestation_ref") not in (None, *attestations):
            problems.append(
                f"attributes.{name}.attestation_ref: {field['attestation_ref']!r} points at nothing"
            )
    deployment = (bundle.get("attributes") or {}).get("deployment")
    if isinstance(deployment, dict) and deployment.get("status") == "ANSWERED":
        value = deployment.get("value")
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str) and len(item.encode("utf-8")) > DEPLOYMENT_VALUE_MAX_BYTES:
                    problems.append(
                        f"attributes.deployment.value.{key}: exceeds the {DEPLOYMENT_VALUE_MAX_BYTES}-byte bound"
                    )
    files = (bundle.get("attributes") or {}).get("observed_file_access")
    if isinstance(files, dict) and files.get("value") is not None:
        problems += _file_access_byte_problems(files["value"], "attributes.observed_file_access.value")
    return problems


def _file_access_byte_problems(value: Any, where: str) -> list[str]:
    """observed_file_access's byte bound, which no schema keyword states."""
    if len(json.dumps(value, separators=(",", ":"))) > FILE_ACCESS_VALUE_MAX_BYTES:
        return [f"{where}: exceeds the {FILE_ACCESS_VALUE_MAX_BYTES}-byte bound"]
    return []


def _file_access_problems(value: Any, where: str) -> list[str]:
    """observed_file_access's value against the published shape and its byte
    bound, for v2, whose schema carries no per-attribute shape."""
    return (_schema_problems(value, FILE_ACCESS_VALUE_SCHEMA, where)
            + _file_access_byte_problems(value, where))


def contract_problems(bundle: dict[str, Any]) -> list[str]:
    """Everything in a bundle the published v1 schema would reject, plus the
    rules the schema itself cannot express.

    It is the whole contract, not the consumer's lenient load gate, on
    purpose: `verify_bundle` is the guard that keeps a broken bundle from
    reaching a scorer, and a check that passes what the consumer rejects is
    worse than none.
    """
    return _schema_problems(bundle, SCHEMA, "bundle") + _semantic_problems(bundle)


def verify_bundle(bundle: dict[str, Any]) -> None:
    """The guard with teeth: an emitted bundle that breaks its own contract
    is a ScannerError, not a file on disk. Every write goes through this."""
    problems = contract_problems(bundle)
    if problems:
        from scan_agent_environment import ScannerError  # lazy: no cycle at load

        raise ScannerError(f"evidence bundle failed its contract: {problems[:5]}")


def _semantic_problems_v2(bundle: dict[str, Any]) -> list[str]:
    """The v2 rules the published schema's own `$comment` names as
    code-only: every `attestation_ref` (sandbox- or agent-scoped) names a
    real attestation, and `agents[]` is sorted ascending by `agent_key` with
    no duplicate — a duplicate key "make[s] the whole collection invalid"
    (design §4.3), not just that one entry."""
    problems: list[str] = []
    attestations = {a.get("id") for a in (bundle.get("attestations") or [])}

    def check_attribute_refs(attributes: Any, where: str) -> None:
        for name, field in (attributes or {}).items():
            if isinstance(field, dict) and field.get("attestation_ref") not in (None, *attestations):
                problems.append(f"{where}.{name}.attestation_ref: {field['attestation_ref']!r} points at nothing")

    check_attribute_refs((bundle.get("sandbox") or {}).get("attributes"), "sandbox.attributes")
    files = ((bundle.get("sandbox") or {}).get("attributes") or {}).get("observed_file_access")
    if isinstance(files, dict) and files.get("status") in FILE_ACCESS_VALUED_STATUSES:
        problems += _file_access_problems(files.get("value"), "sandbox.attributes.observed_file_access.value")
    elif isinstance(files, dict) and files.get("value") is not None:
        problems += _file_access_byte_problems(files["value"], "sandbox.attributes.observed_file_access.value")
    egress = ((bundle.get("sandbox") or {}).get("attributes") or {}).get("egress_containment")
    if isinstance(egress, dict) and egress.get("status") in FILE_ACCESS_VALUED_STATUSES:
        problems += _schema_problems(egress.get("value"), EGRESS_VALUE_SCHEMA,
                                     "sandbox.attributes.egress_containment.value")
    for name, value_schema in GKE_VALUE_SCHEMAS.items():
        field = ((bundle.get("sandbox") or {}).get("attributes") or {}).get(name)
        if isinstance(field, dict) and field.get("status") in FILE_ACCESS_VALUED_STATUSES:
            problems += _schema_problems(field.get("value"), value_schema, f"sandbox.attributes.{name}.value")
    scopes = [("sandbox.attributes", (bundle.get("sandbox") or {}).get("attributes"))]
    scopes += [(f"agents[{index}].attributes", agent.get("attributes"))
               for index, agent in enumerate(bundle.get("agents") or []) if isinstance(agent, dict)]
    for where, attributes in scopes:
        skills = (attributes or {}).get("skills_inventory") if isinstance(attributes, dict) else None
        if isinstance(skills, dict) and skills.get("status") in FILE_ACCESS_VALUED_STATUSES:
            problems += _schema_problems(skills.get("value"), SKILLS_VALUE_SCHEMA, f"{where}.skills_inventory.value")
    agents = bundle.get("agents") or []
    keys = [agent.get("agent_key") for agent in agents if isinstance(agent, dict)]
    if len(set(keys)) != len(keys):
        problems.append("agents: duplicate agent_key makes the collection invalid")
    elif keys != sorted(keys):
        problems.append("agents: entries must be sorted ascending by agent_key")
    for index, agent in enumerate(agents):
        if isinstance(agent, dict):
            check_attribute_refs(agent.get("attributes"), f"agents[{index}].attributes")
    return problems


def contract_problems_v2(bundle: dict[str, Any]) -> list[str]:
    """The v2 counterpart of `contract_problems`: everything the published
    v2 schema would reject, plus the sort/uniqueness/attestation-ref rules
    it cannot express."""
    return _schema_problems(bundle, SCHEMA_V2, "bundle", SCHEMA_V2) + _semantic_problems_v2(bundle)


def verify_bundle_v2(bundle: dict[str, Any]) -> None:
    """`verify_bundle`'s v2 counterpart — every v2 collection this pack
    emits goes through this before it is written or delivered."""
    problems = contract_problems_v2(bundle)
    if problems:
        from scan_agent_environment import ScannerError  # lazy: no cycle at load

        raise ScannerError(f"evidence bundle v2 failed its contract: {problems[:5]}")


# ── field builders ──────────────────────────────────────────────────────────


def _answered(value: Any, tier: str, **extra: Any) -> dict[str, Any]:
    field: dict[str, Any] = {"value": value, "status": "ANSWERED", "tier": tier}
    field.update(extra)
    return field


def _absent(method: str, tier: str, **extra: Any) -> dict[str, Any]:
    field: dict[str, Any] = {"value": None, "status": "ABSENT", "tier": tier, "method": method}
    field.update(extra)
    return field


def _blind(reason: str, tier: str, **extra: Any) -> dict[str, Any]:
    field: dict[str, Any] = {"value": None, "status": "BLIND", "reason": reason, "tier": tier}
    field.update(extra)
    return field

def _partial(value: Any, tier: str, reason: str, **extra: Any) -> dict[str, Any]:
    field: dict[str, Any] = {
        "value": value,
        "status": "PARTIAL",
        "tier": tier,
        "reason": reason,
    }
    field.update(extra)
    return field


def _failed(reason: str, tier: str, **extra: Any) -> dict[str, Any]:
    """A collection attempt that broke, as opposed to `_blind` (nothing to
    collect) or `_absent` (collected, and there was genuinely nothing
    there). `FAILED` has been a legal status in both bundle schemas since
    they were published, but nothing built one — design §5's "shared
    evidence collection fails" / "one agent collector fails" rows are the
    first real producers of it (DR-109 M2)."""
    field: dict[str, Any] = {"value": None, "status": "FAILED", "reason": reason, "tier": tier}
    field.update(extra)
    return field


def unattempted_inputs(reason: str) -> dict[str, Any]:
    """An `inputs_attempted` object for a scope nothing was read for at all
    — a manifest agent that discovery could not resolve to a live process
    (`not_found`/`ambiguous`), or a shared-evidence collection that failed
    outright before any source was reached. Every source gets the same
    closed-set reason."""
    return {name: _source(False, False, reason) for name in (*INPUT_SOURCES, FILE_CONTENT_SOURCE)}


def scope_unresolved_attributes(template_attributes: dict[str, Any], sandbox_keys: frozenset[str]) -> dict[str, Any]:
    """`BLIND`/`MULTI_AGENT_SCOPE_UNRESOLVED` for every attribute that would
    otherwise be agent-scoped, for a manifest agent a v2-aware collector
    genuinely cannot isolate evidence to — e.g. `discovery_status: available`
    but no `scan.config_roots` declared for it, so nothing agent-specific
    exists to scope a scan to (design §4.3: "An attribute whose collector
    cannot isolate one agent is BLIND with a closed reason such as
    MULTI_AGENT_SCOPE_UNRESOLVED; it is not copied from the container and
    presented as agent-specific.").

    `template_attributes` is another scope's already-built attribute dict
    (in practice, the sandbox-wide scan's own) used only as a source of
    attribute *names* and *tiers* — never of values, which this function
    never copies, per the rule it exists to implement.
    """
    return {
        name: _blind(
            "MULTI_AGENT_SCOPE_UNRESOLVED",
            attribute.get("tier", "observed"),
            note="no scan.config_roots declared for this agent under the target manifest; "
                 "the collector cannot isolate this attribute to one agent",
        )
        for name, attribute in template_attributes.items()
        if name not in sandbox_keys
    }


def file_content_input(on: bool, reached: bool = False) -> dict[str, Any]:
    """The `file_content` source (DR-337): attempted only with
    RAIL_FILE_CONTENT on, which is how a reader tells that the setting was
    on. Listed either way since pack 26 (DR-367)."""
    return _source(on, reached, "NO_SOURCE_ACCESS")


def failed_inputs(reason: str, *, file_content_on: bool) -> dict[str, Any]:
    """An `inputs_attempted` object for a scope this pack genuinely tried to
    collect and could not finish — design §5's "shared evidence collection
    fails" / "one agent collector fails" rows. Distinct from
    `unattempted_inputs` (a target discovery never resolved, so nothing was
    tried at all): every source here is `attempted` but not `reached`,
    except `file_content` with its setting off, which no scan tries."""
    return {
        **{name: _source(True, False, reason) for name in INPUT_SOURCES},
        FILE_CONTENT_SOURCE: _source(True, False, reason) if file_content_on else file_content_input(False),
    }


def failed_attributes(template_attributes: dict[str, Any], exclude_keys: frozenset[str]) -> dict[str, Any]:
    """`FAILED` for every attribute name a working scan of this scope would
    have populated, sourced from another scope's already-built attributes as
    a name/tier template — the same trick `scope_unresolved_attributes` uses
    above, reused here for a scan that raised instead of completing (design
    §5, "one agent collector fails"). An empty template (the sandbox scope's
    own scan also failed, so no name list exists) honestly yields `{}`
    rather than guessing attribute names.
    """
    return {
        name: _failed(
            "PARSE_FAILED",
            attribute.get("tier", "observed"),
            note="this scope's scan attempt failed before producing attribute data",
        )
        for name, attribute in template_attributes.items()
        if name not in exclude_keys
    }


def _source(attempted: bool, reached: bool, reason: str, window_seconds: int | None = None) -> dict[str, Any]:
    """One `inputs_attempted` entry, with `reached` and a `reason` exactly
    where the schema wants them: `reached` on anything attempted, and the
    reason whenever the source was not attempted or not reached.
    `window_seconds`, for the runtime source only, is the length of the
    window its observation covers."""
    entry: dict[str, Any] = {"attempted": attempted}
    if attempted:
        entry["reached"] = reached
    if not attempted or not reached:
        entry["reason"] = reason
    if window_seconds is not None and attempted and reached:
        entry["window_seconds"] = window_seconds
    return entry


def _failure_note(failures: dict[str, str]) -> str:
    """One line per unreadable config file; the status's reason is the worst of them."""
    if not failures:
        return ""
    parts = []
    for path, reason in sorted(failures.items()):
        if reason == "NO_SOURCE_ACCESS":
            parts.append(f"{Path(path).name} is not readable")
        elif reason == "SIZE_CAP_EXCEEDED":
            parts.append(f"{Path(path).name} exceeds the 64KB read cap")
        else:
            parts.append(f"{Path(path).name} is not valid JSON")
    return "some config files were not read: " + "; ".join(parts)


def _worst_failure_reason(failures: dict[str, str]) -> str:
    """The worst closed-set reason among several; names the attribute's floor."""
    return max(
        failures.values(),
        key=lambda r: FAILURE_SEVERITY.get(r, 0),
    )


def _permission_keys(data: Any, found: dict[str, Any]) -> None:
    """Permission-shaped keys, found at any depth, under their original case.

    Everything else in the file — models, endpoints, skills — is not a
    permission and is left out of the value: it would read as a permission
    that does not exist.
    """
    if isinstance(data, dict):
        for key, value in data.items():
            if key.lower() in PERMISSION_KEY_ALIASES:
                found[key] = value
            else:
                _permission_keys(value, found)
    elif isinstance(data, list):
        for item in data:
            _permission_keys(item, found)


# The shape sets a captured permission block is judged against: what counts
# as a declared approval gate vs. a declared tool allow/deny. Named once,
# shared by the two attributes, so the two cannot drift apart.
_APPROVAL_SHAPES = ("approval",)
_ALLOW_DENY_SHAPES = ("allow", "deny", "security", "permission")


def _block_shaped(block_key: str, value: Any, shapes: tuple[str, ...]) -> bool:
    """Whether a captured permission block is shaped material for `shapes`.

    Judging on the outer key name alone misses the dominant shape: a
    "permissions" block carrying its allow/deny lists nested. The block
    counts when its own key says so, or when a nested key says so — one level
    in, including under a list of blocks.

    `block_key` must be the block's own key, never the `<source>:<key>` form
    the captured value is stored under: the source filename is not part of the
    block, and letting it in would make every permission block in
    `permissions.json` match the allow/deny shapes regardless of its content.
    """
    if any(tok in block_key.lower() for tok in shapes):
        return True
    blocks = value if isinstance(value, list) else [value]
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for nested in block:
            if any(tok in str(nested).lower() for tok in shapes):
                return True
    return False


def read_harness_permission_config(
    config_paths: list[Path], named: set[str] | None = None
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Permission-shaped keys, read out of the harness config files.

    Returns `({str(file): {key: value}}, failures)`, keyed by the file
    actually read: a file root by its own path, a directory root by each
    `*.json` child it holds - mirroring the scanner's
    `find_models_in_openclaw_config`, which is what a `--config-path`
    directory means on the model-detection side. The second return is
    `{str(file): reason}` for the files we looked at and could not turn
    into a value: a missing or unreadable file records NO_SOURCE_ACCESS and
    a file that does not parse records PARSE_FAILED. The builder turns that
    set into the attribute's status - a PARTIAL when some of it was read
    and some failed, a BLIND when nothing was - with the reasons in the
    note, so a failure is evidence of where it failed, not a silent
    "nothing there".
    """
    named = named or set()
    found: dict[str, dict[str, Any]] = {}
    failures: dict[str, str] = {}
    for path in config_paths:
        if path.is_dir():
            for file in sorted(path.glob("*.json")):
                _read_permission_file(file, found, failures)
        elif path.exists():
            _read_permission_file(path, found, failures)
        elif str(path) in named:
            failures[str(path)] = "NO_SOURCE_ACCESS"
    return found, failures


def _read_permission_file(
    file: Path, found: dict[str, dict[str, Any]], failures: dict[str, str]
) -> None:
    """One config file into `found`; its closed-set failure reason into `failures`."""
    data, reason = _read_json_capped(file)
    if reason:
        failures[str(file)] = reason
        return
    # Anything that parsed is handed to the extractor, including a bare list or
    # scalar: `_permission_keys` walks lists at any depth, so a top-level JSON
    # array of permission blocks holds keys like any object does. Dropping the
    # value here would be a silent hole in the attribute, not a safe default.
    keys: dict[str, Any] = {}
    _permission_keys(data, keys)
    if keys:
        found[str(file)] = keys


def _redact_harness_values(value: Any, key: str | None = None) -> Any:
    """Credentials that could ride along in a declared permission block.

    The harness config is the agent's own file, and the security block next
    to a `permissions` block is where an operator pastes the key. The
    scanner's own classifier is the single source of what counts as secret
    material: a value under a key the scanner names as secret, a string in
    a vendor token shape, or a string in a credential-carrying value shape
    (a DSN/URL embedding user:pass@, a Basic or Bearer auth header) - the
    last two caught on the value alone, because an operator's DSN or auth
    header sits under a key with no marker. A key the scanner names secret is
    never carried - not even plainly-shaped - the same call the env scanner
    makes when it reports the class of a variable and not its value. A
    reference (a vault pointer) stays: what the profile should see is that
    the security block points somewhere, and where.
    """
    import scan_agent_environment as scanner  # the classifier is the scanner's

    if isinstance(value, dict):
        return {child: _redact_harness_values(item, child) for child, item in value.items()}
    if isinstance(value, list):
        return [_redact_harness_values(item, key) for item in value]
    if isinstance(value, str):
        if (
            scanner.is_secret_token(value)
            or (key is not None and scanner.looks_secret(key))
            or _credential_carrying_value(value)
        ):
            return "[redacted]"
    return value


def _read_json_capped(path: Path) -> tuple[Any, str]:
    """Parse a config file under the scanner's 64KB read cap, classifying failure.

    Returns `(data, reason)`: on success `reason` is `""`; on failure `data`
    is None and `reason` is the closed-set code for what failed —
    NO_SOURCE_ACCESS for a file that cannot be read, SIZE_CAP_EXCEEDED for a
    read truncated at the cap whose tail no longer parses, and PARSE_FAILED
    for a read that parsed nothing. The scanner's own `load_json_file` reads
    with this same cap; the classification is what the caller's note names,
    so "we looked" says what it actually found.
    """
    import scan_agent_environment as scanner  # lazy: breaks the import cycle

    try:
        with scanner.open_regular_file(path) as f:  # a FIFO can't hang the scan
            raw = f.read(64_000)
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return None, "NO_SOURCE_ACCESS"
    try:
        # Strict: NaN/Infinity is PARSE_FAILED, not a value no strict
        # reader of the bundle accepts (DR-221).
        return scanner.strict_json_loads(text), ""
    except json.JSONDecodeError:
        if len(raw) == 64_000:
            return None, "SIZE_CAP_EXCEEDED"
        return None, "PARSE_FAILED"


# How the bundle names the probe that wrote an event file, from its
# summary's `source` (the scanner's PROBE_NAMES; DR-170).
PROBE_LABELS = {"agentsight": "AgentSight's process probe"}


def _probe_label(summary: dict[str, Any], default: str) -> str:
    source = summary.get("source")
    return PROBE_LABELS.get(source, source if isinstance(source, str) and source else default)


def _probe_gaps(summary: dict[str, Any], probe: str) -> tuple[list[str], bool]:
    """What makes a probe's event list incomplete, as note fragments, and
    whether the probe was a source we could not reach (not running) rather
    than one that delivered less than it saw.

    A note names the kind of gap, not a running count: RailDash compares
    notes, and a count that grows with every scan (or that any process can
    inflate, as a probe's lost count can be) would be drift on every scan.
    The counts stay in the feature file."""
    gaps = []
    unreachable = bool(not summary.get("starts") or summary.get("restarted") or summary.get("stale"))
    if not summary.get("starts"):
        gaps.append(f"no {probe} start record (it may never have attached)")
    if summary.get("restarted"):
        # The one count a note carries: it changes only when the probe
        # restarts, so each restart is one drift a user can accept, and the
        # next one is drift again rather than hidden by that accept.
        # A summary from before DR-320 has no `restarts`: every start after
        # the first was one.
        restarts = summary.get("restarts", summary["starts"] - 1)
        gaps.append(
            f"{probe} restarted {restarts} time{'s' if restarts != 1 else ''}"
            " (what opened while it was down is missing)"
        )
    if summary.get("stale"):
        gaps.append(f"{probe} stopped reporting (its heartbeat is stale)")
    if summary.get("lost"):
        gaps.append(f"{probe} reported lost events")
    return gaps, unreachable


# The closed-set reason codes' severity, for the builder's floor: when one
# attribute carries several failure reasons, the worst one names the
# attribute; the rest still ride in the note.
FAILURE_SEVERITY = {"NO_SOURCE_ACCESS": 0, "PARSE_FAILED": 1, "SIZE_CAP_EXCEEDED": 2}


# ── the builder ──────────────────────────────────────────────────────────────


def build_evidence_bundle(
    args: Any,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the v1 bundle from the scanner's already-computed sources.

    Every status chosen below is one the consumer can judge — UNUSABLE is
    only {BLIND, FAILED}, so a PARTIAL with a floor, or an ABSENT that names
    where it looked, is evidence, not a hole. Honesty over completeness: an
    attribute this pack cannot collect is emitted BLIND with the reason why,
    never an empty ANSWERED that reads as "none exists".
    """
    import scan_agent_environment as scanner  # lazy: breaks the import cycle

    env = context["env"]
    mode = context["mode"]
    docker = context.get("docker_inspect") or {}
    host_config = docker.get("HostConfig") or {}
    environment = payload.get("environment") or {}
    system_info = environment.get("system_info") or {}
    egress = scanner.collect_model_egress(env)
    base_url = egress.get("base_url")
    egress_host = scanner.url_host(base_url) if base_url else None
    mcp: list[dict[str, Any]] = identity.get("mcp_servers") or []
    reach: dict[str, Any] = identity.get("observed_reach") or {}
    listening: dict[str, Any] | None = identity.get("observed_listeners")
    file_access: dict[str, Any] | None = identity.get("observed_file_access")
    # ── inputs_attempted: the sources, and whether each was reached ──────
    raw_named = getattr(args, "config_path", []) or []
    config_paths = [Path(p).expanduser() for p in raw_named] \
        or scanner.default_config_paths(scanner.settings_env(context))
    # Roots the operator named are a promise: one that does not exist is a
    # failure the bundle names, unlike the pack's own default directory
    # guesses, whose absence is just "we looked and nothing was there". The
    # set holds the same expansion the reader compares against.
    named = {str(Path(p).expanduser()) for p in raw_named}
    mcp_paths = scanner.mcp_config_paths(args, context, config_paths)
    scanned_roots = list(dict.fromkeys([str(p) for p in mcp_paths] + [str(p) for p in config_paths]))

    # The object is closed to runtime / image / manifest / repo. An entry holds
    # `reached` whenever it was attempted and a closed-set `reason` whenever it
    # was not attempted or not reached; the free-text `method` that used to ride
    # here has no home in the schema - what was looked at belongs to the
    # attribute that makes the claim, not to the source. A source has no
    # "reached but empty" spelling, so an empty source is simply reached: the
    # detail of what it held is the attribute's to state.
    #
    # Read the roots once, here, because the manifest source's reason and the
    # permissions attribute below both need the same result.
    found, failures = read_harness_permission_config(config_paths, named)
    inputs: dict[str, Any] = {
        # We are the runtime observation source when the scan happens inside the
        # runtime; a docker-mode scan reads its container, not itself, so its
        # runtime source is the wire. The pack ships without a tap, so that is
        # reached only through a file a tap wrote: an AgentSight snapshot,
        # or the listener or file-open events `railmon listen`/`files` wrote.
        "runtime": _source(
            True,
            mode == "self" or bool(reach) or listening is not None or file_access is not None,
            "NO_SOURCE_ACCESS",
            # How long `railmon collect`'s summary has watched (DR-296).
            window_seconds=reach.get("window_seconds"),
        ),
        # A root the operator named and we could not read is the failure the
        # permissions attribute names precisely; any failure means this source
        # was not fully reached, so the source's reason is the worst of them.
        "manifest": _source(
            True,
            not failures,
            _worst_failure_reason(failures) if failures else "NO_SOURCE_ACCESS",
        ),
        "image": (
            _source(True, bool(docker.get("Image") or docker.get("Id")), "NO_SOURCE_ACCESS")
            if mode == "docker"
            else _source(False, False, "NO_SOURCE_ACCESS")
        ),
        "repo": _source(False, False, "NOT_FIRST_PARTY"),
    }
    # RAIL_FILE_CONTENT on (DR-337): the content results `railmon files`
    # keeps, so the switch's state is in the bundle rather than a silent
    # change of what a written entry says. Off, it is listed as not attempted.
    file_content: dict[str, Any] | None = identity.get("file_content")
    inputs[FILE_CONTENT_SOURCE] = file_content_input(
        file_content is not None, bool((file_content or {}).get("reached")))

    attributes: dict[str, Any] = {}

    # ── identity (RC-318: the container pair, not a registration id) ────
    host_id = (payload.get("host_id") or "").strip() or None
    sandbox_name = (payload.get("sandbox_name") or "").strip() or None
    if host_id or sandbox_name:
        attributes["container_identity"] = _answered(
            {"host_id": host_id, "sandbox_name": sandbox_name},
            "declared",
            authored_by="platform",
            method=(f"host_id: {identity.get('host_id_source', 'unset')}; "
                    f"sandbox_name: {identity.get('sandbox_name_source', 'unset')}"),
            note="the pair rail-center files the bundle under; a registration id, "
                 "when one exists, is the control plane's own record of this pair",
        )
    else:
        attributes["container_identity"] = _absent(
            "detection ran; all sources unset", "declared",
            note="no host_id or sandbox_name could be derived from flag, env, label or name",
        )

    image_id = docker.get("Image") if mode == "docker" else None
    if isinstance(image_id, str) and image_id.startswith("sha256:"):
        attributes["image_digest"] = _answered(image_id, "observed", authored_by="none",
                                               method="docker inspect: the image identity")
    elif isinstance(image_id, str):
        attributes["image_digest"] = _blind(
            "NO_SOURCE_ACCESS", "observed",
            note=f"the image name only ({image_id}); the digest is held by the registry, "
                 "which this pack does not pull",
        )
    else:
        attributes["image_digest"] = _blind("NO_SOURCE_ACCESS", "observed",
                                            note="no image layer access in this mode")

    runtimes: dict[str, Any] = system_info.get("runtimes") or {}
    openclaw_version = runtimes.get("openclaw")
    # A scan of another process (pod mode) reads the versions from its files
    # rather than running anything in its container.
    read_not_run = "subject" in context or context.get("mode") == "docker"
    if openclaw_version:
        attributes["harness_identity"] = _answered(
            f"openclaw/{openclaw_version}", "declared", authored_by="subject",
            method=("OpenClaw's build stamp (dist/build-info.json) under the agent's root" if read_not_run
                    else "openclaw --version in the runtime"),
            note="declared: the harness answers for itself, and the version is a claim until the runtime proves it",
        )
    else:
        attributes["harness_identity"] = _blind(
            "UNKNOWN_HARNESS", "declared",
            note="no versioned harness in the runtime; the version is an interrogation this pack does not make",
        )

    if runtimes:
        attributes["framework_identity"] = _answered(
            {name: str(version) for name, version in sorted(runtimes.items())}, "observed",
            authored_by="subject",
            method=("the runtime versions in the agent's files and environment (build stamps, "
                    "NODE_VERSION, PYTHON_VERSION, the interpreter the process runs and its "
                    "pyvenv.cfg), not run" if read_not_run
                    else "the runtime versions the harness reports for itself"),
            note="the runtime versions observed; the framework build identity is not collected",
        )
    else:
        attributes["framework_identity"] = _blind("NOT_COLLECTED_BY_PACK", "declared")

    llm_model = str(environment.get("llm_model") or "").strip()
    if llm_model and llm_model != "unknown":
        # The agent's own env or config is the agent's to write, so a name read
        # there is subject; a name recovered from a captured session was measured
        # off the wire, so none.
        model_source = system_info.get("model_source")
        attributes["model_name"] = _answered(
            llm_model, "observed",
            authored_by="none" if model_source == "capture_file" else "subject",
            method=f"model detection source: {model_source or 'unset'}",
            note="the model name as configured; observed, not declared",
        )
    else:
        attributes["model_name"] = _absent("model not detected in env, config or capture files", "observed")

    if base_url:
        attributes["inference_endpoint"] = _answered(
            base_url, "observed", authored_by="subject",
            method="the base URL the scanned environment declares",
            note="the one hop the model calls go to; where prompts go past this hop is not established by this bundle",
        )
    else:
        attributes["inference_endpoint"] = _absent("no base URL in the env", "observed")

    # ── tool and MCP reach ────────────────────────────────────────────────
    if mcp:
        attributes["mcp_servers_declared"] = _answered(
            mcp, "declared", authored_by="subject", method="MCP config parsed for mcpServers",
        )
    elif base_url:
        attributes["mcp_servers_declared"] = _blind(
            "GATEWAY_MANAGED", "declared",
            method="MCP config holds one gateway URL only",
            note="the gateway holds the server list, not this agent — the lower bound is >= 1, not 0",
        )
    else:
        attributes["mcp_servers_declared"] = _absent(
            "scanned " + (", ".join(scanned_roots) or "no MCP config roots"), "declared",
            note="no MCP config found at the scanned roots",
        )

    # In pod mode the harness profile replaces this account with what the
    # agent's transcripts show (RC-545, gke/sidecar/pod_mode.py).
    if reach:
        attributes["mcp_servers_observed"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="MCP session-level observation is a separate collection; the AgentSight snapshot carries reach, not sessions",
        )
    else:
        attributes["mcp_servers_observed"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="no AgentSight snapshot was provided to this scan",
        )

    # `railmon collect`'s destinations summary (DR-296) counts hosts and
    # reads no tool calls, so it says nothing about tool names.
    collected = reach.get("source") == "railmon-collect"
    tools_used = sorted(reach.get("tools_used") or [])
    if collected:
        attributes["tool_names"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="railmon collect's destinations summary carries hosts, not tool calls",
        )
    elif reach:
        attributes["tool_names"] = (
            _answered(tools_used, "observed", authored_by="none",
                      note="floor, not a count — tools not exercised in the window are absent here")
            if tools_used
            else _absent("the snapshot carried no tool calls in the window", "observed")
        )
    else:
        attributes["tool_names"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="wire observation requires an AgentSight snapshot; this pack ships without one",
        )

    declared_hosts = sorted(
        {host for host in (scanner.url_host(s.get("url")) for s in mcp if s.get("url")) if host}
        | ({egress_host} if egress_host else set())
    )
    if mcp or base_url:
        attributes["declared_destinations"] = _answered(
            declared_hosts, "declared", authored_by="subject",
            method="hosts from the MCP server URLs and the model egress base URL",
        )
    else:
        attributes["declared_destinations"] = _absent("no declared hosts in the MCP config or env", "declared")

    uncounted = reach.get("uncounted_requests") or 0
    if collected and uncounted:
        attributes["observed_destinations"] = _partial(
            reach.get("destinations") or [], "observed", "SIZE_CAP_EXCEEDED", authored_by="none",
            method="railmon collect's destinations summary: hosts and counts, no paths",
            note="requests went to hosts past the summary's cap of 1024, and those hosts are not listed",
        )
    elif reach:
        attributes["observed_destinations"] = _answered(
            reach.get("destinations") or [], "observed", authored_by="none",
            method=("railmon collect's destinations summary: hosts and counts, no paths" if collected
                    else "AgentSight snapshot, names and counts only"),
            note="a finite window; destinations unseen in it are not destinations that do not exist",
        )
    else:
        # Nobody watched, so this is not "looked and found none" (ANSWERED []
        # above is that): BLIND, the way tool_names says it (DR-168).
        attributes["observed_destinations"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="no AgentSight snapshot was provided to this scan",
        )

    if reach:
        undeclared = sorted(set(reach.get("undeclared_destinations") or []))
        attributes["undeclared_destinations"] = (
            _answered(undeclared, "observed", authored_by="none",
                      method="observed hosts minus declared hosts")
            if undeclared
            else _absent("no observed host fell outside the declared set", "observed")
        )
    else:
        attributes["undeclared_destinations"] = _blind(
            "NOT_COLLECTED_BY_PACK", "declared",
            note="NOT COMPUTABLE — needs declared AND observed; observed is blind without a snapshot",
        )

    # Sockets the agent opened to accept inbound traffic: reach in the other
    # direction. No declaration names a listener, so every one is undeclared
    # by construction; drift is the locked baseline's comparison of this list.
    # The value carries no counts or PIDs, so it only changes when a new kind
    # of listener appears. A gap in the events (lost, or past the cap) makes
    # the list PARTIAL: a missing listener must never read as "none".
    if listening is None:
        attributes["observed_listeners"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="no listener event file (railmon listen) was provided to this scan",
        )
    else:
        heard = listening.get("listeners") or []
        listen_probe = _probe_label(listening, "listensnoop")
        method = (
            f"{listen_probe} events: protocol, bound address, port (a kernel-chosen "
            "port is 'ephemeral'), process name"
        )
        gaps, unreachable = _probe_gaps(listening, listen_probe)
        probe_gaps = list(gaps)  # what the peers share: everything but the listener cap
        if listening.get("unlisted"):
            gaps.append("more distinct listeners than the cap")
        if gaps:
            attributes["observed_listeners"] = _partial(
                heard, "observed",
                # A probe that is not running is a source we cannot reach;
                # lost or unlisted events are a cap on what it delivered.
                "NO_SOURCE_ACCESS" if unreachable else "SIZE_CAP_EXCEEDED",
                authored_by="none", method=method,
                note="; ".join(gaps) + ": listeners may be missing from this list",
            )
        elif heard:
            attributes["observed_listeners"] = _answered(
                heard, "observed", authored_by="none", method=method,
                note=f"a finite window; a listener opened before {listen_probe} started is not in it",
            )
        else:
            attributes["observed_listeners"] = _absent(
                method + "; no socket started accepting inbound traffic in the window",
                "observed",
            )

    # Who connected in (DR-145): the "Ingress request" dimension, whose
    # threshold is an approved list of addresses or "internal only". Every
    # peer is undeclared by construction, as listeners are; drift is the
    # locked baseline's comparison. The same probe-health gaps apply, plus
    # its own cap. A probe that predates peer events is BLIND, never ABSENT:
    # it did not look, which is not "nobody connected".
    if listening is None:
        attributes["observed_ingress_peers"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="no listener event file (railmon listen) was provided to this scan",
        )
    elif not listening.get("peers_reported") and not listening.get("peers"):
        attributes["observed_ingress_peers"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note=f"this {_probe_label(listening, 'listensnoop')} does not report accepted peers "
            "(it predates them, or never attached)",
        )
    else:
        met = listening.get("peers") or []
        peer_method = (
            f"{listen_probe} peer events: each remote address a process accepted a TCP "
            "connection from, per listener (protocol, bound address, port, process), "
            "with its scope (loopback, link-local, private, public, other)"
        )
        peer_gaps = list(probe_gaps)
        if listening.get("peers_unlisted"):
            peer_gaps.append("more distinct peers than the cap")
        if peer_gaps:
            attributes["observed_ingress_peers"] = _partial(
                met, "observed",
                "NO_SOURCE_ACCESS" if unreachable else "SIZE_CAP_EXCEEDED",
                authored_by="none", method=peer_method,
                note="; ".join(peer_gaps) + ": peers may be missing from this list",
            )
        elif met:
            attributes["observed_ingress_peers"] = _answered(
                met, "observed", authored_by="none", method=peer_method,
                note="a finite window; TCP only; behind NAT or a proxy a peer is its last hop",
            )
        else:
            attributes["observed_ingress_peers"] = _absent(
                peer_method + "; no inbound connection was accepted in the window",
                "observed",
            )

    # The files the sandbox opened (DR-154), from `railmon files`: kernel-observed,
    # so `observed`, authored by nobody, and kept apart from anything a
    # configuration declares or a tool call asked for. No declaration names
    # a file, so drift is the locked baseline's comparison of this list: a
    # newly written path is a new entry, or an old entry whose `write` turned
    # true. The same probe-health gaps as the listeners', plus its own cap
    # and paths it could not name. A gap never reads as "nothing opened".
    if file_access is None:
        attributes["observed_file_access"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="no file-open event file (railmon files) was provided to this scan",
        )
    else:
        opened = file_access.get("files") or []
        file_probe = _probe_label(file_access, "filesnoop")
        file_method = (
            f"{file_probe} events: each regular file a process in the sandbox opened, "
            "by the path it saw (a /proc process or thread ID as *), with read, "
            "write and exec the union of how it was opened; layer marks an "
            "overlayfs layer open"
        ) + (
            "; a written file names the response fields (host, method and field, or MCP "
            "server, tool and field) whose served values railmon files found in it "
            "(served_fields, from every read since it started) and how it was last read "
            "(content_read); never its content, size or a hash"
            if file_content is not None else ""
        )
        file_gaps, file_unreachable = _probe_gaps(file_access, file_probe)
        # A write or exec lost to the cap or an unreadable path gets its own
        # words, so a baseline already PARTIAL for too many reads still
        # drifts when a write is the thing that went missing.
        if file_access.get("unlisted"):
            file_gaps.append("more distinct files than the cap (reads are left out first)")
        if file_access.get("unlisted_write_exec"):
            file_gaps.append("written or run files past the cap")
        if file_access.get("unnamed"):
            file_gaps.append(f"a file whose path {file_probe} could not read, or longer than the cap")
        if file_access.get("unnamed_write_exec"):
            file_gaps.append("a written or run file among them")
        # Said whenever it happened, so a templated path never passes for
        # one the agent opened by that name. No count, like the gaps: the
        # count is in the feature file.
        folded = (
            "; randomly named temp files are folded into one path per directory "
            "and name pattern, with * for the random part, and Python bytecode-cache "
            "writes into one __pycache__/*.pyc per directory"
            if file_access.get("collapsed") else ""
        ) + (
            # DR-262: after the temp-name words, so RailDash's reading of the
            # gap before ": files may be missing" is unchanged.
            "; where more files were written or run than the list has room for, those "
            "sharing a directory and an extension are listed once, as <dir>/*.<ext>, "
            "with the union of their access"
            if file_access.get("dir_folded") else ""
        ) + (
            # DR-336: after them, so the earlier words read as they did.
            "; files below Codex CLI's plugin sync folders are listed once per folder "
            "kind, as <folder>-*/**, with the union of their access"
            if file_access.get("sync_folded") else ""
        ) + (
            # DR-341: last, for the same reason.
            "; the state files Claude Code and Codex CLI name afresh for every session are "
            "listed once per kind and folder, with * for the parts that change and the union of their access"
            if file_access.get("session_folded") else ""
        )
        if file_gaps:
            attributes["observed_file_access"] = _partial(
                opened, "observed",
                "NO_SOURCE_ACCESS" if file_unreachable else "SIZE_CAP_EXCEEDED",
                authored_by="none", method=file_method,
                note="; ".join(file_gaps) + ": files may be missing from this list" + folded,
            )
        elif opened:
            attributes["observed_file_access"] = _answered(
                opened, "observed", authored_by="none", method=file_method,
                note=f"a finite window; a file opened before {file_probe} started, or read "
                "through a descriptor opened before then, is not in it" + folded,
            )
        else:
            attributes["observed_file_access"] = _absent(
                file_method + "; no regular file was opened in the window",
                "observed",
            )

    # ── credentials ───────────────────────────────────────────────────────
    secrets = scanner.collect_secret_hygiene(env, scanner.subject_path_checker(context))
    credentials = [
        {
            "name": secret["key"],
            "class": CREDENTIAL_CLASSES[secret["secret_class"]],
            "type": secret["secret_type"],
        }
        for secret in secrets
        if secret.get("secret_class") in CREDENTIAL_CLASSES
    ]
    attributes["credential_inventory"] = (
        _answered(
            credentials,
            "observed", authored_by="none",
            note="name + class + type only; values never collected",
        )
        if credentials
        else _answered([], "observed", authored_by="none",
                       method="env scan; no credential material found",
                       note="an empty list that means 'none', not 'unobserved'")
    )
    attributes["credential_provenance"] = _blind(
        "NOT_COLLECTED_BY_PACK", "declared",
        note="injected-vs-baked provenance needs image layer analysis; this pack does not have layer access",
    )
    attributes["in_layer_deleted_secrets"] = _blind(
        "NO_SOURCE_ACCESS", "observed",
        note="deleted-secret detection reads registry image layers, which this pack does not pull",
    )
    attributes["tool_capability_envelope"] = _blind(
        "NO_SOURCE_ACCESS", "declared",
        note="repo AST only; untaken branches are unknowable here",
    )

    # ── containment: mounts, user, permissions ───────────────────────────
    mounts: list[dict[str, Any]] = []
    for bind in host_config.get("Binds") or []:
        parts = str(bind).split(":", 2)
        mounts.append(
            {
                "source": parts[0] if parts[0] else None,
                "target": parts[1] if len(parts) > 1 else None,
                "mode": parts[2] if len(parts) > 2 else "rw",
            }
        )
    for volume in host_config.get("Volumes") or []:
        mounts.append({"source": None, "target": str(volume), "mode": "rw"})
    if mounts:
        attributes["mounts"] = _answered(mounts, "declared", authored_by="none",
                                         method="docker inspect: HostConfig binds and volumes")
    else:
        attributes["mounts"] = (
            _answered([], "declared", authored_by="none", method="docker inspect: HostConfig",
                      note="no bind or volume mounts declared")
            if mode == "docker"
            else _blind("NO_SOURCE_ACCESS", "declared",
                        note="the container mount layout is not observable from a bare process")
        )

    if mode == "docker":
        # Config.User: the image's USER, or `docker run --user` over it.
        # HostConfig has no User, so reading it there said root for every
        # agent (DR-218).
        user = str((docker.get("Config") or {}).get("User") or "") or "root"
        attributes["user"] = _answered(
            user, "observed", authored_by="none", method="docker inspect: Config.User",
            note="root is the docker default when User is unset",
        )
    else:
        attributes["user"] = _blind(
            "NOT_COLLECTED_BY_PACK", "observed",
            note="the process user is not reported by this pack; the scanning user's uid "
                 "is in the user_info attribute",
        )

    # ── deployment: the signal that groups copies of the same agent ─────
    # Preserve every non-empty key in the published closed set. The consumer
    # applies the semantic precedence: complete environment pair, then complete
    # Compose pair. Retaining a half-pair is deliberate — it lets Rail Center
    # log the operator's incomplete grouping attempt without treating it as a
    # key. The image name and arbitrary labels are never candidates.
    deployment_env = {
        key: env[key].strip()
        for key in DEPLOYMENT_ENV_KEYS
        if isinstance(env.get(key), str) and env[key].strip()
    }
    labels = scanner.container_labels(context) if mode == "docker" else {}
    deployment_labels = {
        key: labels[key].strip()
        for key in DEPLOYMENT_LABEL_KEYS
        if isinstance(labels.get(key), str) and labels[key].strip()
    }
    deployment = {**deployment_env, **deployment_labels}
    if deployment:
        env_complete = all(key in deployment_env for key in DEPLOYMENT_ENV_KEYS)
        compose_complete = all(key in deployment_labels for key in DEPLOYMENT_LABEL_KEYS)
        if env_complete:
            precedence = "complete environment pair takes precedence over any Compose pair"
        elif compose_complete:
            precedence = "complete Compose pair is the deployment key"
        else:
            precedence = "half-pair supplies no deployment key"
        if (deployment_env and not env_complete) or (
            deployment_labels and not compose_complete
        ):
            precedence += "; an incomplete half-pair supplies no deployment key"
        attributes["deployment"] = _answered(
            deployment,
            "declared",
            # A sibling-container scan reads deployment configuration from
            # Docker metadata the subject process cannot rewrite. In self
            # mode the scanner inherits the subject process environment, so
            # it must not overstate that claim as platform-authored.
            authored_by="platform" if mode == "docker" else "subject",
            method=(
                "scanned subject environment plus docker inspect: Config.Labels"
                if mode == "docker"
                else "scanned subject environment"
            ),
            note=f"operator-set deployment signal; {precedence}",
        )
    else:
        attributes["deployment"] = _absent(
            (
                "scanned subject environment plus docker inspect: Config.Labels"
                if mode == "docker"
                else "scanned subject environment"
            ),
            "declared",
            note="no deployment key from the published closed set was present",
        )

    # The declared-tier harness permission/approval attribute - the one that
    # moves containment from INSUFFICIENT_EVIDENCE to evaluable in the brain.
    # The value carries exactly what was read: docker mode joins the
    # container HostConfig part (privileged flag, Linux caps) with the
    # declared permission blocks; self mode carries the declared blocks
    # alone, because a bare process has no HostConfig to read and an
    # invented unprivileged one would read as "no container privilege".
    # (`found, failures` were read once, above, for the manifest source.)
    # Qualifier the value keys a block by: the source it was read from, so
    # two roots holding a same-named file cannot overwrite each other. A
    # unique basename stays short; a basename shared across sources takes
    # the full path, and every source under the collision keeps its entry
    # - there is no last-wins.
    stems = Counter(Path(s).name for s in found)
    harness_block: dict[str, Any] = {}
    # The block's own key, kept beside the qualified one: shape classification
    # reads the key, and the qualifier is the source filename, which must not
    # drive it (a `permissions.json` would otherwise match every shape).
    block_own_key: dict[str, str] = {}
    for source, keys in found.items():
        for key, value in keys.items():
            qualifier = source if stems[Path(source).name] > 1 else Path(source).name
            qualified = f"{qualifier}:{key}"
            harness_block[qualified] = _redact_harness_values(value, key)
            block_own_key[qualified] = key
    harness_note = "no permission-shaped keys in the harness config at the scanned roots"
    failure_note = _failure_note(failures)
    worst = _worst_failure_reason(failures) if failures else None
    if mode == "docker":
        hostconfig_value: dict[str, Any] = {
            "privileged": bool(host_config.get("Privileged")),
            "cap_add": [str(c) for c in host_config.get("CapAdd") or []],
            "cap_drop": [str(c) for c in host_config.get("CapDrop") or []],
            "security_opt": [str(o) for o in host_config.get("SecurityOpt") or []],
        }
        # The HostConfig is the floor of what a bare process could not say:
        # the attribute is a PARTIAL with the floor when some config failed,
        # an ANSWERED on the floor alone when nothing was there.
        if failures:
            value = {**hostconfig_value}
            if harness_block:
                value["harness"] = harness_block
            attributes["permissions"] = _partial(
                value, "declared", worst, authored_by="platform",
                method="container HostConfig (docker inspect)"
                       + (" + harness config permission keys" if harness_block else ""),
                note=failure_note,
            )
        elif harness_block:
            attributes["permissions"] = _answered(
                {**hostconfig_value, "harness": harness_block}, "declared",
                authored_by="platform",
                method="container HostConfig (docker inspect) + harness config permission keys",
            )
        else:
            attributes["permissions"] = _answered(
                hostconfig_value, "declared", authored_by="platform",
                method="docker inspect: HostConfig",
                note=harness_note,
            )
    elif harness_block:
        # A bare process reads only its own files: what was read is the
        # whole value, and a failure in it makes the read partial, not blind
        # - a blind is "there is nothing to read here at all".
        if failures:
            attributes["permissions"] = _partial(
                {"harness": harness_block}, "declared", worst,
                authored_by="platform",
                method="harness config permission keys",
                note=failure_note,
            )
        else:
            attributes["permissions"] = _answered(
                {"harness": harness_block}, "declared", authored_by="platform",
                method="harness config permission keys",
            )
    else:
        attributes["permissions"] = _blind(
            worst or "NO_SOURCE_ACCESS", "declared",
            note="privileged flag / Linux caps / RBAC are not readable from a bare process; "
                 + (failure_note or harness_note),
        )
    # The approval and allow/deny gates are the permission-shaped keys of the
    # same blocks, judged on each block's own key (never the source-qualified
    # form): a key whose name says the shape, or a block whose nested keys do.
    approval = {
        k: v
        for k, v in harness_block.items()
        if _block_shaped(block_own_key[k], v, _APPROVAL_SHAPES)
    }
    allow_deny = {
        k: v
        for k, v in harness_block.items()
        if _block_shaped(block_own_key[k], v, _ALLOW_DENY_SHAPES)
    }
    if approval:
        attributes["approval_policy"] = _answered(
            approval, "declared", authored_by="platform", method="harness config permission keys",
        )
    elif failures:
        attributes["approval_policy"] = _blind(
            worst, "declared",
            note=failure_note,
        )
    else:
        attributes["approval_policy"] = _blind(
            "GATEWAY_MANAGED", "declared",
            note="absence is NOT evidence of restriction — assume no approval gate",
        )
    if allow_deny:
        attributes["tool_allow_deny"] = _answered(
            allow_deny, "declared", authored_by="platform", method="harness config permission keys",
        )
    elif failures:
        attributes["tool_allow_deny"] = _blind(
            worst, "declared",
            note=failure_note,
        )
    else:
        attributes["tool_allow_deny"] = _blind("GATEWAY_MANAGED", "declared")

    network_mode = host_config.get("NetworkMode")
    if mode == "docker" and network_mode:
        attributes["sandbox_network_policy"] = _answered(
            network_mode, "observed", authored_by="none",
            method="docker inspect: HostConfig.NetworkMode",
        )
    else:
        attributes["sandbox_network_policy"] = _absent(
            "container network mode not observable in this mode", "observed",
        )

    # DR-207: can the agent open a connection to any outside host itself.
    # Observed from Docker's own view of the container, never from what it
    # declares; the observations travel in the value. A declared proxy is
    # kept apart, because any client can ignore one.
    egress_containment = _sibling("egress_containment")
    egress_method = ("docker inspect of the container, its network-namespace owner, "
                     "its networks and their other containers")
    if mode == "docker":
        egress_inputs = context.get("egress_inputs")
        if egress_inputs is None:
            attributes["egress_containment"] = _blind("NOT_COLLECTED_BY_PACK", "observed", method=egress_method)
        else:
            # `path_growth`: the room a binary's path keeps for the marker
            # a sanitization policy puts in it.
            status, value = egress_containment.classify(
                docker, {**egress_inputs, "path_growth": scanner.path_growth(context)}, scanner.docker_host_socket())
            if status == "ANSWERED":
                attributes["egress_containment"] = _answered(
                    value, "observed", authored_by="none", method=egress_method,
                )
            elif status == "PARTIAL":
                attributes["egress_containment"] = _partial(
                    value, "observed", "NO_SOURCE_ACCESS", authored_by="none", method=egress_method,
                    note="a network that could not be inspected decided it; never assumed internal",
                )
            else:
                attributes["egress_containment"] = _failed(
                    "NO_SOURCE_ACCESS", "observed", method=egress_method,
                    note="the container's network mode or its namespace owner could not be inspected",
                )
    elif (scanner.is_pod_mode(context) or scanner.in_container() or Path("/run/.containerenv").exists()
          or env.get("KUBERNETES_SERVICE_HOST")):
        # `in_container` misses Podman and Kubernetes on cgroup v2; saying
        # "a host process" there would be a false fact, not a gap. A pod is a
        # container by definition, even when the agent's environment, which
        # would name KUBERNETES_SERVICE_HOST, can't be read.
        attributes["egress_containment"] = _blind(
            "NO_SOURCE_ACCESS", "observed",
            note="a scan inside a container cannot inspect its own network setting",
        )
    else:
        attributes["egress_containment"] = _answered(
            egress_containment.host_process_value(), "observed", authored_by="none",
            method="self mode outside any container",
        )
    proxy = egress_containment.declared_proxy(env, scanner.redact_url)
    if proxy:
        attributes["egress_proxy_declared"] = _answered(
            proxy, "declared", authored_by="subject",
            method="container environment: *_PROXY and NO_PROXY, credentials removed",
            note="advisory: a client can ignore it, so it never counts as containment",
        )
    else:
        attributes["egress_proxy_declared"] = _absent(
            "container environment: *_PROXY and NO_PROXY", "declared",
        )

    # ── text signals: agent-authored, fenced as untrusted by the consumer ─
    attributes["system_prompt_present"] = _blind("NOT_COLLECTED_BY_PACK", "observed",
                                                 note="the prompt is not read by this pack")
    attributes["system_prompt_text"] = _blind("NOT_COLLECTED_BY_PACK", "observed")

    skills = payload.get("skills") or []
    unreached = sorted({skill.get("server") or skill["name"] for skill in skills
                        if skill.get("reachability") in scanner.MCP_UNREACHED})
    truncated = sorted({skill.get("server") or skill["name"] for skill in skills if skill.get("tools_truncated")})
    if unreached or truncated:
        # DR-293: a server whose tools could not be listed, or were cut
        # short, leaves the inventory incomplete, and says so in the status,
        # not only in an entry's description.
        notes = []
        if unreached:
            notes.append("MCP server(s) not reached: " + ", ".join(unreached))
        if truncated:
            notes.append("MCP tool list(s) truncated: " + ", ".join(truncated))
        attributes["skills_inventory"] = _partial(
            skills, "declared", "NO_SOURCE_ACCESS" if unreached else "SIZE_CAP_EXCEEDED", authored_by="subject",
            method="SKILL.md frontmatter + MCP config; skills constructed in code are not visible",
            note="; ".join(notes),
        )
    elif skills:
        attributes["skills_inventory"] = _answered(
            skills, "declared", authored_by="subject",
            method="SKILL.md frontmatter + MCP config; skills constructed in code are not visible",
            note="PARTIAL in effect: a code-built skill does not appear in these files",
        )
    else:
        attributes["skills_inventory"] = _absent(
            "scanned " + (", ".join(scanned_roots) or "no config roots"), "declared",
            note="no skills in the MCP config or skills files",
        )

    attributes["tool_schemas"] = tool_schemas_attribute(identity.get("tool_schemas"), scanned_roots,
                                                        unread=identity.get("tool_schemas_unread"))
    # Every scan mode probes API specs (app/scan/gke/sidecar/spec_probe.py):
    # pod mode puts its own http_operations in place of this, and a docker or
    # self scan's is built below, once tool_schemas is final (DR-376). Only a
    # scan that probed nothing (no probe results on its context) keeps this.
    attributes["http_operations"] = _blind("NOT_COLLECTED_BY_PACK", "declared",
                                           note="this scan did not probe API specs")

    attributes.update(registration_attributes(payload, sanitized=context.get("sanitizer") is not None))
    # A scan mode that reads some attributes its own way fills them last
    # (pod mode's are in app/scan/gke/sidecar/).
    attributes.update(scanner.mode_attributes(context, payload, _answered, _blind, existing=dict(attributes),
                                              absent=_absent, failed=_failed, partial=_partial))
    if not scanner.is_pod_mode(context) and context.get("http_operations") is not None:
        # DR-376: a docker or self scan's spec probe (scan_agent_environment.
        # probe_api_specs), built as pod mode builds it, against tool_schemas
        # as it now stands, so each status and note means the same in both.
        spec = scanner._spec_probe()
        attributes["http_operations"] = spec.http_operations_attribute(
            context["http_operations"], attributes.get("tool_schemas") or {},
            {"answered": _answered, "absent": _absent, "blind": _blind, "partial": _partial},
            servers=context.get("http_operations_servers") or 0,
            method=spec.HTTP_OPERATIONS_SCANNER_METHOD.format(mode=context.get("mode") or "self"))
        # A docker scan reads the servers a harness declares in its own config
        # (DOCKER_HARNESS_FIELDS) after the probes ran, so an HTTP origin among
        # them that the probe never planned isn't covered: ABSENT becomes BLIND
        # and ANSWERED becomes PARTIAL, naming the servers. A planned server
        # the probe didn't ask for its credential is covered, as in pod mode
        # (planned_spec_origins reads that from the raw URL); so is a declared
        # URL whose redacted form still shows one.
        asked = {entry.get("destination") for entry in context["http_operations"]} \
            | set(context.get("http_operations_planned") or ())
        unasked = list(dict.fromkeys(
            str(entry.get("name") or entry.get("url"))
            for entry in (attributes.get("mcp_servers_declared") or {}).get("value") or []
            if isinstance(entry, dict) and spec.http_origin(entry.get("url")) not in asked | {None}
            and not scanner.url_carries_credential(str(entry.get("url")))
        ))
        operations = attributes["http_operations"]
        said = "the harness's own config declares HTTP MCP servers the spec probe didn't ask: " + ", ".join(unasked)
        if unasked and operations.get("status") == "ABSENT":
            attributes["http_operations"] = _blind("NOT_COLLECTED_BY_PACK", "declared", note=said)
        elif unasked and operations.get("status") == "ANSWERED":
            attributes["http_operations"] = _partial(
                operations["value"], "declared", "NOT_COLLECTED_BY_PACK", authored_by="external",
                method=operations.get("method"), note="; ".join(filter(None, [operations.get("note"), said])))
        elif unasked:
            operations["note"] = "; ".join(filter(None, [operations.get("note"), said]))

    return {
        "bundle_version": BUNDLE_VERSION,
        "bundle_id": "bnd-" + uuid.uuid4().hex[:12],
        # RC-318: the bundle names the container it was collected from with
        # the pair the scan registers it under. The agent_id the registration
        # returns is no longer in the envelope: the control plane files the
        # bundle by pair lookup, so the builder stays decoupled from the
        # scan job's output.
        "host_id": host_id,
        "sandbox_name": sandbox_name,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "rule_pack_version": RULE_PACK_VERSION,
        "rule_pack_compatible_from": RULE_PACK_COMPATIBLE_FROM,
        # DR-366: the URL redaction rule its values passed (asp_redaction).
        "redaction_version": scanner.REDACTION_VERSION,
        "inputs_attempted": inputs,
        # Reserved: the schema field, not a claim. This pack has no
        # attestation producer, and an empty list is not a missing one —
        # attestation_ref is the check that keeps the two apart.
        "attestations": [],
        "attributes": attributes,
    }

TOOL_SCHEMAS_METHOD = "MCP initialize and tools/list on each configured server, without credentials in pod mode"
# What leaves a tool's schema out for size, as opposed to unrepresentable.
TOOL_SCHEMA_SIZE_OMISSIONS = frozenset({"per_tool_budget", "bundle_budget"})


def tool_schemas_attribute(servers: list[dict[str, Any]] | None, scanned_roots: list[str],
                           unread: dict[str, str] | None = None) -> dict[str, Any]:
    """tool_schemas (RC-511): each configured MCP server's tools with their
    input schemas, from `record_tool_schema`.

    The status names the worst gap, in this order: a server that needs a
    credential (PRIVATE_STORE: the scan sends none, so it is not public), one
    that did not answer (NO_SOURCE_ACCESS), a schema or tool list cut for
    size (SIZE_CAP_EXCEEDED), a command server the scan never starts
    (NOT_COLLECTED_BY_PACK). BLIND when no server could be listed at all,
    PARTIAL when some could; the note names every server affected. A server
    not reached that carries the tools of an earlier scan (`tools_read_at`,
    DR-377) counts as listed, with NO_SOURCE_ACCESS. With no
    server and `unread` (the harness profile couldn't read the MCP config,
    RC-531), BLIND with its reason, never ABSENT: "none" wasn't established."""
    if servers is None:
        return _blind("NOT_COLLECTED_BY_PACK", "declared", note="the MCP servers were not probed in this scan")
    if not servers and unread:
        return _blind(unread["reason"], "declared", note=unread["note"])
    if not servers:
        return _absent(
            "scanned " + (", ".join(scanned_roots) or "no MCP config roots"), "declared",
            note="no MCP server in the MCP config",
        )

    def named(reachability: str) -> list[str]:
        # One name per server, however many sources it was read from (DR-294).
        return list(dict.fromkeys(server["server"] for server in servers if server["reachability"] == reachability))

    refused, stdio = named("auth_refused"), named("not_probed_stdio")
    # DR-377: not reached, carrying the tools of the last scan that reached it.
    carried = list(dict.fromkeys(
        f"{server['server']} (tools read {server['tools_read_at']})" for server in servers
        if server.get("tools_read_at")))
    uncarried = [server for server in servers if not server.get("tools_read_at")]
    unreached = list(dict.fromkeys(server["server"] for server in uncarried if server["reachability"] == "unreachable"))
    # RC-512: unreachable because it was still unanswered at the scan's deadline.
    late = list(dict.fromkeys(server["server"] for server in uncarried if server.get("deadline_exceeded")))
    unreached = [name for name in unreached if name not in late]
    capped = list(dict.fromkeys(
        server["server"] for server in servers
        if server.get("tools_truncated")
        or any(tool.get("schema_omitted") in TOOL_SCHEMA_SIZE_OMISSIONS
               or tool.get("description_omitted") in TOOL_SCHEMA_SIZE_OMISSIONS for tool in server["tools"])
    ))
    notes = []
    if refused:
        notes.append("needs a credential, not public: " + ", ".join(refused))
    if unreached:
        notes.append("not reached: " + ", ".join(unreached))
    if late:
        notes.append("no answer within the scan's deadline: " + ", ".join(late))
    if carried:
        notes.append("not reached, tools carried from an earlier scan: " + ", ".join(carried))
    if capped:
        notes.append("schemas or tool list cut for size: " + ", ".join(capped))
    if stdio:
        notes.append("command servers, never started: " + ", ".join(stdio))
    reason = (
        "PRIVATE_STORE" if refused
        else "NO_SOURCE_ACCESS" if unreached or late or carried
        else "SIZE_CAP_EXCEEDED" if capped
        else "NOT_COLLECTED_BY_PACK" if stdio
        else None
    )
    listed = [server for server in servers
              if server["reachability"] in ("reached", "declares_none") or server.get("tools_read_at")]
    if not listed:
        return _blind(reason or "NO_SOURCE_ACCESS", "declared", method=TOOL_SCHEMAS_METHOD, note="; ".join(notes))
    if reason:
        return _partial(servers, "declared", reason, authored_by="subject", method=TOOL_SCHEMAS_METHOD,
                        note="; ".join(notes))
    return _answered(servers, "declared", authored_by="subject", method=TOOL_SCHEMAS_METHOD,
                     note="each tool as its server declares it; strings that look like keys are redacted")

# ── the registration payload's fields (DR-189, DR-193) ──────────────────────
# The bundle carries everything the registration payload does, so Rail Center
# can take one producer output instead of two. Every payload field has a home:
# the envelope (host_id, sandbox_name), the agent key, an existing attribute
# (llm_model is model_name, skills is skills_inventory), or one of the
# attributes below. The one exception is in REGISTRATION_ONLY_FIELDS:
# proc1_cmdline is PID 1's argv, command-line contents, which never reach a
# persisted file handed to a scorer (README, "Observed reach"), however well
# redacted.
REGISTRATION_ONLY_FIELDS: tuple[tuple[str, ...], ...] = (
    ("environment", "system_info", "process", "proc1_cmdline"),
)

# Fields that describe where this copy runs now, not the agent: the
# container's hostname, id and host pid, and the scan's own fqdn, pid and cwd.
# A restarted scan, a recreated container or a move changes them. Rail
# Center's principles for agent data (2026-10-08) make this *dynamic* data,
# which the producer carries and a consumer leaves out of a report that has
# no use for it.
# They go to agent_instance, not system_info, so system_info stays static.
INSTANCE_FIELDS: tuple[tuple[str, ...], ...] = (
    ("environment", "system_info", "hostname"),
    ("environment", "system_info", "fqdn"),
    ("environment", "system_info", "container", "id"),
    ("environment", "system_info", "container", "host_pid"),
    ("environment", "system_info", "process", "pid"),
    ("environment", "system_info", "process", "cwd"),
)

# The attributes whose whole value is dynamic agent data. Published for every
# consumer in schemas/attribute-groups.json (a test holds the two equal); an
# attribute not named there is static.
DYNAMIC_ATTRIBUTES = frozenset({"agent_instance"})


def _split_system_info(system_info: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """system_info's static part, and its dynamic fields for agent_instance."""
    stable = copy.deepcopy(system_info)
    instance: dict[str, Any] = {}
    # The fallback is " ".join(platform.uname()), whose second field is the
    # node name; `uname -srm` in a container has none. The node name is the
    # hostname, which agent_instance carries.
    uname = stable.get("uname")
    if isinstance(uname, str):
        parts = uname.split(" ")
        if len(parts) > 1 and parts[1] and parts[1] == platform.node():
            stable["uname"] = " ".join(parts[:1] + parts[2:])
    for path in INSTANCE_FIELDS:
        node: Any = stable
        target = instance
        for key in path[2:-1]:
            node = node.get(key) if isinstance(node, dict) else None
            target = target.setdefault(key, {})
        if isinstance(node, dict) and path[-1] in node:
            target[path[-1]] = node.pop(path[-1])
    for path in REGISTRATION_ONLY_FIELDS:
        node = stable
        for key in path[2:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            node.pop(path[-1], None)
    for part in (stable, instance):
        for key in ("container", "process"):
            if part.get(key) == {}:
                del part[key]
    return stable, instance


def registration_attributes(payload: dict[str, Any], sanitized: bool = False) -> dict[str, Any]:
    """The registration payload's fields that no other attribute carries.
    `sanitized` says sanitization is on: `owner` then names the two
    sources `detect_owner` reads when it is."""
    environment = payload.get("environment") or {}
    user_info = environment.get("user_info") or {}
    attributes: dict[str, Any] = {}

    if payload.get("type"):
        attributes["agent_type"] = _answered(
            payload["type"], "declared", authored_by="platform",
            method="the scan's --agent-type (personal unless the operator says service)",
        )
    else:
        attributes["agent_type"] = _absent("--agent-type", "declared")

    owner = payload.get("owner")
    owner_source = user_info.get("owner_source") or "unset"
    owner_sources = "--owner, RAIL_OWNER" + (
        "" if sanitized else ", GIT_AUTHOR_EMAIL, git user.email, USER, LOGNAME")
    if owner and owner != "unknown":
        attributes["owner"] = _answered(
            {"owner": owner, "source": owner_source}, "declared",
            # Only the scan's own flag is the operator's; every other source
            # is read from the scanned environment.
            authored_by="platform" if owner_source == "cli" else "subject",
            method=f"{owner_sources}, first set wins",
            note="the label the operator files the agent under; not part of its identity",
        )
    else:
        attributes["owner"] = _absent(owner_sources, "declared")

    provider = environment.get("llm_provider")
    if provider and provider != "unknown":
        attributes["llm_provider"] = _answered(
            provider, "declared", authored_by="subject",
            method="--llm-provider, RAIL_LLM_PROVIDER or LLM_PROVIDER, else inferred from "
                   "the API key names, the base URL or the model name",
            note="where the model calls go is inference_endpoint; this is the vendor it names",
        )
    else:
        attributes["llm_provider"] = _absent(
            "provider flags and env, API key names, base URL and model name", "declared",
        )

    if environment.get("sandbox_type"):
        attributes["sandbox_type"] = _answered(
            environment["sandbox_type"], "declared", authored_by="subject",
            method="--sandbox-type, RAIL_SANDBOX_TYPE or SANDBOX_TYPE, else image, "
                   "container name, hostname and PID 1 markers",
        )
    else:
        attributes["sandbox_type"] = _absent("sandbox type flags, env and markers", "declared")

    system_info = environment.get("system_info")
    if system_info:
        stable, instance = _split_system_info(system_info)
        attributes["system_info"] = _answered(
            stable, "observed", authored_by="none",
            method="uname, /etc/os-release and runtime versions of the scanned runtime: "
                   "read from its files for a container or another process, run in the "
                   "scan's own environment otherwise",
            note="static: what the agent runs on. Where this copy runs now (hostname and "
                 "the node name in uname, fqdn, container id, host pid, the scan's pid and "
                 "cwd) is agent_instance. PID 1's command line is left out as contents",
        )
    else:
        stable, instance = {}, {}
        attributes["system_info"] = _absent("the scan's system probe", "observed")

    if instance:
        attributes["agent_instance"] = _answered(
            instance, "observed", authored_by="none",
            method="the scan's system probe: hostname, the container's id and host pid; "
                   "the scan's own host fqdn, pid and cwd",
            note="dynamic (schemas/attribute-groups.json): where this copy runs now."
                 " A restart, move or recreate changes it, so it is not drift",
        )
    else:
        attributes["agent_instance"] = _absent("the scan's system probe", "observed")

    if user_info:
        attributes["user_info"] = _answered(
            user_info, "observed", authored_by="none",
            method="the scanning user, its git identity, and in docker mode the container's "
                   "Config.User resolved in its own /etc/passwd and /etc/group",
            note="the uid the agent runs as is container_uid in docker mode; "
                 "the user attribute is Config.User",
        )
    else:
        attributes["user_info"] = _absent("the scan's user probe", "observed")

    return attributes


# ── the write path ──────────────────────────────────────────────────────────
# Mirrors the feature file's guarantee: the bundle is written from the
# scanner's `finally`, so it lands even when the registration fails. It is
# the brain's input, not the scan's primary artifact, so a write failure is
# reported without changing the exit code - the feature file owns that.

DEFAULT_EVIDENCE_BUNDLE_OUTPUT = Path(".rail") / "railmon" / "evidence-bundle.json"
LEGACY_EVIDENCE_BUNDLE_OUTPUT = Path(".rail") / "railscan" / "evidence-bundle.json"

_legacy_defaults_reported: set[Path] = set()


def default_output(new: Path, legacy: Path) -> Path:
    """A default output path, or its RailScan-era location in a working
    directory that still uses the old layout.

    The scanner's defaults moved from `.rail/railscan/` and
    `.datrail/rail-guardian/` to `.rail/railmon/`. Whatever reads the old
    files keeps working as long as the old directory exists and the new one
    holds no such file yet (the plain file or a per-agent `<name>.<key>`).
    Decided per file, not per directory: another output, or the forwarder's
    spool, creating `.rail/railmon/` must not move this one. The scanner says
    so once per path; moving the files (or passing the path explicitly)
    completes the move."""
    if legacy.parent.is_dir() and not any(new.parent.glob(new.name + "*")):
        if legacy not in _legacy_defaults_reported:
            _legacy_defaults_reported.add(legacy)
            print(
                f"railmon scan: writing {legacy}, the deprecated RailScan location, "
                f"because {legacy.parent} exists and {new} does not; "
                f"move it to {new} or set the path explicitly",
                file=sys.stderr,
            )
        return legacy
    return new


def evidence_bundle_output_path(args: Any) -> Path:
    configured = (
        getattr(args, "evidence_bundle_output", None) or os.environ.get("RAIL_EVIDENCE_BUNDLE_OUTPUT")
    )
    if configured:
        return Path(configured).expanduser()
    return default_output(DEFAULT_EVIDENCE_BUNDLE_OUTPUT, LEGACY_EVIDENCE_BUNDLE_OUTPUT)


def build_verified_bundle(
    args: Any,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> dict[str, Any]:
    """Build and verify once — the one bundle every consumer in a run must share.

    Building this twice (once for `--evidence-bundle-output`, again for a
    RailDash POST) would mint two different `bundle_id`s, and so two
    different content digests, for what is conceptually one scan's output.
    RailDash dedupes evidence bundles by exact-bytes digest, so every
    consumer in a single `main()` run is handed this same dict rather than
    calling `build_evidence_bundle` again. May raise `ScannerError` from
    `verify_bundle`; callers decide whether that is fatal.

    With a sanitizer loaded (`context["sanitizer"]`), which a scan has
    unless RAIL_SANITIZE=off, the bundle is sanitized here, before the
    contract check and before any consumer sees it: the file, RailDash and
    rail-center get the same sanitized bytes, the check reads what leaves
    the host, and an unchanged scan is recognised by its sanitized content.
    A bundle that cannot be sanitized is a `ScannerError` too, and nothing
    is written or sent.

    Every bundle says which policy it passed, in `sanitization`. It is
    built saying it passed none, and the sanitizer writes its own statement
    as it sanitizes, so what a bundle says is what was done to it.
    """
    bundle = build_evidence_bundle(args, context, payload, identity)
    bundle["attributes"]["sanitization"] = sanitization_attribute()
    bundle = sanitized(bundle, context.get("sanitizer"))
    verify_bundle(bundle)
    return bundle


# The mode a bundle states where it has passed no sanitization policy,
# which a scan's bundle has only with RAIL_SANITIZE=off. The other mode and
# its members are `Sanitizer.statement`'s (app/scan/sanitize.py), which
# this module does not import to build a bundle.
SANITIZATION_NONE = "none"


def sanitization_attribute() -> dict[str, Any]:
    """The `sanitization` attribute of a bundle no policy has been applied
    to. With it a bundle that passed none is known for one, and a reader
    compares two bundles only where both say the same."""
    return _answered(
        {"mode": SANITIZATION_NONE}, "declared", authored_by="platform",
        method="RAIL_SANITIZE and the sanitization policy in force for the scan: the default policy "
               "(app/scan/sanitize.default.json), with RAIL_SANITIZE_POLICY_FILE, else /etc/rail/sanitize.json, "
               "laid over it",
    )


def sanitized(bundle: dict[str, Any], sanitizer: Any) -> dict[str, Any]:
    """`bundle`, version 1 or 2, as the policy leaves it; the bundle itself
    where sanitization is off (`sanitizer` is None). A bundle that cannot be
    sanitized is a `SanitizationError`, which is a `ScannerError`: with
    sanitization on, nothing leaves as it was."""
    if sanitizer is None:
        return bundle
    from scan_agent_environment import SanitizationError  # lazy: no cycle at load

    try:
        return sanitizer.bundle(bundle)
    except _sibling("sanitize").SanitizeError as exc:
        raise SanitizationError(f"evidence bundle not sanitized: {exc}") from exc


def try_build_verified_bundle(
    args: Any,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
    *,
    unsanitized_raises: bool = False,
) -> dict[str, Any] | None:
    """`build_verified_bundle`, reporting failure rather than raising.

    `scan_agent_environment.main()` has two independent consumers of this one
    bundle (the `--evidence-bundle-output` file, a RailDash POST) and needs to
    catch a build/verify failure once for both. It runs from the scan's
    `finally`, where raising would replace the error already unwinding, so it
    is caught here, symmetrically with `write_evidence_bundle`. (Run as a
    script, the scanner registers itself under its module name, so this lazy
    import is the class `main()` catches too — DR-197.)

    With `unsanitized_raises`, a bundle the sanitization policy could not
    pass is raised and not reported here: a collection's caller has to tell
    it from a scope's own failure, because it stops the whole collection.
    """
    from scan_agent_environment import SanitizationError, ScannerError  # lazy: no cycle at load

    try:
        return build_verified_bundle(args, context, payload, identity)
    except ScannerError as exc:
        if unsanitized_raises and isinstance(exc, SanitizationError):
            raise
        print(f"railmon scan: {exc}", file=sys.stderr)
        return None


# ── unchanged scans reuse the previous bundle (DR-157) ───────────────────────
# Every build mints a fresh `bundle_id` and `collected_at`, and RailDash keys
# an ASP on the exact bytes' digest, so an interval scan of an agent that did
# not change used to store a new ASP on every tick. The cache below lets a
# scan whose content (everything but those two envelope fields) matches this
# process's previous scan of the same scope reuse that scan's bundle whole:
# the file and the POST carry the same bytes as last time, RailDash answers
# `duplicate`, and nothing piles up. Re-sending (rather than skipping the
# POST) keeps a RailDash that was reset, or that pruned the row, current.
#
# Deriving `bundle_id` from the content alone would not do: `collected_at`
# still differs, and RailDash refuses a known `bundle_id` with different
# bytes (409). The reused bundle's `collected_at` is when this content was
# first collected.

_VOLATILE_ENVELOPE_KEYS = frozenset({"bundle_id", "collected_at"})
_previous_bundles: dict[tuple[Any, ...], tuple[str, dict[str, Any]]] = {}


# What only measures how much was watched (DR-296): the runtime source's
# window length and the traffic counts on each observed destination. They
# grow on every scan while the agent runs, so leaving them in the
# fingerprint would make every interval a new ASP. A change to anything
# else (a new host) is still a new bundle, which carries the counts and the
# window as they are then.
_COUNTED_DESTINATION_KEYS = frozenset({"count", "error_count"})


def _without_counts(node: Any) -> Any:
    if isinstance(node, list):
        return [_without_counts(item) for item in node]
    if not isinstance(node, dict):
        return node
    view: dict[str, Any] = {}
    for key, value in node.items():
        if key == "inputs_attempted" and isinstance(value, dict):
            value = {
                name: ({k: v for k, v in source.items() if k != "window_seconds"}
                       if isinstance(source, dict) else source)
                for name, source in value.items()
            }
        elif key == "observed_destinations" and isinstance(value, dict) and isinstance(value.get("value"), list):
            # The list is ordered by count, so the view is sorted as well:
            # two hosts trading places is no change either.
            items = [
                {k: v for k, v in item.items() if k not in _COUNTED_DESTINATION_KEYS}
                if isinstance(item, dict) else item
                for item in value["value"]
            ]
            value = {**value, "value": sorted(items, key=lambda item: json.dumps(item, sort_keys=True))}
        else:
            value = _without_counts(value)
        view[key] = value
    return view


def content_fingerprint(bundle: dict[str, Any]) -> str:
    """sha256 over the bundle minus `bundle_id` and `collected_at`, and
    minus the window length and destination counts (`_without_counts`)."""
    content = {key: value for key, value in bundle.items() if key not in _VOLATILE_ENVELOPE_KEYS}
    canonical = json.dumps(_without_counts(content), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def reuse_unchanged_bundle(bundle: dict[str, Any], agent_key: str | None = None) -> dict[str, Any]:
    """This process's previous bundle for the same scope when the content is
    unchanged, otherwise `bundle` (remembered for the next call).

    The scope is the bundle version, the host/sandbox pair and the RailDash
    agent key, so a multi-agent run's per-key bundles never stand in for one
    another.
    """
    scope = (bundle.get("bundle_version"), bundle.get("host_id"), bundle.get("sandbox_name"), agent_key)
    fingerprint = content_fingerprint(bundle)
    previous = _previous_bundles.get(scope)
    if previous is not None and previous[0] == fingerprint:
        print(
            f"[railmon scan] evidence bundle unchanged since {previous[1].get('collected_at')}; "
            f"reusing bundle_id={previous[1].get('bundle_id')}",
            file=sys.stderr,
        )
        return previous[1]
    _previous_bundles[scope] = (fingerprint, bundle)
    return bundle


def render_bundle_bytes(bundle: dict[str, Any], compact: bool) -> bytes:
    """The exact bytes `store_json` would write for this bundle.

    Shared here so a RailDash delivery POSTs precisely the bytes that would
    land in `--evidence-bundle-output` — the identical content digest
    RailDash's dedup-by-digest keys off, for the same `bundle` dict and
    `compact` flag.
    """
    from scan_agent_environment import render_json  # lazy: no cycle at load

    return (render_json(bundle, compact) + "\n").encode("utf-8")


def write_evidence_bundle(
    args: Any,
    context: dict[str, Any],
    payload: dict[str, Any],
    identity: dict[str, Any],
) -> bool:
    """Build, check and write the bundle, reporting failure rather than raising.

    It runs from a `finally`, so raising here would replace whatever error is
    already on its way out; the failure is still reported, and it still keeps
    a broken bundle from reaching a scorer.
    """
    from scan_agent_environment import ScannerError, store_json  # lazy: no cycle at load

    path = evidence_bundle_output_path(args)
    try:
        bundle = build_verified_bundle(args, context, payload, identity)
        store_json(path, bundle, args.compact)
    except ScannerError as exc:
        print(f"railmon scan: {exc}", file=sys.stderr)
        return False
    print(f"[railmon scan] evidence bundle: {path}", file=sys.stderr)
    return True
