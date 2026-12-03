"""The scanner and its sanitization policy (tools/scan/sanitize.py).

test_sanitize.py holds the rules on a bundle written by hand. These tests
hold the places the scanner meets them: the rule table against the
attributes the builders really emit, the one function every bundle passes on
its way out, a version 2 collection, and a whole scan run as a subprocess,
so what is asserted is what was written.

Stdlib only, like the scanner.
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCANNER_DIR = ROOT / "tools" / "scan"
SCANNER = SCANNER_DIR / "scan_agent_environment.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


scanner = _load("scan_agent_environment", SCANNER)
evidence_bundle = _load("evidence_bundle", SCANNER_DIR / "evidence_bundle.py")
sanitize = _load("sanitize", SCANNER_DIR / "sanitize.py")
composer = _load("compose_evidence_bundle_v2", SCANNER_DIR / "compose_evidence_bundle_v2.py")
COMPOSER = SCANNER_DIR / "compose_evidence_bundle_v2.py"

# The scanner's lazy imports must resolve to the objects above, for this
# file's run only (see test_agent_identity.py's note on the same pattern).
_PATCHED_MODULES = {
    "scan_agent_environment": scanner,
    "evidence_bundle": evidence_bundle,
    "sanitize": sanitize,
    "compose_evidence_bundle_v2": composer,
}
_saved_modules: dict[str, Any] = {}


def setUpModule() -> None:
    for name, module in _PATCHED_MODULES.items():
        _saved_modules[name] = sys.modules.get(name)
        sys.modules[name] = module


def tearDownModule() -> None:
    for name, original in _saved_modules.items():
        if original is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = original


# A key for these tests only.
KEY = "rail-sanitize-test-key"


def policy_bytes(**members) -> bytes:
    return json.dumps({"schema_version": "1.0", **members}).encode("utf-8")


# An operator's file that names a key of the host's own.
LOGIN_POLICY = policy_bytes(
    key_ref="env:RAIL_SANITIZE_KEY",
    classes={"account": "pseudonym", "path-user": "pseudonym"},
)
# An operator's file that has login names left as they are.
KEPT_POLICY = policy_bytes(classes={"account": "keep", "path-user": "keep"})
# What the default key is named by.
DEFAULT_KEY_ID = "ca36eea6"


def sanitizer(data: bytes = LOGIN_POLICY):
    return sanitize.Sanitizer(sanitize.parse_policy(data, {"RAIL_SANITIZE_KEY": KEY}, lambda _: None))


def default_sanitizer():
    """What a scan runs under with no setting at all: the default policy
    and the default key."""
    return sanitize.Sanitizer(sanitize.parse_policy(None, {}, lambda _: None))


def build_args() -> Namespace:
    return Namespace(config_path=[], mcp_config=[], evidence_bundle_output=None, compact=False)


def docker_context(**overrides) -> dict:
    base = {
        "mode": "docker",
        "env": {},
        "hostname": "build-host-01",
        "image": "sha256:deadbeef",
        "container_name": "agent-container",
        "container_id": "cid",
        "proc1_cmdline": "",
        "docker_inspect": {
            "Image": "sha256:deadbeef",
            "HostConfig": {
                "Privileged": False,
                "CapAdd": [],
                "Binds": ["/home/alice/project:/workspace:rw", "/home/alice/notes:/home/alice/notes:ro",
                          "/var/run/docker.sock:/var/run/docker.sock"],
            },
            "Config": {
                "User": "alice",
                "Labels": {"com.docker.compose.project": "rail", "com.docker.compose.service": "agent"},
            },
        },
    }
    base.update(overrides)
    return base


def self_context(**overrides) -> dict:
    base = {
        "mode": "self",
        "env": {},
        "hostname": "build-host-01",
        "image": None,
        "container_name": None,
        "container_id": None,
        "proc1_cmdline": "",
        "docker_inspect": None,
    }
    base.update(overrides)
    return base


def payload(owner: str = "alice@corp.example", owner_source: str = "git user.email") -> dict:
    return {
        "host_id": "h-1",
        "sandbox_name": "agent-container",
        "type": "personal",
        "owner": owner,
        "environment": {
            "llm_provider": "anthropic",
            "sandbox_type": "docker",
            "user_info": {
                "owner": owner, "owner_source": owner_source,
                "username": "alice", "uid": 1000, "gid": 1000, "home": "/home/alice",
                "git_user_name": "Alice Example", "git_user_email": "alice@corp.example",
                "container_username": "alice", "container_uid": "1000", "container_gid": "1000",
            },
            "system_info": {
                "os": "linux", "arch": "x86_64", "hostname": "build-host-01",
                "capture_files": ["/home/alice/captures/a.jsonl"],
                "process": {"cwd": "/home/alice/project", "pid": 4021},
                "container": {"is_container": True, "name": "agent-container"},
            },
        },
    }


def identity() -> dict:
    return {
        "host_id": "h-1",
        "host_id_source": "container_env",
        "sandbox_name": "agent-container",
        "sandbox_name_source": "container_name",
        "host_class": "container",
        "registration_status": "unregistered",
        "mcp_servers": [],
        "observed_reach": None,
    }


def identity_with_tools() -> dict:
    """An identity with one MCP server's tools on it, as a scan leaves them:
    the server was read from a config file outside the agent's HOME, which
    `config_origin` names by its whole path."""
    source = scanner.config_origin(Path("/home/alice/project/.mcp.json"), "/home/node")
    server = scanner.tool_schema_server(
        "delivery", source, ["https://mcp.corp.example/mcp"], "reached",
        [{"name": "track_package", "description": "Looks a parcel up.", "inputSchema": {"type": "object"}}],
        False,
    )
    return {**identity(), "tool_schemas": scanner.cap_tool_schemas([server])}


def strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from strings(item)
    elif isinstance(node, dict):
        for key, item in node.items():
            yield key
            yield from strings(item)


_VOLATILE = ("bundle_id", "collected_at")


def stable(bundle: dict) -> dict:
    """A bundle without the two envelope members every build mints afresh."""
    return {key: value for key, value in bundle.items() if key not in _VOLATILE}


class RuleTableCoverageTest(unittest.TestCase):
    """Names only. What each attribute's members hold is the leak tests'."""

    def emitted(self) -> set[str]:
        names: set[str] = set()
        for context in (docker_context(), self_context()):
            # As a bundle leaves: the builders' attributes and the statement
            # `build_verified_bundle` adds to them.
            bundle = evidence_bundle.build_verified_bundle(build_args(), context, payload(), identity())
            names |= set(bundle["attributes"])
        names |= set(evidence_bundle.registration_attributes(payload()))
        return names

    def test_every_attribute_a_builder_emits_has_a_rule_and_no_rule_is_left_over(self):
        # A new attribute without a rule fails here before it fails a scan,
        # and a rule for an attribute that is gone is found too.
        self.assertEqual(set(sanitize.RULES), self.emitted())

    def test_a_bundle_carries_the_41_attributes_of_the_pack(self):
        # If this number moves, the pack moved, and the table has a row to add.
        self.assertEqual(len(self.emitted()), 41)


class BuildVerifiedBundleTest(unittest.TestCase):
    """`build_verified_bundle` is the one function a bundle passes before the
    file, RailDash and rail-center get it."""

    def build(self, context: dict, **payload_overrides) -> dict:
        return evidence_bundle.build_verified_bundle(
            build_args(), context, payload(**payload_overrides), identity())

    def test_without_a_sanitizer_the_bundle_is_what_the_builder_made_and_says_so(self):
        for context in (docker_context(), docker_context(sanitizer=None)):
            with self.subTest(sorted(context)):
                built = evidence_bundle.build_evidence_bundle(build_args(), context, payload(), identity())
                out = stable(self.build(context))
                statement = out["attributes"].pop("sanitization")
                self.assertEqual(out, stable(built))
                self.assertEqual(statement["value"], {"mode": "none"})
                self.assertEqual(
                    (statement["status"], statement["tier"], statement["authored_by"]),
                    ("ANSWERED", "declared", "platform"),
                )

    def test_a_sanitized_bundle_says_which_policy_it_passed_and_under_which_key(self):
        out = self.build(docker_context(sanitizer=sanitizer()))
        self.assertEqual(out["attributes"]["sanitization"]["value"], {
            "mode": "policy",
            "policy_version": sanitizer().policy.policy_version,
            "key_id": sanitize.key_id(KEY.encode()),
        })
        # No class is replaced where login names are kept, so no key is named.
        kept = self.build(docker_context(sanitizer=sanitizer(KEPT_POLICY)))
        self.assertEqual(sorted(kept["attributes"]["sanitization"]["value"]), ["mode", "policy_version"])
        for bundle in (out, kept):
            for text in strings(bundle):
                self.assertNotIn(KEY, text)

    def test_with_no_setting_a_bundle_names_the_default_policy_and_the_public_key(self):
        out = self.build(docker_context(sanitizer=default_sanitizer()))
        self.assertEqual(out["attributes"]["sanitization"]["value"], {
            "mode": "policy",
            "policy_version": default_sanitizer().policy.policy_version,
            "key_id": DEFAULT_KEY_ID,
        })

    def test_the_statement_is_static_and_said_for_the_sandbox(self):
        self.assertNotIn("sanitization", evidence_bundle.DYNAMIC_ATTRIBUTES)
        self.assertIn("sanitization", composer.SANDBOX_ATTRIBUTES)

    def test_the_scanner_and_the_sanitizer_spell_no_policy_alike(self):
        # The scanner writes it without loading the sanitizer's module.
        self.assertEqual(evidence_bundle.SANITIZATION_NONE, sanitize.MODE_NONE)

    def test_where_login_names_are_kept_only_a_persons_identity_goes(self):
        raw = self.build(docker_context())
        out = self.build(docker_context(sanitizer=sanitizer(KEPT_POLICY)))
        for text in strings(out):
            self.assertNotIn("Alice Example", text)
            self.assertNotIn("alice@corp.example", text)
        expected = stable(raw)
        user_info = expected["attributes"]["user_info"]["value"]
        user_info.update(git_user_name="[redacted:person]", git_user_email="[redacted:person]",
                         owner="[redacted:person]")
        expected["attributes"]["owner"]["value"]["owner"] = "[redacted:person]"
        # And the scanner names the two sources it reads under a policy.
        expected["attributes"]["owner"]["method"] = "--owner, RAIL_OWNER, first set wins"
        expected["attributes"]["sanitization"]["value"] = sanitizer(KEPT_POLICY).statement()
        self.assertEqual(stable(out), expected)

    def test_with_no_setting_only_the_classes_of_the_default_policy_go(self):
        # The default case: no policy file and no key. What was collected
        # holds the name only in home paths and in the members set below.
        # It is built from a folder under no home directory: the builder
        # quotes the config paths it looked at below the working directory,
        # and a checkout under one would add a second name to the fixture.
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as elsewhere:
            os.chdir(elsewhere)
            try:
                raw = self.build(docker_context())
                out = self.build(docker_context(sanitizer=default_sanitizer()))
            finally:
                os.chdir(here)
        for text in strings(out):
            self.assertNotIn("alice", text.lower())
        account = sanitize.pseudonym(sanitize.DEFAULT_KEY, "account", "alice")
        segment = sanitize.pseudonym(sanitize.DEFAULT_KEY, "path-user", "alice")
        # `/home/node` is one of the config roots the scanner says it looked
        # in: the user of OpenClaw's image is a user segment like any other.
        node = sanitize.pseudonym(sanitize.DEFAULT_KEY, "path-user", "node")
        expected = json.loads(
            json.dumps(stable(raw))
            .replace("/home/alice", f"/home/{segment}")
            .replace("/home/node", f"/home/{node}"))
        attributes = expected["attributes"]
        attributes["user_info"]["value"].update(
            username=account, container_username=account,
            git_user_name="[redacted:person]", git_user_email="[redacted:person]", owner="[redacted:person]")
        attributes["owner"]["value"]["owner"] = "[redacted:person]"
        attributes["owner"]["method"] = "--owner, RAIL_OWNER, first set wins"
        attributes["user"]["value"] = account
        attributes["sanitization"]["value"] = default_sanitizer().statement()
        self.assertEqual(stable(out), expected)

    def test_with_the_login_classes_replaced_the_name_is_in_no_member(self):
        for name, key, loaded in (("a key of the host's own", KEY.encode(), sanitizer()),
                                  ("the default key", sanitize.DEFAULT_KEY, default_sanitizer())):
            with self.subTest(name):
                out = self.build(docker_context(sanitizer=loaded))
                for text in strings(out):
                    self.assertNotIn("alice", text.lower())
                account = sanitize.pseudonym(key, "account", "alice")
                segment = sanitize.pseudonym(key, "path-user", "alice")
                attributes = out["attributes"]
                self.assertEqual(attributes["user"]["value"], account)
                self.assertEqual(attributes["user_info"]["value"]["home"], f"/home/{segment}")
                self.assertEqual(
                    [(mount["source"], mount["target"]) for mount in attributes["mounts"]["value"]],
                    [(f"/home/{segment}/project", "/workspace"),
                     (f"/home/{segment}/notes", f"/home/{segment}/notes"),
                     ("/var/run/docker.sock", "/var/run/docker.sock")],
                )
                self.assertEqual(attributes["agent_instance"]["value"]["process"]["cwd"],
                                 f"/home/{segment}/project")

    def test_the_file_a_tool_schema_was_read_from_passes_the_path_rule(self):
        def tool_schemas(context: dict) -> dict:
            bundle = evidence_bundle.build_verified_bundle(build_args(), context, payload(), identity_with_tools())
            return bundle["attributes"]["tool_schemas"]

        raw = tool_schemas(docker_context())
        self.assertEqual(raw["value"][0]["source"], "/home/alice/project/.mcp.json")
        # Where login names are kept nothing of it changes.
        self.assertEqual(tool_schemas(docker_context(sanitizer=sanitizer(KEPT_POLICY))), raw)
        out = tool_schemas(docker_context(sanitizer=sanitizer()))
        segment = sanitize.pseudonym(KEY.encode(), "path-user", "alice")
        self.assertEqual(out["value"][0]["source"], f"/home/{segment}/project/.mcp.json")
        # The tools keep the digest that was taken of them.
        self.assertEqual(out["value"][0]["tools"], raw["value"][0]["tools"])

    def test_the_labels_a_bundle_is_filed_under_are_never_changed(self):
        raw = self.build(docker_context())
        out = self.build(docker_context(sanitizer=sanitizer()))
        for key in ("bundle_version", "host_id", "sandbox_name", "rule_pack_version", "inputs_attempted"):
            with self.subTest(key):
                self.assertEqual(out[key], raw[key])
        for name in ("container_identity", "deployment", "agent_type", "sandbox_type", "image_digest"):
            with self.subTest(name):
                self.assertEqual(out["attributes"][name], raw["attributes"][name])
        self.assertEqual(out["attributes"]["agent_instance"]["value"]["hostname"], "build-host-01")

    def test_the_sanitized_bundle_keeps_the_contract(self):
        # `build_verified_bundle` checked it; said again against the schema's
        # own check, since this is what RailDash and rail-center validate.
        for loaded in (sanitizer(KEPT_POLICY), sanitizer(), default_sanitizer()):
            out = self.build(docker_context(sanitizer=loaded))
            self.assertEqual(evidence_bundle.contract_problems(out), [])

    def test_sanitizing_what_was_built_again_changes_nothing(self):
        out = self.build(docker_context(sanitizer=sanitizer()))
        self.assertEqual(sanitizer().bundle(out), out)

    def test_an_unchanged_scan_is_still_recognised_as_unchanged(self):
        # The fingerprint is taken over the sanitized content, which is the
        # same for the same input and key.
        first = self.build(docker_context(sanitizer=sanitizer()))
        second = self.build(docker_context(sanitizer=sanitizer()))
        self.assertEqual(evidence_bundle.content_fingerprint(first),
                         evidence_bundle.content_fingerprint(second))

    def test_a_bundle_that_cannot_be_sanitized_is_a_scanner_error(self):
        class Broken:
            def bundle(self, _bundle):
                raise sanitize.SanitizeError("no rule for the attribute 'something_new'")

        with self.assertRaises(scanner.ScannerError) as refused:
            self.build(docker_context(sanitizer=Broken()))
        self.assertIn("something_new", str(refused.exception))


def raw_source() -> dict:
    """A version 1 bundle as a scan writes it with sanitization off:
    nothing in it is sanitized, and it says so."""
    return evidence_bundle.build_verified_bundle(build_args(), docker_context(), payload(), identity())


def raw_collection() -> dict:
    """A version 2 collection of two agents, composed from bundles no policy
    has touched, so every value a scan reads is in it."""
    return composer.compose("h-1", "agent-container", {"executor": raw_source(), "planner": raw_source()})


class V2CollectionTest(unittest.TestCase):
    """A version 2 collection has a sandbox scope and one scope for each
    agent. Each is under the rules of a version 1 bundle."""

    def test_with_sanitization_off_the_collection_is_returned_as_it_is(self):
        collection = raw_collection()
        self.assertIs(evidence_bundle.sanitized(collection, None), collection)

    def test_the_fixture_under_test_holds_the_name_in_both_kinds_of_scope(self):
        # What the tests below assert is gone has to be there to begin with.
        collection = raw_collection()
        self.assertIn("/home/alice/project", [m["source"] for m in collection["sandbox"]["attributes"]["mounts"]["value"]])
        for agent in collection["agents"]:
            self.assertEqual(agent["attributes"]["user_info"]["value"]["username"], "alice")

    def test_where_login_names_are_kept_only_a_persons_identity_goes_from_each_scope(self):
        raw = raw_collection()
        out = evidence_bundle.sanitized(copy.deepcopy(raw), sanitizer(KEPT_POLICY))
        for text in strings(out):
            self.assertNotIn("Alice Example", text)
            self.assertNotIn("alice@corp.example", text)
        expected = copy.deepcopy(raw)
        for agent in expected["agents"]:
            agent["attributes"]["user_info"]["value"].update(
                git_user_name="[redacted:person]", git_user_email="[redacted:person]",
                owner="[redacted:person]")
            agent["attributes"]["owner"]["value"]["owner"] = "[redacted:person]"
        expected["sandbox"]["attributes"]["sanitization"]["value"] = sanitizer(KEPT_POLICY).statement()
        self.assertEqual(out, expected)

    def test_the_collection_says_once_for_the_sandbox_which_policy_it_passed(self):
        raw = raw_collection()
        self.assertEqual(raw["sandbox"]["attributes"]["sanitization"]["value"], {"mode": "none"})
        out = evidence_bundle.sanitized(raw, sanitizer())
        self.assertEqual(out["sandbox"]["attributes"]["sanitization"]["value"], sanitizer().statement())
        for agent in out["agents"]:
            self.assertNotIn("sanitization", agent["attributes"])

    def test_a_collection_that_passed_another_policy_is_not_passed_through_this_one(self):
        other = evidence_bundle.sanitized(raw_collection(), sanitizer(KEPT_POLICY))
        with self.assertRaises(scanner.ScannerError) as refused:
            evidence_bundle.sanitized(other, sanitizer())
        self.assertIn("another sanitization policy", str(refused.exception))

    def test_with_the_login_classes_replaced_the_name_is_in_no_scope(self):
        for name, key, loaded in (("a key of the host's own", KEY.encode(), sanitizer()),
                                  ("the default key", sanitize.DEFAULT_KEY, default_sanitizer())):
            with self.subTest(name):
                out = evidence_bundle.sanitized(raw_collection(), loaded)
                for text in strings(out):
                    self.assertNotIn("alice", text.lower())
                segment = sanitize.pseudonym(key, "path-user", "alice")
                self.assertEqual(
                    [(mount["source"], mount["target"])
                     for mount in out["sandbox"]["attributes"]["mounts"]["value"]],
                    [(f"/home/{segment}/project", "/workspace"),
                     (f"/home/{segment}/notes", f"/home/{segment}/notes"),
                     ("/var/run/docker.sock", "/var/run/docker.sock")],
                )
                account = sanitize.pseudonym(key, "account", "alice")
                for agent in out["agents"]:
                    self.assertEqual(agent["attributes"]["user_info"]["value"]["username"], account)
                    self.assertEqual(agent["attributes"]["user_info"]["value"]["home"], f"/home/{segment}")

    def test_the_labels_and_the_shape_stay_and_the_contract_holds(self):
        raw = raw_collection()
        out = evidence_bundle.sanitized(copy.deepcopy(raw), sanitizer())
        for key in ("bundle_version", "bundle_id", "host_id", "sandbox_name", "rule_pack_version", "attestations"):
            with self.subTest(key):
                self.assertEqual(out[key], raw[key])
        self.assertEqual(out["sandbox"]["inputs_attempted"], raw["sandbox"]["inputs_attempted"])
        self.assertEqual(sorted(out["sandbox"]["attributes"]), sorted(raw["sandbox"]["attributes"]))
        for before, after in zip(raw["agents"], out["agents"]):
            for key in ("agent_key", "discovery_status", "inputs_attempted"):
                self.assertEqual(after[key], before[key])
            self.assertEqual(sorted(after["attributes"]), sorted(before["attributes"]))
        # The members a reader takes the window from are the scanner's own.
        self.assertEqual(out["sandbox"]["attributes"]["observed_file_access"].get("window"),
                         raw["sandbox"]["attributes"]["observed_file_access"].get("window"))
        evidence_bundle.verify_bundle_v2(out)
        self.assertEqual(sanitizer().bundle(out), out)

    def test_a_scope_with_an_attribute_no_rule_names_stops_the_collection(self):
        collection = raw_collection()
        collection["agents"][0]["attributes"]["something_new"] = {"status": "ANSWERED", "value": "x"}
        with self.assertRaises(scanner.ScannerError) as refused:
            evidence_bundle.sanitized(collection, sanitizer())
        self.assertIn("something_new", str(refused.exception))


class DeliverV2CollectionTest(unittest.TestCase):
    """The scanner's own way out for a version 2 collection. The scopes it is
    handed here are raw on purpose: whatever they hold, what is written has
    passed the policy."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.bundle = Path(self._dir.name) / "bundle.json"

    def deliver(self, loaded) -> tuple:
        source = raw_source()
        entries = [{
            "agent_key": "executor",
            "discovery_status": "available",
            "inputs_attempted": source["inputs_attempted"],
            "attributes": composer.agent_scoped_attributes(source["attributes"]),
        }]
        args = Namespace(register=False, no_evidence_bundle=False, compact=False,
                         evidence_bundle_output=str(self.bundle))
        with mock.patch.object(scanner, "load_sanitizer", loaded), \
                mock.patch.object(scanner, "configured_raildash_url", return_value=None), \
                mock.patch.object(scanner, "_delivering"), \
                mock.patch.object(evidence_bundle, "reuse_unchanged_bundle", side_effect=lambda bundle: bundle), \
                contextlib.redirect_stderr(io.StringIO()):
            return scanner._deliver_v2_collection(args, source, entries)

    def test_with_sanitization_off_what_is_written_is_what_was_collected(self):
        self.assertEqual(self.deliver(lambda: None)[0], 0)
        written = json.loads(self.bundle.read_text(encoding="utf-8"))
        self.assertEqual(written["agents"][0]["attributes"]["user_info"]["value"]["username"], "alice")
        self.assertEqual(written["sandbox"]["attributes"]["sanitization"]["value"], {"mode": "none"})

    def test_under_a_policy_what_is_written_has_passed_it_and_says_so(self):
        self.assertEqual(self.deliver(sanitizer)[0], 0)
        written = json.loads(self.bundle.read_text(encoding="utf-8"))
        self.assertEqual(written["bundle_version"], 2)
        for text in strings(written):
            self.assertNotIn("alice", text.lower())
        self.assertEqual(written["sandbox"]["attributes"]["sanitization"]["value"], sanitizer().statement())

    def test_a_policy_that_cannot_be_used_stops_the_collection_with_nothing_written(self):
        def refuse():
            raise scanner.ScannerError("sanitization policy: typo.json: cannot be read")

        self.assertEqual(self.deliver(refuse), (2, False, {}))
        self.assertFalse(self.bundle.exists())


class ComposeCommandTest(unittest.TestCase):
    """compose_evidence_bundle_v2.py run as a script, on bundles written
    with sanitization off."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.output = self.dir / "collection.json"
        for key in ("executor", "planner"):
            (self.dir / f"{key}.json").write_text(json.dumps(raw_source()), encoding="utf-8")

    def compose(self, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(COMPOSER), "--host-id", "h-1", "--sandbox-name", "agent-container",
             "--agent", f"executor={self.dir / 'executor.json'}",
             "--agent", f"planner={self.dir / 'planner.json'}", "--output", str(self.output)],
            cwd=self.dir, env={"PATH": os.environ.get("PATH", ""), "RAIL_SANITIZE_KEY": KEY, **env},
            capture_output=True, text=True, timeout=60,
        )

    def test_with_a_policy_in_force_what_is_composed_passes_it(self):
        policy = self.dir / "sanitize.json"
        policy.write_bytes(LOGIN_POLICY)
        result = self.compose(RAIL_SANITIZE_POLICY_FILE=str(policy))
        self.assertEqual(result.returncode, 0, result.stderr)
        collection = json.loads(self.output.read_text(encoding="utf-8"))
        for text in strings(collection):
            self.assertNotIn("alice", text.lower())
        self.assertEqual(collection["sandbox"]["attributes"]["sanitization"]["value"], sanitizer().statement())

    def test_with_no_setting_what_is_composed_passes_the_default_policy(self):
        result = self.compose(RAIL_SANITIZE_KEY="")
        self.assertEqual(result.returncode, 0, result.stderr)
        collection = json.loads(self.output.read_text(encoding="utf-8"))
        for text in strings(collection):
            self.assertNotIn("alice", text.lower())
        self.assertEqual(collection["sandbox"]["attributes"]["sanitization"]["value"],
                         default_sanitizer().statement())
        self.assertIn(f"sanitization is on; policy: the default policy; "
                      f"key: the default key, which is public (key_id {DEFAULT_KEY_ID})", result.stderr)

    def test_with_sanitization_off_it_composes_what_it_was_given(self):
        result = self.compose(RAIL_SANITIZE="off")
        self.assertEqual(result.returncode, 0, result.stderr)
        collection = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(collection["agents"][0]["attributes"]["user_info"]["value"]["username"], "alice")
        self.assertEqual(collection["sandbox"]["attributes"]["sanitization"]["value"], {"mode": "none"})
        self.assertIn("sanitization is off (RAIL_SANITIZE=off)", result.stderr)

    def test_a_switch_that_is_neither_on_nor_off_stops_it_with_nothing_written(self):
        result = self.compose(RAIL_SANITIZE="disabled")
        self.assertEqual(result.returncode, 2)
        self.assertIn("RAIL_SANITIZE must be on, off or not set", result.stderr)
        self.assertFalse(self.output.exists())

    def test_sources_that_passed_another_policy_are_refused_with_nothing_written(self):
        # Written where login names are kept, composed where they are
        # replaced: the sources' statement is not this policy's.
        for key in ("executor", "planner"):
            source = sanitizer(KEPT_POLICY).bundle(raw_source())
            (self.dir / f"{key}.json").write_text(json.dumps(source), encoding="utf-8")
        policy = self.dir / "sanitize.json"
        policy.write_bytes(LOGIN_POLICY)
        result = self.compose(RAIL_SANITIZE_POLICY_FILE=str(policy))
        self.assertEqual(result.returncode, 2)
        self.assertIn("another sanitization policy", result.stderr)
        self.assertFalse(self.output.exists())

    def test_a_named_policy_file_that_is_missing_stops_it_with_nothing_written(self):
        result = self.compose(RAIL_SANITIZE_POLICY_FILE=str(self.dir / "typo.json"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("sanitization", result.stderr)
        self.assertFalse(self.output.exists())


class OwnerTest(unittest.TestCase):
    ENV = {"GIT_AUTHOR_EMAIL": "alice@corp.example", "USER": "alice", "LOGNAME": "alice"}

    def test_with_sanitization_off_the_owner_falls_back_as_before(self):
        with mock.patch.object(scanner, "git_config_value", return_value=None):
            self.assertEqual(scanner.detect_owner(dict(self.ENV)), ("alice@corp.example", "GIT_AUTHOR_EMAIL"))

    def test_with_sanitization_on_only_what_the_operator_set_is_read(self):
        with mock.patch.object(scanner, "git_config_value", return_value="alice@corp.example"):
            self.assertEqual(scanner.detect_owner(dict(self.ENV), sanitized=True), ("unknown", "fallback"))
            self.assertEqual(
                scanner.detect_owner({**self.ENV, "RAIL_OWNER": "platform-team"}, sanitized=True),
                ("platform-team", "RAIL_OWNER"),
            )
            self.assertEqual(
                scanner.detect_owner(dict(self.ENV), "platform-team", sanitized=True),
                ("platform-team", "cli"),
            )


    def test_with_sanitization_on_the_attribute_names_only_the_sources_that_are_read(self):
        for owner in ("platform-team", "unknown"):
            with self.subTest(owner):
                plain = evidence_bundle.registration_attributes(payload(owner, "RAIL_OWNER"))["owner"]
                under = evidence_bundle.registration_attributes(payload(owner, "RAIL_OWNER"), sanitized=True)["owner"]
                self.assertIn("LOGNAME", " ".join(strings(plain)))
                words = " ".join(strings(under))
                self.assertIn("--owner, RAIL_OWNER", words)
                for source in ("GIT_AUTHOR_EMAIL", "git user.email", "USER", "LOGNAME"):
                    self.assertNotIn(source, words)


def opened(path: str) -> str:
    """One filesnoop line: a file read by a process in the sandbox."""
    return json.dumps({"timestamp_ns": 1, "kind": "open", "pid": 7, "tid": 7, "host_pid": 7,
                       "uid": 0, "comm": "py", "path": path, "read": True, "write": False,
                       "exec": False, "creat": False, "trunc": False, "append": False,
                       "dev": "0:1", "ino": 2})


FILES_START = json.dumps({"kind": "start", "time": "2026-12-03T08:00:00Z", "every": 0})
# Within the schema's 1024 characters as it was opened, and past them once a
# two-character user segment is a 38-character marker.
LONG_PATH = "/home/al/" + "d/" * 495 + "x.txt"
SHORT_PATH = "/home/al/notes.md"
AL = sanitize.pseudonym(KEY.encode(), "path-user", "al")


class PathRoomTest(unittest.TestCase):
    """The schema bounds a path at 1024 characters in the bundle that leaves,
    and a marker is longer than a short login name. So a builder that bounds
    a path bounds it lower by the policy's `path_growth`: a path that would
    pass the bound once sanitized is counted as one the list cannot name, as
    a longer one always was, and the bundle passes its own check."""

    LINES = [FILES_START, opened(LONG_PATH), opened(SHORT_PATH)]

    def room(self) -> int:
        return scanner.FILE_PATH_MAX - scanner.path_growth({"sanitizer": sanitizer()})

    def test_the_room_is_the_policys_and_none_with_sanitization_off(self):
        self.assertEqual(scanner.path_growth({}), 0)
        self.assertEqual(scanner.path_growth({"sanitizer": None}), 0)
        # Where login names are kept a path is as it was.
        self.assertEqual(scanner.path_growth({"sanitizer": sanitizer(KEPT_POLICY)}), 0)
        self.assertEqual(scanner.path_growth({"sanitizer": sanitizer()}), len(AL) - 1)
        # The default policy replaces the segment, by a marker as long.
        self.assertEqual(scanner.path_growth({"sanitizer": default_sanitizer()}), len(AL) - 1)

    def test_a_path_too_long_once_sanitized_is_counted_and_not_listed(self):
        self.assertEqual(len(LONG_PATH), 1004)
        whole = scanner.summarize_file_access(self.LINES)
        self.assertEqual(([entry["path"] for entry in whole["files"]], whole["unnamed"]),
                         ([LONG_PATH, SHORT_PATH], 0))
        bounded = scanner.summarize_file_access(self.LINES, path_max=self.room())
        self.assertEqual(([entry["path"] for entry in bounded["files"]], bounded["unnamed"]),
                         ([SHORT_PATH], 1))

    def test_the_bundle_built_with_the_room_passes_its_check_and_says_a_file_is_missing(self):
        context = self_context(sanitizer=sanitizer())

        def build(path_max: int) -> dict:
            files = scanner.summarize_file_access(self.LINES, path_max=path_max)
            return evidence_bundle.build_verified_bundle(
                build_args(), context, payload(), {**identity(), "observed_file_access": files})

        # Listed at the schema's own bound, the sanitized path is past it.
        with self.assertRaises(scanner.ScannerError) as refused:
            build(scanner.FILE_PATH_MAX)
        self.assertIn("exceeds 1024 characters", str(refused.exception))
        field = build(self.room())["attributes"]["observed_file_access"]
        self.assertEqual(field["status"], "PARTIAL")
        self.assertEqual([entry["path"] for entry in field["value"]], [f"/home/{AL}/notes.md"])
        self.assertIn("longer than the cap", field["note"])

    def test_a_binarys_path_in_the_allow_list_keeps_the_same_room(self):
        egress = evidence_bundle._sibling("egress_containment")
        long_binary = "/home/al/" + "b" * 995
        view = {"policy": {"network_policies": {"r": {
            "endpoints": [{"host": "api.example", "port": 443}],
            "binaries": [{"path": long_binary}, {"path": "/usr/bin/curl"}],
        }}}}
        entries, _, cut = egress.allow_list_entries(view)
        self.assertEqual((entries[0]["binaries"], cut), ([long_binary, "/usr/bin/curl"], False))
        entries, _, cut = egress.allow_list_entries(view, self.room())
        self.assertEqual((entries[0]["binaries"], cut), (["/usr/bin/curl"], True))

    def test_the_bundle_builder_hands_the_allow_list_the_policys_room(self):
        egress = evidence_bundle._sibling("egress_containment")
        for loaded, growth in ((None, 0), (sanitizer(), len(AL) - 1)):
            with self.subTest(growth), \
                    mock.patch.object(egress, "classify", return_value=("FAILED", None)) as classify:
                evidence_bundle.build_evidence_bundle(
                    build_args(), docker_context(sanitizer=loaded, egress_inputs={"now": 0.0}),
                    payload(), identity())
            self.assertEqual(classify.call_args.args[1], {"now": 0.0, "path_growth": growth})


class CollectionRunTest(unittest.TestCase):
    """A manifest run: one scan for the sandbox and one for each agent, put
    together into one version 2 collection (`run_one_collection`). Only the
    scan itself and the manifest are stood in for."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.bundle = self.dir / "bundle.json"
        self.lookup_file = self.dir / "sanitize-lookup.jsonl"
        self.scans = 0

    def loaded(self):
        return sanitizer(policy_bytes(
            key_ref="env:RAIL_SANITIZE_KEY", lookup_file=str(self.lookup_file),
            classes={"account": "pseudonym", "path-user": "pseudonym"}))

    def run_collection(self) -> tuple[int, str]:
        def scan(_args):
            self.scans += 1
            return self_context(sanitizer=self.loaded()), payload(), identity()

        args = scanner.make_parser().parse_args([
            "--target-manifest", "/manifest.yaml", "--host-id", "h-1", "--sandbox-name", "agent-container",
            "--no-feature-file", "--evidence-bundle-output", str(self.bundle), "--compact",
        ])
        targets = [{"agent_key": "planner", "status": "available", "config_roots": [str(self.dir)]},
                   {"agent_key": "executor", "status": "available", "config_roots": [str(self.dir)]}]
        said = io.StringIO()
        with mock.patch.object(scanner, "scan", side_effect=scan), \
                mock.patch.object(scanner, "resolve_targets", return_value=targets), \
                mock.patch.object(scanner, "load_sanitizer", self.loaded), \
                mock.patch.object(scanner, "configured_raildash_url", return_value=None), \
                mock.patch.object(evidence_bundle, "reuse_unchanged_bundle", side_effect=lambda bundle: bundle), \
                contextlib.redirect_stderr(said), contextlib.redirect_stdout(io.StringIO()):
            return scanner.run_one_collection(args), said.getvalue()

    def test_under_a_policy_the_collection_written_has_passed_it(self):
        code, said = self.run_collection()
        self.assertEqual(code, 0, said)
        written = json.loads(self.bundle.read_text(encoding="utf-8"))
        self.assertEqual([agent["agent_key"] for agent in written["agents"]], ["executor", "planner"])
        for text in strings(written):
            self.assertNotIn("alice", text.lower())

    def test_scopes_the_policy_could_not_pass_are_not_sent_as_failed_ones(self):
        # The lookup file is one another user can read, so no scope can be
        # sanitized. Each would stand FAILED in a collection the policy has
        # nothing to refuse in, and that collection would be written.
        self.lookup_file.write_bytes(b"")
        os.chmod(self.lookup_file, 0o644)
        code, said = self.run_collection()
        self.assertEqual(code, 2)
        self.assertFalse(self.bundle.exists())
        self.assertIn("lookup file", said)
        self.assertIn("no evidence bundle v2 is written or sent", said)
        self.assertEqual(self.lookup_file.read_bytes(), b"")
        # The sandbox and both agents were still scanned.
        self.assertEqual(self.scans, 3)


class LoadSanitizerTest(unittest.TestCase):
    def test_sanitization_off_is_no_sanitizer(self):
        with mock.patch.object(sanitize, "load_policy", return_value=None):
            self.assertIsNone(scanner.load_sanitizer())
        with mock.patch.dict(os.environ, {"RAIL_SANITIZE": "off"}):
            self.assertIsNone(scanner.load_sanitizer())

    def test_a_policy_is_a_sanitizer_holding_it(self):
        policy = sanitize.parse_policy(policy_bytes(), {}, lambda _: None)
        with mock.patch.object(sanitize, "load_policy", return_value=policy):
            self.assertIs(scanner.load_sanitizer().policy, policy)

    def test_the_policy_is_read_from_the_scanners_own_environment(self):
        # Never the scanned process's: what an agent could set, it could
        # turn off.
        with mock.patch.object(sanitize, "load_policy", return_value=None) as load:
            scanner.load_sanitizer()
        load.assert_called_once_with(os.environ)

    def test_a_policy_that_cannot_be_used_stops_the_scan(self):
        error = sanitize.PolicyError("/etc/rail/sanitize.json: classes.credential: must be one of remove")
        with mock.patch.object(sanitize, "load_policy", side_effect=error):
            with self.assertRaises(scanner.ScannerError) as refused:
                scanner.load_sanitizer()
        self.assertIn("classes.credential", str(refused.exception))

    def test_a_switch_that_is_neither_on_nor_off_stops_the_scan(self):
        with mock.patch.dict(os.environ, {"RAIL_SANITIZE": "disabled"}):
            with self.assertRaises(scanner.ScannerError) as refused:
                scanner.load_sanitizer()
        self.assertIn("RAIL_SANITIZE must be on, off or not set", str(refused.exception))


class ScanProcessTest(unittest.TestCase):
    """The real scanner, run as a process on this machine, with the user it
    reports set by the environment it is given."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.bundle = self.dir / "bundle.json"

    def scan(self, *extra: str, policy: bytes | None = None, policy_path: str | None = None,
             **env: str) -> subprocess.CompletedProcess:
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "USER": "alice", "LOGNAME": "alice", "HOME": "/home/alice",
            "GIT_AUTHOR_EMAIL": "alice@corp.example",
            "RAIL_SANITIZE_KEY": KEY,
            **env,
        }
        if policy is not None:
            policy_path = str(self.dir / "sanitize.json")
            Path(policy_path).write_bytes(policy)
        if policy_path is not None:
            environment["RAIL_SANITIZE_POLICY_FILE"] = policy_path
        return subprocess.run(
            [sys.executable, str(SCANNER), "--mode", "self", "--sandbox-name", "agent-1",
             "--output", str(self.dir / "payload.json"), "--no-feature-file",
             "--evidence-bundle-output", str(self.bundle), *extra],
            cwd=self.dir, env=environment, capture_output=True, text=True, timeout=120,
        )

    def read_bundle(self) -> dict:
        return json.loads(self.bundle.read_text(encoding="utf-8"))

    def statement(self) -> dict:
        return self.read_bundle()["attributes"]["sanitization"]["value"]

    def test_a_scan_says_which_policy_its_bundle_passed(self):
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE_KEY="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.statement(), default_sanitizer().statement())
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE="off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.statement(), {"mode": "none"})
        result = self.scan("--host-id", "h-1", policy=LOGIN_POLICY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.statement(), sanitizer().statement())

    def test_the_key_in_force_is_named_by_its_id(self):
        # No key set, and the empty value a compose file passes for one.
        for name, env in (("no key", {"RAIL_SANITIZE_KEY": ""}), ("a key of the host's own", {})):
            with self.subTest(name):
                result = self.scan("--host-id", "h-1", **env)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = sanitize.key_id(KEY.encode()) if not env else DEFAULT_KEY_ID
                self.assertEqual(self.statement()["key_id"], expected)

    def test_a_scan_with_no_setting_writes_no_login_name_and_no_git_identity(self):
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE_KEY="")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.read_bundle()
        for text in strings(bundle):
            self.assertNotIn("alice", text.lower())
        value = bundle["attributes"]["user_info"]["value"]
        self.assertEqual(value["username"], sanitize.pseudonym(sanitize.DEFAULT_KEY, "account", "alice"))
        self.assertEqual(value["home"], "/home/[pseudonym:path-user:5d775e7106e50641]")
        for member in ("git_user_name", "git_user_email"):
            self.assertIn(value.get(member), (None, "[redacted:person]"))
        # The owner would have been the git email. That fallback is not read.
        self.assertEqual(bundle["attributes"]["owner"]["status"], "ABSENT")

    def test_a_scan_says_once_as_it_starts_what_it_runs_under(self):
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE_KEY="")
        self.assertEqual(result.returncode, 0, result.stderr)
        said = [line for line in result.stderr.splitlines() if "sanitization is" in line]
        self.assertEqual(said, [
            "agent-environment-scanner: sanitization is on; policy: the default policy; "
            f"key: the default key, which is public (key_id {DEFAULT_KEY_ID})"])

    def test_no_output_of_a_scan_holds_the_key(self):
        result = self.scan("--host-id", "h-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"the one in RAIL_SANITIZE_KEY (key_id {sanitize.key_id(KEY.encode())})", result.stderr)
        written = [path.read_text(encoding="utf-8") for path in self.dir.iterdir() if path.is_file()]
        self.assertGreaterEqual(len(written), 2)
        for text in (result.stdout, result.stderr, *written):
            self.assertNotIn(KEY, text)

    def test_off_is_taken_as_written_with_a_policy_file_that_could_not_be_used(self):
        result = self.scan("--host-id", "h-1", policy=policy_bytes(classes={"credential": "keep"}),
                           RAIL_SANITIZE="off")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.statement(), {"mode": "none"})
        self.assertIn(f"the policy file {self.dir / 'sanitize.json'} is not in force", result.stderr)

    def test_a_switch_that_is_neither_on_nor_off_stops_the_scan_with_nothing_written(self):
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE="disabled")
        self.assertEqual(result.returncode, 2)
        self.assertIn("RAIL_SANITIZE must be on, off or not set", result.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.dir / "payload.json").exists())

    def test_a_scan_with_the_login_classes_on_writes_no_login_name(self):
        result = self.scan("--host-id", "h-1", policy=LOGIN_POLICY)
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.read_bundle()
        for text in strings(bundle):
            self.assertNotIn("alice", text.lower())
        value = bundle["attributes"]["user_info"]["value"]
        self.assertEqual(value["username"], sanitize.pseudonym(KEY.encode(), "account", "alice"))
        self.assertEqual(value["home"], "/home/" + sanitize.pseudonym(KEY.encode(), "path-user", "alice"))
        # The owner was a git email. Under a policy that fallback is not read.
        self.assertEqual(bundle["attributes"]["owner"]["status"], "ABSENT")
        self.assertEqual((bundle["host_id"], bundle["sandbox_name"]), ("h-1", "agent-1"))

    def test_a_scan_with_sanitization_off_writes_what_it_always_wrote(self):
        result = self.scan("--host-id", "h-1", RAIL_SANITIZE="off")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.read_bundle()
        value = bundle["attributes"]["user_info"]["value"]
        self.assertEqual((value["username"], value["home"]), ("alice", "/home/alice"))
        self.assertEqual(bundle["attributes"]["owner"]["value"],
                         {"owner": "alice@corp.example", "source": "GIT_AUTHOR_EMAIL"})

    def test_an_owner_the_operator_set_is_kept_under_a_policy(self):
        result = self.scan("--host-id", "h-1", "--owner", "platform-team", policy=LOGIN_POLICY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_bundle()["attributes"]["owner"]["value"],
                         {"owner": "platform-team", "source": "cli"})

    def test_a_named_policy_file_that_is_missing_stops_the_scan_with_nothing_written(self):
        result = self.scan("--host-id", "h-1", policy_path=str(self.dir / "typo.json"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("sanitization policy", result.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.dir / "payload.json").exists())

    def test_a_key_that_is_not_set_stops_the_scan_with_nothing_written(self):
        result = self.scan("--host-id", "h-1", policy=LOGIN_POLICY, RAIL_SANITIZE_KEY="")
        self.assertEqual(result.returncode, 2)
        self.assertIn("RAIL_SANITIZE_KEY", result.stderr)
        self.assertFalse(self.bundle.exists())

    def lookup_policy(self) -> tuple[bytes, Path]:
        lookup_file = self.dir / "sanitize-lookup.jsonl"
        return policy_bytes(
            key_ref="env:RAIL_SANITIZE_KEY",
            classes={"account": "pseudonym", "path-user": "pseudonym"},
            lookup_file=str(lookup_file),
        ), lookup_file

    def test_a_scan_writes_its_pseudonyms_to_the_lookup_file_and_lookup_reads_one_back(self):
        policy, lookup_file = self.lookup_policy()
        result = self.scan("--host-id", "h-1", policy=policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(lookup_file.stat().st_mode), 0o600)
        username = self.read_bundle()["attributes"]["user_info"]["value"]["username"]
        # `railmon lookup <tag>`, through the entrypoint, with no key set.
        read_back = subprocess.run(
            ["sh", str(ROOT / "entrypoint.sh"), "lookup", username],
            env={"PATH": os.environ.get("PATH", ""), "RAILMON_ROOT": str(ROOT),
                 "RAIL_SANITIZE_POLICY_FILE": str(self.dir / "sanitize.json")},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual((read_back.returncode, read_back.stdout), (0, "alice\n"), read_back.stderr)
        # Neither output of the scan holds the file's path or its content.
        self.assertNotIn("sanitize-lookup", self.bundle.read_text(encoding="utf-8"))

    def test_a_lookup_file_another_user_can_read_stops_the_scan_with_no_bundle_written(self):
        policy, lookup_file = self.lookup_policy()
        lookup_file.write_bytes(b"")
        os.chmod(lookup_file, 0o644)
        result = self.scan("--host-id", "h-1", policy=policy)
        self.assertEqual(result.returncode, 2)
        self.assertIn("lookup file", result.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertEqual(lookup_file.read_bytes(), b"")

    def test_a_path_too_long_once_sanitized_is_a_gap_and_the_scan_still_writes_its_bundle(self):
        files = self.dir / "files.jsonl"
        files.write_text("\n".join([FILES_START, opened(LONG_PATH), opened(SHORT_PATH)]) + "\n", encoding="utf-8")
        result = self.scan("--host-id", "h-1", "--files-file", str(files), RAIL_SANITIZE="off")
        self.assertEqual(result.returncode, 0, result.stderr)
        field = self.read_bundle()["attributes"]["observed_file_access"]
        self.assertEqual((field["status"], [entry["path"] for entry in field["value"]]),
                         ("ANSWERED", [LONG_PATH, SHORT_PATH]))
        self.bundle.unlink()
        result = self.scan("--host-id", "h-1", "--files-file", str(files), policy=LOGIN_POLICY)
        self.assertEqual(result.returncode, 0, result.stderr)
        field = self.read_bundle()["attributes"]["observed_file_access"]
        self.assertEqual((field["status"], [entry["path"] for entry in field["value"]]),
                         ("PARTIAL", [f"/home/{AL}/notes.md"]))

    def test_a_scan_that_names_no_host_writes_no_bundle_with_a_policy_as_without(self):
        for policy in (None, LOGIN_POLICY):
            with self.subTest("policy" if policy else "no policy"):
                result = self.scan(policy=policy)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(self.bundle.exists())


if __name__ == "__main__":
    unittest.main()
