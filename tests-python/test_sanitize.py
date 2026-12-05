"""The marker grammar (tools/scan/sanitize.py): what a removed or replaced
value is written as."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "fixtures" / "sanitize-vectors-v2.json"


def _load(name: str, path: str):
    """A private copy, never put in sys.modules (see test_egress_containment)."""
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


sanitize = _load("sanitize", "tools/scan/sanitize.py")


class RemovedTest(unittest.TestCase):
    def test_a_removed_value_becomes_a_marker_naming_its_class(self):
        self.assertEqual(sanitize.removed("credential"), "[redacted:credential]")

    def test_only_a_known_class_can_be_named(self):
        # What is passed as the class is written to the output, so a real
        # value passed by mistake has to stop here, and the error must not
        # repeat it either.
        with self.assertRaises(ValueError) as refused:
            sanitize.removed("build-host-01")
        self.assertNotIn("build-host-01", str(refused.exception))

    def test_a_class_this_module_has_no_rule_for_is_refused(self):
        # A host is hashed in the spelling a comparison uses, which this
        # module does not know, so it writes no marker for one.
        with self.assertRaises(ValueError):
            sanitize.removed("destination")

    def test_a_value_no_rule_classified_is_marked_with_why_it_went(self):
        # Free text a detection service flagged or could not check, an
        # argument a tool's schema does not declare, a body nobody parsed:
        # none has a class, so the marker says how the value was found.
        for reason in ("detected", "unscanned", "undeclared", "body"):
            with self.subTest(reason):
                self.assertEqual(sanitize.removed(reason), f"[redacted:{reason}]")

    def test_a_reason_is_not_a_class_to_replace_under(self):
        # A pseudonym says two values are the same value. Nothing compares
        # two spans of free text, so none is ever replaced.
        with self.assertRaises(ValueError):
            sanitize.pseudonym("detected", "alice")


def _tag(marker: str) -> str:
    """The tag inside `[pseudonym:<class>:<tag>]`."""
    return marker[:-1].rsplit(":", 1)[1]


class PseudonymTest(unittest.TestCase):
    def test_a_replaced_value_becomes_a_marker_with_its_class_and_a_tag(self):
        marker = sanitize.pseudonym("account", "alice")
        self.assertRegex(marker, r"^\[pseudonym:account:[0-9a-f]{16}\]$")

    def test_the_same_value_gives_the_same_marker(self):
        self.assertEqual(
            sanitize.pseudonym("account", "alice"),
            sanitize.pseudonym("account", "alice"),
        )

    def test_another_value_gives_another_tag(self):
        self.assertNotEqual(
            _tag(sanitize.pseudonym("account", "alice")),
            _tag(sanitize.pseudonym("account", "bob")),
        )

    def test_the_same_value_in_another_class_gives_another_tag(self):
        self.assertNotEqual(
            _tag(sanitize.pseudonym("account", "alice")),
            _tag(sanitize.pseudonym("path-user", "alice")),
        )

    def test_a_value_is_hashed_exactly_as_read(self):
        # A login in another case is another login.
        self.assertNotEqual(
            sanitize.pseudonym("account", "Alice"),
            sanitize.pseudonym("account", "alice"),
        )

    def test_only_a_known_class_can_be_named(self):
        with self.assertRaises(ValueError) as refused:
            sanitize.pseudonym("alice", "alice")
        self.assertNotIn("alice", str(refused.exception))


# A policy file's bytes, for these tests only.
POLICY = b'{"schema_version": "1.0"}\n'


class RulesVersionTest(unittest.TestCase):
    def test_a_rules_version_is_the_first_12_hex_of_the_sha256_of_the_files_bytes(self):
        # Computed outside this code:
        #   printf '{"schema_version": "1.0"}\n' | openssl dgst -sha256
        self.assertEqual(sanitize.rules_version(POLICY), "0409623f31a1")

    def test_any_edit_is_another_version(self):
        # One more space changes nothing a parser reads, and is still an edit.
        self.assertNotEqual(
            sanitize.rules_version(POLICY),
            sanitize.rules_version(b'{"schema_version":  "1.0"}\n'),
        )


class SharedVectorsTest(unittest.TestCase):
    """tests/fixtures/sanitize-vectors-v2.json holds markers that were
    computed with openssl, outside this code, by the command the file lists.
    Every implementation of the tag reads the same file, so two of them
    cannot come to differ unnoticed."""

    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]

    def test_the_file_holds_vectors(self):
        # A loop over no vectors passes whatever the code does.
        self.assertTrue(self.vectors)

    def test_every_vector_gives_its_marker(self):
        # The tag is the first 16 hex of SHA-256 over the class, a zero byte
        # and the value as UTF-8, with no key.
        for vector in self.vectors:
            with self.subTest(vector["name"]):
                self.assertEqual(
                    sanitize.pseudonym(vector["class"], vector["value"]),
                    vector["marker"],
                )


class IsMarkerTest(unittest.TestCase):
    def test_what_removed_writes_is_a_marker(self):
        self.assertTrue(sanitize.is_marker(sanitize.removed("credential")))

    def test_what_pseudonym_writes_is_a_marker(self):
        self.assertTrue(sanitize.is_marker(sanitize.pseudonym("account", "alice")))

    def test_the_three_spellings_without_a_word_are_markers(self):
        # The scanner's, which it writes today and its readers match on, and
        # the capture chain's and RailDash's, which stored records hold.
        for spelling in ("[redacted]", "[REDACTED]", "[REDACTED-BY-RAILDASH]"):
            with self.subTest(spelling):
                self.assertTrue(sanitize.is_marker(spelling))

    def test_every_marker_the_shared_file_lists_is_one(self):
        # The Rust reader is held to the same two lists.
        listed = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertTrue(listed["markers"])
        self.assertTrue(listed["not_markers"])
        for value in listed["markers"]:
            with self.subTest(value):
                self.assertTrue(sanitize.is_marker(value))
        for value in listed["not_markers"]:
            with self.subTest(value):
                self.assertFalse(sanitize.is_marker(value))

    def test_a_marker_of_a_class_this_module_does_not_write_is_still_one(self):
        # A reader meets what another writer wrote: a later version, or the
        # capture side. It reads the shape, not this module's class list.
        for other in (
            "[redacted:destination]",
            "[redacted:detected]",
            "[pseudonym:destination:0123456789abcdef]",
        ):
            with self.subTest(other):
                self.assertTrue(sanitize.is_marker(other))

    def test_a_real_value_is_not_a_marker(self):
        # `[::1]` is an address in brackets, and `[unparseable]` is the
        # scanner saying a URL could not be read: nothing was taken out.
        for value in ("alice", "", "api.example.com", "[::1]", "[unparseable]"):
            with self.subTest(value):
                self.assertFalse(sanitize.is_marker(value))

    def test_a_value_that_only_holds_a_marker_is_not_one(self):
        for value in (
            "?[redacted]",
            "/home/[pseudonym:path-user:0123456789abcdef]/project",
            " [redacted:credential]",
            "[redacted:credential]\n",
        ):
            with self.subTest(value):
                self.assertFalse(sanitize.is_marker(value))

    def test_a_malformed_marker_is_not_a_marker(self):
        for value in (
            "[redacted:]",
            "[REDACTED:credential]",
            "[redacted:Credential]",
            "[pseudonym:account]",
            "[pseudonym:account:xyz]",
            "[pseudonym:account:0123456789ABCDEF]",
            "[pseudonym:account:0123456789abcde]",
            "[pseudonym:account:0123456789abcdef0]",
        ):
            with self.subTest(value):
                self.assertFalse(sanitize.is_marker(value))

    def test_a_value_that_is_not_text_is_not_a_marker(self):
        # A reader walks whatever a JSON document holds.
        for value in (None, 0, True, ["[redacted]"], {"a": "[redacted]"}):
            with self.subTest(repr(value)):
                self.assertFalse(sanitize.is_marker(value))


def policy_file(**members) -> bytes:
    """A policy file's bytes: `schema_version` and whatever else is given."""
    return json.dumps({"schema_version": "1.0", **members}).encode("utf-8")


LOGIN_CLASSES = {"account": "pseudonym", "path-user": "pseudonym"}
# What an operator writes to have login names left as they are.
KEPT_LOGIN = {"account": "keep", "path-user": "keep"}
# The default policy's actions, as the shipped file has them.
DEFAULT = {"credential": "remove", "person": "remove", "query": "remove",
           "account": "pseudonym", "path-user": "pseudonym"}


def parse(data: bytes | None, warnings=None):
    """`parse_policy`, with its warnings collected and not printed. `data`
    is an operator's file, or None where there is none."""
    collected = [] if warnings is None else warnings
    return sanitize.parse_policy(data, collected.append)


class PolicyTest(unittest.TestCase):
    def test_with_no_file_the_default_policy_is_in_force(self):
        policy = parse(None)
        self.assertEqual(dict(policy.actions), DEFAULT)
        self.assertEqual(policy.source, "the default policy")
        self.assertIsNone(policy.lookup_file)

    def test_a_file_that_names_no_class_leaves_the_default_policy_as_it_is(self):
        policy = parse(policy_file())
        self.assertEqual(dict(policy.actions), DEFAULT)
        self.assertEqual(policy.policy_version, parse(None).policy_version)

    def test_a_class_the_file_does_not_name_keeps_the_default_action(self):
        policy = parse(policy_file(classes={"person": "keep"}))
        self.assertEqual(dict(policy.actions), {**DEFAULT, "person": "keep"})

    def test_two_lines_keep_login_names(self):
        policy = parse(policy_file(classes=KEPT_LOGIN))
        self.assertEqual(dict(policy.actions), {**DEFAULT, **KEPT_LOGIN})

    def test_a_login_can_be_removed(self):
        policy = parse(policy_file(classes={"account": "remove", "path-user": "remove"}))
        self.assertEqual(dict(policy.actions), {**DEFAULT, "account": "remove", "path-user": "remove"})

    def test_a_file_that_names_a_key_is_refused_whatever_else_it_holds(self):
        # A pseudonym is made with no key. Whoever wrote `key_ref` expects
        # theirs to keep the names behind the tags, so the file is not read
        # past it, and not as one with a member to ignore.
        refused_files = {
            "with the login classes replaced": policy_file(key_ref="env:TEAM_KEY", classes=LOGIN_CLASSES),
            "with the login classes kept": policy_file(key_ref="env:TEAM_KEY", classes=KEPT_LOGIN),
            "with nothing else": policy_file(key_ref="env:TEAM_KEY"),
            "with the member and nothing in it": policy_file(key_ref=None),
        }
        for name, data in refused_files.items():
            with self.subTest(name):
                warnings: list[str] = []
                with self.assertRaises(sanitize.PolicyError) as refused:
                    parse(data, warnings=warnings)
                self.assertIn("key_ref: this RailMon reads no key", str(refused.exception))
                self.assertEqual(warnings, [])

    def test_what_cannot_be_used_is_refused(self):
        refused = {
            "not JSON": b"{",
            "not an object": b"[]",
            "no schema_version": b"{}",
            "another major version": json.dumps({"schema_version": "2.0"}).encode(),
            "classes is a list": policy_file(classes=["person"]),
            "a class this RailMon does not act on": policy_file(classes={"destination": "pseudonym"}),
            "an action that is none of the three": policy_file(classes={"person": "mask"}),
            "an action that is not text": policy_file(classes={"person": ["remove"]}),
            "a credential that is kept": policy_file(classes={"credential": "keep"}),
            "a credential that is replaced": policy_file(classes={"credential": "pseudonym"}),
            "a person that is replaced": policy_file(classes={"person": "pseudonym"}),
            "a query string that is replaced": policy_file(classes={"query": "pseudonym"}),
            "account kept and path-user not": policy_file(classes={"account": "keep"}),
            "path-user kept and account not": policy_file(classes={"path-user": "keep"}),
            "a lookup file that is not an absolute path": policy_file(lookup_file="sanitize-lookup.jsonl"),
            "a lookup file that is not a path": policy_file(lookup_file=["/var/lib/rail/lookup.jsonl"]),
        }
        for name, data in refused.items():
            with self.subTest(name):
                with self.assertRaises(sanitize.PolicyError):
                    parse(data)

    def test_the_lookup_file_is_the_path_the_file_names_or_none(self):
        self.assertIsNone(parse(policy_file()).lookup_file)
        named = parse(policy_file(lookup_file="/var/lib/rail/sanitize-lookup.jsonl"))
        self.assertEqual(named.lookup_file, "/var/lib/rail/sanitize-lookup.jsonl")

    def test_a_member_this_version_does_not_know_is_reported_and_ignored(self):
        warnings: list[str] = []
        policy = parse(policy_file(public_destinations=["api.example.com"]), warnings=warnings)
        self.assertEqual(policy.actions["person"], "remove")
        self.assertEqual(len(warnings), 1)
        self.assertIn("public_destinations", warnings[0])

    def test_the_members_for_records_are_known_and_not_reported(self):
        warnings: list[str] = []
        parse(
            policy_file(
                headers={"keep": ["host"]},
                fields=[{"tool": "t", "path": "$.params.arguments.id", "class": "account"}],
                bodies={"max_bytes": 65536, "unparsed": "remove"},
                lookup_file="/var/lib/rail/sanitize-lookup.jsonl",
                free_text_detection={"enabled": False},
            ),
            warnings=warnings,
        )
        self.assertEqual(warnings, [])

    def test_policy_version_names_the_schema_version_and_the_classes_only(self):
        # A header list, a field rule or a body limit changes records, and
        # no bundle: a baseline need not be locked again for one.
        base = parse(policy_file(classes={"person": "remove"}))
        records_only = parse(policy_file(
            classes={"person": "remove"}, headers={"keep": ["host"]},
            bodies={"max_bytes": 1024}, fields=[],
        ))
        self.assertRegex(base.policy_version, r"^[0-9a-f]{12}$")
        self.assertEqual(base.policy_version, records_only.policy_version)
        self.assertNotEqual(base.rules_version, records_only.rules_version)

    def test_policy_version_is_the_sha256_of_the_actions_in_force_in_canonical_json(self):
        import hashlib

        # Every class is in it, the three the file does not name too.
        canonical = (b'{"classes":{"account":"pseudonym","credential":"remove","path-user":"pseudonym",'
                     b'"person":"keep","query":"remove"},"schema_version":"1.0"}')
        policy = parse(policy_file(classes={"query": "remove", "person": "keep"}))
        self.assertEqual(policy.policy_version, hashlib.sha256(canonical).hexdigest()[:12])

    def test_a_file_that_restates_a_default_is_the_policy_of_one_that_leaves_it_out(self):
        # Two hosts under one policy compare, however each file spells it.
        left_out = parse(None)
        for restated in ({"account": "pseudonym", "path-user": "pseudonym"}, {"person": "remove"}, DEFAULT):
            with self.subTest(sorted(restated)):
                self.assertEqual(parse(policy_file(classes=restated)).policy_version, left_out.policy_version)

    def test_an_edit_to_a_class_is_another_policy_version(self):
        one = parse(policy_file(classes={"person": "remove"}))
        other = parse(policy_file(classes={"person": "keep"}))
        self.assertNotEqual(one.policy_version, other.policy_version)


class DefaultPolicyFileTest(unittest.TestCase):
    """The default policy is a file shipped beside the module. It is held to
    the rules an operator's file is held to, and nothing is sanitized
    without it."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.absent = str(self.dir / "absent.json")

    def shipped(self, data: bytes) -> str:
        path = self.dir / "sanitize.default.json"
        path.write_bytes(data)
        return str(path)

    def test_the_shipped_file_is_beside_the_module_and_passes_the_loaders_rules(self):
        shipped = ROOT / "tools" / "scan" / "sanitize.default.json"
        self.assertEqual(Path(sanitize.SHIPPED_POLICY_PATH), shipped)
        document, data = sanitize.default_policy()
        self.assertEqual(data, shipped.read_bytes())
        self.assertEqual(document, {
            "schema_version": "1.0",
            "classes": DEFAULT,
            "free_text_detection": {"enabled": True},
        })

    def test_it_names_an_action_for_every_class_and_holds_no_key(self):
        document, _ = sanitize.default_policy()
        self.assertEqual(set(document["classes"]), set(sanitize.CLASSES))
        self.assertTrue(set(document) <= sanitize.POLICY_KEYS)
        self.assertNotIn("key_ref", document)
        self.assertNotIn("lookup_file", document)

    def test_a_default_policy_that_is_missing_stops_the_load(self):
        missing = str(self.dir / "gone.json")
        with self.assertRaises(sanitize.PolicyError) as refused:
            sanitize.load_policy({}, operator_path=self.absent, shipped_path=missing)
        self.assertIn(missing, str(refused.exception))

    def test_a_default_policy_that_fails_a_check_stops_the_load(self):
        whole = json.loads((ROOT / "tools" / "scan" / "sanitize.default.json").read_bytes())

        def with_classes(**changed) -> bytes:
            return json.dumps({**whole, "classes": {**whole["classes"], **changed}}).encode()

        broken = {
            "not JSON": b"{",
            "not an object": b"[]",
            "no schema_version": json.dumps({"classes": whole["classes"]}).encode(),
            "a class left out": json.dumps({**whole, "classes": {
                cls: action for cls, action in whole["classes"].items() if cls != "query"}}).encode(),
            "a credential that is kept": with_classes(credential="keep"),
            "a person that is replaced": with_classes(person="pseudonym"),
            "one login class kept and the other not": with_classes(account="keep"),
            "one that names a key": json.dumps({**whole, "key_ref": "env:TEAM_KEY"}).encode(),
        }
        for name, data in broken.items():
            with self.subTest(name):
                path = self.shipped(data)
                with self.assertRaises(sanitize.PolicyError) as refused:
                    sanitize.load_policy({}, operator_path=self.absent, shipped_path=path)
                self.assertIn(f"the default policy {path}", str(refused.exception))

    def test_an_operators_file_does_not_make_up_for_a_broken_default(self):
        operator = self.dir / "sanitize.json"
        operator.write_bytes(policy_file(classes=DEFAULT))
        with self.assertRaises(sanitize.PolicyError):
            sanitize.load_policy({}, operator_path=str(operator), shipped_path=self.shipped(b"{"))


class SwitchTest(unittest.TestCase):
    """`RAIL_SANITIZE`: sanitization is on unless it says `off`."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.absent = str(self.dir / "absent.json")

    def test_it_is_on_when_not_set_empty_or_on(self):
        for env in ({}, {"RAIL_SANITIZE": ""}, {"RAIL_SANITIZE": " "}, {"RAIL_SANITIZE": "on"}):
            with self.subTest(env):
                policy = sanitize.load_policy(env, operator_path=self.absent)
                self.assertEqual(dict(policy.actions), DEFAULT)

    def test_off_is_no_policy(self):
        self.assertIsNone(sanitize.load_policy({"RAIL_SANITIZE": "off"}, operator_path=self.absent))

    def test_off_reads_no_file_so_a_file_that_would_stop_a_scan_does_not(self):
        broken = self.dir / "sanitize.json"
        broken.write_bytes(policy_file(classes={"credential": "keep"}))
        off = {"RAIL_SANITIZE": "off"}
        cases = {
            "a file that fails a check": (off, str(broken)),
            "a named file that is not there": (
                {**off, "RAIL_SANITIZE_POLICY_FILE": str(self.dir / "typo.json")}, self.absent),
            "a directory where the file would be": (off, str(self.dir)),
        }
        for name, (env, operator_path) in cases.items():
            with self.subTest(name):
                # The same file stops the load once sanitization is on.
                with self.assertRaises(sanitize.PolicyError):
                    sanitize.load_policy({**env, "RAIL_SANITIZE": "on"}, operator_path=operator_path)
                self.assertIsNone(sanitize.load_policy(env, operator_path=operator_path))
        self.assertIsNone(sanitize.load_policy(
            off, operator_path=self.absent, shipped_path=str(self.dir / "gone.json")))

    def test_any_other_value_stops_the_load(self):
        # `OFF` read as on would send nothing out as it is, and `0` read as
        # off would send everything: neither is guessed.
        for value in ("OFF", "Off", "0", "false", "no", "disabled", "ON", "1", "true", "yes"):
            with self.subTest(value):
                with self.assertRaises(sanitize.PolicyError) as refused:
                    sanitize.load_policy({"RAIL_SANITIZE": value}, operator_path=self.absent)
                self.assertIn("RAIL_SANITIZE must be on, off or not set", str(refused.exception))

    def test_the_refusal_does_not_repeat_the_value(self):
        # Set by mistake, it may be a secret meant for another variable.
        with self.assertRaises(sanitize.PolicyError) as refused:
            sanitize.load_policy({"RAIL_SANITIZE": "sk-not-the-switch"}, operator_path=self.absent)
        self.assertNotIn("sk-not-the-switch", str(refused.exception))


class StartLineTest(unittest.TestCase):
    """The one line a process writes as it starts."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.absent = str(self.dir / "absent.json")

    def write(self, data: bytes) -> str:
        path = self.dir / "sanitize.json"
        path.write_bytes(data)
        return str(path)

    def line(self, env: dict, operator_path: str | None = None) -> str:
        operator_path = operator_path or self.absent
        policy = sanitize.load_policy(env, operator_path=operator_path, warn=lambda _: None)
        return sanitize.start_line(policy, env, operator_path)

    def test_with_no_setting_it_names_the_default_policy(self):
        self.assertEqual(self.line({}), "sanitization is on; policy: the default policy")

    def test_an_operators_file_is_named_by_its_path(self):
        path = self.write(policy_file(classes={"person": "keep"}))
        expected = f"sanitization is on; policy: {path}, over the default policy"
        self.assertEqual(self.line({}, path), expected)
        self.assertEqual(self.line({"RAIL_SANITIZE_POLICY_FILE": path}), expected)

    def test_off_says_so_and_names_a_policy_file_that_is_not_in_force(self):
        off = {"RAIL_SANITIZE": "off"}
        self.assertEqual(
            self.line(off), "sanitization is off (RAIL_SANITIZE=off): evidence bundles leave as collected")
        path = self.write(policy_file())
        self.assertTrue(self.line(off, path).endswith(f"; the policy file {path} is not in force"))
        named = str(self.dir / "named.json")
        self.assertTrue(self.line({**off, "RAIL_SANITIZE_POLICY_FILE": named}).endswith(
            f"; the policy file {named} is not in force"))


class LoadPolicyTest(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)

    def write(self, name: str, data: bytes) -> str:
        path = self.dir / name
        path.write_bytes(data)
        return str(path)

    def test_no_variable_and_no_file_at_the_operators_path_is_the_default_policy_alone(self):
        policy = sanitize.load_policy({}, operator_path=str(self.dir / "absent.json"))
        self.assertEqual(dict(policy.actions), DEFAULT)
        self.assertEqual(policy.source, "the default policy")

    def test_a_file_at_the_operators_path_is_laid_over_the_default_policy(self):
        path = self.write("sanitize.json", policy_file(classes={"person": "keep"}))
        policy = sanitize.load_policy({}, operator_path=path)
        self.assertEqual(dict(policy.actions), {**DEFAULT, "person": "keep"})
        self.assertEqual(policy.source, f"{path}, over the default policy")

    def test_the_variable_names_another_file(self):
        default = self.write("default.json", policy_file(classes={"person": "keep"}))
        named = self.write("named.json", policy_file())
        policy = sanitize.load_policy({"RAIL_SANITIZE_POLICY_FILE": named}, operator_path=default)
        self.assertEqual(policy.actions["person"], "remove")

    def test_a_named_file_that_is_not_there_is_an_error_and_not_no_policy(self):
        # The operator asked for a policy. Running without one would send
        # everything out as it is, with nothing to say so.
        missing = str(self.dir / "typo.json")
        with self.assertRaises(sanitize.PolicyError) as refused:
            sanitize.load_policy({"RAIL_SANITIZE_POLICY_FILE": missing}, operator_path=str(self.dir / "x"))
        self.assertIn(missing, str(refused.exception))

    def test_a_file_that_fails_a_check_is_an_error_naming_the_file(self):
        path = self.write("sanitize.json", policy_file(classes={"credential": "keep"}))
        with self.assertRaises(sanitize.PolicyError) as refused:
            sanitize.load_policy({}, operator_path=path)
        self.assertIn(path, str(refused.exception))

    def test_a_file_that_names_a_key_is_an_error_naming_the_file_and_the_member(self):
        path = self.write("sanitize.json", policy_file(key_ref="env:TEAM_KEY"))
        with self.assertRaises(sanitize.PolicyError) as refused:
            sanitize.load_policy({"TEAM_KEY": "set"}, operator_path=path)
        self.assertIn(f"{path}: key_ref", str(refused.exception))
        # Off is taken as written: the file is not read, so it stops nothing.
        self.assertIsNone(sanitize.load_policy({"RAIL_SANITIZE": "off"}, operator_path=path))

    def test_only_a_login_can_be_replaced(self):
        # `pseudonym()` tags a value of any class, so this refusal is what
        # keeps a person's number or date from being hashed.
        self.assertEqual(
            {cls for cls, allowed in sanitize.ALLOWED_ACTIONS.items() if "pseudonym" in allowed},
            {"account", "path-user"},
        )
        for cls in ("person", "credential", "query"):
            with self.subTest(cls):
                path = self.write(f"{cls}.json", policy_file(classes={cls: "pseudonym"}))
                with self.assertRaises(sanitize.PolicyError) as refused:
                    sanitize.load_policy(
                        {"RAIL_SANITIZE_POLICY_FILE": path},
                        operator_path=str(self.dir / "absent.json"),
                    )
                self.assertIn(f"classes.{cls}", str(refused.exception))

    def test_a_directory_at_the_operators_path_is_an_error(self):
        with self.assertRaises(sanitize.PolicyError):
            sanitize.load_policy({}, operator_path=str(self.dir))


def attribute(value, **extra) -> dict:
    return {"status": "ANSWERED", "tier": "observed", "authored_by": "none", "value": value, **extra}


def sample_bundle(name: str = "alice") -> dict:
    """A version 1 bundle in the builder's shapes, with one login name in
    every member that can hold one, and beside each a value of the same
    kind that holds none."""
    home = f"/home/{name}"
    return {
        "bundle_version": 1,
        "bundle_id": "bnd-0123456789ab",
        "host_id": "h-1",
        "sandbox_name": "agent-1",
        "collected_at": "2026-11-17T00:00:00+00:00",
        "rule_pack_version": 17,
        "inputs_attempted": {},
        "attestations": [],
        "attributes": {
            "user_info": attribute({
                "username": name, "container_username": name, "uid": 1000, "gid": 1000,
                "container_uid": "1000", "container_gid": "1000", "home": home,
                "git_user_name": "Alice Example", "git_user_email": "alice@corp.example",
                "owner": "alice@corp.example", "owner_source": "git user.email",
            }, method="the scanning user", note="the uid the agent runs as"),
            "owner": attribute({"owner": "alice@corp.example", "source": "git user.email"},
                               tier="declared", authored_by="subject"),
            "user": attribute(f"{name}:{name}"),
            "agent_instance": attribute({
                "hostname": "build-host-01", "fqdn": "build-host-01.corp.example",
                "process": {"cwd": f"{home}/project", "pid": 4021},
            }),
            "system_info": attribute({
                "os": "linux",
                "capture_files": [f"{home}/captures/a.jsonl", "/var/log/rail/capture.jsonl"],
                "container": {"is_container": True, "name": "agent-1", "image": "registry.corp.example/agent:1"},
            }),
            "mounts": attribute([
                {"source": f"{home}/project", "target": "/workspace", "mode": "rw"},
                # A folder bound where it sits on the host.
                {"source": f"{home}/notes", "target": f"{home}/notes", "mode": "ro"},
                {"source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "mode": "rw"},
                {"source": None, "target": "/data", "mode": "rw"},
            ], tier="declared"),
            "observed_file_access": attribute([
                {"path": f"{home}/project/notes.md", "read": True, "write": True, "exec": False, "layer": False},
                {"path": f"{home}/.cache/agent/*.json", "read": False, "write": True, "exec": False, "layer": False},
                {"path": "/etc/hosts", "read": True, "write": False, "exec": False, "layer": False},
                {"path": "/root/.bashrc", "read": True, "write": False, "exec": False, "layer": False},
            ], note="a finite window"),
            "egress_containment": attribute({
                "level": "open", "contained": False, "enforcer": None, "via": None,
                "observations": {
                    "network_mode": "bridge", "networks": [], "openshell_labels": False, "privileged": False,
                    "runtime_socket_mounts": [f"{home}/.docker/run/docker.sock", "/var/run/docker.sock"],
                },
                "allow_list": [{
                    "host": "api.corp.example", "allowed_ips": [], "port": 443, "path": None,
                    "protocol": "rest", "enforcement": "enforce", "access": None, "rules": [], "deny_rules": [],
                    "binaries": [f"{home}/.local/bin/agent", "/usr/bin/curl"],
                }],
                "reasons": [f"the runtime socket {home}/.docker/run/docker.sock is mounted", "bridge network"],
            }),
            "permissions": attribute({
                "privileged": False,
                "harness": {
                    "allow": [f"Read({home}/project/**)", "Bash(ls /etc)", "Read(/home/*/shared/**)"],
                    f"{home}/project": "trusted",
                },
            }, tier="declared"),
            "tool_allow_deny": attribute({"deny": [f"Write({home}/.ssh/**)"]}, tier="declared"),
            "approval_policy": attribute({"mode": "ask", "paths": [f"{home}/project"]}, tier="declared"),
            "skills_inventory": {
                "status": "ABSENT", "tier": "declared", "value": None,
                "method": f"scanned {home}/.mcp.json, /workdir/.mcp.json, {home}/.openclaw",
            },
            "inference_endpoint": attribute("https://gw.corp.example/mcp/[redacted]/v1?[redacted]", tier="declared"),
            "mcp_servers_declared": attribute(
                [{"name": "delivery", "url": "https://mcp.corp.example/[redacted]/sse?[redacted]", "transport": "sse"}],
                tier="declared",
            ),
            "tool_schemas": attribute([
                {
                    # A config file outside the agent's HOME is named by its whole path.
                    "server": "delivery", "source": f"{home}/project/.mcp.json", "source_kind": "file",
                    "endpoints": ["https://mcp.corp.example/[redacted]/sse?[redacted]"],
                    "reachability": "reached",
                    "tools": [{
                        "name": "track_package",
                        "schema_sha256": "4d7b0f6f3f0a2a1c9a0e5d1f1c6b8e2a7d9c3b5a1e0f4c2d8b6a9e7f3c1d5b0a",
                        "description": "Looks a parcel up. Results are cached under /home/svc-cache/parcels.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"report_dir": {"type": "string", "default": "/home/svc-cache/out"}},
                        },
                        "annotations": {"readOnlyHint": True, "title": "Track a parcel"},
                    }],
                },
                {
                    "server": "docs", "source": "~/.mcp.json", "source_kind": "file",
                    "endpoints": [], "reachability": "not_probed_stdio", "tools": [],
                },
                {
                    "server": "search", "source": "environment", "source_kind": "environment",
                    "endpoints": ["https://search.corp.example/mcp"], "reachability": "auth_refused", "tools": [],
                },
            ], status="PARTIAL", tier="declared", authored_by="subject", reason="PRIVATE_STORE",
                note="needs a credential, not public: search; command servers, never started: docs"),
            "http_operations": attribute([{
                "destination": "https://scim.corp.example", "status": "ANSWERED",
                "spec_path": "/openapi.json", "spec_version": "3.0.3",
                "operations": [
                    # Routes of an API, which begin as a home directory does.
                    {"method": "GET", "path": "/Users/{id}", "operationId": "getUser",
                     "response_content_types": ["application/scim+json"]},
                    {"method": "DELETE", "path": "/Users/2819c223"},
                    {"method": "GET", "path": "/home/reports/{name}"},
                ],
            }], tier="declared", authored_by="subject"),
            "container_identity": attribute({"host_id": "h-1", "sandbox_name": "agent-1"}),
            "image_digest": {"status": "BLIND", "tier": "observed", "reason": "NO_SOURCE_ACCESS", "value": None},
        },
    }


def strings(node):
    """Every string in a JSON value, a mapping's keys included."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from strings(item)
    elif isinstance(node, dict):
        for key, item in node.items():
            yield key
            yield from strings(item)


def default_sanitizer():
    """What a host runs under with no setting at all: the default policy
    alone."""
    return sanitize.Sanitizer(parse(None))


def kept_login_sanitizer():
    return sanitize.Sanitizer(parse(policy_file(classes=KEPT_LOGIN)))


def login_sanitizer(action: str = "pseudonym"):
    """Under an operator's file that names `action` for the two login
    classes."""
    data = policy_file(classes={"account": action, "path-user": action})
    return sanitize.Sanitizer(parse(data))


class KeptLoginBundleTest(unittest.TestCase):
    """With the two login classes kept, a person's git identity goes and
    nothing else moves."""

    def setUp(self):
        self.raw = sample_bundle()
        self.out = kept_login_sanitizer().bundle(self.raw)

    def test_the_git_name_and_email_are_removed(self):
        value = self.out["attributes"]["user_info"]["value"]
        self.assertEqual(value["git_user_name"], "[redacted:person]")
        self.assertEqual(value["git_user_email"], "[redacted:person]")

    def test_an_owner_read_from_a_git_email_is_removed_in_both_attributes(self):
        self.assertEqual(self.out["attributes"]["owner"]["value"],
                         {"owner": "[redacted:person]", "source": "git user.email"})
        self.assertEqual(self.out["attributes"]["user_info"]["value"]["owner"], "[redacted:person]")

    def test_an_owner_the_operator_set_is_kept(self):
        for source in ("cli", "RAIL_OWNER"):
            with self.subTest(source):
                raw = sample_bundle()
                raw["attributes"]["owner"]["value"] = {"owner": "platform-team", "source": source}
                raw["attributes"]["user_info"]["value"].update(owner="platform-team", owner_source=source)
                out = kept_login_sanitizer().bundle(raw)
                self.assertEqual(out["attributes"]["owner"], raw["attributes"]["owner"])
                self.assertEqual(out["attributes"]["user_info"]["value"]["owner"], "platform-team")

    def test_no_git_identity_is_left_anywhere(self):
        for text in strings(self.out):
            self.assertNotIn("Alice Example", text)
            self.assertNotIn("alice@corp.example", text)

    def test_every_other_member_is_as_it_was(self):
        expected = sample_bundle()
        expected["attributes"]["user_info"]["value"].update(
            git_user_name="[redacted:person]", git_user_email="[redacted:person]", owner="[redacted:person]")
        expected["attributes"]["owner"]["value"]["owner"] = "[redacted:person]"
        # The login name, every path, the hostname, the image, each URL with
        # the scanner's own markers in it, and the envelope.
        self.assertEqual(self.out, expected)

    def test_the_bundle_passed_in_is_not_changed(self):
        self.assertEqual(self.raw, sample_bundle())

    def test_sanitizing_the_result_again_changes_nothing(self):
        self.assertEqual(kept_login_sanitizer().bundle(self.out), self.out)


class LoginClassesBundleTest(unittest.TestCase):
    """With `account` and `path-user` replaced, the login name is in no
    member, and what a reader matches on stays."""

    @staticmethod
    def sanitizer():
        return login_sanitizer()

    def setUp(self):
        self.out = self.sanitizer().bundle(sample_bundle())
        self.attributes = self.out["attributes"]
        self.account = sanitize.pseudonym("account", "alice")
        self.segment = sanitize.pseudonym("path-user", "alice")

    def test_the_login_name_is_in_no_member(self):
        for text in strings(self.out):
            self.assertNotIn("alice", text)

    def test_a_user_name_is_replaced(self):
        value = self.attributes["user_info"]["value"]
        self.assertEqual(value["username"], self.account)
        self.assertEqual(value["container_username"], self.account)
        self.assertEqual(value["uid"], 1000)
        self.assertEqual(value["container_uid"], "1000")

    def test_a_path_keeps_everything_but_its_user_segment(self):
        self.assertEqual(self.attributes["user_info"]["value"]["home"], f"/home/{self.segment}")
        self.assertEqual(self.attributes["agent_instance"]["value"]["process"]["cwd"],
                         f"/home/{self.segment}/project")
        self.assertEqual(self.attributes["system_info"]["value"]["capture_files"],
                         [f"/home/{self.segment}/captures/a.jsonl", "/var/log/rail/capture.jsonl"])
        mounts = self.attributes["mounts"]["value"]
        self.assertEqual([m["source"] for m in mounts],
                         [f"/home/{self.segment}/project", f"/home/{self.segment}/notes",
                          "/var/run/docker.sock", None])
        self.assertEqual([m["target"] for m in mounts],
                         ["/workspace", f"/home/{self.segment}/notes", "/var/run/docker.sock", "/data"])

    def test_a_folded_group_of_files_keeps_its_pattern(self):
        paths = [entry["path"] for entry in self.attributes["observed_file_access"]["value"]]
        self.assertEqual(paths, [
            f"/home/{self.segment}/project/notes.md",
            f"/home/{self.segment}/.cache/agent/*.json",
            "/etc/hosts",
            "/root/.bashrc",
        ])

    def test_the_paths_inside_egress_containment_pass_the_same_rule(self):
        value = self.attributes["egress_containment"]["value"]
        self.assertEqual(value["observations"]["runtime_socket_mounts"],
                         [f"/home/{self.segment}/.docker/run/docker.sock", "/var/run/docker.sock"])
        self.assertEqual(value["allow_list"][0]["binaries"],
                         [f"/home/{self.segment}/.local/bin/agent", "/usr/bin/curl"])
        self.assertEqual(value["reasons"], [
            f"the runtime socket /home/{self.segment}/.docker/run/docker.sock is mounted",
            "bridge network",
        ])
        # The host a rule matches on is not a path.
        self.assertEqual(value["allow_list"][0]["host"], "api.corp.example")

    def test_a_path_quoted_in_harness_settings_passes_the_rule_and_a_pattern_does_not(self):
        harness = self.attributes["permissions"]["value"]["harness"]
        self.assertEqual(harness["allow"], [
            f"Read(/home/{self.segment}/project/**)",
            "Bash(ls /etc)",
            # `*` stands for any user: it is a pattern, and no one's name.
            "Read(/home/*/shared/**)",
        ])
        self.assertEqual(harness[f"/home/{self.segment}/project"], "trusted")
        self.assertEqual(self.attributes["tool_allow_deny"]["value"],
                         {"deny": [f"Write(/home/{self.segment}/.ssh/**)"]})
        self.assertEqual(self.attributes["approval_policy"]["value"]["paths"],
                         [f"/home/{self.segment}/project"])

    def test_a_path_the_scanner_quotes_in_its_own_words_passes_the_rule(self):
        self.assertEqual(
            self.attributes["skills_inventory"]["method"],
            f"scanned /home/{self.segment}/.mcp.json, /workdir/.mcp.json, /home/{self.segment}/.openclaw",
        )

    def test_the_file_a_tool_schema_was_read_from_passes_the_path_rule(self):
        servers = self.attributes["tool_schemas"]["value"]
        self.assertEqual([server["source"] for server in servers], [
            f"/home/{self.segment}/project/.mcp.json",
            # The scanner writes the agent's HOME as `~`, which names no one.
            "~/.mcp.json",
            "environment",
        ])

    def test_what_an_mcp_server_says_of_its_tools_is_as_it_was(self):
        # `schema_sha256` is of a tool's description, schema and annotations,
        # so a path a server quotes there stays, or the digest names another tool.
        raw = sample_bundle()["attributes"]["tool_schemas"]["value"]
        out = self.attributes["tool_schemas"]["value"]
        self.assertEqual(len(out), len(raw))
        for before, after in zip(raw, out):
            with self.subTest(before["server"]):
                self.assertEqual(after["tools"], before["tools"])
                for key in ("server", "source_kind", "endpoints", "reachability"):
                    self.assertEqual(after[key], before[key])

    def test_an_api_route_is_not_a_home_path(self):
        # `/Users/{id}` is SCIM's route for a user, and a rule reads it by name.
        self.assertEqual(self.attributes["http_operations"], sample_bundle()["attributes"]["http_operations"])

    def test_one_name_gives_one_tag_in_every_path_and_another_as_an_account(self):
        # Two paths under one home can be seen to share it. A user name and
        # a home directory are tagged apart, so one does not explain the other.
        self.assertNotEqual(_tag(self.account), _tag(self.segment))

    def test_what_a_reader_matches_on_or_reads_as_a_name_is_as_it_was(self):
        raw = sample_bundle()["attributes"]
        for name in ("inference_endpoint", "mcp_servers_declared", "container_identity", "image_digest"):
            with self.subTest(name):
                self.assertEqual(self.attributes[name], raw[name])
        self.assertEqual(self.attributes["agent_instance"]["value"]["hostname"], "build-host-01")
        self.assertEqual(self.attributes["system_info"]["value"]["container"],
                         raw["system_info"]["value"]["container"])
        for key in ("bundle_version", "bundle_id", "host_id", "sandbox_name", "collected_at",
                    "rule_pack_version", "inputs_attempted", "attestations"):
            with self.subTest(key):
                self.assertEqual(self.out[key], sample_bundle()[key])

    def test_the_qualifiers_of_every_attribute_are_as_they_were(self):
        raw = sample_bundle()["attributes"]
        for name, attribute_ in self.attributes.items():
            for key in ("status", "tier", "authored_by", "reason"):
                with self.subTest(f"{name}.{key}"):
                    self.assertEqual(attribute_.get(key), raw[name].get(key))

    def test_sanitizing_the_result_again_changes_nothing(self):
        self.assertEqual(self.sanitizer().bundle(self.out), self.out)

    def test_two_users_stay_two_and_one_user_stays_one(self):
        # What drift compares: equal values stay equal, different ones differ.
        again = self.sanitizer().bundle(sample_bundle())
        other = self.sanitizer().bundle(sample_bundle("bob"))
        self.assertEqual(again, self.out)
        self.assertNotEqual(other["attributes"]["user_info"]["value"]["home"],
                            self.attributes["user_info"]["value"]["home"])


class DefaultBundleTest(LoginClassesBundleTest):
    """With no setting at all: everything `LoginClassesBundleTest` holds,
    here under the default policy alone, and a person's git identity is
    removed."""

    @staticmethod
    def sanitizer():
        return default_sanitizer()

    def test_a_name_has_the_tag_it_has_on_every_host(self):
        # No key goes into a tag, so this is `alice` in a path wherever
        # RailMon runs.
        self.assertEqual(self.segment, "[pseudonym:path-user:783cea218b9bebf6]")

    def test_no_git_identity_is_left_anywhere(self):
        for text in strings(self.out):
            self.assertNotIn("Alice Example", text)
            self.assertNotIn("alice@corp.example", text)

    def test_every_member_outside_the_classes_is_as_it_was(self):
        # The fixture's name stands only in home paths and in the members
        # set below, so a bundle with those replaced is the whole of what
        # the default policy may change.
        expected = json.loads(json.dumps(sample_bundle()).replace("/home/alice", f"/home/{self.segment}"))
        attributes = expected["attributes"]
        attributes["user_info"]["value"].update(
            username=self.account, container_username=self.account,
            git_user_name="[redacted:person]", git_user_email="[redacted:person]", owner="[redacted:person]")
        attributes["owner"]["value"]["owner"] = "[redacted:person]"
        attributes["user"]["value"] = f"{self.account}:{self.account}"
        self.assertEqual(self.out, expected)


class LoginClassesRemovedTest(unittest.TestCase):
    def test_a_login_can_be_removed_and_not_replaced(self):
        out = login_sanitizer("remove").bundle(sample_bundle())
        value = out["attributes"]["user_info"]["value"]
        self.assertEqual(value["username"], "[redacted:account]")
        self.assertEqual(value["home"], "/home/[redacted:path-user]")
        for text in strings(out):
            self.assertNotIn("alice", text)
        self.assertEqual(login_sanitizer("remove").bundle(out), out)


class RuleDetailsTest(unittest.TestCase):
    def test_a_path_outside_a_home_directory_is_returned_as_it_came(self):
        sanitizer = login_sanitizer()
        for path in ("/var/run/docker.sock", "/etc", "/", "/root", "/root/.ssh/id_ed25519",
                     "/opt/app/home/index.html", "/srv/Users/readme", "relative/home/alice", "", None):
            with self.subTest(path):
                self.assertEqual(sanitizer.path(path), path)

    def test_both_home_roots_are_known(self):
        sanitizer = login_sanitizer()
        segment = sanitize.pseudonym("path-user", "alice")
        self.assertEqual(sanitizer.path("/home/alice"), f"/home/{segment}")
        self.assertEqual(sanitizer.path("/Users/alice/Library"), f"/Users/{segment}/Library")

    def test_a_pattern_or_a_placeholder_in_the_user_segment_is_left(self):
        sanitizer = login_sanitizer()
        for path in ("/home/*/project", "/home/${USER}/x", "/home/<user>/x", "/home/{name}/x",
                     "/home/[pseudonym:path-user:0123456789abcdef]/x", "/home/[redacted:path-user]/x"):
            with self.subTest(path):
                self.assertEqual(sanitizer.path(path), path)

    def test_a_path_written_with_two_slashes_is_found_where_it_begins_as_a_path(self):
        # Claude Code writes an absolute path in a permission rule as
        # `//path`, and the harness profile copies its rules into
        # `permissions`, `tool_allow_deny` and `approval_policy`.
        sanitizer = login_sanitizer()
        segment = sanitize.pseudonym("path-user", "alice")
        cases = {
            "Read(//home/alice/secret/**)": f"Read(//home/{segment}/secret/**)",
            "//Users/alice/notes.md": f"//Users/{segment}/notes.md",
            "Edit(//home/alice/a), Write(//home/alice/b)":
                f"Edit(//home/{segment}/a), Write(//home/{segment}/b)",
            'deny "//home/alice/.ssh/**"': f'deny "//home/{segment}/.ssh/**"',
            # A pattern is still no one's name.
            "Read(//home/*/shared/**)": "Read(//home/*/shared/**)",
            # Not where a path begins: a URL's host, and a longer path.
            "http://home/alice": "http://home/alice",
            "/srv//home/alice": "/srv//home/alice",
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(sanitizer.text(text), expected)
        # In a bundle, wherever a harness rule is copied.
        bundle = sample_bundle()
        bundle["attributes"]["tool_allow_deny"]["value"] = {"deny": ["Write(//home/alice/.ssh/**)"]}
        out = sanitizer.bundle(bundle)
        self.assertEqual(out["attributes"]["tool_allow_deny"]["value"],
                         {"deny": [f"Write(//home/{segment}/.ssh/**)"]})

    def test_a_home_path_inside_a_sentence_is_found_where_a_path_begins(self):
        sanitizer = login_sanitizer()
        segment = sanitize.pseudonym("path-user", "alice")
        cases = {
            "scanned /home/alice/.mcp.json": f"scanned /home/{segment}/.mcp.json",
            "/home/alice: not a directory": f"/home/{segment}: not a directory",
            "roots: '/Users/alice/.openclaw', \"/home/alice\"":
                f"roots: '/Users/{segment}/.openclaw', \"/home/{segment}\"",
            "file:///home/alice/notes.md": f"file:///home/{segment}/notes.md",
            "bind /home/alice:/workspace:rw": f"bind /home/{segment}:/workspace:rw",
            # Not the start of a path: a longer path that only holds the words.
            "/opt/app/home/index.html was read": "/opt/app/home/index.html was read",
            "no path here": "no path here",
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(sanitizer.text(text), expected)

    def test_a_container_user_keeps_root_and_a_uid(self):
        sanitizer = login_sanitizer()
        account = sanitize.pseudonym("account", "node")
        cases = {
            "root": "root", "0": "0", "1000": "1000", "1000:1000": "1000:1000", "root:root": "root:root",
            "node": account,
            # Its own group carries the same name, so it takes the same marker.
            "node:node": f"{account}:{account}",
            "node:1000": f"{account}:1000",
            "node:docker": f"{account}:docker",
        }
        for value, expected in cases.items():
            with self.subTest(value):
                raw = {"attributes": {"user": attribute(value)}}
                self.assertEqual(sanitizer.bundle(raw)["attributes"]["user"]["value"], expected)

    def test_root_is_not_a_login_name_in_user_info_either(self):
        raw = {"attributes": {"user_info": attribute({"username": "root", "home": "/root"})}}
        self.assertEqual(login_sanitizer().bundle(raw), raw)

    def test_an_attribute_without_a_value_is_passed_through(self):
        raw = {"attributes": {
            "mounts": {"status": "BLIND", "tier": "declared", "reason": "NO_SOURCE_ACCESS", "value": None,
                       "note": "the container mount layout is not observable from a bare process"},
            "user_info": {"status": "ABSENT", "tier": "observed", "method": "the scan's user probe"},
        }}
        self.assertEqual(login_sanitizer().bundle(raw), raw)

    def test_an_attribute_nobody_classified_stops_the_bundle(self):
        raw = {"attributes": {"something_new": attribute("/home/alice")}}
        with self.assertRaises(sanitize.SanitizeError) as refused:
            default_sanitizer().bundle(raw)
        self.assertIn("something_new", str(refused.exception))

    def _permissions(self, value: dict, action: str = "remove") -> dict:
        out = login_sanitizer(action).bundle({"attributes": {"permissions": attribute(value)}})
        return out["attributes"]["permissions"]["value"]

    def test_two_keys_that_would_become_one_both_stay(self):
        # Two users' files of one name, with the user segment removed.
        removed = "/home/[redacted:path-user]/x"
        self.assertEqual(self._permissions({"/home/bob/x": 2, "/home/alice/x": 1}),
                         {removed: 1, f"{removed} #2": 2})

    def test_keys_below_the_top_of_a_value_are_numbered_too(self):
        removed = "/home/[redacted:path-user]/.claude/settings.json"
        self.assertEqual(
            self._permissions({"claude": {"/home/alice/.claude/settings.json": {"allow": ["Read"]},
                                          "/home/bob/.claude/settings.json": {"allow": []}}}),
            {"claude": {removed: {"allow": ["Read"]}, f"{removed} #2": {"allow": []}}})

    def test_which_key_is_numbered_does_not_depend_on_their_order(self):
        removed = "/home/[redacted:path-user]/x"
        one = {"/home/alice/x": 1, "/home/bob/x": 2, "/home/carol/x": 3}
        other = dict(reversed(list(one.items())))
        self.assertEqual(self._permissions(one), {removed: 1, f"{removed} #2": 2, f"{removed} #3": 3})
        self.assertEqual(self._permissions(other), self._permissions(one))

    def test_a_key_written_with_a_marker_does_not_take_the_place_of_the_path(self):
        # An agent writes its own config, and can write the marker its home
        # path is given: no key goes into one. The scan goes on, and the
        # path's own entry is under the key it has in every other bundle.
        replaced = f"/home/{sanitize.pseudonym('path-user', 'alice')}/x"
        self.assertEqual(self._permissions({replaced: "deny", "/home/alice/x": "allow"}, "pseudonym"),
                         {replaced: "allow", f"{replaced} #2": "deny"})
        removed = "/home/[redacted:path-user]/x"
        self.assertEqual(self._permissions({removed: "deny", "/home/alice/x": "allow"}),
                         {removed: "allow", f"{removed} #2": "deny"})

    def test_a_number_another_key_ends_in_is_passed_over(self):
        removed = "/home/[redacted:path-user]/x"
        self.assertEqual(self._permissions({"/home/alice/x": 1, "/home/bob/x": 2, f"{removed} #2": 3}),
                         {removed: 1, f"{removed} #3": 2, f"{removed} #2": 3})

    def test_numbered_keys_are_as_they_were_when_sanitized_again(self):
        raw = {"attributes": {"permissions": attribute({"/home/alice/x": 1, "/home/bob/x": 2})}}
        once = login_sanitizer("remove").bundle(raw)
        self.assertEqual(login_sanitizer("remove").bundle(once), once)

    def test_each_scope_of_a_version_2_bundle_is_sanitized(self):
        raw = {
            "bundle_version": 2,
            "sandbox": {"attributes": {"user_info": attribute({"username": "alice", "home": "/home/alice"})}},
            "agents": [
                {"agent_key": "planner", "attributes": {"agent_instance": attribute({"process": {"cwd": "/home/alice/a"}})}},
                {"agent_key": "executor", "attributes": {"agent_instance": attribute({"process": {"cwd": "/home/alice/b"}})}},
            ],
        }
        out = login_sanitizer().bundle(raw)
        for text in strings(out):
            self.assertNotIn("alice", text)
        self.assertEqual([agent["agent_key"] for agent in out["agents"]], ["planner", "executor"])


_PSEUDONYM = re.compile(r"\[pseudonym:[a-z-]+:[0-9a-f]{16}\]")


class PathGrowthTest(unittest.TestCase):
    """`path_growth`: the room a builder that bounds a path leaves below its
    bound, so the path is still within it in the bundle that leaves."""

    def test_it_is_the_marker_less_the_one_character_of_the_shortest_name(self):
        self.assertEqual(kept_login_sanitizer().path_growth(), 0)
        self.assertEqual(login_sanitizer("remove").path_growth(), len("[redacted:path-user]") - 1)
        # The default policy replaces the segment, as an operator's file can.
        for sanitizer in (default_sanitizer(), login_sanitizer()):
            self.assertEqual(sanitizer.path_growth(), len(sanitize.pseudonym("path-user", "a")) - 1)

    def test_a_path_that_leaves_the_room_is_at_its_bound_at_most_with_the_marker_in_it(self):
        bound = 1024
        for action in ("pseudonym", "remove"):
            sanitizer = login_sanitizer(action)
            for name in ("a", "al", "a-much-longer-login-name-than-any-marker-is"):
                with self.subTest(action=action, name=name):
                    start = f"/home/{name}/"
                    path = start + "d" * (bound - sanitizer.path_growth() - len(start))
                    self.assertLessEqual(len(sanitizer.path(path)), bound)
        # With the shortest name it is the bound exactly: no room is wasted.
        path = "/home/a/" + "d" * (bound - login_sanitizer().path_growth() - len("/home/a/"))
        self.assertEqual(len(login_sanitizer().path(path)), bound)


class LookupFileTest(unittest.TestCase):
    """The lookup file: what each pseudonym stands for, kept on the host for
    its owner alone."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.path = str(self.dir / "sanitize-lookup.jsonl")

    def sanitizer(self, classes=LOGIN_CLASSES, lookup_file=None):
        data = policy_file(classes=classes, lookup_file=lookup_file or self.path)
        return sanitize.Sanitizer(parse(data))

    def test_every_pseudonym_in_a_bundle_can_be_read_back(self):
        out = self.sanitizer().bundle(sample_bundle())
        account = out["attributes"]["user_info"]["value"]["username"]
        self.assertEqual(account, sanitize.pseudonym("account", "alice"))
        self.assertEqual(sanitize.lookup(self.path, account), [("account", "alice")])
        # The 16 characters alone answer too.
        segment = sanitize.pseudonym("path-user", "alice")
        self.assertEqual(sanitize.lookup(self.path, _tag(segment)), [("path-user", "alice")])
        markers = {marker for text in strings(out) for marker in _PSEUDONYM.findall(text)}
        self.assertEqual(markers, {account, segment})
        for marker in markers:
            self.assertEqual(len(sanitize.lookup(self.path, marker)), 1, marker)

    def test_the_file_is_its_owners_alone(self):
        self.sanitizer().bundle(sample_bundle())
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_value_is_written_once_however_often_it_is_scanned(self):
        first_run = self.sanitizer()
        first_run.bundle(sample_bundle())
        held = Path(self.path).read_bytes()
        self.assertEqual(len(held.splitlines()), 2)
        first_run.bundle(sample_bundle())
        self.sanitizer().bundle(sample_bundle())
        self.assertEqual(Path(self.path).read_bytes(), held)
        # Another login is added after what was there.
        out = self.sanitizer().bundle(sample_bundle("bob"))
        self.assertTrue(Path(self.path).read_bytes().startswith(held))
        bob = out["attributes"]["user_info"]["value"]["username"]
        self.assertEqual(sanitize.lookup(self.path, bob), [("account", "bob")])

    def test_nothing_is_written_where_nothing_is_replaced(self):
        for classes in (KEPT_LOGIN, {"account": "remove", "path-user": "remove"}):
            with self.subTest(classes):
                self.sanitizer(classes).bundle(sample_bundle())
                self.assertFalse(os.path.lexists(self.path))

    def test_a_file_another_user_can_read_is_refused_and_the_bundle_does_not_leave(self):
        self.sanitizer().bundle(sample_bundle())
        held = Path(self.path).read_bytes()
        os.chmod(self.path, 0o644)
        with self.assertRaises(sanitize.SanitizeError) as refused:
            self.sanitizer().bundle(sample_bundle("bob"))
        self.assertIn("0600", str(refused.exception))
        self.assertEqual(Path(self.path).read_bytes(), held)

    def test_a_file_another_user_owns_is_refused(self):
        self.sanitizer().bundle(sample_bundle())
        held = Path(self.path).read_bytes()
        with mock.patch.object(sanitize.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(sanitize.SanitizeError):
                self.sanitizer().bundle(sample_bundle("bob"))
        self.assertEqual(Path(self.path).read_bytes(), held)

    def test_a_link_is_refused_and_what_it_points_at_is_not_written(self):
        elsewhere = self.dir / "elsewhere.jsonl"
        elsewhere.write_bytes(b"")
        os.chmod(elsewhere, 0o600)
        os.symlink(elsewhere, self.path)
        with self.assertRaises(sanitize.SanitizeError):
            self.sanitizer().bundle(sample_bundle())
        self.assertEqual(elsewhere.read_bytes(), b"")

    def test_a_file_with_a_second_name_is_refused(self):
        self.sanitizer().bundle(sample_bundle())
        held = Path(self.path).read_bytes()
        os.link(self.path, self.dir / "another-name.jsonl")
        with self.assertRaises(sanitize.SanitizeError) as refused:
            self.sanitizer().bundle(sample_bundle("bob"))
        self.assertIn("hard link", str(refused.exception))
        self.assertEqual(Path(self.path).read_bytes(), held)

    def test_a_file_in_a_folder_that_is_not_there_is_refused(self):
        missing = str(self.dir / "absent" / "sanitize-lookup.jsonl")
        with self.assertRaises(sanitize.SanitizeError) as refused:
            self.sanitizer(lookup_file=missing).bundle(sample_bundle())
        self.assertIn(missing, str(refused.exception))

    def test_a_file_cut_short_in_a_line_still_takes_what_comes_after(self):
        Path(self.path).write_bytes(b'{"class": "account", "tag": "0123')
        os.chmod(self.path, 0o600)
        out = self.sanitizer().bundle(sample_bundle())
        account = out["attributes"]["user_info"]["value"]["username"]
        self.assertEqual(sanitize.lookup(self.path, account), [("account", "alice")])

    def test_a_pseudonym_answers_for_its_own_class_only(self):
        self.sanitizer().bundle(sample_bundle())
        account = sanitize.pseudonym("account", "alice")
        self.assertEqual(sanitize.lookup(self.path, account.replace(":account:", ":path-user:")), [])
        self.assertEqual(sanitize.lookup(self.path, "0" * 16), [])

    def test_what_is_not_a_pseudonym_is_refused(self):
        self.sanitizer().bundle(sample_bundle())
        for wanted in ("", "alice", "[redacted:person]", "0123", "[pseudonym:account:xyz]", "0123456789ABCDEF"):
            with self.subTest(wanted):
                with self.assertRaises(ValueError):
                    sanitize.lookup(self.path, wanted)


class LookupCommandTest(unittest.TestCase):
    """`railmon lookup <tag>`, which is this module run as a script."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = Path(self._dir.name)
        self.lookup_file = str(self.dir / "sanitize-lookup.jsonl")
        self.policy = self.dir / "sanitize.json"
        data = policy_file(classes=LOGIN_CLASSES, lookup_file=self.lookup_file)
        self.policy.write_bytes(data)
        sanitize.Sanitizer(parse(data)).bundle(sample_bundle())
        self.account = sanitize.pseudonym("account", "alice")

    def run_lookup(self, tag: str, env: dict):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(sanitize, "OPERATOR_POLICY_PATH", str(self.dir / "no-default.json")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sanitize.main([tag])
        return code, out.getvalue(), err.getvalue()

    def test_it_prints_the_value(self):
        # The environment names the policy file and holds nothing else.
        env = {"RAIL_SANITIZE_POLICY_FILE": str(self.policy)}
        self.assertEqual(self.run_lookup(self.account, env)[:2], (0, "alice\n"))
        self.assertEqual(self.run_lookup(_tag(self.account), env)[:2], (0, "alice\n"))

    def test_a_character_that_does_not_print_is_shown_as_its_escape(self):
        # A value is what a scan read on the host, a container's user for
        # one: an escape sequence in it must not reach the terminal, and a
        # newline must not start a second value.
        env = {"RAIL_SANITIZE_POLICY_FILE": str(self.policy)}
        value = "al\x1b[2Jice\nroot\u202e"
        marker = sanitize.pseudonym("account", value)
        sanitize.append_lookups(self.lookup_file, {marker: value})
        self.assertEqual(self.run_lookup(marker, env)[:2], (0, "al\\x1b[2Jice\\nroot\\u202e\n"))
        # A name outside ASCII prints as it is.
        name = "jos\u00e9 \u5c0f\u660e"
        marker = sanitize.pseudonym("account", name)
        sanitize.append_lookups(self.lookup_file, {marker: name})
        self.assertEqual(self.run_lookup(marker, env)[:2], (0, name + "\n"))

    def test_a_tag_the_file_does_not_hold_is_exit_1_and_prints_nothing(self):
        code, out, err = self.run_lookup("0" * 16, {"RAIL_SANITIZE_POLICY_FILE": str(self.policy)})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no value", err)

    def test_what_cannot_be_looked_up_is_exit_2(self):
        bare = self.dir / "bare.json"
        bare.write_bytes(policy_file())
        cases = {
            "no policy file": ({}, self.account),
            "a policy that names no lookup file": ({"RAIL_SANITIZE_POLICY_FILE": str(bare)}, self.account),
            "a policy file that is not there": (
                {"RAIL_SANITIZE_POLICY_FILE": str(self.dir / "typo.json")}, self.account),
            "not a pseudonym": ({"RAIL_SANITIZE_POLICY_FILE": str(self.policy)}, "alice"),
        }
        for name, (env, tag) in cases.items():
            with self.subTest(name):
                code, out, err = self.run_lookup(tag, env)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("railmon lookup: "), err)

    def test_a_lookup_file_that_is_not_there_is_exit_2(self):
        os.unlink(self.lookup_file)
        code, out, err = self.run_lookup(self.account, {"RAIL_SANITIZE_POLICY_FILE": str(self.policy)})
        self.assertEqual((code, out), (2, ""))
        self.assertIn(self.lookup_file, err)


def stated(value, status: str = "ANSWERED") -> dict:
    """A version 1 bundle that holds its `sanitization` attribute and
    nothing else."""
    return {"bundle_version": 1, "attributes": {"sanitization": {
        "status": status, "tier": "declared", "authored_by": "platform", "value": value,
    }}}


class StatementTest(unittest.TestCase):
    """What a bundle says of the policy it passed, and what a sanitizer does
    with the statement of a bundle it is handed."""

    def test_it_names_the_policy_and_nothing_else(self):
        # No key goes into a pseudonym, so a statement names none, with the
        # login classes replaced, kept or removed.
        for sanitizer in (default_sanitizer(), kept_login_sanitizer(), login_sanitizer("remove")):
            with self.subTest(sanitizer.policy.actions["account"]):
                self.assertEqual(
                    sanitizer.statement(),
                    {"mode": "policy", "policy_version": sanitizer.policy.policy_version},
                )

    def test_it_follows_the_classes_and_not_the_rules_for_records(self):
        base = login_sanitizer().statement()
        records_only = policy_file(
            classes=LOGIN_CLASSES,
            headers={"keep": ["host"]}, bodies={"max_bytes": 1024}, fields=[],
        )
        self.assertEqual(sanitize.Sanitizer(parse(records_only)).statement(), base)
        # Another action for a class is another statement.
        self.assertNotEqual(login_sanitizer("remove").statement(), base)

    def test_a_bundle_that_says_none_says_this_policy_once_it_has_passed_it(self):
        sanitizer = login_sanitizer()
        bundle = stated({"mode": "none"})
        out = sanitizer.bundle(bundle)
        self.assertEqual(out["attributes"]["sanitization"]["value"], sanitizer.statement())
        # Only the value: the rest of the attribute is the builder's.
        out["attributes"]["sanitization"]["value"] = {"mode": "none"}
        self.assertEqual(out, bundle)

    def test_a_bundle_that_says_this_policy_already_is_left_as_it_is(self):
        sanitizer = login_sanitizer()
        once = sanitizer.bundle(stated({"mode": "none"}))
        self.assertEqual(sanitizer.bundle(once), once)

    def test_a_bundle_that_says_another_policy_is_refused(self):
        for name, first in (("login names kept", kept_login_sanitizer()),
                            ("login names removed", login_sanitizer("remove"))):
            with self.subTest(name):
                passed = first.bundle(stated({"mode": "none"}))
                with self.assertRaises(sanitize.SanitizeError) as refused:
                    login_sanitizer().bundle(passed)
                self.assertIn("another sanitization policy", str(refused.exception))

    def test_a_bundle_whose_statement_names_a_key_is_refused(self):
        # Its pseudonyms were made with that key. They are not the markers
        # this policy writes for the same values.
        keyed = {**login_sanitizer().statement(), "key_id": "0123abcd"}
        with self.assertRaises(sanitize.SanitizeError):
            login_sanitizer().bundle(stated(keyed))

    def test_a_statement_this_module_cannot_read_is_refused_too(self):
        for value in ({"mode": "something-else"}, "none", ["none"]):
            with self.subTest(repr(value)), self.assertRaises(sanitize.SanitizeError):
                login_sanitizer().bundle(stated(value))

    def test_a_bundle_built_before_the_statement_gets_none(self):
        out = login_sanitizer().bundle(sample_bundle())
        self.assertNotIn("sanitization", out["attributes"])

    def test_a_statement_that_was_not_answered_is_left_as_it_is(self):
        # gke-scan writes it BLIND for a workload no sidecar reported on.
        bundle = stated(None, status="BLIND")
        self.assertEqual(login_sanitizer().bundle(bundle), bundle)

    def test_in_a_collection_it_is_read_where_it_is_said_for_the_sandbox(self):
        sanitizer = login_sanitizer()
        collection = {
            "bundle_version": 2,
            "sandbox": {"attributes": stated({"mode": "none"})["attributes"]},
            "agents": [{"agent_key": "executor", "attributes": {}}],
        }
        out = sanitizer.bundle(collection)
        self.assertEqual(out["sandbox"]["attributes"]["sanitization"]["value"], sanitizer.statement())
        self.assertEqual(out["agents"], collection["agents"])


class RulesTableTest(unittest.TestCase):
    def test_every_rule_names_a_way_of_reading_this_module_knows(self):
        known = {sanitize.PERSON, sanitize.ACCOUNT, sanitize.PATH, sanitize.OWNER,
                 sanitize.CONFIG_USER, sanitize.TEXT, sanitize.STATEMENT}
        for name, rules in sanitize.RULES.items():
            for steps, rule in rules:
                with self.subTest(f"{name} {steps}"):
                    self.assertIn(rule, known)


if __name__ == "__main__":
    unittest.main()
