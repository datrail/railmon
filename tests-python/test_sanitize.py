"""The marker grammar (tools/scan/sanitize.py): what a removed or replaced
value is written as."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "fixtures" / "sanitize-vectors-v1.json"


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
            sanitize.pseudonym(KEY, "detected", "alice")


# A key for these tests only.
KEY = b"rail-sanitize-test-key"


def _tag(marker: str) -> str:
    """The tag inside `[pseudonym:<class>:<tag>]`."""
    return marker[:-1].rsplit(":", 1)[1]


class PseudonymTest(unittest.TestCase):
    def test_a_replaced_value_becomes_a_marker_with_its_class_and_a_tag(self):
        marker = sanitize.pseudonym(KEY, "account", "alice")
        self.assertRegex(marker, r"^\[pseudonym:account:[0-9a-f]{16}\]$")

    def test_the_same_value_gives_the_same_marker(self):
        self.assertEqual(
            sanitize.pseudonym(KEY, "account", "alice"),
            sanitize.pseudonym(KEY, "account", "alice"),
        )

    def test_another_value_gives_another_tag(self):
        self.assertNotEqual(
            _tag(sanitize.pseudonym(KEY, "account", "alice")),
            _tag(sanitize.pseudonym(KEY, "account", "bob")),
        )

    def test_the_same_value_in_another_class_gives_another_tag(self):
        self.assertNotEqual(
            _tag(sanitize.pseudonym(KEY, "account", "alice")),
            _tag(sanitize.pseudonym(KEY, "path-user", "alice")),
        )

    def test_another_key_gives_another_tag(self):
        self.assertNotEqual(
            _tag(sanitize.pseudonym(KEY, "account", "alice")),
            _tag(sanitize.pseudonym(b"another-key", "account", "alice")),
        )

    def test_a_value_is_hashed_exactly_as_read(self):
        # A login in another case is another login.
        self.assertNotEqual(
            sanitize.pseudonym(KEY, "account", "Alice"),
            sanitize.pseudonym(KEY, "account", "alice"),
        )

    def test_a_pseudonym_needs_a_key(self):
        # With no key the tag would be a plain hash, which anyone can undo
        # for a login name by hashing guesses.
        with self.assertRaises(ValueError):
            sanitize.pseudonym(b"", "account", "alice")

    def test_only_a_known_class_can_be_named(self):
        with self.assertRaises(ValueError) as refused:
            sanitize.pseudonym(KEY, "alice", "alice")
        self.assertNotIn("alice", str(refused.exception))


class KeyIdTest(unittest.TestCase):
    def test_a_key_id_is_8_hex_characters(self):
        self.assertRegex(sanitize.key_id(KEY), r"^[0-9a-f]{8}$")

    def test_two_keys_have_two_ids(self):
        self.assertNotEqual(sanitize.key_id(KEY), sanitize.key_id(b"another-key"))

    def test_a_key_id_needs_a_key(self):
        with self.assertRaises(ValueError):
            sanitize.key_id(b"")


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
    """tests/fixtures/sanitize-vectors-v1.json holds markers and key ids that
    were computed with openssl, outside this code, by the commands the file
    lists. Every implementation of the tag reads the same file, so two of
    them cannot come to differ unnoticed."""

    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]

    def test_the_file_holds_vectors(self):
        # A loop over no vectors passes whatever the code does.
        self.assertTrue(self.vectors)

    def test_every_vector_gives_its_marker(self):
        # The tag is the first 16 hex of HMAC-SHA-256 over the class, a zero
        # byte and the value as UTF-8.
        for vector in self.vectors:
            with self.subTest(vector["name"]):
                key = bytes.fromhex(vector["key_hex"])
                self.assertEqual(
                    sanitize.pseudonym(key, vector["class"], vector["value"]),
                    vector["marker"],
                )

    def test_every_vector_gives_its_key_id(self):
        # The id is the first 8 hex of HMAC-SHA-256 over a fixed context.
        for vector in self.vectors:
            with self.subTest(vector["name"]):
                key = bytes.fromhex(vector["key_hex"])
                self.assertEqual(sanitize.key_id(key), vector["key_id"])


class IsMarkerTest(unittest.TestCase):
    def test_what_removed_writes_is_a_marker(self):
        self.assertTrue(sanitize.is_marker(sanitize.removed("credential")))

    def test_what_pseudonym_writes_is_a_marker(self):
        self.assertTrue(sanitize.is_marker(sanitize.pseudonym(KEY, "account", "alice")))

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


if __name__ == "__main__":
    unittest.main()
