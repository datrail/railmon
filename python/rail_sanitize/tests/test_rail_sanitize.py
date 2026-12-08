"""`rail_sanitize`: what a removed or replaced value is written as, what a
reader takes for a marker, and what the text rules find."""

from __future__ import annotations

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
VECTORS = HERE / "vectors.json"
KEY_SHAPES = HERE / "key-shapes.json"


def _load():
    """A private copy of the package beside this directory, never left in
    sys.modules, so the suite reads the file here and not an installed one."""
    spec = importlib.util.spec_from_file_location("rail_sanitize_under_test", HERE / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


rail_sanitize = _load()


class RemovedTest(unittest.TestCase):
    def test_a_removed_value_becomes_a_marker_naming_its_class(self):
        self.assertEqual(rail_sanitize.removed("credential"), "[redacted:credential]")

    def test_only_a_known_class_can_be_named(self):
        # What is passed as the class is written to the output, so a real
        # value passed by mistake has to stop here, and the error must not
        # repeat it either.
        with self.assertRaises(ValueError) as refused:
            rail_sanitize.removed("build-host-01")
        self.assertNotIn("build-host-01", str(refused.exception))

    def test_a_class_this_module_has_no_rule_for_is_refused(self):
        # A host is hashed in the spelling a comparison uses, which this
        # module does not know, so it writes no marker for one.
        with self.assertRaises(ValueError):
            rail_sanitize.removed("destination")

    def test_a_value_no_rule_classified_is_marked_with_why_it_went(self):
        # Free text a detection service flagged or could not check, an
        # argument a tool's schema does not declare, a body nobody parsed:
        # none has a class, so the marker says how the value was found.
        for reason in ("detected", "unscanned", "undeclared", "body"):
            with self.subTest(reason):
                self.assertEqual(rail_sanitize.removed(reason), f"[redacted:{reason}]")

    def test_a_reason_is_not_a_class_to_replace_under(self):
        # A pseudonym says two values are the same value. Nothing compares
        # two spans of free text, so none is ever replaced.
        with self.assertRaises(ValueError):
            rail_sanitize.pseudonym("detected", "alice")


def _tag(marker: str) -> str:
    """The tag inside `[pseudonym:<class>:<tag>]`."""
    return marker[:-1].rsplit(":", 1)[1]


class PseudonymTest(unittest.TestCase):
    def test_a_replaced_value_becomes_a_marker_with_its_class_and_a_tag(self):
        marker = rail_sanitize.pseudonym("account", "alice")
        self.assertRegex(marker, r"^\[pseudonym:account:[0-9a-f]{16}\]$")

    def test_the_same_value_gives_the_same_marker(self):
        self.assertEqual(
            rail_sanitize.pseudonym("account", "alice"),
            rail_sanitize.pseudonym("account", "alice"),
        )

    def test_another_value_gives_another_tag(self):
        self.assertNotEqual(
            _tag(rail_sanitize.pseudonym("account", "alice")),
            _tag(rail_sanitize.pseudonym("account", "bob")),
        )

    def test_the_same_value_in_another_class_gives_another_tag(self):
        self.assertNotEqual(
            _tag(rail_sanitize.pseudonym("account", "alice")),
            _tag(rail_sanitize.pseudonym("path-user", "alice")),
        )

    def test_a_value_is_hashed_exactly_as_read(self):
        # A login in another case is another login.
        self.assertNotEqual(
            rail_sanitize.pseudonym("account", "Alice"),
            rail_sanitize.pseudonym("account", "alice"),
        )

    def test_only_a_known_class_can_be_named(self):
        with self.assertRaises(ValueError) as refused:
            rail_sanitize.pseudonym("alice", "alice")
        self.assertNotIn("alice", str(refused.exception))


class SharedVectorsTest(unittest.TestCase):
    """vectors.json holds markers that were computed with openssl, outside
    this code, by the command the file lists. Every implementation of the
    tag reads the same file, so two of them cannot come to differ
    unnoticed."""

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
                    rail_sanitize.pseudonym(vector["class"], vector["value"]),
                    vector["marker"],
                )


class IsMarkerTest(unittest.TestCase):
    def test_what_removed_writes_is_a_marker(self):
        self.assertTrue(rail_sanitize.is_marker(rail_sanitize.removed("credential")))

    def test_what_pseudonym_writes_is_a_marker(self):
        self.assertTrue(rail_sanitize.is_marker(rail_sanitize.pseudonym("account", "alice")))

    def test_the_three_spellings_without_a_word_are_markers(self):
        # The scanner's, which it writes today and its readers match on, and
        # the capture chain's and RailDash's, which stored records hold.
        for spelling in ("[redacted]", "[REDACTED]", "[REDACTED-BY-RAILDASH]"):
            with self.subTest(spelling):
                self.assertTrue(rail_sanitize.is_marker(spelling))

    def test_every_marker_the_shared_file_lists_is_one(self):
        listed = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertTrue(listed["markers"])
        self.assertTrue(listed["not_markers"])
        for value in listed["markers"]:
            with self.subTest(value):
                self.assertTrue(rail_sanitize.is_marker(value))
        for value in listed["not_markers"]:
            with self.subTest(value):
                self.assertFalse(rail_sanitize.is_marker(value))

    def test_a_marker_of_a_class_this_module_does_not_write_is_still_one(self):
        # A reader meets what another writer wrote: a later version, or the
        # capture side. It reads the shape, not this module's class list.
        for other in (
            "[redacted:destination]",
            "[redacted:detected]",
            "[pseudonym:destination:0123456789abcdef]",
        ):
            with self.subTest(other):
                self.assertTrue(rail_sanitize.is_marker(other))

    def test_a_real_value_is_not_a_marker(self):
        # `[::1]` is an address in brackets, and `[unparseable]` is the
        # scanner saying a URL could not be read: nothing was taken out.
        for value in ("alice", "", "api.example.com", "[::1]", "[unparseable]"):
            with self.subTest(value):
                self.assertFalse(rail_sanitize.is_marker(value))

    def test_a_value_that_only_holds_a_marker_is_not_one(self):
        for value in (
            "?[redacted]",
            "/home/[pseudonym:path-user:0123456789abcdef]/project",
            " [redacted:credential]",
            "[redacted:credential]\n",
        ):
            with self.subTest(value):
                self.assertFalse(rail_sanitize.is_marker(value))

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
                self.assertFalse(rail_sanitize.is_marker(value))

    def test_a_value_that_is_not_text_is_not_a_marker(self):
        # A reader walks whatever a JSON document holds.
        for value in (None, 0, True, ["[redacted]"], {"a": "[redacted]"}):
            with self.subTest(repr(value)):
                self.assertFalse(rail_sanitize.is_marker(value))


class PatternTest(unittest.TestCase):
    def test_the_pattern_finds_a_marker_inside_a_longer_string(self):
        found = re.findall(
            rail_sanitize.MARKER_PATTERN,
            "/home/[pseudonym:path-user:0123456789abcdef]/x and [redacted:credential], not [redacted]",
        )
        self.assertEqual(found, ["[pseudonym:path-user:0123456789abcdef]", "[redacted:credential]"])

    def test_the_pattern_and_is_marker_agree_on_the_two_forms(self):
        listed = json.loads(VECTORS.read_text(encoding="utf-8"))
        wordless = {rail_sanitize.SCANNER_SPELLING, *rail_sanitize.STORED_SPELLINGS}
        for value in listed["markers"] + listed["not_markers"]:
            with self.subTest(value):
                whole = re.fullmatch(rail_sanitize.MARKER_PATTERN, value) is not None
                self.assertEqual(whole, rail_sanitize.is_marker(value) and value not in wordless)


CREDENTIAL = "[redacted:credential]"
PERSON = "[redacted:person]"


class TextVectorsTest(unittest.TestCase):
    """vectors.json lists, for the text rules, a string, the kinds asked for
    and the string it must come out as, each written by hand. The capture's
    Rust reads the same cases, so the two cannot come to find different
    values unnoticed."""

    @classmethod
    def setUpClass(cls):
        listed = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.cases = listed["text"]
        cls.version = listed["text_rules_version"]

    def test_the_file_holds_cases(self):
        # A loop over no cases passes whatever the code does.
        self.assertTrue(self.cases)

    def test_the_cases_are_for_this_modules_rules(self):
        self.assertEqual(self.version, rail_sanitize.TEXT_RULES_VERSION)

    def test_every_case_comes_out_as_listed(self):
        for case in self.cases:
            with self.subTest(case["name"]):
                self.assertEqual(
                    rail_sanitize.sanitize_text(case["text"], case["kinds"]),
                    case["sanitized"],
                )

    def test_sanitizing_a_result_again_changes_nothing(self):
        for case in self.cases:
            with self.subTest(case["name"]):
                once = rail_sanitize.sanitize_text(case["text"], case["kinds"])
                self.assertEqual(rail_sanitize.sanitize_text(once, case["kinds"]), once)

    def test_every_kind_has_a_case_it_changes_and_one_it_leaves(self):
        # A rule with only cases it leaves alone could find nothing at all,
        # and one with only cases it changes could find everything.
        for kind in sorted(rail_sanitize.KINDS):
            alone = [case for case in self.cases if case["kinds"] == [kind]]
            with self.subTest(kind):
                self.assertTrue(any(case["text"] != case["sanitized"] for case in alone))
                self.assertTrue(any(case["text"] == case["sanitized"] for case in alone))

    def test_every_key_shape_has_a_case(self):
        # A shape with no case is one the capture's Rust is not held to.
        shapes = json.loads(KEY_SHAPES.read_text(encoding="utf-8"))["shapes"]
        removed = [case["text"] for case in self.cases if CREDENTIAL in case["sanitized"]]
        for shape in shapes:
            with self.subTest(shape):
                self.assertTrue(any(re.search(shape, text) for text in removed))


class KeyShapesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shapes = json.loads(KEY_SHAPES.read_text(encoding="utf-8"))["shapes"]

    def test_the_file_lists_shapes(self):
        self.assertTrue(self.shapes)

    def test_no_shape_looks_around(self):
        # The capture compiles each shape with Rust's regex crate, which has
        # no look-ahead and no look-behind. The one anchor every shape gets
        # is put in front by each implementation, not written in the file.
        for shape in self.shapes:
            with self.subTest(shape):
                re.compile(shape)
                for group in ("(?=", "(?!", "(?<=", "(?<!"):
                    self.assertNotIn(group, shape)

    def test_a_module_whose_shapes_file_is_missing_does_not_load(self):
        # A copy of the module without its file must not be one whose key
        # rule finds nothing: it fails as it is loaded.
        with tempfile.TemporaryDirectory() as directory:
            alone = Path(directory) / "__init__.py"
            alone.write_bytes((HERE / "__init__.py").read_bytes())
            spec = importlib.util.spec_from_file_location("rail_sanitize_alone", alone)
            module = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            with self.assertRaises(FileNotFoundError):
                spec.loader.exec_module(module)

    def test_a_shapes_file_that_lists_none_does_not_load(self):
        with tempfile.TemporaryDirectory() as directory:
            alone = Path(directory) / "__init__.py"
            alone.write_bytes((HERE / "__init__.py").read_bytes())
            (Path(directory) / "key-shapes.json").write_text('{"shapes": []}', encoding="utf-8")
            spec = importlib.util.spec_from_file_location("rail_sanitize_alone", alone)
            module = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            with self.assertRaises(ValueError):
                spec.loader.exec_module(module)

    def test_a_place_of_no_characters_is_no_key(self):
        # With a shape that can find nothing, and with one whose key is one
        # character, there is still a result. The capture's tests hold the
        # same two cases.
        for shape, text, sanitized in (
            ("z*", "a zz é", "a [redacted:credential] é"),
            ("k", "k k xk", "[redacted:credential] [redacted:credential] xk"),
        ):
            with self.subTest(shape), tempfile.TemporaryDirectory() as directory:
                alone = Path(directory) / "__init__.py"
                alone.write_bytes((HERE / "__init__.py").read_bytes())
                (Path(directory) / "key-shapes.json").write_text(
                    json.dumps({"shapes": [shape]}), encoding="utf-8"
                )
                spec = importlib.util.spec_from_file_location("rail_sanitize_alone", alone)
                module = importlib.util.module_from_spec(spec)
                assert spec.loader is not None
                spec.loader.exec_module(module)
                self.assertEqual(module.sanitize_text(text, ["key"]), sanitized)


class SanitizeTextTest(unittest.TestCase):
    ALL = sorted(["key", "email", "phone", "ssn", "card"])

    def test_the_kinds_are_these_five(self):
        self.assertEqual(sorted(rail_sanitize.KINDS), self.ALL)

    def test_a_key_becomes_a_credential_and_a_persons_value_a_person(self):
        self.assertEqual(
            rail_sanitize.sanitize_text("sk-live-abc12345 alice@example.com", self.ALL),
            f"{CREDENTIAL} {PERSON}",
        )

    def test_the_markers_are_the_ones_removed_writes(self):
        self.assertEqual(CREDENTIAL, rail_sanitize.removed("credential"))
        self.assertEqual(PERSON, rail_sanitize.removed("person"))

    def test_only_the_kinds_asked_for_are_looked_for(self):
        text = "sk-live-abc12345 alice@example.com 415-555-0132 123-45-6789 4111111111111111"
        values = {
            "key": "sk-live-abc12345",
            "email": "alice@example.com",
            "phone": "415-555-0132",
            "ssn": "123-45-6789",
            "card": "4111111111111111",
        }
        for kind, value in values.items():
            with self.subTest(kind):
                out = rail_sanitize.sanitize_text(text, [kind])
                self.assertNotIn(value, out)
                for other, kept in values.items():
                    if other != kind:
                        self.assertIn(kept, out)

    def test_with_no_kind_the_text_comes_back(self):
        self.assertEqual(rail_sanitize.sanitize_text("alice@example.com", []), "alice@example.com")

    def test_a_kind_that_is_not_one_is_refused(self):
        # Most likely the text passed where the kinds belong, so the error
        # does not repeat it.
        with self.assertRaises(ValueError) as refused:
            rail_sanitize.sanitize_text("alice@example.com", ["email", "alice@example.com"])
        self.assertNotIn("alice", str(refused.exception))

    def test_a_bare_string_for_the_kinds_is_refused(self):
        # `"key"` where `["key"]` was meant would otherwise be read as the
        # three kinds `k`, `e` and `y`, and a caller would get its text back
        # with the key still in it.
        with self.assertRaises(ValueError):
            rail_sanitize.sanitize_text("sk-live-abc12345", "key")

    def test_a_marker_in_the_text_is_left_and_not_read_into(self):
        # A pseudonym's tag is sixteen hexadecimal characters, and these
        # sixteen are a card number.
        marked = "[pseudonym:account:4111111111111111]"
        self.assertEqual(rail_sanitize.sanitize_text(f"{marked} alice@example.com", self.ALL), f"{marked} {PERSON}")

    def test_places_that_overlap_are_one_place(self):
        # The address's name is a key, so two rules find the same characters.
        self.assertEqual(rail_sanitize.sanitize_text("sk-live-abc12345@example.com", self.ALL), CREDENTIAL)
        self.assertEqual(rail_sanitize.sanitize_text("sk-live-abc12345@example.com", ["email"]), PERSON)

    def test_a_value_that_stood_against_another_is_found_once_that_one_is_a_marker(self):
        # The card number touches the key's last letter, and a number that
        # touches a letter is not read. After the key is a marker it is.
        self.assertEqual(
            rail_sanitize.sanitize_text("AKIAIOSFODNN7EXAMPLE4111111111111111", self.ALL),
            f"{CREDENTIAL}{PERSON}",
        )

    def test_the_email_rule_finds_what_its_pattern_finds(self):
        # The rule is read outward from each `@` so that it stays fast on a
        # long string. `_EMAIL_PATTERN` is what it must find all the same.
        pattern = re.compile(rail_sanitize._EMAIL_PATTERN)
        texts = [case["text"] for case in json.loads(VECTORS.read_text(encoding="utf-8"))["text"]]
        texts += ["a@b.co@c.de", "..a@b.com", "a@b.c.d.e1", "a@@b.com", "a@b.com@c.org", "a@-b.com", "x a@b.com-y"]
        for text in texts:
            with self.subTest(text):
                self.assertEqual(
                    rail_sanitize._email_places(text),
                    [found.span() for found in pattern.finditer(text)],
                )


if __name__ == "__main__":
    unittest.main()
