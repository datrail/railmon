"""The part of RailMon's sanitizer that other components share: the markers
a sanitized value is written as, the pseudonym, and the rules that find a
value in free text.

A removed value becomes `[redacted:<word>]`: it is gone and cannot be
compared. A replaced value becomes `[pseudonym:<class>:<tag>]`: the same
value gives the same tag, on this host and on every other, so two outputs
can still be compared for change. The tag is a hash with no key. It keeps a
value out of plain sight, and whoever hashes guesses at a login name finds
it. The word says what kind of value stood there, so a reader can tell a
credential from a query string without seeing either.

`sanitize_text` writes a marker over each value its rules find in a string:
a vendor's key, an email address, a phone number, a US social security
number, a card number. A rule reads how a value is written and nothing else.
It finds no name and no place, and a value written another way is left.

RailMon's scanner (`tools/scan/sanitize.py`) and its capture
(`src/sanitize.rs`) write these markers, and whatever reads RailMon's output
meets them. `vectors.json`, beside this module, lists what each function
gives for which input, and every implementation is tested against it.

Where a rule is applied is its caller's to say: which member of which
document holds a login name, which strings are text, and what the policy in
force does with each. This module holds no policy and reads no setting.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterable
from typing import Any

__all__ = [
    "CLASSES",
    "KINDS",
    "MARKER_PATTERN",
    "REASONS",
    "SCANNER_SPELLING",
    "STORED_SPELLINGS",
    "TAG_HEX",
    "TEXT_RULES_VERSION",
    "WORD_PATTERN",
    "is_marker",
    "pseudonym",
    "removed",
    "sanitize_text",
]

# The kinds of value a rule can name. A writer names one of these and nothing
# else, because whatever stands in the class position is written to the
# output. A host or a destination is not among them: its tag has to be made
# over the spelling a comparison uses, which this module does not know.
CLASSES = frozenset(
    {
        "credential",
        "person",
        "query",
        "account",
        "path-user",
    }
)

# Why a value went that no rule had classified: the detection service found
# it, or could not check it; a tool's schema does not declare it; or it is a
# body that was not parsed. A removed value's marker carries one of these
# where it carries no class. Nothing is ever replaced under one of them.
REASONS = frozenset({"detected", "unscanned", "undeclared", "body"})

# A tag keeps the first 16 hexadecimal characters of the SHA-256, 64 bits:
# two values of one class share a tag only by chance, among billions of
# values.
TAG_HEX = 16

# Three spellings that carry no word, and that a reader takes for a removed
# value all the same. The scanner writes the first where it redacts as it
# collects, and its readers match on it, so it stays. The other two are in
# records stored before this grammar: the capture chain's and RailDash's.
SCANNER_SPELLING = "[redacted]"
STORED_SPELLINGS = frozenset({"[REDACTED]", "[REDACTED-BY-RAILDASH]"})

# The shape of a marker, as a reader knows it, for a caller that looks for
# one inside a longer string. A word is lower-case words joined by hyphens;
# which words there are is each writer's to say.
WORD_PATTERN = r"[a-z]+(?:-[a-z]+)*"
MARKER_PATTERN = rf"\[redacted:{WORD_PATTERN}\]|\[pseudonym:{WORD_PATTERN}:[0-9a-f]{{{TAG_HEX}}}\]"
_MARKER = re.compile(MARKER_PATTERN)


def _require_class(cls: str) -> None:
    if cls not in CLASSES:
        # Most likely a real value passed where its class belongs, so the
        # message does not repeat it.
        raise ValueError("not a sanitization class")


def removed(word: str) -> str:
    """The marker for a value that was removed and cannot be compared. The
    word is the value's class, or one of `REASONS` for a value no rule had
    classified."""
    if word not in CLASSES and word not in REASONS:
        # As in `_require_class`: the message does not repeat what was passed.
        raise ValueError("not a word a removed value's marker carries")
    return f"[redacted:{word}]"


def pseudonym(cls: str, value: str) -> str:
    """The marker for a value that was replaced. The same value gives the
    same marker on every host, and another class gives another. The value
    is hashed exactly as read: a login or a path segment in another case is
    another login or segment.

    The tag is a SHA-256 with no key. Two scans compare by it, and it keeps
    a value out of plain sight; it does not keep a login name from whoever
    hashes a list of likely ones."""
    _require_class(cls)
    # The class is hashed in front of the value and ended by a zero byte, so
    # one string in two classes gives two tags.
    message = f"{cls}\0{value}".encode("utf-8")
    tag = hashlib.sha256(message).hexdigest()[:TAG_HEX]
    return f"[pseudonym:{cls}:{tag}]"


def is_marker(value: Any) -> bool:
    """Whether `value` is a marker and nothing else: a string that is, whole,
    one of the two forms or one of the three spellings without a word. A
    value that only holds a marker, as a path does around its user segment,
    is not one.

    The shape is read and not `CLASSES`, so a marker from a writer with other
    words than this module's is known for what it is."""
    if not isinstance(value, str):
        return False
    return (
        value == SCANNER_SPELLING
        or value in STORED_SPELLINGS
        or _MARKER.fullmatch(value) is not None
    )


# Moves with any change to what a text rule finds, since that changes what
# leaves a host.
TEXT_RULES_VERSION = 1

# The kinds of value a text rule finds: a vendor's key, and four kinds of a
# person's.
KINDS = frozenset({"key", "email", "phone", "ssn", "card"})

# Every rule reads ASCII and names its characters one by one, with no `\d`,
# `\w`, `\s` or `\b` and no flag. Python's `re` and Rust's `regex` crate then
# read each expression alike, and the capture, which is Rust, finds what this
# module finds.

Place = tuple[int, int]


def _digit(text: str, index: int) -> bool:
    """Whether the character at `index` is a digit. False off either end, so
    it also says whether a number goes on past a place."""
    return 0 <= index < len(text) and "0" <= text[index] <= "9"


def _letter(text: str, index: int) -> bool:
    """Whether the character at `index` is a letter. False off either end."""
    return 0 <= index < len(text) and ("A" <= text[index] <= "Z" or "a" <= text[index] <= "z")


def _fraction(text: str, index: int) -> bool:
    """Whether the digits at `index` are the fraction of a decimal number: a
    `.` stands right before them, and right before that a digit or nothing. A
    text is read in the pieces its markers cut it into, so nothing stands
    before a `.` that follows a marker. A number that was replaced there
    leaves its fraction a fraction, and the text reads the same again."""
    return index >= 1 and text[index - 1] == "." and (index == 1 or _digit(text, index - 2))


def _key_shapes() -> tuple[str, ...]:
    """The shapes a vendor's key is written in, from `key-shapes.json` beside
    this module. The capture builds the same file in, so the two hold one
    list."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "key-shapes.json")
    with open(path, encoding="utf-8") as handle:
        shapes = json.load(handle)["shapes"]
    if not shapes:
        # A list with no shape would find no key and say nothing.
        raise ValueError("key-shapes.json lists no shape")
    return tuple(shapes)


# Not right after a letter or a digit: that is what keeps `risk-management`
# from being read as an `sk-` key. A key glued to the word before it is
# missed, which is rarer than an ordinary word that holds a key's prefix.
_KEY_SHAPES = tuple(re.compile(r"(?<![A-Za-z0-9])(?:" + shape + r")") for shape in _key_shapes())
# The same shapes with nothing in front, for a key read at a given place.
_KEY_SHAPES_HERE = tuple(re.compile(shape) for shape in _key_shapes())


def _key_places(text: str) -> list[Place]:
    # Each shape is looked for on its own, so one shape's key never hides
    # another's that starts inside it. A place of no characters is no key: a
    # shape that could find one would find it between any two characters.
    return [
        found.span()
        for shape in _KEY_SHAPES
        for found in shape.finditer(text)
        if found.end() > found.start()
    ]


def _key_here(text: str, at: int, limit: int) -> int | None:
    ends = [found.end() for shape in _KEY_SHAPES_HERE if (found := shape.match(text, at, limit))]
    return max(ends, default=None)


# An email address: letters, digits and `._%+-`, an `@`, dotted labels, and a
# last label of two letters or more. `_EMAIL_PATTERN` is the rule.
_EMAIL_NAME = r"[A-Za-z0-9._%+-]"
_EMAIL_HOST = r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
_EMAIL_PATTERN = rf"{_EMAIL_NAME}+@{_EMAIL_HOST}"
_EMAIL_NAME_CHARACTER = re.compile(_EMAIL_NAME)
_EMAIL_HOST_AT = re.compile(_EMAIL_HOST)


def _email_places(text: str) -> list[Place]:
    """What `_EMAIL_PATTERN` finds, read outward from each `@`. Python's
    `re` would try the name again from every character of a long run that no
    `@` follows, and a megabyte of letters would take it about twenty
    minutes; this reads each character a fixed number of times."""
    places: list[Place] = []
    # Where the last address ended. A name does not reach back past it.
    floor = 0
    at = text.find("@")
    while at != -1:
        start = at
        while start > floor and _EMAIL_NAME_CHARACTER.match(text[start - 1]):
            start -= 1
        host = _EMAIL_HOST_AT.match(text, at + 1) if start < at else None
        if host is not None:
            places.append((start, host.end()))
            floor = host.end()
        at = text.find("@", max(at + 1, floor))
    return places


# A North American number in three groups, `415-555-0132` or
# `(415) 555 0132`, with `+1` or `1` in front or not. The first two groups
# each begin with 2 to 9. Between the groups stands a space, a dash or a dot,
# and unless the first group is in brackets one of the two is a dash or a
# dot: three groups with only spaces between them are also how three counts
# in a row are written.
_PHONE_GROUPS = re.compile(
    r"(?:\+1[ .-]?|1[ .-])?"
    r"(?:\([2-9][0-9]{2}\)[ .-]?[2-9][0-9]{2}[ .-]"
    r"|[2-9][0-9]{2}(?:[.-][2-9][0-9]{2}[ .-]|[ ][2-9][0-9]{2}[.-]))"
    r"[0-9]{4}"
)

# An international number is `+` and this many digits (ITU-T E.164 allows 15).
_PHONE_PLUS_DIGITS = (8, 15)
_PHONE_SEPARATORS = " .-"


def _phone_groups_places(text: str) -> list[Place]:
    places: list[Place] = []
    position = 0
    while (found := _PHONE_GROUPS.search(text, position)) is not None:
        start, end = found.span()
        # Not part of a longer run of digits. A bracket or a `+` in front
        # already stands between the number and whatever came before it.
        if (_digit(text, start) and _digit(text, start - 1)) or _digit(text, end):
            position = start + 1
        else:
            places.append((start, end))
            position = end
    return places


def _phone_here(text: str, at: int, limit: int) -> int | None:
    found = _PHONE_GROUPS.match(text, at, limit)
    if found is None or (found.end() < limit and _digit(text, found.end())):
        return None
    return found.end()


def _phone_plus_places(text: str) -> list[Place]:
    """`+` and 8 to 15 digits, bare or in groups with one space, dash or dot
    between them. Where more groups follow than a number has digits, the
    number is the groups that fit: a number is often followed by another."""
    least, most = _PHONE_PLUS_DIGITS
    places: list[Place] = []
    plus = text.find("+")
    while plus != -1:
        index = plus + 1
        end = plus
        count = 0
        # A country code does not begin with 0.
        if _digit(text, index) and text[index] != "0":
            while True:
                stop = index
                while _digit(text, stop):
                    stop += 1
                if count + (stop - index) > most:
                    break
                count += stop - index
                end = stop
                if stop < len(text) and text[stop] in _PHONE_SEPARATORS and _digit(text, stop + 1):
                    index = stop + 1
                else:
                    break
        if count >= least:
            places.append((plus, end))
            plus = text.find("+", end)
        else:
            plus = text.find("+", plus + 1)
    return places


def _phone_places(text: str) -> list[Place]:
    return _phone_groups_places(text) + _phone_plus_places(text)


# A US social security number, `nnn-nn-nnnn`, with its dashes.
_SSN = re.compile(r"[0-9]{3}-[0-9]{2}-[0-9]{4}")


def _ssn_issued(text: str, start: int) -> bool:
    """Whether the number in the form at `start` is outside the ranges that
    are never issued: a number in one of them is some other number written
    the same way."""
    area, group, serial = text[start : start + 3], text[start + 4 : start + 6], text[start + 7 : start + 11]
    return area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"


def _ssn_places(text: str) -> list[Place]:
    places: list[Place] = []
    position = 0
    while (found := _SSN.search(text, position)) is not None:
        start, end = found.span()
        if _ssn_issued(text, start) and not _digit(text, start - 1) and not _digit(text, end):
            places.append((start, end))
            position = end
        else:
            position = start + 1
    return places


def _ssn_here(text: str, at: int, limit: int) -> int | None:
    found = _SSN.match(text, at, limit)
    if found is None or not _ssn_issued(text, at) or (found.end() < limit and _digit(text, found.end())):
        return None
    return found.end()


# A card number has this many digits (ISO/IEC 7812 allows 19).
_CARD_DIGITS = (13, 19)
_CARD_SEPARATORS = " -"
# Every group of a card number but its last has this many digits or more, as
# the networks print them: 4-4-4-4, 4-6-5, 4-6-4. A row of shorter numbers is
# a list, and one such row in ten would pass the check.
_CARD_GROUP_DIGITS = 4
_DIGIT_RUN = re.compile(r"[0-9]+")


def _luhn(digits: str) -> bool:
    """The check digit every card network's numbers carry: from the right,
    every second digit is doubled, and the digits of the results add up to a
    multiple of ten. One number in ten passes by chance."""
    total = 0
    for offset, character in enumerate(reversed(digits)):
        digit = ord(character) - ord("0")
        if offset % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _card_start(digits: str) -> bool:
    """Whether a number begins as a card network's do: with 3, 4, 5 or 6, or
    with 2221 to 2720, which is Mastercard's second range."""
    return digits[0] in "3456" or "2221" <= digits[:4] <= "2720"


def _card_here(text: str, at: int, limit: int) -> int | None:
    """Where the card number ends whose first group is the run of digits at
    `at`, or None. Nothing is read from `limit` on.

    A card number is 13 to 19 digits, bare or in groups with one space or one
    dash between them, that pass the check and begin as a card's do. A group
    is a whole run of digits, and the number touches no letter: the digits
    inside an identifier or a hash are not a number anyone wrote. Nor is the
    fraction of a decimal number, which `_card_places` leaves out: a float is
    printed with 16 or 17 digits there. Where more groups follow than a card
    has digits, the number is the longest run of groups that is one: an
    expiry date or a security code is often written right after it."""
    least, most = _CARD_DIGITS
    # Every run of groups from this one that a card could be, shortest first,
    # as (where it ends, how many of `digits` it has).
    candidates: list[tuple[int, int]] = []
    digits = ""
    start = at
    while (run := _DIGIT_RUN.match(text, start, limit)) is not None:
        end = run.end()
        if len(digits) + (end - start) > most:
            break
        digits += text[start:end]
        if len(digits) >= least and not (end < limit and _letter(text, end)):
            candidates.append((end, len(digits)))
        if (
            end - start >= _CARD_GROUP_DIGITS
            and end + 1 < limit
            and text[end] in _CARD_SEPARATORS
            and _digit(text, end + 1)
        ):
            start = end + 1
        else:
            break
    for end, count in reversed(candidates):
        if _card_start(digits[:count]) and _luhn(digits[:count]):
            return end
    return None


def _card_places(text: str) -> list[Place]:
    places: list[Place] = []
    # Where the last number found ended: a run before it is one of its groups.
    position = 0
    for run in _DIGIT_RUN.finditer(text):
        start = run.start()
        if start < position or _letter(text, start - 1) or _fraction(text, start):
            continue
        end = _card_here(text, start, len(text))
        if end is not None:
            places.append((start, end))
            position = end
    return places


_FINDERS: dict[str, Callable[[str], list[Place]]] = {
    "key": _key_places,
    "email": _email_places,
    "phone": _phone_places,
    "ssn": _ssn_places,
    "card": _card_places,
}

# The rules that do not read a value while a letter or a digit stands right
# in front of it, each as it reads a value at a given place: where the value
# that begins at `at` ends, or None, with nothing read from `limit` on. An
# email address and a `+` number are read whatever stands in front of them.
_HERE: dict[str, Callable[[str, int, int], int | None]] = {
    "key": _key_here,
    "phone": _phone_here,
    "ssn": _ssn_here,
    "card": _card_here,
}


def _place_here(text: str, at: int, limit: int, kinds: frozenset[str]) -> tuple[int, bool] | None:
    """The value of `kinds` that begins at `at`, read as the first thing in a
    string that ends at `limit`: where it ends and whether it is a key, or
    None. Where two rules each read one there, the two are one place."""
    end = at
    key = False
    for kind in kinds:
        here = _HERE.get(kind)
        found = here(text, at, limit) if here is not None else None
        if found is not None and found > at:
            end = max(end, found)
            key = key or kind == "key"
    return (end, key) if end > at else None


def _sanitize_between_markers(text: str, kinds: frozenset[str]) -> str:
    """`text`, which holds no marker, with a marker over each place a rule of
    `kinds` finds."""
    found = [(start, end, kind == "key") for kind in kinds for start, end in _FINDERS[kind](text)]
    if not found:
        return text
    # Places that overlap are one place. It is a credential if any of them
    # was a key, since that is the reading that matters most to whoever meets
    # the marker.
    found.sort()
    merged: list[tuple[int, int, bool]] = []
    for start, end, key in found:
        if merged and start < merged[-1][1]:
            before = merged[-1]
            merged[-1] = (before[0], max(before[1], end), before[2] or key)
        else:
            merged.append((start, end, key))
    pieces: list[str] = []
    position = 0
    for index, (start, end, key) in enumerate(merged):
        pieces.append(text[position:start])
        pieces.append(removed("credential" if key else "person"))
        # A value can stand right against the one before it. It was not read
        # above, since a letter or a digit stood in front of it, and it would
        # be read in the result, where a marker does. So it is read here, as
        # far as the next place, and whatever stands against it in turn.
        # That is what makes sanitizing a result again change nothing.
        limit = merged[index + 1][0] if index + 1 < len(merged) else len(text)
        while (here := _place_here(text, end, limit, kinds)) is not None:
            end, key = here
            pieces.append(removed("credential" if key else "person"))
        position = end
    pieces.append(text[position:])
    return "".join(pieces)


def _sanitize(text: str, kinds: frozenset[str]) -> str:
    # A marker already in the string is left as it is, and no rule reads
    # into one: a pseudonym's tag can be sixteen digits.
    pieces: list[str] = []
    position = 0
    for marker in _MARKER.finditer(text):
        pieces.append(_sanitize_between_markers(text[position : marker.start()], kinds))
        pieces.append(marker.group())
        position = marker.end()
    pieces.append(_sanitize_between_markers(text[position:], kinds))
    return "".join(pieces)


def sanitize_text(text: str, kinds: Iterable[str]) -> str:
    """`text` with a marker over each value of `kinds` its rules find:
    `[redacted:credential]` over a vendor's key, `[redacted:person]` over an
    email address, a phone number, a US social security number or a card
    number. `kinds` names some of `KINDS`; with none, `text` comes back as it
    is.

    A marker already in `text` is left as it is, and sanitizing what this
    returns changes nothing.

    A rule finds a value by how it is written. A number is found only where
    it is not part of a longer run of digits."""
    asked = frozenset(kinds)
    if not asked <= KINDS:
        raise ValueError("not a kind a text rule finds")
    if not asked:
        return text
    return _sanitize(text, asked)
