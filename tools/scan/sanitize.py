"""Markers for values RailMon takes out before they leave the host.

A removed value becomes `[redacted:<word>]`: it is gone and cannot be
compared. A replaced value becomes `[pseudonym:<class>:<tag>]`: the same
value gives the same tag under the same key, so two scans can still be
compared for change, and without the key the tag says nothing about the
value. The word says what kind of value stood there, so a reader can tell a
credential from a query string without seeing either.

`key_id` and `rules_version` name the key and the policy file a run used, so
two hosts, or two runs, can tell whether they used the same ones.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

# The kinds of value a marker can name. A writer names one of these and
# nothing else, because whatever stands in the class position is written to
# the output. A host or a destination is not among them: its tag has to be
# made over the spelling a comparison uses, which this module does not know.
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

# A tag keeps the first 16 hexadecimal characters of the HMAC, 64 bits: two
# values of one class share a tag only by chance, among billions of values.
TAG_HEX = 16

# What `key_id` hashes in place of a value. It holds no zero byte and every
# message `pseudonym` hashes holds one, so the two never hash the same thing.
KEY_ID_CONTEXT = b"rail-sanitize-key-id-v1"
KEY_ID_HEX = 8
RULES_VERSION_HEX = 12

# Three spellings that carry no word, and that a reader takes for a removed
# value all the same. The scanner writes the first where it redacts as it
# collects, and its readers match on it, so it stays. The other two are in
# records stored before this grammar: the capture chain's and RailDash's.
SCANNER_SPELLING = "[redacted]"
STORED_SPELLINGS = frozenset({"[REDACTED]", "[REDACTED-BY-RAILDASH]"})

# The shape of a marker, as a reader knows it. A word is lower-case words
# joined by hyphens; which words there are is each writer's to say.
_WORD = r"[a-z]+(?:-[a-z]+)*"
_MARKER = re.compile(rf"\[redacted:{_WORD}\]|\[pseudonym:{_WORD}:[0-9a-f]{{{TAG_HEX}}}\]")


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


def pseudonym(key: bytes, cls: str, value: str) -> str:
    """The marker for a value that was replaced. The same value gives the
    same marker under the same key; another key, or another class, gives
    another. The value is hashed exactly as read: a login or a path segment
    in another case is another login or segment."""
    _require_class(cls)
    if not key:
        # An HMAC with no key is a plain hash, and a plain hash of a login
        # name is undone by hashing guesses.
        raise ValueError("a pseudonym needs a key")
    # The class is hashed in front of the value and ended by a zero byte, so
    # one string in two classes gives two tags.
    message = f"{cls}\0{value}".encode("utf-8")
    tag = hmac.new(key, message, hashlib.sha256).hexdigest()[:TAG_HEX]
    return f"[pseudonym:{cls}:{tag}]"


def key_id(key: bytes) -> str:
    """A short name for `key`. Two hosts that hold the same key get the same
    id, so comparing ids tells them so without either showing its key."""
    if not key:
        raise ValueError("a key id needs a key")
    return hmac.new(key, KEY_ID_CONTEXT, hashlib.sha256).hexdigest()[:KEY_ID_HEX]


def rules_version(data: bytes) -> str:
    """A short name for one policy file, made from its bytes: the same file
    gives the same version, and any edit gives another. A record carries it,
    to say which rules it passed."""
    return hashlib.sha256(data).hexdigest()[:RULES_VERSION_HEX]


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
