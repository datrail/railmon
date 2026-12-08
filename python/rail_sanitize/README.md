# rail_sanitize

The part of RailMon's sanitizer that other components share: the markers a
sanitized value is written as, the pseudonym, and the rules that find a value
in free text. RailMon's scanner and its capture write the markers, and
whatever reads RailMon's output meets them.

```python
from rail_sanitize import is_marker, pseudonym, removed, sanitize_text

removed("credential")            # "[redacted:credential]"
pseudonym("account", "alice")    # "[pseudonym:account:f704007241b286f2]"
is_marker("[redacted:person]")   # True
is_marker("/home/[pseudonym:path-user:0123456789abcdef]/project")  # False: it only holds one

sanitize_text("mail alice@example.com, key sk-live-abc12345", ["key", "email"])
# "mail [redacted:person], key [redacted:credential]"
```

- `removed(word)` is the marker for a value that was removed and cannot be
  compared. The word is the value's class (`CLASSES`), or one of `REASONS`
  for a value no rule had classified.
- `pseudonym(cls, value)` is the marker for a value that was replaced. The
  tag is the first 16 hexadecimal characters of SHA-256 over the class, a
  zero byte and the value as UTF-8, with no key. The same value gives the
  same marker on every host, so two outputs compare. It keeps a value out of
  plain sight; it does not keep a login name from whoever hashes a list of
  likely ones.
- `is_marker(value)` says whether a string is, whole, one of the two forms
  or one of the three spellings without a word that a reader still meets
  (`[redacted]`, `[REDACTED]`, `[REDACTED-BY-RAILDASH]`). It reads the shape
  and not `CLASSES`, so a marker from a writer with other words is known for
  what it is.
- `MARKER_PATTERN` and `WORD_PATTERN` are the shape as regular expressions,
  for a caller that looks for a marker inside a longer string.
- `sanitize_text(text, kinds)` is the string with a marker over each value
  its rules find, of the kinds asked for (`KINDS`). The next section says
  what each rule reads.
- `TEXT_RULES_VERSION` is a number that moves with any change to what a text
  rule finds.

Where a rule is applied is the caller's to say: which member of which
document holds a login name, which strings are text, and what the policy in
force does with each. The module holds no policy and reads no setting.
RailMon's are in `tools/scan/sanitize.py`.

## The text rules

A rule finds a value by how it is written, and writes a marker over it.

| Kind | Found where it is written as | Becomes |
|---|---|---|
| `key` | one of the shapes in `key-shapes.json`, not starting right after a letter or a digit | `[redacted:credential]` |
| `email` | `name@host.tld`: letters, digits and `._%+-` before the `@`, dotted labels after it, and a last label of two letters or more | `[redacted:person]` |
| `phone` | a North American number in three groups, `415-555-0132` or `(415) 555 0132`: a space, a dash or a dot between the groups, with a dash or a dot in at least one of the two places unless the first group is in brackets; `+1` or `1` in front or not; the first two groups each beginning with 2 to 9. Or `+` and 8 to 15 digits, bare or in groups | `[redacted:person]` |
| `ssn` | `nnn-nn-nnnn`, with the dashes, outside the ranges that are never issued: a first group of `000`, `666` or `900` to `999`, a second of `00`, a third of `0000` | `[redacted:person]` |
| `card` | 13 to 19 digits that pass the Luhn check and begin with `3`, `4`, `5`, `6`, or `2221` to `2720`; bare, or in groups joined by a space or a dash where every group but the last has four digits or more; touching no letter, and not the fraction of a decimal number | `[redacted:person]` |

- A number is found only where it is not part of a longer run of digits. A
  card number also touches no letter, so the digits inside an identifier or
  a hash are left.
- A card number is not read as the fraction of a decimal number: right after
  a `.` that a digit stands before, or that begins the string or follows a
  marker. A float is printed with 16 or 17 digits after its point, and of
  those that begin as a card's do, one in ten passes the check. After
  `No.` it is read.
- Where a card number or a `+` number is followed by more groups of digits,
  it is read as far as it can be one: an expiry date after a card number is
  left, and so is whatever follows fifteen digits after a `+`.
- Places that overlap are one place, and it is a credential if a key was
  among them.
- A value right against one that was found is found too, though a letter or
  a digit stands in front of it: in `AKIAIOSFODNN7EXAMPLE4111111111111111`
  the card number is read once the key before it is.
- A marker already in the string is left as it is, and no rule reads into
  one. Sanitizing a result again changes nothing.
- Every rule reads ASCII. A digit or a letter outside it is not read.

What a rule does not read is left: a name, a place, a date of birth or a
postal address; a credential in no vendor's shape; an address with a quoted
name; a phone number written as bare digits, in three groups with only spaces
between them, or in a national form outside North America with no `+`; a
social security number without its dashes; a card number with other
separators, or right after a digit and a `.`.

`key-shapes.json` holds the key shapes as text. They are
`asp_redaction.SECRET_TOKEN_RES` (`python/asp_spelling`), and RailMon's tests
hold the file equal to that list. The module reads the file as it is loaded,
and does not load without it.

## The vectors

`vectors.json` lists, for the pseudonym, class, value and marker, each marker
computed with `openssl` and not by this code; the strings a reader takes for
a marker and the ones it does not; and, for the text rules, strings with the
kinds asked for and what each must come out as, written by hand, the near
misses among them. An implementation in another language is held to the same
file. RailMon's Rust (`src/sanitize.rs`) is tested against the pseudonym, the
markers and every text case, and builds `key-shapes.json` in.

## Using it

Standard library only, Python 3.10 or later. Install it pinned to a RailMon
commit:

```
rail-sanitize @ git+https://github.com/datrail/railmon@<commit>#subdirectory=python/rail_sanitize
```

or vendor `__init__.py` and `key-shapes.json` as a package named
`rail_sanitize`. RailMon's own scanner loads it by path from this directory,
so its image installs nothing.

## Tests

```bash
python3 -m unittest discover -s python/rail_sanitize/tests
```
