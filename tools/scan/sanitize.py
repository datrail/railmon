"""What RailMon takes out of its output before it leaves the host, and what
it writes in its place.

A removed value becomes `[redacted:<word>]`: it is gone and cannot be
compared. A replaced value becomes `[pseudonym:<class>:<tag>]`: the same
value gives the same tag under the same key, so two scans can still be
compared for change, and without the key the tag says nothing about the
value. The word says what kind of value stood there, so a reader can tell a
credential from a query string without seeing either.

A policy says which classes of value are removed, replaced or kept: the
default policy shipped beside this module (`sanitize.default.json`), with an
operator's own file laid over it where there is one. `load_policy` reads
both and a `Sanitizer` applies the result to an evidence bundle: `RULES`
names, for every attribute a bundle can carry, the members that hold a value
of some class. All of this runs unless `RAIL_SANITIZE=off`; with that, a
bundle's values leave as collected, and its `sanitization` attribute says
`mode: none`.

`key_id`, `policy_version` and `rules_version` name the key and the policy a
run used, so two hosts, or two runs, can tell whether they used the same
ones. A bundle carries the first two in its `sanitization` attribute
(`Sanitizer.statement`), which a reader compares before it compares anything
else in two bundles.

Where the policy names a lookup file, each pseudonym written is also written
there beside its value, for the file's owner alone, and `lookup` reads it
back: `railmon lookup <tag>`. The file stays on the host.

Standard library only, like the scanner that loads it.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from typing import Any, Callable, Iterator, Mapping, NamedTuple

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

# A tag keeps the first 16 hexadecimal characters of the HMAC, 64 bits: two
# values of one class share a tag only by chance, among billions of values.
TAG_HEX = 16

# What `key_id` hashes in place of a value. It holds no zero byte and every
# message `pseudonym` hashes holds one, so the two never hash the same thing.
KEY_ID_CONTEXT = b"rail-sanitize-key-id-v1"
KEY_ID_HEX = 8
POLICY_VERSION_HEX = 12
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
    gives the same version, and any edit gives another. It is for a record
    of RailMon's capture, to say which rules it passed; a bundle carries
    `policy_version`."""
    return hashlib.sha256(data).hexdigest()[:RULES_VERSION_HEX]


def policy_version(schema_version: str, actions: Mapping[str, str]) -> str:
    """A short name for the part of a policy that decides what a bundle
    carries: its `schema_version` and the action in force for each class,
    once an operator's file is laid over the default policy. So a file that
    restates a default and one that leaves it out are one policy. An edit to
    anything else in a file changes records only, so it leaves this alone
    and no baseline has to be locked again for it."""
    canonical = json.dumps(
        {"classes": dict(actions), "schema_version": schema_version},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:POLICY_VERSION_HEX]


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


# ── the settings and the policy ─────────────────────────────────────────────

# Sanitization is on unless this variable says `off`. Not set and empty are
# the same: a compose file passes an empty value for a variable its `.env`
# leaves out.
SWITCH_ENV = "RAIL_SANITIZE"
ON = "on"
OFF = "off"

# The default policy: what each class does on a host whose operator has
# written nothing. It is a file shipped beside this module and not a table
# in it, so what a default install does can be read without reading source.
SHIPPED_POLICY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sanitize.default.json")
DEFAULT_SOURCE = "the default policy"

# An operator's own file, laid over the default policy member by member.
OPERATOR_POLICY_PATH = "/etc/rail/sanitize.json"
POLICY_ENV = "RAIL_SANITIZE_POLICY_FILE"

# The key a pseudonym is made with where the operator has set none. It is
# public: it stands here, and it is the same on every host. A pseudonym made
# with it still compares across scans, and hides a login name from a casual
# reader only: anyone can hash a list of names with it and find the one a tag
# stands for. `RAIL_SANITIZE_KEY` replaces it with a key of the host's own.
KEY_ENV = "RAIL_SANITIZE_KEY"
DEFAULT_KEY = b"DATRAIL"

KEEP = "keep"
REMOVE = "remove"
PSEUDONYM = "pseudonym"

# The two modes a bundle's `sanitization` attribute can state: it passed no
# policy, which is so only where sanitization is off, or it passed one, and
# then the statement names it.
MODE_NONE = "none"
MODE_POLICY = "policy"

# What a file may set each class to. A credential is always removed. A
# person's name, email, number or date is never replaced: whoever holds the
# key can try every possible value of one, so a pseudonym of it hides
# nothing from that reader. A query string can hold such a value too.
ALLOWED_ACTIONS: Mapping[str, frozenset[str]] = {
    "credential": frozenset({REMOVE}),
    "person": frozenset({REMOVE, KEEP}),
    "query": frozenset({REMOVE, KEEP}),
    "account": frozenset({KEEP, PSEUDONYM, REMOVE}),
    "path-user": frozenset({KEEP, PSEUDONYM, REMOVE}),
}

# The members a policy file has. All are checked for being known; the
# scanner acts on `schema_version`, `key_ref`, `classes` and `lookup_file`,
# and the rest are for RailMon's capture and its forwarder.
POLICY_KEYS = frozenset(
    {
        "schema_version",
        "key_ref",
        "classes",
        "headers",
        "fields",
        "bodies",
        "lookup_file",
        "free_text_detection",
    }
)

_SCHEMA_VERSION = re.compile(r"1\.\d+")
_KEY_REF = re.compile(r"env:([A-Za-z_][A-Za-z0-9_]*)")


class PolicyError(ValueError):
    """A setting or a policy that cannot be used. Whatever loads it stops on
    this: there is no falling back to output that is not sanitized."""


class Policy(NamedTuple):
    """One loaded policy: the action of every class, the key where a class
    is replaced, the two versions that name it, the lookup file where the
    operator's file names one, where the policy came from, and the variable
    the key was read from. That last one is None for the default key, and
    where no class is replaced."""

    actions: Mapping[str, str]
    key: bytes | None
    policy_version: str
    rules_version: str
    lookup_file: str | None = None
    source: str = DEFAULT_SOURCE
    key_source: str | None = None


def _warn(message: str) -> None:
    print(f"railmon: sanitization policy: {message}", file=sys.stderr)


def switched_on(env: Mapping[str, str]) -> bool:
    """Whether sanitization is on, which it is unless `RAIL_SANITIZE` says
    `off`. Anything but `on`, `off` or nothing raises `PolicyError`: a
    misspelt `off` must not read as on without a word, nor a misspelt `on`
    as anything at all."""
    value = (env.get(SWITCH_ENV) or "").strip()
    if value in ("", ON):
        return True
    if value == OFF:
        return False
    # The value is not repeated: set by mistake, it may be the key.
    raise PolicyError(f"{SWITCH_ENV} must be {ON}, {OFF} or not set")


def _object(data: bytes) -> dict[str, Any]:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PolicyError("the file is not JSON") from exc
    if not isinstance(document, dict):
        raise PolicyError("the file must hold one JSON object")
    return document


def _schema_version(document: Mapping[str, Any]) -> str:
    schema_version = document.get("schema_version")
    if not isinstance(schema_version, str) or _SCHEMA_VERSION.fullmatch(schema_version) is None:
        raise PolicyError("schema_version must be \"1.<n>\"")
    return schema_version


def _class_actions(document: Mapping[str, Any]) -> dict[str, str]:
    """The action a file names for each class it names, each one checked
    against what its class allows."""
    classes = document.get("classes", {})
    if not isinstance(classes, dict):
        raise PolicyError("classes must be an object of class: action")
    for cls, action in classes.items():
        if cls not in CLASSES:
            # Not ignored like an unknown member: the operator asked for a
            # kind of value to be hidden, and it would leave as it is.
            raise PolicyError(f"classes: {cls!r} is not a class this RailMon acts on")
        if not isinstance(action, str) or action not in ALLOWED_ACTIONS[cls]:
            allowed = ", ".join(sorted(ALLOWED_ACTIONS[cls]))
            raise PolicyError(f"classes.{cls}: must be one of {allowed}")
    return dict(classes)


def _login_classes_together(actions: Mapping[str, str]) -> None:
    if (actions["account"] == KEEP) != (actions["path-user"] == KEEP):
        # A login name is also the user segment of its home path. With one
        # class kept and the other not, the value left in place shows what
        # the marker beside it stands for.
        raise PolicyError("classes: account and path-user are kept together or not at all")


def default_policy(path: str = SHIPPED_POLICY_PATH) -> tuple[dict[str, Any], bytes]:
    """The default policy, as a document and as the file's bytes. It has to
    name an action for every class, under the rules an operator's file is
    held to. A file that is missing or fails them raises `PolicyError`: an
    image that lost or broke the file must not be an unsanitized one."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise PolicyError(
            f"{DEFAULT_SOURCE} {path}: cannot be read ({exc.strerror or type(exc).__name__})"
        ) from exc
    try:
        document = _object(data)
        _schema_version(document)
        actions = _class_actions(document)
        missing = sorted(CLASSES - set(actions))
        if missing:
            raise PolicyError(f"classes: no action for {', '.join(missing)}")
        _login_classes_together(actions)
    except PolicyError as exc:
        raise PolicyError(f"{DEFAULT_SOURCE} {path}: {exc}") from exc
    return document, data


def _key(key_ref: Any, env: Mapping[str, str]) -> tuple[bytes, str | None]:
    """The key pseudonyms are made with, and the variable it was read from,
    which is None for the default key. A variable's text is the key, as
    UTF-8."""
    if key_ref is not None:
        match = _KEY_REF.fullmatch(key_ref) if isinstance(key_ref, str) else None
        if match is None:
            raise PolicyError("key_ref must be \"env:<NAME>\"")
        name = match.group(1)
        key = (env.get(name) or "").strip().encode("utf-8")
        if not key:
            # The operator named a key of their own. The public one must
            # never stand in for it.
            raise PolicyError(f"key_ref: the variable {name} is not set")
        return key, name
    # Empty counts as not set, as it does for the switch.
    key = (env.get(KEY_ENV) or "").strip().encode("utf-8")
    return (key, KEY_ENV) if key else (DEFAULT_KEY, None)


def _policy(
    shipped: tuple[dict[str, Any], bytes],
    data: bytes | None,
    env: Mapping[str, str],
    warn: Callable[[str], None],
) -> Policy:
    document, shipped_data = dict(shipped[0]), shipped[1]
    actions = _class_actions(document)
    if data is not None:
        operator = _object(data)
        for name in sorted(set(operator) - POLICY_KEYS):
            # A newer file on an older RailMon. Stopping here would take a
            # host's sanitization down over a member that does not concern
            # its bundles.
            warn(f"unknown member {name!r} is ignored")
        _schema_version(operator)
        # A class the operator's file does not name keeps the default
        # policy's action. Any other member it has replaces the default's.
        actions.update(_class_actions(operator))
        document.update(operator)
    _login_classes_together(actions)

    key: bytes | None = None
    key_source: str | None = None
    if PSEUDONYM in actions.values():
        key, key_source = _key(document.get("key_ref"), env)

    lookup_file = document.get("lookup_file")
    if lookup_file is not None and not (isinstance(lookup_file, str) and os.path.isabs(lookup_file)):
        # A relative path would be another file from every working directory.
        raise PolicyError("lookup_file must be an absolute path")

    return Policy(
        actions=actions,
        key=key,
        policy_version=policy_version(document["schema_version"], actions),
        # Of the operator's file where there is one, and else of the
        # default policy. No record carries it yet.
        rules_version=rules_version(shipped_data if data is None else data),
        lookup_file=lookup_file,
        key_source=key_source,
    )


def parse_policy(
    data: bytes | None,
    env: Mapping[str, str],
    warn: Callable[[str], None] = _warn,
    shipped_path: str = SHIPPED_POLICY_PATH,
) -> Policy:
    """The policy in force: the default policy, with an operator's file laid
    over it where `data` holds one, checked. `env` is where the key is read.
    Raises `PolicyError`; a message names a member or a variable and never
    repeats a key."""
    return _policy(default_policy(shipped_path), data, env, warn)


def load_policy(
    env: Mapping[str, str] | None = None,
    operator_path: str = OPERATOR_POLICY_PATH,
    warn: Callable[[str], None] = _warn,
    shipped_path: str = SHIPPED_POLICY_PATH,
) -> Policy | None:
    """The policy this process runs under, or None where sanitization is off
    (`RAIL_SANITIZE=off`). Off is taken as written: an operator's file is
    then not read, so it neither applies nor stops anything.

    On, the default policy is in force, with the operator's file laid over
    it: the file `RAIL_SANITIZE_POLICY_FILE` names, else the one at
    `operator_path` if a file is there. A setting that is not one of its
    values, a file that is named and missing, one that cannot be read or
    fails a check, and a default policy that is missing or broken all raise
    `PolicyError`: a typing mistake must not turn into unsanitized output."""
    env = os.environ if env is None else env
    if not switched_on(env):
        return None
    shipped = default_policy(shipped_path)
    found = _policy_file(env, operator_path)
    if found is None:
        return _policy(shipped, None, env, warn)
    path, data = found
    try:
        return _policy(shipped, data, env, warn)._replace(source=f"{path}, over {DEFAULT_SOURCE}")
    except PolicyError as exc:
        raise PolicyError(f"{path}: {exc}") from exc


def _policy_file(env: Mapping[str, str], operator_path: str) -> tuple[str, bytes] | None:
    """The operator's policy file, as its path and bytes, or None where
    there is none: the variable is unset and `operator_path` holds no file."""
    named = (env.get(POLICY_ENV) or "").strip()
    path = named or operator_path
    if not named and not os.path.lexists(path):
        return None
    try:
        with open(path, "rb") as handle:
            return path, handle.read()
    except OSError as exc:
        raise PolicyError(f"{path}: cannot be read ({exc.strerror or type(exc).__name__})") from exc


def start_line(
    policy: Policy | None,
    env: Mapping[str, str] | None = None,
    operator_path: str = OPERATOR_POLICY_PATH,
) -> str:
    """What a process says once as it starts, for `policy` as `load_policy`
    returned it: whether sanitization is on, where the policy in force came
    from, and which key pseudonyms are made with, by its id. It is how an
    operator sees that a misspelt variable left the default key in force.
    The key itself is never in it."""
    if policy is None:
        env = os.environ if env is None else env
        line = f"sanitization is off ({SWITCH_ENV}={OFF}): evidence bundles leave as collected"
        path = (env.get(POLICY_ENV) or "").strip() or (operator_path if os.path.lexists(operator_path) else "")
        return f"{line}; the policy file {path} is not in force" if path else line
    line = f"sanitization is on; policy: {policy.source}"
    if policy.key is None:
        return f"{line}; no class is replaced by a pseudonym, so no key is in use"
    which = "the default key, which is public" if policy.key == DEFAULT_KEY else f"the one in {policy.key_source}"
    return f"{line}; key: {which} (key_id {key_id(policy.key)})"


# ── the rules for an evidence bundle ────────────────────────────────────────

# Steps of a member path: a key, `EACH` for every item of a list, or `DEEP`
# for every string anywhere below, a mapping's keys included.
EACH = "[]"
DEEP = "**"

# How a member is read. Three are classes, applied to the member whole:
PERSON = "person"
ACCOUNT = "account"
PATH = "path-user"
# and three are a class read inside a value that holds more than it:
OWNER = "owner"            # `person`, when the owner was read from a git email or a login
CONFIG_USER = "config-user"  # `account`, for the user half of `user[:group]`
TEXT = "text"              # `path-user`, for each home path inside a sentence
# One is no class: what the bundle says of the policy it passed.
STATEMENT = "statement"

# One entry for every attribute a bundle can carry, naming the members that
# hold a value of some class. An empty entry says every member is kept: it is
# a label, a closed set, a version or a count, or a reader downstream matches
# on it. An attribute with no entry stops the scan (`Sanitizer.bundle`), so a
# new attribute cannot leave the host before someone has read what it holds.
#
# No URL is named: the scanner has already taken the query, the userinfo and
# every key-shaped segment out of each (`redact_url`), and its readers match
# on the result, markers included.
RULES: Mapping[str, tuple[tuple[tuple[str, ...], str], ...]] = {
    "agent_instance": ((("process", "cwd"), PATH),),
    "agent_type": (),
    "approval_policy": (((DEEP,), TEXT),),
    "container_identity": (),
    "credential_inventory": (),
    "credential_provenance": (),
    "declared_destinations": (),
    "deployment": (),
    "egress_containment": (
        (("observations", "runtime_socket_mounts", EACH), PATH),
        (("allow_list", EACH, "binaries", EACH), PATH),
        (("reasons", EACH), TEXT),
    ),
    "egress_proxy_declared": (),
    "framework_identity": (),
    "harness_identity": (),
    # An API's routes, as its own spec gives them. `/Users/{id}` is a route a
    # rule matches a call on, so none of them is read as a home path.
    "http_operations": (),
    "image_digest": (),
    "in_layer_deleted_secrets": (),
    "inference_endpoint": (),
    "llm_provider": (),
    "mcp_servers_declared": (),
    "mcp_servers_observed": (),
    "model_name": (),
    # A folder bound where it sits on the host (`-v "$PWD:$PWD"`) has its
    # home path in `target` as well as in `source`.
    "mounts": (((EACH, "source"), PATH), ((EACH, "target"), PATH)),
    "observed_destinations": (),
    "observed_file_access": (((EACH, "path"), PATH),),
    "observed_ingress_peers": (),
    "observed_listeners": (),
    "owner": (((), OWNER),),
    "permissions": (((DEEP,), TEXT),),
    "sandbox_network_policy": (),
    "sandbox_type": (),
    # What the bundle says of the policy it passed. Its builder writes that
    # it passed none, and the sanitizer it then passes writes its own.
    "sanitization": (((), STATEMENT),),
    "skills_inventory": (),
    "system_info": ((("capture_files", EACH), PATH),),
    "system_prompt_present": (),
    "system_prompt_text": (),
    "tool_allow_deny": (((DEEP,), TEXT),),
    "tool_capability_envelope": (),
    "tool_names": (),
    # `source` is the MCP config file a server was read from: `~` for the
    # agent's HOME, the whole path for a file outside it. A tool's
    # description, schema and annotations are what its `schema_sha256` is of,
    # so they are kept as the server gave them.
    "tool_schemas": (((EACH, "source"), PATH),),
    "undeclared_destinations": (),
    "user": (((), CONFIG_USER),),
    "user_info": (
        (("username",), ACCOUNT),
        (("container_username",), ACCOUNT),
        (("home",), PATH),
        (("git_user_name",), PERSON),
        (("git_user_email",), PERSON),
        ((), OWNER),
    ),
}

# Where an owner was read from when the operator set none. Each names a
# person: a git email, or a login.
OWNER_FALLBACK_SOURCES = frozenset({"GIT_AUTHOR_EMAIL", "git user.email", "USER", "LOGNAME"})

# A home directory: `/home/<user>` or `/Users/<user>`. `/root` holds no
# login name, so it is not one of these.
_HOME = r"/(?:home|Users)/"
_HOME_PATH = re.compile(_HOME + r"([^/]+)")
# The same inside a sentence, where the path has to begin as a path: at the
# start, or after something that is not part of a longer path, or after
# `file://`. One more `/` may come before it where that one begins as a path
# does: Claude Code writes an absolute path in a permission rule as `//path`,
# `Read(//home/alice/**)`. That `/` is not one after a `:`, so the host of
# `http://home/alice` is not read as a home directory. The segment ends where
# a path or a sentence would end it.
_HOME_IN_TEXT = re.compile(
    r"(?:(?<![\w.~/-])|(?<=file://)|(?<=(?<![\w.~/:-])/))" + _HOME + r"([^/\s\"'`,;:)}>|]+)"
)
# A user segment with one of these is a pattern or a placeholder, not a
# name: `/home/*/project`, `/home/${USER}`, `/home/<user>`. A marker has a
# bracket, so a segment already replaced is left alone too.
_NOT_A_NAME = frozenset("*?[]{}$<>")


def is_login_name(name: Any) -> bool:
    """Whether `name` names a login a person may hold. `root` and a uid in
    digits do not, and Rail Center's ceiling reads both."""
    return isinstance(name, str) and bool(name) and name != "root" and not name.isdigit()


class SanitizeError(RuntimeError):
    """A bundle that cannot be sanitized. The scan stops on it."""


# ── the lookup file ─────────────────────────────────────────────────────────

# The one mode the lookup file may have: its owner reads and writes it, and
# no one else does either.
LOOKUP_MODE = 0o600

_PSEUDONYM = re.compile(rf"\[pseudonym:({_WORD}):([0-9a-f]{{{TAG_HEX}}})\]")
_TAG = re.compile(rf"[0-9a-f]{{{TAG_HEX}}}")


def _open_lookup(path: str) -> int:
    """The lookup file, open to be read and appended to: created for its
    owner alone, or as it was found when it is that already. Any other file
    is refused before a byte is written to it. It holds every value this
    host has replaced, so one that another user can read has already given
    them away, one that is a link may be written somewhere else, and one
    with a second name (a hard link) is read under that name by whoever can
    reach it there."""
    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, LOOKUP_MODE)
        except FileExistsError:
            fd = os.open(path, flags)
        else:
            # The mode asked for, whatever the process's umask took from it.
            os.fchmod(fd, LOOKUP_MODE)
    except OSError as exc:
        raise SanitizeError(
            f"the lookup file {path} cannot be opened ({exc.strerror or type(exc).__name__})"
        ) from exc
    info = os.fstat(fd)
    if not (
        stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == LOOKUP_MODE
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
    ):
        os.close(fd)
        raise SanitizeError(
            f"the lookup file {path} must be a regular file of mode 0600 owned by the user "
            "RailMon runs as, with no other name (hard link); nothing was written to it"
        )
    return fd


def _lookup_entries(data: bytes) -> Iterator[tuple[str, str, str]]:
    """Each (class, tag, value) a lookup file's bytes hold. A line that is
    not one is passed over, so a file cut short in the middle of a line
    still answers for the rest."""
    for line in data.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        cls, tag, value = entry.get("class"), entry.get("tag"), entry.get("value")
        if isinstance(cls, str) and isinstance(tag, str) and isinstance(value, str):
            yield cls, tag, value


def append_lookups(path: str, replaced: Mapping[str, str]) -> None:
    """Writes each pseudonym in `replaced`, marker to value, to the lookup
    file as one line of JSON: `tag`, `class`, `value`. A pseudonym the file
    already holds is not written again, so the file grows with the values a
    host has and not with the scans it runs. Raises `SanitizeError` where
    the file is not its owner's alone, or cannot be written."""
    fd = _open_lookup(path)
    try:
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
        held = b"".join(chunks)
        known = {(cls, tag) for cls, tag, _ in _lookup_entries(held)}
        lines = []
        for marker, value in replaced.items():
            match = _PSEUDONYM.fullmatch(marker)
            if match is None or (match.group(1), match.group(2)) in known:
                continue
            entry = {"tag": match.group(2), "class": match.group(1), "value": value}
            lines.append(json.dumps(entry, sort_keys=True) + "\n")
        if not lines:
            return
        # A file that ends in the middle of a line gets its line ended first,
        # so the first entry written is not lost to the one cut short.
        start = "" if not held or held.endswith(b"\n") else "\n"
        data = (start + "".join(lines)).encode("utf-8")
        # One write, so two scans that append at once do not cut each
        # other's lines.
        if os.write(fd, data) != len(data):
            raise SanitizeError(f"the lookup file {path} was not written whole")
    except OSError as exc:
        raise SanitizeError(
            f"the lookup file {path} cannot be written ({exc.strerror or type(exc).__name__})"
        ) from exc
    finally:
        os.close(fd)


def lookup(path: str, wanted: str) -> list[tuple[str, str]]:
    """What a pseudonym stands for: each (class, value) the lookup file holds
    under its tag. `wanted` is a pseudonym as a bundle shows it, and then
    only its own class answers, or the tag's 16 characters alone. Raises
    `ValueError` for anything else, and `OSError` where the file cannot be
    read."""
    wanted = wanted.strip()
    match = _PSEUDONYM.fullmatch(wanted)
    cls, tag = (match.group(1), match.group(2)) if match is not None else (None, wanted)
    if _TAG.fullmatch(tag) is None:
        raise ValueError("not a pseudonym, nor the 16 characters of one")
    with open(path, "rb") as handle:
        data = handle.read()
    found: list[tuple[str, str]] = []
    for entry_cls, entry_tag, value in _lookup_entries(data):
        if entry_tag == tag and cls in (None, entry_cls) and (entry_cls, value) not in found:
            found.append((entry_cls, value))
    return found


class Sanitizer:
    """Applies one policy to evidence bundles."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        # Each pseudonym written and the value it stands for, until the
        # lookup file has them.
        self._replaced: dict[str, str] = {}

    def statement(self) -> dict[str, str]:
        """What a bundle says of the policy it passed: the version of the
        rules that decide a bundle's content and, where a class is replaced,
        the id of the key. Two bundles with one statement can be compared.
        Under another, the same value has another marker in each, and a
        comparison would read every one of them as a change."""
        value = {"mode": MODE_POLICY, "policy_version": self.policy.policy_version}
        if self.policy.key is not None:
            value["key_id"] = key_id(self.policy.key)
        return value

    # ── a value of one class ──

    def _marker(self, cls: str, value: str) -> str:
        """`value` as the policy leaves a value of `cls`."""
        action = self.policy.actions[cls]
        if action == KEEP or not value or is_marker(value):
            return value
        if action == REMOVE:
            return removed(cls)
        assert self.policy.key is not None  # `_policy` reads one for a pseudonym
        marker = pseudonym(self.policy.key, cls, value)
        self._replaced[marker] = value
        return marker

    def _account(self, name: Any) -> Any:
        return self._marker(ACCOUNT, name) if is_login_name(name) else name

    def _user_segment(self, match: re.Match[str]) -> str:
        segment = match.group(1)
        if _NOT_A_NAME & set(segment):
            return match.group(0)
        start = match.start(1) - match.start(0)
        return match.group(0)[:start] + self._marker(PATH, segment)

    def path_growth(self) -> int:
        """The most characters `path` adds to a path: the marker it writes
        for the user segment, less the one character the shortest name has.
        A builder that bounds a path's length leaves this much room below
        its bound, so a path it lists still fits once the marker is in it."""
        action = self.policy.actions[PATH]
        if action == KEEP:
            return 0
        if action == REMOVE:
            return len(removed(PATH)) - 1
        assert self.policy.key is not None  # `_policy` reads one for a pseudonym
        return len(pseudonym(self.policy.key, PATH, "x")) - 1

    def path(self, path: Any) -> Any:
        """A path with its user segment as the policy leaves one; the rest
        of the path as it was. A path outside a home directory is returned
        as it came, which is what keeps `/var/run/docker.sock`, `/etc` and
        the other paths a reader matches by prefix in place."""
        if not isinstance(path, str) or self.policy.actions[PATH] == KEEP:
            return path
        match = _HOME_PATH.match(path)
        if match is None:
            return path
        return self._user_segment(match) + path[match.end():]

    def text(self, text: Any) -> Any:
        """A sentence RailMon wrote, with the user segment of each home path
        it quotes as the policy leaves one, and every other word as it was."""
        if not isinstance(text, str) or self.policy.actions[PATH] == KEEP:
            return text
        return _HOME_IN_TEXT.sub(self._user_segment, text)

    def _config_user(self, value: Any) -> Any:
        """Docker's `Config.User`: `user`, `uid`, `user:group` or `uid:gid`.
        A group named like its user is that user's own group, so it takes
        the same marker."""
        if not isinstance(value, str):
            return value
        already = _MARKER.match(value)
        if already is not None and value[already.end():already.end() + 1] in ("", ":"):
            # The user half is a marker, which has colons of its own.
            return value
        user, colon, group = value.partition(":")
        marker = self._account(user)
        if marker == user:
            return value
        return marker + colon + (marker if group == user else group)

    def _owner(self, value: Any, source_key: str) -> None:
        """An owner read from a git email or a login names a person. One the
        operator set is the label they file the agent under, and stays."""
        if (
            isinstance(value, dict)
            and value.get(source_key) in OWNER_FALLBACK_SOURCES
            and isinstance(value.get("owner"), str)
        ):
            value["owner"] = self._marker(PERSON, value["owner"])

    def _statement(self, value: Any) -> dict[str, str]:
        """The statement of a bundle that has now passed this policy. A
        bundle that says it passed none is as its builder left it. One that
        says this policy has passed it before, and nothing in it changes.
        One that says another policy holds that policy's markers, which this
        one leaves as they are, so it is refused: under this statement they
        would be compared with values they do not stand for."""
        mine = self.statement()
        if value not in ({"mode": MODE_NONE}, mine):
            raise SanitizeError("the bundle says it passed another sanitization policy than the one in force")
        return mine

    # ── a member of an attribute's value ──

    def _deep(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, list):
            return [self._deep(item) for item in node]
        if isinstance(node, dict):
            keys = self._keys(node)
            return {keys[key]: self._deep(item) for key, item in node.items()}
        return node

    def _keys(self, node: dict[Any, Any]) -> dict[Any, Any]:
        """Each key of `node`, and the key it leaves under.

        Two keys that differ only in what is taken out of them read the
        same afterwards: two users' files of one name where the segment is
        removed, or a key written with a marker already in it beside the
        path that marker is made from. The agent writes these files, so
        the scan must not stop on them, and neither entry may be written
        over the other. One of them keeps the key and each other one gets
        ` #2`, ` #3` and so on behind it, so every entry is in the bundle.

        Which one keeps the key does not depend on their order in the file:
        a key the policy changed comes before one that already read that
        way, and then they go by their own spelling. A number another key
        of the object already ends in is passed over."""
        leaves = {key: self.text(key) for key in node}
        sharing: dict[Any, list[Any]] = {}
        for key, new_key in leaves.items():
            sharing.setdefault(new_key, []).append(key)
        if len(sharing) == len(leaves):
            return leaves
        taken = set(sharing)
        for new_key in sorted((k for k, keys in sharing.items() if len(keys) > 1), key=str):
            number = 1
            in_order = sorted(sharing[new_key], key=lambda key: (leaves[key] == key, str(key)))
            for key in in_order[1:]:
                while True:
                    number += 1
                    numbered = f"{new_key} #{number}"
                    if numbered not in taken:
                        break
                taken.add(numbered)
                leaves[key] = numbered
        return leaves

    def _apply(self, node: Any, steps: tuple[str, ...], rule: str) -> Any:
        """`node` with `rule` applied to each member `steps` leads to. A
        member that is not there, or not of the shape the path expects, is
        left as it is: a BLIND or FAILED attribute has no value to walk."""
        if not steps:
            if rule == PERSON:
                return self._marker(PERSON, node) if isinstance(node, str) else node
            if rule == ACCOUNT:
                return self._account(node)
            if rule == PATH:
                return self.path(node)
            if rule == CONFIG_USER:
                return self._config_user(node)
            if rule == TEXT:
                return self.text(node)
            if rule == STATEMENT:
                return self._statement(node)
            raise SanitizeError(f"unknown rule {rule!r}")
        step, rest = steps[0], steps[1:]
        if step == DEEP:
            return self._deep(node)
        if step == EACH:
            return [self._apply(item, rest, rule) for item in node] if isinstance(node, list) else node
        if isinstance(node, dict) and step in node:
            node[step] = self._apply(node[step], rest, rule)
        return node

    def _attributes(self, attributes: dict[str, Any]) -> None:
        for name, attribute in attributes.items():
            rules = RULES.get(name)
            if rules is None:
                raise SanitizeError(
                    f"no sanitization rule for the attribute {name!r}: "
                    "tools/scan/sanitize.py RULES has to say what it holds"
                )
            if not isinstance(attribute, dict):
                continue
            for steps, rule in rules:
                if rule == OWNER:
                    # `owner`'s source sits beside it under another name in
                    # each of the two attributes that carry one.
                    self._owner(attribute.get("value"), "owner_source" if name == "user_info" else "source")
                elif attribute.get("value") is not None:
                    attribute["value"] = self._apply(attribute["value"], steps, rule)
            # What the scanner says about how it read the attribute. It
            # quotes the config roots it scanned.
            for key in ("method", "note"):
                if key in attribute:
                    attribute[key] = self.text(attribute[key])

    def bundle(self, bundle: dict[str, Any]) -> dict[str, Any]:
        """A sanitized copy of an evidence bundle, version 1 or 2. The
        envelope is returned as it is: its members are the labels the bundle
        is filed under. So are an attribute's `status`, `reason`, `tier` and
        `authored_by`, which coverage and comparison read.

        Sanitizing the result again returns it unchanged.

        Where the policy names a lookup file, the pseudonyms written are in
        it before this returns. If they cannot be written there this raises,
        and the bundle does not leave: its pseudonyms would be ones nobody
        on this host could read back."""
        out = copy.deepcopy(bundle)
        scopes = [out, out.get("sandbox"), *(out.get("agents") or ())]
        for scope in scopes:
            if isinstance(scope, dict) and isinstance(scope.get("attributes"), dict):
                self._attributes(scope["attributes"])
        replaced, self._replaced = self._replaced, {}
        if replaced and self.policy.lookup_file is not None:
            append_lookups(self.policy.lookup_file, replaced)
        return out


# ── `railmon lookup` ────────────────────────────────────────────────────────


def _shown(value: str) -> str:
    """`value` as a terminal can show it: a character that does not print is
    written as its escape (`\\x1b`, `\\n`, `\\u202e`). A value is what a scan
    read on the host, a container's user for one, so it is not text this
    host's operator wrote, and printed as it is it could move the cursor or
    start a second line."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in value)


def main(argv: list[str] | None = None) -> int:
    """`railmon lookup <tag>`: prints what a pseudonym stands for, from the
    lookup file the policy names, one value to a line (`_shown`). The policy
    file is read for that path and nothing else, so the key does not have to
    be set where this runs."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="railmon lookup",
        description="Print the value a pseudonym stands for, from this host's lookup file.",
    )
    parser.add_argument("tag", help="a pseudonym as a bundle shows it, or its 16 characters alone")
    args = parser.parse_args(argv)
    try:
        found = _policy_file(os.environ, OPERATOR_POLICY_PATH)
        if found is None:
            raise PolicyError("no policy file is set here, and only one names a lookup file")
        path, data = found
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise PolicyError(f"{path}: the file is not JSON") from exc
        lookup_file = document.get("lookup_file") if isinstance(document, dict) else None
        if not (isinstance(lookup_file, str) and os.path.isabs(lookup_file)):
            raise PolicyError(f"{path}: names no lookup_file")
        try:
            values = lookup(lookup_file, args.tag)
        except OSError as exc:
            raise PolicyError(
                f"{lookup_file}: cannot be read ({exc.strerror or type(exc).__name__})"
            ) from exc
    except (PolicyError, ValueError) as exc:
        print(f"railmon lookup: {exc}", file=sys.stderr)
        return 2
    if not values:
        print("railmon lookup: the lookup file holds no value under that tag", file=sys.stderr)
        return 1
    for cls, value in values:
        # One tag under two classes is two values; each says which it is.
        print(_shown(value) if len(values) == 1 else f"{cls}\t{_shown(value)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
