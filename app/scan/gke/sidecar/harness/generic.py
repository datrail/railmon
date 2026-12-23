"""The generic reader (RC-520): the harness fields that need no profile.

The shared reader (reader.py, beside this file) runs this when no profile's
markers match the agent (`harness_reader_for` gives None). An unknown harness
keeps its own files in its own formats, so nothing here guesses at them. It
reads only what any harness may use:

* `.mcp.json` (its `mcpServers`, or `servers` as some editors write it) in
  each --config-path folder, the agent's working directory, its home and
  /workdir, and an `mcpServers` key in the top-level *.json files under
  --config-path: mcp_servers_declared;
* `AGENTS.md` in the same folders: system_prompt_present, and its text only
  with --collect-system-prompt;
* the agent's `*_MODEL` and `*_BASE_URL` environment variables, the ones the
  scanner already knows first: model_name, inference_endpoint and, from a
  vendor's name in them, llm_provider;
* model-like keys (`model`, `modelName`, `defaultModel`, ...), base-URL keys
  beside them, provider keys, and permission- and approval-named keys in the
  top-level *.json files under --config-path: model_name, llm_provider,
  inference_endpoint, tool_allow_deny and approval_policy.

It also finds what a profile would know by discovery (RC-558), by the
conventions harnesses share rather than any one harness's layout:

* the harness's homes: --config-path, a `<NAME>_HOME`/`_DIR`/`_CONFIG_DIR`
  variable whose name has the harness command's name in it (HERMES_HOME,
  CODEX_HOME), and `~/.<name>` and `~/.config/<name>`; their top-level
  JSON, YAML and TOML files are read as the *.json under --config-path are,
  and an MCP server map is known by its shape (named entries with a `url` or
  `command`) under any key naming MCP;
* harness_identity: the package that installs the command the agent runs,
  an npm package whose `bin` names it or a Python distribution whose console
  script does, beside the command's own bin folder or one on its PATH;
* skills_inventory: `SKILL.md` files (the shared skill format) in the homes;
* tool_names: tool calls, in the shapes chat APIs share (`tool_use`,
  `function_call`, `toolCall`, `{"function": {"name", "arguments"}}`), in the
  JSONL and SQLite files under the homes, newest first;
* mcp_servers_observed: those calls' names as `mcp__{server}__{tool}` (any
  server) or `{server}__{tool}` / `{server}.{tool}` (a declared server's).

A field it still can't fill is BLIND with UNKNOWN_HARNESS: a harness without
a profile may keep that field anywhere, so not finding it is never evidence
that it is unset. A value found by discovery says so in its note.

Like reader.py it imports nothing of railmon's: `read_generic_config` is
handed the reader module, whose `Sources`, `Agent`, result shape and caps it
uses.
"""

from __future__ import annotations

import datetime
import json
import math
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    import tomllib
except ImportError:  # Python before 3.11
    tomllib = None  # type: ignore[assignment]

GENERIC = "generic"
UNKNOWN = "UNKNOWN_HARNESS"

MCP_FILE = ".mcp.json"
PROMPT_FILE = "AGENTS.md"
# The prompt files harnesses share, AGENTS.md first: looked for in each
# folder, and one level down in a harness home (OpenClaw's workspace/).
PROMPT_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "SOUL.md")
# Folders an MCP config or AGENTS.md is looked for in besides --config-path,
# as the agent sees them: its working directory, its home, and the scanner's
# own default MCP folder.
AGENT_FOLDERS = ("$AGENT_CWD", "~", "/workdir")

# The variables the scanner itself reads (scan_agent_environment's
# detect_model and collect_model_egress), first and in its order; then any
# other *_MODEL or *_BASE_URL only when its name says a model service: an
# app's APP_BASE_URL or a framework's AUTH_USER_MODEL is not the agent's model.
KNOWN_MODEL_VARS = ("RAIL_LLM_MODEL", "LLM_MODEL", "OPENAI_MODEL", "ANTHROPIC_MODEL", "OPENCLAW_MODEL")
KNOWN_BASE_URL_VARS = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "RAIL_LLM_BASE_URL",
                       "LLM_BASE_URL")
MODEL_VAR = re.compile(r"^[A-Z0-9_]+_MODEL$")
BASE_URL_VAR = re.compile(r"^[A-Z0-9_]+_BASE_URL$")
# A *_MODEL that names another kind of model than the one the agent talks to.
NOT_CHAT_MODEL_WORDS = ("EMBED", "RERANK", "WHISPER", "TTS", "STT", "TRANSCRIB")

# Vendors, by a word that names them in a variable, a model's "vendor/model"
# prefix or a provider key, and the name llm_provider reports.
PROVIDERS = {
    "openai": "openai", "anthropic": "anthropic", "claude": "anthropic", "gemini": "google",
    "google": "google", "vertex": "google-vertex", "azure": "azure", "bedrock": "aws-bedrock",
    "mistral": "mistral", "groq": "groq", "ollama": "ollama", "deepseek": "deepseek", "cohere": "cohere",
    "openrouter": "openrouter", "together": "together", "fireworks": "fireworks", "xai": "xai",
    "grok": "xai", "perplexity": "perplexity", "litellm": "litellm", "gpt": "openai",
}
# The words, as whole parts of a variable's name split at "_", that say it
# names a model service. MODEL counts only for a *_BASE_URL, since every
# *_MODEL has it; AGENT only for a *_MODEL (AGENT_MODEL is the agent's
# model, AGENT_BASE_URL is likely its own address).
LLM_NAME_WORDS = frozenset({"LLM", "LLMS", "AI", "GENAI", "INFERENCE", "CHAT", "COMPLETION", "COMPLETIONS",
                            *(word.upper() for word in PROVIDERS)})
MODEL_VAR_WORDS = LLM_NAME_WORDS | {"AGENT"}
BASE_URL_VAR_WORDS = LLM_NAME_WORDS | {"MODEL", "MODELS"}

# Keys, compared with case and separators folded away.
MODEL_KEYS = frozenset({"model", "models", "modelname", "modelid", "defaultmodel", "llmmodel", "primarymodel",
                        "chatmodel"})
MODEL_OBJECT_KEYS = ("primary", "default", "name", "id", "model")
BASE_URL_KEYS = frozenset({"baseurl", "apibase", "apibaseurl", "llmbaseurl", "modelbaseurl", "endpoint",
                           "apiendpoint"})
PROVIDER_KEYS = frozenset({"provider", "llmprovider", "modelprovider"})
# Where a base URL is the model's: under a key naming one of these, or beside
# a model key.
MODEL_CONTEXT_WORDS = ("model", "provider", "llm", "inference")
MCP_KEYS = frozenset({"mcpservers"})
# An MCP server's entry: one of these says where the server is.
MCP_SERVER_KEYS = ("url", "command", "httpurl", "serverurl")
# Permission-named keys, as the bundle's own reader names them
# (evidence_bundle.PERMISSION_KEY_ALIASES) and the tool lists harnesses use.
PERMISSION_KEYS = frozenset({"permission", "permissions", "allowtools", "denytools", "allowedtools",
                             "disallowedtools", "deniedtools", "blockedtools", "toolallowlist", "tooldenylist",
                             "toolpermissions", "toolpolicy"})
# An allow or deny list under a key naming tools (`tools.allow`) is one too.
TOOL_RULE_KEYS = frozenset({"allow", "deny", "ask", "allowlist", "denylist", "blocklist"})
APPROVAL_WORD = "approval"
APPROVAL_CONTEXT = re.compile(r"tool|exec|permission|command|shell")
# Other permission-shaped keys: a key naming tools or commands with an
# allow, deny, enable or disable word in it
# (command_allowlist, disabled_toolsets, enabled_tools).
PERMISSION_SUBJECT = ("tool", "command", "exec", "shell", "bash")
PERMISSION_WORDS = re.compile(r"allow|deny|disabled|enabled|blocked|excluded|forbidden")

DISCOVERED = "found by discovery, not a harness profile"
CONFIG_SUFFIXES = (".json", ".yaml", ".yml", ".toml")
# The command words that run a harness rather than name it.
INTERPRETER = re.compile(r"^(python[0-9.]*|pypy[0-9.]*|node|nodejs|bun|deno|sh|bash|dash|zsh|ruby|perl|java|uv|uvx|"
                         r"npx|pnpm|env|tini|dumb-init|exec|nohup|sudo)$")
HOME_VAR = re.compile(r"^[A-Z0-9_]+_(HOME|DIR|CONFIG_DIR|CONFIG_HOME|STATE_DIR|DATA_DIR)$")
SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".exe")
# Discovery's walks: how deep, how many folders listed, and folders never entered.
WALK_DEPTH = 5
WALK_MAX_DIRS = 400
SKILL_MAX = 100
SKIP_DIRS = frozenset({"node_modules", ".git", ".cache", "__pycache__", ".venv", "venv", "site-packages",
                       "dist-packages", "tmp", "cache", "logs", "log"})
FILE_SUFFIX = re.compile(r"\.(json|jsonl|ya?ml|toml|md|txt|db|sqlite3?|log|env|lock|py|js|mjs|ts|sh|bak|tmp|gz)$",
                         re.IGNORECASE)
TRANSCRIPT_SUFFIXES = (".jsonl", ".db", ".sqlite", ".sqlite3")
SQLITE_MAX_BYTES = 16_000_000
SQLITE_MAX_ROWS = 20_000
SQLITE_MAGIC = b"SQLite format 3\x00"
SQLITE_MAX_VALUE = 1_000_000   # bytes in one value; a larger one is skipped
SQLITE_SECONDS = 5             # for all of one database's queries
PACKAGE_MAX_READS = 300
# A tool call, as chat APIs and harness transcripts record one.
CALL_TYPES = frozenset({"tooluse", "functioncall", "toolcall", "customtoolcall", "servertooluse", "mcptooluse",
                        "mcpcall"})
TOOL_NAME = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
# How a harness may name an MCP server's tool: any server with the mcp__
# prefix, which only MCP tools use; otherwise only a declared server's.
MCP_TOOL_PATTERNS = ({"pattern": "mcp__{server}__{tool}", "undeclared": True},
                     {"pattern": "{server}__{tool}"}, {"pattern": "{server}.{tool}"})


def _fold(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _provider_word(text: str) -> str | None:
    """The vendor a name or prefix names, by a whole word in it."""
    for word in re.split(r"[^a-z0-9]+", text.lower()):
        if word in PROVIDERS:
            return PROVIDERS[word]
    return None


class _Walk:
    """What the top-level *.json files under --config-path declare, found at
    any depth (documents are already depth-capped by the reader's parser):
    each (file, key path, value), in file order then document order.

    A credential-named key (env, headers, auth, secrets, apiKey, ...; the
    reader's is_credential_key) is neither taken nor walked into: a value
    found under it is kept under a flattened path (env.APPROVAL_KEY) that no
    longer names the credential key, so redaction, which judges each key by
    its own name, would let it through."""

    def __init__(self, is_credential_key: Callable[[Any], bool]) -> None:
        self.is_credential_key = is_credential_key
        self.models: list[tuple[str, str, str]] = []
        self.base_urls: list[tuple[str, str, str]] = []
        self.providers: list[tuple[str, str, str]] = []
        self.mcp: list[tuple[str, str, dict[str, Any]]] = []
        self.permissions: list[tuple[str, str, Any]] = []
        self.approvals: list[tuple[str, str, Any]] = []

    def document(self, shown: str, doc: Any) -> None:
        pending: list[tuple[Any, str]] = [(doc, "")]
        while pending:
            item, path = pending.pop(0)
            if isinstance(item, list):
                pending[0:0] = [(child, f"{path}.{i}" if path else str(i)) for i, child in enumerate(item)]
                continue
            if not isinstance(item, dict):
                continue
            keys = {_fold(k) for k in item}
            beside_model = bool(keys & MODEL_KEYS)
            children = []
            for key, value in item.items():
                folded, where = _fold(key), f"{path}.{key}" if path else str(key)
                if self.is_credential_key(key):
                    continue
                if (folded in MCP_KEYS and isinstance(value, dict)) or (
                        ("mcp" in folded or folded == "servers") and _server_map(value)):
                    self.mcp.append((shown, where, value))
                    # A server's own tool rules (enabled_tools, disabled_tools).
                    for name, server in value.items():
                        for rule, item in (server.items() if isinstance(server, dict) else ()):
                            if not self.is_credential_key(rule) and _permission_key(_fold(rule), "tool"):
                                self.permissions.append((shown, f"{where}.{name}.{rule}", item))
                    continue
                if _permission_key(folded, path):
                    self.permissions.append((shown, where, value))
                    # Its mode (permissions.defaultMode) is how calls are approved.
                    for rule, item in (value.items() if isinstance(value, dict) else ()):
                        if _fold(rule).endswith("mode") and isinstance(item, str):
                            self.approvals.append((shown, f"{where}.{rule}", item))
                    continue
                if APPROVAL_WORD in folded or (
                        folded.endswith("mode") and isinstance(value, str) and APPROVAL_CONTEXT.search(path.lower())):
                    # An approval key, or the mode of a tool or exec policy (tools.exec.mode: ask).
                    self.approvals.append((shown, where, value))
                    continue
                if folded in MODEL_KEYS:
                    model = _model_value(value)
                    if model:
                        self.models.append((shown, where, model))
                if folded in PROVIDER_KEYS and isinstance(value, str) and value.strip():
                    self.providers.append((shown, where, value.strip()))
                if (folded in BASE_URL_KEYS and isinstance(value, str) and "://" in value
                        and (beside_model or any(w in path.lower() for w in MODEL_CONTEXT_WORDS))):
                    self.base_urls.append((shown, where, value.strip()))
                children.append((value, where))
            pending[0:0] = children


def _server_map(value: Any) -> bool:
    """Whether `value` is an MCP server map by its shape: named entries, each
    an object, at least one saying where its server is (url, command)."""
    if not isinstance(value, dict) or not value or not all(isinstance(v, dict) for v in value.values()):
        return False
    return any(_fold(k) in MCP_SERVER_KEYS for v in value.values() for k in v)


def _permission_key(folded: str, path: str) -> bool:
    if folded in PERMISSION_KEYS or (folded in TOOL_RULE_KEYS and "tool" in path.lower()):
        return True
    return any(word in folded for word in PERMISSION_SUBJECT) and bool(PERMISSION_WORDS.search(folded))


def loads_yaml(text: str) -> Any:
    """A YAML document in the subset harness configs write: block mappings
    and sequences, flow [lists] and {maps}, plain and quoted scalars,
    comments, and | and > block text. Anchors, tags and multi-document
    streams raise ValueError (PARSE_FAILED), so nothing is half-read."""
    lines: list[tuple[int, str]] = []
    content = False   # a line before this one that is neither blank nor a comment
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.strip() in ("---", "...") and not content:
            continue
        if raw.strip() == "---":
            raise ValueError(f"line {number}: more than one document")
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raise ValueError(f"line {number}: a tab in the indentation")
        content = content or bool(raw.strip() and not raw.lstrip().startswith("#"))
        lines.append((number, raw))
    pos = 0

    def strip_comment(value: str) -> str:
        quote = None
        for i, ch in enumerate(value):
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
                return value[:i].rstrip()
        return value.rstrip()

    def significant(i: int) -> bool:
        stripped = lines[i][1].strip()
        return bool(stripped) and not stripped.startswith("#")

    def skip() -> None:
        nonlocal pos
        while pos < len(lines) and not significant(pos):
            pos += 1

    def indent_of(i: int) -> int:
        return len(lines[i][1]) - len(lines[i][1].lstrip(" "))

    def scalar(word: str, number: int) -> Any:
        word = word.strip()
        if not word:
            return None
        if word[0] in "&*!":
            raise ValueError(f"line {number}: anchors, aliases and tags aren't read")
        if word[0] == '"':
            try:
                return json.loads(word)
            except ValueError as exc:
                raise ValueError(f"line {number}: {exc}") from None
        if word[0] == "'":
            if len(word) < 2 or word[-1] != "'":
                raise ValueError(f"line {number}: an unclosed quote")
            return word[1:-1].replace("''", "'")
        if word[0] in "[{":
            return flow(word, number)
        lowered = word.lower()
        if lowered in ("null", "~"):
            return None
        if lowered in ("true", "yes", "on"):
            return True
        if lowered in ("false", "no", "off"):
            return False
        if re.fullmatch(r"[-+]?[0-9]+", word):
            return int(word)
        if re.fullmatch(r"[-+]?([0-9]*\.[0-9]+|[0-9]+\.[0-9]*)([eE][-+]?[0-9]+)?", word):
            return float(word)
        return word

    def flow(word: str, number: int) -> Any:
        """[a, b] or {k: v}, one level of nesting in each item at most."""
        opener, closer = word[0], {"[": "]", "{": "}"}[word[0]]
        if not word.endswith(closer):
            raise ValueError(f"line {number}: a flow collection that doesn't close on its line")
        items, depth, quote, start = [], 0, None, 1
        body = word[1:-1]
        for i, ch in enumerate(body + ","):
            if quote:
                quote = None if ch == quote else quote
            elif ch in "'\"":
                quote = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                items.append(body[start - 1:i].strip())
                start = i + 2
        items = [item for item in items if item]
        if opener == "[":
            return [scalar(item, number) for item in items]
        out = {}
        for item in items:
            key, sep, value = item.partition(":")
            if not sep:
                raise ValueError(f"line {number}: {item!r} in a flow map has no value")
            key = key.strip()
            out[scalar(key, number) if key[:1] in "'\"" else key] = scalar(value, number)
        return out

    def block_text(indent: int, style: str) -> str:
        nonlocal pos
        collected = []
        while pos < len(lines) and (not lines[pos][1].strip() or indent_of(pos) > indent):
            collected.append(lines[pos][1])
            pos += 1
        width = min((len(l) - len(l.lstrip(" ")) for l in collected if l.strip()), default=0)
        body = [l[width:] for l in collected]
        while body and not body[-1].strip():
            body.pop()
        return ("\n" if style == "|" else " ").join(body) + "\n"

    def key_value(content: str, number: int) -> tuple[Any, str] | None:
        """(key, the rest) when `content` is `key: rest`, else None."""
        quote = None
        for i, ch in enumerate(content):
            if quote:
                quote = None if ch == quote else quote
            elif ch in "'\"" and i == 0:
                quote = ch
            elif ch == ":" and (i + 1 == len(content) or content[i + 1] == " "):
                # A key is a string (on: and yes: are names here, not booleans).
                key = content[:i].strip()
                return (scalar(key, number) if key[:1] in "'\"" else key), content[i + 1:].strip()
            elif ch in "[{" and i == 0:
                return None
        return None

    def value_after(rest: str, indent: int, number: int) -> Any:
        nonlocal pos
        rest = strip_comment(rest)
        if rest in ("|", ">", "|-", ">-", "|+", ">+"):
            return block_text(indent, rest[0])
        if rest:
            return scalar(rest, number)
        skip()
        if pos < len(lines) and (indent_of(pos) > indent or
                                 (indent_of(pos) == indent and lines[pos][1].lstrip().startswith("- "))):
            return node(indent_of(pos))
        return None

    def node(indent: int) -> Any:
        nonlocal pos
        skip()
        if pos >= len(lines):
            return None
        first = lines[pos][1].strip()
        if first == "-" or first.startswith("- "):
            out_list: list[Any] = []
            while True:
                skip()
                if pos >= len(lines) or indent_of(pos) != indent:
                    break
                number, raw = lines[pos]
                content = raw.strip()
                if not (content == "-" or content.startswith("- ")):
                    break
                rest = content[1:].strip()
                pos += 1
                if rest and key_value(strip_comment(rest), number) is not None:
                    # "- key: value" starts a map indented past the dash.
                    inner = indent + (len(content) - len(rest))
                    lines.insert(pos, (number, " " * inner + rest))
                    out_list.append(node(inner))
                else:
                    out_list.append(value_after(rest, indent, number))
            return out_list
        out: dict[Any, Any] = {}
        while True:
            skip()
            if pos >= len(lines):
                break
            if indent_of(pos) < indent:
                break
            number, raw = lines[pos]
            if indent_of(pos) > indent:
                raise ValueError(f"line {number}: unexpected indentation")
            content = strip_comment(raw.strip())
            if content.startswith("- "):
                break
            pair = key_value(content, number)
            if pair is None:
                raise ValueError(f"line {number}: expected `key: value`")
            pos += 1
            out[pair[0]] = value_after(pair[1], indent, number)
        return out

    skip()
    if pos >= len(lines):
        return None
    document = node(indent_of(pos))
    skip()
    if pos < len(lines):
        raise ValueError(f"line {lines[pos][0]}: unexpected indentation")
    return document


def loads_toml(text: str) -> Any:
    if tomllib is None:
        raise ValueError("TOML isn't read on this Python")
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(str(exc)) from None


def _plain(value: Any) -> Any:
    """A parsed config document as JSON can carry it: a TOML date or time as
    its ISO string, and a non-finite float (TOML inf/nan, YAML or JSON 1e999)
    refused as a ValueError, a parse failure, since json.dumps would write
    it as Infinity, which no strict reader accepts (DR-221)."""
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("a number that isn't finite")
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _json(text: str) -> Any:
    """json.loads, a document nested too deeply for it a ValueError like any
    other that doesn't parse (reader.loads_json's rule): one crafted line
    must not stop the read."""
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _call_names(doc: Any, out: set[str], depth: int = 0) -> None:
    """The names of tool calls anywhere in `doc`, in the shapes chat APIs and
    harness transcripts share: an object whose type is a tool or function
    call, or one with a name and its arguments or input (with its namespace,
    if it has one); a `function` with a name and arguments; a tool_name."""
    if depth > 40:
        return
    if isinstance(doc, list):
        for item in doc:
            _call_names(item, out, depth + 1)
        return
    if not isinstance(doc, dict):
        return
    name = doc.get("name")
    kind = _fold(doc.get("type", ""))
    if isinstance(name, str) and (kind in CALL_TYPES or (
            ("arguments" in doc or "input" in doc) and ("id" in doc or "call_id" in doc or kind))):
        # The Responses API names a call to a namespaced tool (an MCP server's,
        # as Codex CLI sends them) by its namespace and its name in it:
        # {"namespace": "mcp__finretail", "name": "getStockPrice"}.
        namespace = doc.get("namespace")
        if isinstance(namespace, str) and namespace and not name.startswith(namespace):
            name = f"{namespace}__{name}"
        out.add(name)
    function = doc.get("function")
    if isinstance(function, dict) and isinstance(function.get("name"), str) and "arguments" in function:
        out.add(function["name"])
    for key in ("tool_name", "toolName"):
        if isinstance(doc.get(key), str):
            out.add(doc[key])
    for value in doc.values():
        if isinstance(value, (dict, list)):
            _call_names(value, out, depth + 1)
        elif isinstance(value, str) and value[:1] in "[{" and len(value) < 1_000_000:
            # A call's JSON kept as a string (a database's event column).
            try:
                _call_names(_json(value), out, depth + 1)
            except ValueError:
                pass


def _model_value(value: Any) -> str | None:
    """A model's name: a string, or the primary/default/name of an object
    (`{"model": {"primary": "vendor/x"}}`); a list or anything else names
    several models or none."""
    if isinstance(value, str) and value.strip() and "://" not in value:
        return value.strip()
    if isinstance(value, dict):
        for key in MODEL_OBJECT_KEYS:
            inner = value.get(key)
            if isinstance(inner, str) and inner.strip() and "://" not in inner:
                return inner.strip()
    return None


def _ranked_vars(env: dict[str, str], known: tuple[str, ...], pattern: re.Pattern[str],
                 words: frozenset[str], skip: Callable[[str], bool] = lambda name: False) -> list[str]:
    """The variables set to something: the known ones first, in their order,
    then, by name, any other matching `pattern` whose name has one of
    `words` as a whole part (OPENAI_COMPAT_BASE_URL, AGENT_LLM_MODEL). A
    variable whose name says no model service (APP_BASE_URL, DATA_MODEL) is
    never taken, so a base URL the config puts beside its model wins over it."""
    names = [name for name in known if (env.get(name) or "").strip()]
    others = sorted(name for name, value in env.items()
                    if name not in known and pattern.match(name) and (value or "").strip() and not skip(name)
                    and words & set(name.split("_")))
    return names + others


def _console_scripts(entry_points: str) -> set[str]:
    """The console_scripts names in a dist-info's entry_points.txt."""
    names, section = set(), ""
    for line in entry_points.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.strip("[]").strip()
        elif section in ("console_scripts", "gui_scripts") and "=" in line:
            names.add(line.split("=", 1)[0].strip().lower())
    return names


def _sqlite_open(data: bytes, wal: bytes | None, folder: str) -> sqlite3.Connection:
    """A database the agent wrote, opened so a crafted file can't hang or
    exhaust the scanner (as the OpenClaw profile opens its own): read-only,
    schema functions untrusted, values capped, every query stopped after
    SQLITE_SECONDS. A WAL-mode database (header bytes 18 and 19 are 2, as
    Hermes's state.db is) can't be deserialized: it is copied with its -wal,
    an empty one when it has been checkpointed away, so the latest writes
    count. Never the agent's own file."""
    if data[18:20] == b"\x02\x02":
        copy = Path(folder, "db.sqlite")
        copy.write_bytes(data)
        Path(folder, "db.sqlite-wal").write_bytes(wal or b"")
        db = sqlite3.connect(f"{copy.as_uri()}?mode=ro", uri=True)
    else:
        db = sqlite3.connect(":memory:")
        db.deserialize(data)
    if hasattr(db, "setlimit"):
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, SQLITE_MAX_VALUE)
    db.execute("pragma trusted_schema = off")
    deadline = time.monotonic() + SQLITE_SECONDS
    db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)
    # A cell that isn't UTF-8 read with U+FFFD, not raised: sqlite3's decode
    # error ends the whole read (every later call hidden) and quotes the cell.
    db.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
    return db


def _sqlite_calls(data: bytes, out: set[str], wal: bytes | None = None) -> int:
    """Tool calls in a SQLite database's text columns named for tools, calls,
    events, messages or content: ordinary tables only (never a view or a
    generated column, which compute what the file doesn't hold). A value over
    SQLITE_MAX_VALUE is left unread, measured without being loaded, and the
    rows after it are still read; the number left unread is returned, so
    the field can say it is partial."""
    skipped = 0
    with tempfile.TemporaryDirectory() as folder:
        db = _sqlite_open(data, wal, folder)
        try:
            tables = [row[0] for row in db.execute(
                "select name, sql from sqlite_master where type = 'table'")
                if str(row[1] or "").lstrip().upper().startswith("CREATE TABLE")]
            for table in tables:
                quoted = '"' + table.replace('"', '""') + '"'
                info = list(db.execute(f"pragma table_xinfo({quoted})"))
                if any(column[6] in (2, 3) for column in info):
                    continue
                wanted = [c[1] for c in info
                          if re.search(r"tool|call|event|message|content|json|payload|data", c[1], re.I)]
                if not wanted:
                    continue
                columns = ['"' + c.replace('"', '""') + '"' for c in wanted]
                # octet_length reads a value's size from its record, not the
                # value: one over the cap is never loaded, so it can't end
                # the cursor (SQLITE_LIMIT_LENGTH would, losing every row
                # after it).
                select = ", ".join([f"case when octet_length({c}) <= {SQLITE_MAX_VALUE} then {c} end"
                                    for c in columns] + [f"octet_length({c})" for c in columns])
                for row in db.execute(f"select {select} from {quoted} limit {SQLITE_MAX_ROWS}"):
                    skipped += sum(1 for size in row[len(wanted):] if size is not None and size > SQLITE_MAX_VALUE)
                    for column, cell in zip(wanted, row[:len(wanted)]):
                        if not isinstance(cell, str) or not cell:
                            continue
                        if re.search(r"tool_?name", column, re.I) and TOOL_NAME.match(cell):
                            out.add(cell)
                        elif cell[:1] in "[{":
                            try:
                                _call_names(_json(cell), out)
                            except ValueError:
                                continue
        finally:
            db.close()
    return skipped


class GenericReader:
    def __init__(self, reader: Any, agent: Any, sources: Any, config_paths: Iterable[str],
                 collect_prompt: bool, loads: Callable[[str], Any]):
        self.reader, self.agent, self.sources = reader, agent, sources
        self.collect_prompt, self.loads = collect_prompt, loads
        self.config_files: list[str] = []
        self.config_folders: list[str] = []
        for raw in config_paths:
            path = str(raw).rstrip("/") or "/"
            if path.endswith(".json"):
                self.config_files.append(path)
                self.config_folders.append(path.rpartition("/")[0] or "/")
            else:
                self.config_folders.append(path)
        self.config_folders = list(dict.fromkeys(self.config_folders))
        self.read: list[str] = []      # files parsed
        self.failed: list[tuple[str, str, str]] = []  # (file, reason, note), every file
        self.config_failed: list[tuple[str, str, str]] = []  # the top-level *.json only

    # --- the folders and files looked in --------------------------------

    def _folders(self) -> list[tuple[str, str]]:
        """(the folder reported, the folder read): the --config-path folders
        as given (the operator's, not the agent's environment), then the
        agent's own folders as written here."""
        folders = [(folder, folder) for folder in self.config_folders]
        folders += [home for home in self.homes() if home[1] not in self.config_folders]
        for raw in AGENT_FOLDERS:
            expanded = self.agent.expand(raw)
            if expanded:
                folders.append((raw, expanded.rstrip("/") or "/"))
        seen, out = set(), []
        for shown, folder in folders:
            if folder not in seen:
                seen.add(folder)
                out.append((shown, folder))
        return out

    # --- discovery: the harness's command and homes -----------------------

    def command(self) -> tuple[str | None, list[str]]:
        """The command-line word that names the harness (past interpreters,
        launchers and flags) and the names it goes by: /opt/x/bin/hermes is
        hermes; openclaw-gateway is openclaw-gateway and openclaw."""
        words = [self.reader.slashed(word) for word in self.agent.cmdline.split()]
        for word in words:
            if word.startswith("-") or "=" in word:
                continue
            base = word.rstrip("/").rpartition("/")[2]
            if INTERPRETER.match(base):
                continue
            for suffix in SCRIPT_SUFFIXES:
                if base.endswith(suffix):
                    base = base[:-len(suffix)]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", base or ""):
                return None, []
            names = [base.lower()]
            head = re.split(r"[-_.]", base.lower())[0]
            if head and head != names[0] and len(head) >= 3:
                names.append(head)
            return word, names
        return None, []

    def homes(self) -> list[tuple[str, str]]:
        """(shown, read) for the harness's own folders: --config-path, a
        variable naming one (HERMES_HOME), ~/.<name> and ~/.config/<name>,
        each only if it can be listed."""
        _, names = self.command()
        candidates = [(folder, folder) for folder in self.config_folders]
        upper = {name.upper().replace("-", "_") for name in names}
        for var in sorted(self.agent.env):
            value = (self.agent.env.get(var) or "").strip()
            if HOME_VAR.match(var) and value.startswith("/") and (
                    upper & set(var.split("_")) or var.rsplit("_", 1)[0] in upper):
                candidates.append((f"${var}", value.rstrip("/") or "/"))
        for name in names:
            for raw in (f"~/.{name}", f"~/.config/{name}"):
                expanded = self.agent.expand(raw)
                if expanded:
                    candidates.append((raw, expanded))
            # A project's own settings: .<name>/ in a config folder or the working directory.
            for folder in [*self.config_folders, *([self.agent.cwd] if self.agent.cwd else [])]:
                candidates.append((f"{folder.rstrip('/')}/.{name}", f"{folder.rstrip('/')}/.{name}"))
        seen, out = set(), []
        for shown, folder in candidates:
            if folder in seen:
                continue
            seen.add(folder)
            if folder in self.config_folders or self.sources.list_dir(folder) is not None:
                out.append((shown, folder))
        return out

    def _top_level_json(self) -> list[tuple[str, str]]:
        """The top-level JSON, YAML and TOML files in the harness's homes
        (--config-path first), .mcp.json aside, in name order, at most the
        reader's cap on drop-in files."""
        files = [(path, path) for path in self.config_files if not path.endswith("/" + MCP_FILE)]
        for shown_folder, folder in self.homes():
            names = self.sources.list_dir(folder) or []
            for name in sorted(names):
                if name.lower().endswith(CONFIG_SUFFIXES) and name != MCP_FILE:
                    files.append((f"{shown_folder.rstrip('/')}/{name}", f"{folder.rstrip('/')}/{name}"))
        unique = list(dict.fromkeys(files))
        return unique[:self.reader.SOURCE_GLOB_MAX_FILES]

    def _loads_for(self, path: str) -> Callable[[str], Any]:
        lowered = path.lower()
        if lowered.endswith((".yaml", ".yml")):
            return loads_yaml
        if lowered.endswith(".toml"):
            return loads_toml
        return self.loads

    def _parse(self, shown: str, path: str) -> Any:
        """A JSON, YAML or TOML file's document (by its name), or the reader's
        _MISSING when it isn't there, can't be read, is over the cap or
        doesn't parse (the last two recorded in `failed`)."""
        cap = self.reader.SOURCE_MAX_BYTES
        text = self.sources.read_text(path, cap + 1)
        if text is None:
            return self.reader._MISSING
        if len(text.encode("utf-8", errors="replace")) > cap:
            self.failed.append((shown, "SIZE_CAP_EXCEEDED", f"{shown}: larger than {cap} bytes, so not read"))
            return self.reader._MISSING
        try:
            doc = _plain(self._loads_for(path)(text))
        except (ValueError, RecursionError) as exc:
            self.failed.append((shown, "PARSE_FAILED", f"{shown}: {exc}"))
            return self.reader._MISSING
        self.read.append(shown)
        return doc

    # --- results ----------------------------------------------------------

    def result(self, status: str, field: str, **extra: Any) -> dict[str, Any]:
        return self.reader._result(status, field, **extra)

    def unknown(self, field: str, looked: str) -> dict[str, Any]:
        """BLIND with UNKNOWN_HARNESS, or FAILED when a file that may have
        held the field couldn't be read (as a profile reports it)."""
        if self.config_failed:
            first = self.config_failed[0]
            return self.result("FAILED", field, reason=first[1],
                               note=f"{GENERIC}: {looked}; " + "; ".join(f[2] for f in self.config_failed))
        return self.result("BLIND", field, reason=UNKNOWN,
                           note=f"no harness profile matched the agent, and the generic reader found none: {looked}")

    def read_all(self) -> dict[str, dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        walk = _Walk(self.reader.is_credential_key)
        config_files = self._top_level_json()
        for shown, path in config_files:
            doc = self._parse(shown, path)
            if doc is not self.reader._MISSING:
                walk.document(shown, doc)
        self.config_failed = list(self.failed)
        homes = [shown for shown, _ in self.homes()]
        config_where = ("the top-level *.json, *.yaml and *.toml under " + ", ".join(homes)) if homes \
            else "no --config-path and no harness home found"

        results["mcp_servers_declared"] = self._mcp(walk)
        results.update(self._prompt())
        results.update(self._model_fields(walk, config_where))
        results.update(self._policy_fields(walk, config_where))
        results["harness_identity"] = self._identity()
        results["skills_inventory"] = self._skills()
        results["tool_names"], names = self._tool_names()
        results["mcp_servers_observed"] = self._observed(results["tool_names"], names,
                                                         results["mcp_servers_declared"])
        return results

    # --- discovery: harness_identity -------------------------------------

    def _prefixes(self, word: str | None) -> list[str]:
        """Install prefixes to look for the command's package in: the
        command's own (/usr/local for /usr/local/bin/codex), then each on
        the agent's PATH."""
        out = []
        if word and "/bin/" in word:
            out.append(word[:word.rindex("/bin/")] or "/")
        for entry in (self.agent.env.get("PATH") or "").split(":"):
            entry = entry.rstrip("/")
            if entry.endswith("/bin") and entry.startswith("/"):
                out.append(entry[:-len("/bin")] or "/")
        return list(dict.fromkeys(out))[:8]

    def _identity(self) -> dict[str, Any]:
        field = "harness_identity"
        word, names = self.command()
        if not names:
            return self.result("BLIND", field, reason=UNKNOWN,
                               note="no harness profile matched the agent, and its command line names no command "
                                    "to look the package up by")
        self._reads = 0
        found = None
        if word and "/node_modules/" in word:
            head, _, rest = word.rpartition("/node_modules/")
            parts = rest.split("/")
            package = "/".join(parts[:2] if parts[0].startswith("@") else parts[:1])
            found = self._npm_package(f"{head}/node_modules/{package}", None, names)
        for prefix in self._prefixes(word):
            if found:
                break
            found = self._npm_in(prefix, names) or self._python_in(prefix, names)
        if found:
            name, version, source, how = found
            return self.result("ANSWERED", field, value=f"{name.rpartition('/')[2]}/{version}", source=source,
                               note=f"{DISCOVERED}: {how}")
        looked = ", ".join(self._prefixes(word)) or "no install prefix"
        return self.result("BLIND", field, reason=UNKNOWN,
                           note=f"no harness profile matched the agent, and no npm package or Python distribution "
                                f"under {looked} installs {names[0]}")

    def _read_json(self, path: str) -> Any:
        if self._reads >= PACKAGE_MAX_READS:
            return None
        self._reads += 1
        text = self.sources.read_text(path, self.reader.SOURCE_MAX_BYTES)
        if text is None:
            return None
        try:
            return self.loads(text)
        except ValueError:
            return None

    def _npm_package(self, folder: str, bin_name: str | None, names: list[str]):
        manifest = self._read_json(f"{folder}/package.json")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("name"), str) \
                or not isinstance(manifest.get("version"), str):
            return None
        bins = manifest.get("bin")
        bins = {manifest["name"].rpartition("/")[2]: bins} if isinstance(bins, str) else bins
        commands = set(bins) if isinstance(bins, dict) else set()
        if bin_name is None or bin_name in commands:
            how = f"the npm package whose bin is {bin_name}" if bin_name else "the npm package the command line runs"
            return manifest["name"], manifest["version"], f"{folder}/package.json", how
        return None

    def _npm_in(self, prefix: str, names: list[str]):
        for modules in (f"{prefix}/lib/node_modules", f"{prefix}/node_modules"):
            entries = self.sources.list_dir(modules)
            if entries is None:
                continue
            folders = []
            for entry in sorted(entries):
                if entry.startswith("@"):
                    folders += [f"{entry}/{inner}" for inner in sorted(self.sources.list_dir(f"{modules}/{entry}") or [])]
                elif not entry.startswith("."):
                    folders.append(entry)
            # Packages named like the command first: their bin is the likeliest.
            folders.sort(key=lambda f: not any(n in f.lower() for n in names))
            for name in names:
                for folder in folders:
                    found = self._npm_package(f"{modules}/{folder}", name, names)
                    if found:
                        return found
        return None

    def _python_in(self, prefix: str, names: list[str]):
        for lib in (f"{prefix}/lib", f"{prefix}/lib64"):
            for python in sorted(self.sources.list_dir(lib) or []):
                if not python.startswith("python"):
                    continue
                for packages in ("site-packages", "dist-packages"):
                    folder = f"{lib}/{python}/{packages}"
                    infos = [d for d in self.sources.list_dir(folder) or [] if d.endswith(".dist-info")]
                    infos.sort(key=lambda d: (not any(n.replace("-", "_") in d.lower() for n in names), d))
                    for info in infos:
                        if self._reads >= PACKAGE_MAX_READS:
                            return None
                        self._reads += 1
                        entry_points = self.sources.read_text(f"{folder}/{info}/entry_points.txt",
                                                              self.reader.SOURCE_MAX_BYTES) or ""
                        scripts = _console_scripts(entry_points)
                        name = next((n for n in names if n in scripts), None)
                        if not name:
                            continue
                        metadata = self.sources.read_text(f"{folder}/{info}/METADATA", self.reader.SOURCE_MAX_BYTES) or ""
                        meta = dict(re.findall(r"^(Name|Version): *(.+?) *$", metadata, re.MULTILINE))
                        if meta.get("Name") and meta.get("Version"):
                            return (meta["Name"], meta["Version"], f"{folder}/{info}/METADATA",
                                    f"the Python distribution whose console script is {name}")
        return None

    # --- discovery: skills and transcripts --------------------------------

    def _walk(self, roots: list[tuple[str, str]], want: Callable[[str], bool], skip: frozenset[str],
              limit: int) -> list[tuple[str, str]]:
        """(shown, read) for files under `roots` that `want` names, breadth
        first, at most WALK_DEPTH deep, WALK_MAX_DIRS folders and `limit` files."""
        found: list[tuple[str, str]] = []
        queue = [(shown.rstrip("/"), folder.rstrip("/"), 0) for shown, folder in roots]
        listed, seen = 0, set()
        while queue and listed < WALK_MAX_DIRS and len(found) < limit:
            shown, folder, depth = queue.pop(0)
            if folder in seen:
                continue
            seen.add(folder)
            names = self.sources.list_dir(folder)
            listed += 1
            if names is None:
                continue
            for name in sorted(names):
                if want(name):
                    found.append((f"{shown}/{name}", f"{folder}/{name}"))
                elif depth < WALK_DEPTH and name not in skip and not FILE_SUFFIX.search(name):
                    queue.append((f"{shown}/{name}", f"{folder}/{name}", depth + 1))
        return found[:limit]

    def _skills(self) -> dict[str, Any]:
        field = "skills_inventory"
        homes = self.homes()
        if not homes:
            return self.result("BLIND", field, reason=UNKNOWN,
                               note="no harness profile matched the agent, and no harness home was found to look "
                                    "for SKILL.md in")
        files = self._walk(homes, lambda name: name == "SKILL.md", SKIP_DIRS, SKILL_MAX)
        skills = []
        for shown, path in files:
            text = self.sources.read_text(path, self.reader.SOURCE_MAX_BYTES)
            if text is None:
                continue
            front = self.reader.skill_frontmatter(text)
            folder = shown.rpartition("/")[0]
            skills.append({"name": front.get("name") or folder.rpartition("/")[2],
                           "description": front.get("description"), "path": folder})
        where = ", ".join(shown for shown, _ in homes)
        if skills:
            return self.result("ANSWERED", field, value=skills, source=[s["path"] for s in skills],
                               note=f"{DISCOVERED}: SKILL.md files under {where}")
        return self.result("BLIND", field, reason=UNKNOWN,
                           note=f"no harness profile matched the agent, and there is no SKILL.md under {where}; "
                                "the harness may keep its skills elsewhere")

    def _tool_names(self) -> tuple[dict[str, Any], list[str]]:
        field = "tool_names"
        homes = self.homes()
        candidates = self._walk(homes, lambda name: name.lower().endswith(TRANSCRIPT_SUFFIXES),
                                frozenset(SKIP_DIRS - {"logs", "log"}) | {"skills"},
                                self.reader.TRANSCRIPT_MAX_CANDIDATES)
        chosen, file_note = self.reader.newest_first(self.sources, candidates, lambda item: item[1])
        names: set[str] = set()
        files, capped, unread = [], [], []
        for shown, path in chosen:
            if path.lower().endswith(".jsonl"):
                cap = self.reader.TRANSCRIPT_MAX_BYTES
                text = self.sources.read_text(path, cap + 1)
                if text is None:
                    continue
                if len(text.encode("utf-8", errors="replace")) > cap:
                    text = text.rpartition("\n")[0]
                    capped.append(shown)
                files.append(shown)
                for line in text.splitlines():
                    try:
                        _call_names(_json(line), names)
                    except ValueError:
                        continue
            else:
                data = self.sources.read_bytes(path, SQLITE_MAX_BYTES + 1)
                if data is None or not data.startswith(SQLITE_MAGIC):
                    continue
                if len(data) > SQLITE_MAX_BYTES:
                    capped.append(shown)
                    continue
                wal = self.sources.read_bytes(path + "-wal", SQLITE_MAX_BYTES + 1)
                if wal is not None and len(wal) > SQLITE_MAX_BYTES:
                    capped.append(shown + "-wal")
                    continue
                try:
                    skipped = _sqlite_calls(data, names, wal)
                    files.append(shown)
                except sqlite3.DatabaseError as exc:
                    # The type only: sqlite3's message can quote a whole cell
                    # ("Could not decode to UTF-8 column ... with text '...'"),
                    # transcript text scrub_text doesn't catch.
                    unread.append(f"{shown}: not read ({type(exc).__name__})")
                    continue
                if skipped:
                    unread.append(f"{shown}: {skipped} value{'s' if skipped > 1 else ''} over "
                                  f"{SQLITE_MAX_VALUE} bytes not read")
        where = ", ".join(shown for shown, _ in homes) or "no harness home"
        value = sorted(self.reader.scrub_text(n) for n in names if TOOL_NAME.match(n))
        if not files:
            note = f"no harness profile matched the agent, and no transcript (JSONL or SQLite) could be read under {where}"
            if capped or unread:
                note += "; " + "; ".join([f"{c}: over the size cap" for c in capped] + unread)
            return self.result("BLIND", field, reason=UNKNOWN, note=note), []
        if not value:
            return self.result("BLIND", field, reason=UNKNOWN,
                               note=f"no harness profile matched the agent, and no tool call in a shape the generic "
                                    f"reader knows was found in {', '.join(files)}"), []
        floor = "floor, not a count: tools not called in the transcripts read are absent here"
        notes = [n for n in (file_note, f"over the size cap, not read: {', '.join(capped)}" if capped else None,
                             "; ".join(unread) if unread else None) if n]
        status = "PARTIAL" if notes else "ANSWERED"
        extra = {"reason": "SIZE_CAP_EXCEEDED"} if status == "PARTIAL" else {}
        return self.result(status, field, value=value, source=files,
                           note="; ".join([f"{DISCOVERED}: tool calls in the JSONL and SQLite files under {where}",
                                           floor, *notes]), **extra), value

    def _observed(self, tool_names: dict[str, Any], names: list[str], declared: dict[str, Any]) -> dict[str, Any]:
        field = "mcp_servers_observed"
        if tool_names["status"] not in ("ANSWERED", "PARTIAL"):
            return self.result("BLIND", field, reason=UNKNOWN,
                               note="no harness profile matched the agent, and no tool call was found: "
                                    + tool_names.get("note", ""))
        servers = self.reader._declared_servers(declared)
        by_server: dict[str, set[str]] = {}
        left = list(names)
        for spec in MCP_TOOL_PATTERNS:
            for entry in self.reader.observed_mcp_servers(left, servers, spec):
                by_server.setdefault(entry["name"], set()).update(entry["tools_called"])
            prefix, separator, _ = self.reader.mcp_tool_pattern(spec)
            matched = {f"{prefix}{self.reader._server_key(s)}{separator}{t}" for s, ts in by_server.items() for t in ts}
            left = [n for n in left if n not in matched and not n.startswith("mcp__")]
        value = [{"name": s, "tools_called": sorted(by_server[s])} for s in sorted(by_server)]
        source = tool_names.get("source") or []
        if not value and tool_names["status"] == "PARTIAL":
            # Some transcripts, or some of one, weren't read: none found isn't
            # "none" but an empty floor (reader._observed_mcp_field, RC-545).
            return self.result("PARTIAL", field, value=[], reason=tool_names.get("reason", "SIZE_CAP_EXCEEDED"),
                               source=source, note=f"{DISCOVERED}; " + self.reader.OBSERVED_FLOOR
                               + "; no call in the transcripts read named an MCP server, but not every transcript was read")
        if not value:
            why = "no call in the transcripts read named an MCP server"
            if not servers:
                why += " (no server was declared, so only an mcp__ name could be matched)"
            return self.result("ABSENT", field, method=f"{GENERIC}: {why}: {', '.join(source)}")
        note = f"{DISCOVERED}; " + self.reader.OBSERVED_FLOOR
        undeclared = [entry["name"] for entry in value if entry["name"] not in servers]
        if undeclared:
            note += "; not declared in any MCP config the scan read: " + ", ".join(undeclared)
        if tool_names["status"] == "PARTIAL":
            return self.result("PARTIAL", field, value=value, reason=tool_names.get("reason", "SIZE_CAP_EXCEEDED"),
                               source=source, note=note)
        return self.result("ANSWERED", field, value=value, source=source, note=note)

    def _mcp(self, walk: _Walk) -> dict[str, Any]:
        """Every MCP config's servers, the earlier (a --config-path's own
        .mcp.json first) winning on a name."""
        found: list[tuple[str, dict[str, Any]]] = []
        mcp_read: list[str] = []
        mcp_failed_before = len(self.failed)
        for shown, folder in self._folders():
            label = f"{shown.rstrip('/')}/{MCP_FILE}"
            doc = self._parse(label, f"{folder.rstrip('/')}/{MCP_FILE}")
            if doc is self.reader._MISSING:
                continue
            mcp_read.append(label)
            servers = doc.get("mcpServers", doc.get("servers")) if isinstance(doc, dict) else None
            if isinstance(servers, dict) and servers:
                found.append((label, servers))
        for shown, where, servers in walk.mcp:
            mcp_read.append(f"{shown} ({where})")
            if servers:
                found.append((f"{shown} ({where})", servers))
        # A top-level *.json that couldn't be read may hold an mcpServers
        # key, so its failure counts here as an .mcp.json's does.
        mcp_failed = self.config_failed + self.failed[mcp_failed_before:]
        if found:
            merged: dict[str, Any] = {}
            for _, servers in reversed(found):
                merged.update(servers)
            sources = [label for label, _ in found]
            extra: dict[str, Any] = {"source": sources[0] if len(sources) == 1 else sources}
            if mcp_failed:
                extra["note"] = "an MCP config could not be read: " + "; ".join(f[2] for f in mcp_failed)
            return self.result("ANSWERED", "mcp_servers_declared", value=merged, **extra)
        # A config that couldn't be read may hold the servers the others
        # don't, so its failure outranks "none declared" (as reader.py's
        # profiles report it: none had it and one could not be parsed).
        if mcp_failed:
            note = "; ".join(f[2] for f in mcp_failed)
            if mcp_read:
                note += f"; no MCP server in {', '.join(mcp_read)}"
            return self.result("FAILED", "mcp_servers_declared", reason=mcp_failed[0][1], note=note)
        if mcp_read:
            return self.result("ABSENT", "mcp_servers_declared",
                               method=f"{GENERIC}: no MCP server in {', '.join(mcp_read)}")
        looked = ", ".join(f"{shown.rstrip('/')}/{MCP_FILE}" for shown, _ in self._folders()) or "no folder"
        return self.result("BLIND", "mcp_servers_declared", reason=UNKNOWN,
                           note=f"no harness profile matched the agent, and no MCP config was found in {looked} "
                                "or the top-level *.json under --config-path; the harness may keep its MCP "
                                "servers elsewhere")

    def _prompt(self) -> dict[str, dict[str, Any]]:
        present, texts = [], {}
        looked = []
        candidates = [(f"{shown.rstrip('/')}/{name}", f"{folder.rstrip('/')}/{name}")
                      for shown, folder in self._folders() for name in PROMPT_FILES]
        homes = [home for home in self.homes() if home[1] not in ("/", self.agent.expand("~"))]
        for shown, folder in homes:
            for sub in sorted(self.sources.list_dir(folder) or []):
                if sub in SKIP_DIRS or FILE_SUFFIX.search(sub) or sub.startswith("."):
                    continue
                candidates += [(f"{shown.rstrip('/')}/{sub}/{name}", f"{folder.rstrip('/')}/{sub}/{name}")
                               for name in PROMPT_FILES]
        for label, path in dict.fromkeys(candidates):
            if label.endswith("/" + PROMPT_FILE):
                looked.append(label)
            text = self.sources.read_text(path, self.reader.PROMPT_TEXT_MAX_CHARS * 4)
            if text is not None and label not in texts:
                present.append(label)
                texts[label] = text[:self.reader.PROMPT_TEXT_MAX_CHARS]
        if not present:
            note = (f"no harness profile matched the agent, and there is no {', '.join(PROMPT_FILES)} in "
                    f"{', '.join(looked) or 'no folder'}; the harness may keep its prompt elsewhere")
            return {field: self.result("BLIND", field, reason=UNKNOWN, note=note)
                    for field in ("system_prompt_present", "system_prompt_text")}
        out = {"system_prompt_present": self.result("ANSWERED", "system_prompt_present",
                                                     value={"present": True, "files": present}, source=present)}
        if self.collect_prompt:
            out["system_prompt_text"] = self.result("ANSWERED", "system_prompt_text", value=texts, source=present)
        else:
            out["system_prompt_text"] = self.result("BLIND", "system_prompt_text", reason="NOT_COLLECTED_BY_PACK",
                                                    note="prompt text is read only with --collect-system-prompt")
        return out

    def _model_fields(self, walk: _Walk, config_where: str) -> dict[str, dict[str, Any]]:
        env = self.agent.env
        out: dict[str, dict[str, Any]] = {}

        model_vars = _ranked_vars(env, KNOWN_MODEL_VARS, MODEL_VAR, MODEL_VAR_WORDS,
                                  skip=lambda name: any(word in name for word in NOT_CHAT_MODEL_WORDS))
        model: tuple[str, str] | None = None  # (value, source)
        if model_vars:
            model = (env[model_vars[0]].strip(), f"${model_vars[0]}")
            others = [f"${name}" for name in model_vars[1:]]
        elif walk.models:
            model = (walk.models[0][2], f"{walk.models[0][0]} ({walk.models[0][1]})")
            others = [f"{s} ({w})" for s, w, _ in walk.models[1:]]
        if model:
            extra = {"note": "also set: " + ", ".join(others[:10])} if others else {}
            out["model_name"] = self.result("ANSWERED", "model_name", value=model[0], source=model[1], **extra)
        else:
            out["model_name"] = self.unknown("model_name", f"no *_MODEL variable and no model key in {config_where}")

        url_vars = _ranked_vars(env, KNOWN_BASE_URL_VARS, BASE_URL_VAR, BASE_URL_VAR_WORDS)
        endpoint: tuple[str, str] | None = None
        if url_vars:
            endpoint = (env[url_vars[0]].strip(), f"${url_vars[0]}")
            others = [f"${name}" for name in url_vars[1:]]
        elif walk.base_urls:
            endpoint = (walk.base_urls[0][2], f"{walk.base_urls[0][0]} ({walk.base_urls[0][1]})")
            others = [f"{s} ({w})" for s, w, _ in walk.base_urls[1:]]
        if endpoint:
            extra = {"note": "also set: " + ", ".join(others[:10])} if others else {}
            out["inference_endpoint"] = self.result("ANSWERED", "inference_endpoint", value=endpoint[0],
                                                    source=endpoint[1], **extra)
        else:
            out["inference_endpoint"] = self.unknown(
                "inference_endpoint", f"no *_BASE_URL variable and no model base URL in {config_where}")

        # The provider: a provider key; else the vendor a "vendor/model"
        # name starts with; else the vendor the model's or endpoint's
        # variable is named for.
        provider: tuple[str, str] | None = None
        if walk.providers:
            provider = (walk.providers[0][2], f"{walk.providers[0][0]} ({walk.providers[0][1]})")
        elif model and "/" in model[0] and _provider_word(model[0].split("/", 1)[0]):
            provider = (_provider_word(model[0].split("/", 1)[0]), f"{model[1]}, the model's vendor prefix")
        else:
            for found in (model, endpoint):
                if found and found[1].startswith("$") and _provider_word(found[1][1:]):
                    provider = (_provider_word(found[1][1:]), f"{found[1]}, the variable's name")
                    break
        if provider is None and model and _provider_word(model[0]):
            # A model family only its vendor names (claude-*, gpt-*, gemini-*).
            provider = (_provider_word(model[0]), f"{model[1]}, the vendor the model's name names")
        if provider:
            out["llm_provider"] = self.result("ANSWERED", "llm_provider", value=provider[0], source=provider[1])
        else:
            out["llm_provider"] = self.unknown(
                "llm_provider", f"no provider key in {config_where}, and no vendor named by the model or "
                                "its variables")
        return out

    def _policy_fields(self, walk: _Walk, config_where: str) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for field, found, what in (("tool_allow_deny", walk.permissions, "permission-named"),
                                   ("approval_policy", walk.approvals, "approval-named")):
            if found:
                value: dict[str, dict[str, Any]] = {}
                for shown, where, item in found:
                    value.setdefault(shown, {})[where] = item
                sources = list(value)
                out[field] = self.result("ANSWERED", field, value=value,
                                         source=sources[0] if len(sources) == 1 else sources,
                                         note=f"the {what} keys as the files declare them; a harness without a "
                                              "profile may enforce more than this")
            else:
                out[field] = self.unknown(field, f"no {what} key in {config_where}; absence is NOT evidence "
                                                 "of restriction")
        return out


def read_generic_config(reader: Any, agent: Any, sources: Any, config_paths: Iterable[str] = (), *,
                        collect_prompt: bool = False,
                        loads: Callable[[str], Any] | None = None) -> dict[str, dict[str, Any]]:
    """Every harness field for an agent no profile matched (see above),
    unredacted: the shared reader redacts them as it does a profile's.
    `config_paths` are the --config-path values, as the sidecar mounts them
    at the agent's own paths."""
    generic = GenericReader(reader, agent, sources, config_paths, collect_prompt, loads or reader.loads_json)
    return generic.read_all()
