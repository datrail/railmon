"""API spec prober (RC-512): the sidecar's `http_operations`.

Pod mode asks each HTTP destination the agent calls for its public API spec,
for Data GuardRail's before-run rules. The destinations are the origins of
the MCP servers the scan probes (the scanner's `mcp_probe_plan`), never the
model endpoint; each is asked, without credentials, for the usual spec paths
and then the same under its MCP servers' mount path, and the first OpenAPI 3
or Swagger 2 JSON document found is kept, cut to each operation's method,
path, operationId and content types.

Pod mode runs this in gke/sidecar/probe_pool.py's probe stage, and a docker
or self scan after its MCP probe (scan_agent_environment.probe_api_specs,
DR-376), so it lives here with the rest of the sidecar. Like the other
modules in app/scan/gke/sidecar/, it imports nothing of railmon's: the scanner
hands itself over with `register` (as harness/reader.py does its profile
hooks), and the helpers it shares with every scan mode (redaction, strict
JSON, the JSON parse lock) stay there. `http_operations_attribute` builds the
bundle attribute from the builders it is given, in every mode alike.
"""

from __future__ import annotations

import http.client
import json
import re
import time
from contextvars import ContextVar
from itertools import islice
from typing import Any, Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

_s: Any = None  # the scanner module (scan_agent_environment), set by register


def register(scanner: Any) -> None:
    """Hand over the scanner, whose shared helpers this module uses."""
    global _s
    _s = scanner

# http_operations: the operations in the public API spec of each HTTP
# destination the agent calls, for Data GuardRail's before-run rules. The
# destinations are the origins of the MCP servers the scan probes
# (mcp_probe_plan: the MCP config, AGENT_MCP_URL and the harness profile's
# servers), never the model endpoint. Each is asked, without credentials, for
# the usual spec paths in order, and the first OpenAPI 3 or Swagger 2 JSON
# document found is kept.
OPENAPI_PATHS = ("/openapi.json", "/v3/api-docs", "/swagger.json", "/api-docs")
OPENAPI_MAX_BYTES = 4 * 1024 * 1024
# And the JSON elements a spec may parse to (json_element_count): a real
# 4 MB spec has far fewer; a body of tiny elements is cut here instead of
# becoming hundreds of MB of objects.
OPENAPI_MAX_ELEMENTS = 500_000
OPENAPI_PATH_TIMEOUT_SECONDS = 5.0
OPENAPI_READ_CHUNK = 64 * 1024
OPENAPI_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# What one operation keeps: its path and operationId cut to this many
# characters, and at most this many content types each way.
HTTP_OPERATION_TEXT_MAX = 512
HTTP_OPERATION_MEDIA_TYPES_MAX = 16
# And its inputs and outputs (RC-588): at most this many parameters and
# response codes, and each schema (a parameter's, the request body's, a
# response's) resolved from the spec's own `$ref`s to this depth, with at
# most this many properties, enum values and allOf/anyOf/oneOf members a
# level, and this many nodes in all; past a limit a node is
# `{"truncated": true}`. A schema keeps only its shape (SCHEMA_KEYS):
# never a description, title, example or default.
HTTP_OPERATION_PARAMETERS_MAX = 32
HTTP_OPERATION_RESPONSES_MAX = 32
SCHEMA_DEPTH_MAX = 8
SCHEMA_PROPERTIES_MAX = 64
SCHEMA_ENUM_MAX = 16
SCHEMA_MEMBERS_MAX = 8
SCHEMA_NODES_MAX = 256
# A `$ref` into the same spec longer than this isn't followed or named: it
# stands as `{"truncated": true}`, so a spec can't make each use of one walk
# and redact a pointer of megabytes.
SCHEMA_REF_MAX = 1024
SCHEMA_KEYS = ("type", "format", "enum", "required", "nullable", "properties", "items",
               "additionalProperties", "allOf", "anyOf", "oneOf")
PARAMETER_LOCATIONS = ("path", "query", "header", "cookie", "formData")
# Operations kept a destination, and all of them as the bundle renders them
# (pretty-printed, a destination entry at HTTP_OPERATIONS_DESTINATION_INDENT
# and an operation at HTTP_OPERATIONS_OPERATION_INDENT, as tool_schemas'
# servers and tools), so with skills_inventory's and tool_schemas' 256 KiB
# each the bundle stays inside RailDash's and Rail Center's 1 MiB bound.
HTTP_OPERATIONS_MAX = 1000
HTTP_OPERATIONS_BYTES = 128 * 1024
HTTP_OPERATIONS_DESTINATION_INDENT = 12
HTTP_OPERATIONS_OPERATION_INDENT = 16
# A spec's schemas are walked, in order, only while its operations could
# still fit the budget. As the bundle renders an operation (`_rendered_size`)
# each dict in it begins a line of its own, every line is at least
# HTTP_OPERATIONS_OPERATION_INDENT bytes, and every string is written out
# whole, so 16 bytes a dict plus each string's length, and an integer's
# digits (`_rendered_floor`), is never more than what it renders to. Once that floor, kept as the schemas
# are walked, is past this many bytes, the spec's operations alone are over
# HTTP_OPERATIONS_BYTES and cap_http_operations drops every schema anyway:
# the rest are only checked for whether they'd keep anything
# (`_schema_present`). A spec that points every parameter and response at
# one wide schema, or at schemas full of long strings, can't make the probe
# resolve or keep them again for each (RC-588).
HTTP_OPERATIONS_WALK_BYTES = HTTP_OPERATIONS_BYTES

_JSON_STRUCTURE_RE = re.compile(rb"[{\[,]")
_SPEC_DECODER: json.JSONDecoder | None = None


def _decoder() -> json.JSONDecoder:
    """The scanner's strict JSON (no NaN or Infinity), as a raw decoder for
    `_salvage_object`; built once the scanner is registered."""
    global _SPEC_DECODER
    if _SPEC_DECODER is None:
        _SPEC_DECODER = json.JSONDecoder(parse_constant=_s._refuse_non_json_constant,
                                         parse_float=_s._finite_json_float)
    return _SPEC_DECODER
_JSON_SPACE = re.compile(r"[ \t\r\n]*")


def http_origin(url: Any) -> str | None:
    """`scheme://host[:port]` of an http or https URL, without its userinfo,
    path, query or fragment, or None for anything else (file://, a URL that
    doesn't parse): the only URLs the spec prober ever asks."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{scheme}://{host}" + (f":{port}" if port is not None else "")


def spec_destinations(plan: list[tuple[str, dict[str, Any], str]]) -> list[str]:
    """The HTTP destinations whose API specs are probed: each planned MCP
    server's origin (`http_origin`), once each, in plan order. A command
    server, or a URL that isn't http or https, is no destination; nor is a
    URL that carries a credential (`url_carries_credential`), which the MCP
    probe doesn't ask either: such a server is usually a tenant of a shared
    service, whose origin's spec wouldn't describe what the agent calls."""
    return _s.dedupe([
        origin for origin, url in ((http_origin(spec.get("url")), spec.get("url")) for _, spec, *_ in plan)
        if origin and not _s.url_carries_credential(url)
    ])


# Mount paths tried a destination after its origin, and how long one may be.
SPEC_MOUNT_PATHS_MAX = 2
SPEC_MOUNT_PATH_MAX = 256


def mcp_mount_path(url: Any) -> str | None:
    """The path an MCP server's URL is mounted under (`/finretail` for
    `http://host/finretail/mcp`), where a service behind a context path
    serves its spec too (`/finretail/v3/api-docs`), or None when the server
    sits at the root. None as well for a URL that carries a credential
    (`url_carries_credential`, which a key-shaped path segment makes it) or a
    dot segment: the prober asks nothing the agent's credential is in."""
    if http_origin(url) is None or _s.url_carries_credential(url):
        return None
    path = urlsplit(url.strip()).path.rstrip("/")
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    segments = parent.split("/")[1:]
    if not parent or len(parent) > SPEC_MOUNT_PATH_MAX or any(seg in ("", ".", "..") for seg in segments):
        return None
    return parent


def spec_mount_paths(plan: list[tuple[str, dict[str, Any], str]]) -> dict[str, list[str]]:
    """Each destination's mount paths (`mcp_mount_path`) from the servers
    planned on it, in plan order, at most SPEC_MOUNT_PATHS_MAX each."""
    mounts: dict[str, list[str]] = {}
    for _, spec, *_ in plan:
        origin, mount = http_origin(spec.get("url")), mcp_mount_path(spec.get("url"))
        if origin and mount and mount not in mounts.setdefault(origin, []) \
                and len(mounts[origin]) < SPEC_MOUNT_PATHS_MAX:
            mounts[origin].append(mount)
    return mounts


class _NoFollow(HTTPRedirectHandler):
    """Follows nothing: urllib then raises a 3xx as an HTTPError without
    reading its body. Left to urllib, a followed redirect's body is read in
    full first, past OPENAPI_MAX_BYTES and the element cut (rail review of
    RC-512), so `fetch_openapi_document` follows redirects itself."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_SPEC_OPENER = build_opener(_NoFollow)
# A spec path's redirects followed (Spring's /api-docs to /api-docs/, say),
# each only to the same origin: never another host, nor a scheme other than
# the one asked, ftp:// and file:// included.
SPEC_REDIRECTS_MAX = 3
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def fetch_openapi_document(
    url: str, timeout: float = OPENAPI_PATH_TIMEOUT_SECONDS, opener: Any = None
) -> tuple[int | None, bytes | None, bool]:
    """GET one spec path, without credentials: `(status, body, over_cap)`.

    `status` is None when nothing answered within `timeout` (for the whole
    request, redirects and body included, not only each read) or the
    connection failed; `body` is None for a non-2xx status. At most
    OPENAPI_MAX_BYTES of the body are kept, and `over_cap` says there was
    more. Only http and https URLs are opened (urllib would read a file://
    one). A redirect is followed here, to the same origin only and at most
    SPEC_REDIRECTS_MAX times, from its Location header alone: a 3xx's body
    is never read. Never raises. `opener` is the agent's trust and route
    (probe_net.py, RC-619), with _NoFollow; else _SPEC_OPENER.
    """
    if http_origin(url) is None:
        return None, None, False
    started = time.monotonic()
    for hop in range(SPEC_REDIRECTS_MAX + 1):
        if time.monotonic() - started > timeout:
            return None, None, False
        status, location, answer = _fetch_once(url, started, timeout, opener)
        if location is None:
            return answer
        target = urljoin(url, location)
        if hop == SPEC_REDIRECTS_MAX or http_origin(target) is None or http_origin(target) != http_origin(url):
            return status, None, False  # not followed: no spec at this path
        url = target
    return None, None, False


def _fetch_once(url: str, started: float, timeout: float, opener: Any = None
                ) -> tuple[int | None, str | None, tuple[int | None, bytes | None, bool]]:
    """One GET of a spec path: its status, the Location of a redirect (or
    None), and `fetch_openapi_document`'s answer when it isn't one."""
    remaining = max(0.1, timeout - (time.monotonic() - started))
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with (opener or _SPEC_OPENER).open(request, timeout=remaining) as response:
            chunks: list[bytes] = []
            size = 0
            while size <= OPENAPI_MAX_BYTES:
                if time.monotonic() - started > timeout:
                    return None, None, (None, None, False)
                chunk = response.read1(min(OPENAPI_READ_CHUNK, OPENAPI_MAX_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            body, over_cap = b"".join(chunks)[:OPENAPI_MAX_BYTES], size > OPENAPI_MAX_BYTES
            # Bytes don't bound what a body parses to (rail review): one
            # past OPENAPI_MAX_ELEMENTS is cut there, and read as a spec
            # past the cap, keeping the operations that fit.
            cut = json_element_cut(body, OPENAPI_MAX_ELEMENTS)
            if cut is not None:
                body, over_cap = body[:cut], True
            return response.status, None, (response.status, body, over_cap)
    except HTTPError as exc:
        location = exc.headers.get("Location") if exc.code in REDIRECT_STATUSES and exc.headers else None
        exc.close()  # its body is never read
        return exc.code, location, (exc.code, None, False)
    except (URLError, TimeoutError, OSError, ValueError, http.client.HTTPException):
        return None, None, (None, None, False)


def _salvage_object(text: str, index: int, depth: int = 0) -> tuple[dict[str, Any], bool]:
    """The members of the JSON object starting at text[index] that decode
    whole, and whether the object closed, for a document cut at
    OPENAPI_MAX_BYTES. At the top level a `paths` member that was cut is
    salvaged the same way, one path item at a time, so a spec past the cap
    keeps the operations that fit."""
    members: dict[str, Any] = {}
    index = _JSON_SPACE.match(text, index + 1).end()
    while index < len(text):
        if text[index] == "}":
            return members, True
        try:
            key, index = _decoder().raw_decode(text, index)
        except (json.JSONDecodeError, RecursionError):
            break
        index = _JSON_SPACE.match(text, index).end()
        if not isinstance(key, str) or not text.startswith(":", index):
            break
        index = _JSON_SPACE.match(text, index + 1).end()
        try:
            value, index = _decoder().raw_decode(text, index)
        except (json.JSONDecodeError, RecursionError):
            if depth == 0 and key == "paths" and text.startswith("{", index):
                members[key] = _salvage_object(text, index, depth + 1)[0]
            break
        members[key] = value
        index = _JSON_SPACE.match(text, index).end()
        if text.startswith(",", index):
            index = _JSON_SPACE.match(text, index + 1).end()
            continue
        return members, text.startswith("}", index)
    return members, False


def parse_openapi_document(body: bytes, over_cap: bool) -> dict[str, Any] | None:
    """The spec in a spec path's body, or None when it holds none. A whole
    body must parse as an OpenAPI 3 (`openapi`) or Swagger 2 (`swagger`)
    document with `paths`. A body cut at the cap can't parse whole, so its
    top-level members that decode are kept (`_salvage_object`): any JSON
    object served at a spec path past the cap counts as a spec, since its
    version key may be past the cut too."""
    text = body.decode("utf-8", errors="replace")
    if over_cap:
        start = _JSON_SPACE.match(text).end()
        if not text.startswith("{", start):
            return None
        document, _ = _salvage_object(text, start)
        return None if _s.json_depth_exceeds(document) else document
    try:
        document = _s.strict_json_loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        return None
    if not isinstance(document.get("openapi"), str) and not isinstance(document.get("swagger"), str):
        return None
    return document


# While openapi_operations reads a spec: each string longer than
# HTTP_OPERATION_TEXT_MAX it has put through _spec_text, and what it gave.
# redact_text reads a string whole before it is cut, so a long one in a
# schema the spec's `$ref`s share would otherwise be read again for each use.
_SPEC_TEXTS: ContextVar[dict[str, str | None] | None] = ContextVar("spec_texts", default=None)
# And each `$ref` pointer it has looked up, and what it names: a chain of
# long pointers that every parameter and response goes through is walked
# once, not again for each use.
_SPEC_POINTERS: ContextVar[dict[str, Any] | None] = ContextVar("spec_pointers", default=None)


class _RenderedFloor:
    """While openapi_operations reads a spec: `_rendered_floor` of the
    operations it has kept, and of what the current one's schemas have kept
    so far (HTTP_OPERATIONS_WALK_BYTES)."""

    def __init__(self) -> None:
        self.bytes = 0


_SPEC_FLOOR: ContextVar[_RenderedFloor | None] = ContextVar("spec_floor", default=None)


def _spec_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    texts = _SPEC_TEXTS.get() if len(value) > HTTP_OPERATION_TEXT_MAX else None
    if texts is not None and value in texts:
        return texts[value]
    text = _s.first_nonempty(_s.redact_text(value))
    text = text[:HTTP_OPERATION_TEXT_MAX] if text else None
    if texts is not None:
        texts[value] = text
    return text


def _media_types(value: Any, memo: dict[Any, Any] | None = None) -> list[str]:
    """Content types from an OpenAPI 3 `content` map's keys or a Swagger 2
    `consumes` or `produces` list. With `memo` (one per spec, while the
    spec is held), a map or list the spec's `$ref`s share, or the document's
    own `consumes` and `produces`, is read once, not once for each use."""
    if memo is not None and isinstance(value, (dict, list)):
        key = ("media_types", id(value))
        if key not in memo:
            memo[key] = _media_types(value)
        return list(memo[key])
    names = value.keys() if isinstance(value, dict) else value if isinstance(value, list) else []
    return _s.dedupe([text for text in map(_spec_text, names) if text])[:HTTP_OPERATION_MEDIA_TYPES_MAX]


def _resolve(document: dict[str, Any], value: Any, seen: tuple[str, ...]) -> tuple[Any, str | None]:
    """`value` with a `$ref` into the same document followed (a JSON
    pointer, `#/...`), through chains of them; and the pointer that could
    not be followed, if one couldn't: a `$ref` to another document or a
    URL (never fetched), one that names nothing, or one already in `seen`
    (a schema that contains itself), or one past SCHEMA_REF_MAX."""
    hops = 0
    while isinstance(value, dict) and isinstance(value.get("$ref"), str):
        pointer = value["$ref"]
        if (not pointer.startswith("#/") or len(pointer) > SCHEMA_REF_MAX or pointer in seen
                or hops >= SCHEMA_DEPTH_MAX):
            return None, pointer
        target = _pointer_target(document, pointer)
        if target is None:
            return None, pointer
        seen, value, hops = seen + (pointer,), target, hops + 1
    return value, None


def _pointer_target(document: dict[str, Any], pointer: str) -> Any:
    """What a `#/...` pointer names in `document`, or None; looked up once
    per pointer while openapi_operations reads the spec (`_SPEC_POINTERS`)."""
    targets = _SPEC_POINTERS.get()
    if targets is not None and pointer in targets:
        return targets[pointer]
    target = _walk_pointer(document, pointer)
    if targets is not None:
        targets[pointer] = target
    return target


def _walk_pointer(document: dict[str, Any], pointer: str) -> Any:
    target: Any = document
    for part in pointer[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        target = target.get(part) if isinstance(target, dict) else None
    return target


def _ref_marker(pointer: str) -> dict[str, Any]:
    """What stands in for a `$ref` that isn't followed: a pointer into the
    same document keeps its name (through redact_text), unless it is past
    SCHEMA_REF_MAX (`truncated`); another document's or a URL is only
    marked, never named."""
    if pointer.startswith("#/") and len(pointer) > SCHEMA_REF_MAX:
        return {"truncated": True}
    if pointer.startswith("#/"):
        return {"$ref": _spec_text(pointer) or "#/"}
    return {"external_ref": True}


class _SchemaBudget:
    def __init__(self) -> None:
        self.nodes = 0
        self.floor = _SPEC_FLOOR.get() or _RenderedFloor()


def _schema(document: dict[str, Any], value: Any, depth: int = 0, seen: tuple[str, ...] = (),
            budget: _SchemaBudget | None = None) -> dict[str, Any] | None:
    """A JSON schema as http_operations keeps it: its shape only
    (SCHEMA_KEYS), `$ref`s into the same spec resolved (a cycle or another
    document's stays a `$ref` or `external_ref` marker), every string
    through redact_text, within SCHEMA_DEPTH_MAX, SCHEMA_PROPERTIES_MAX,
    SCHEMA_ENUM_MAX, SCHEMA_MEMBERS_MAX and SCHEMA_NODES_MAX.

    What it keeps counts towards the spec's `_RenderedFloor`: a nested
    schema's 16 bytes, its strings, numbers and markers, all of it in the
    operation as kept (of properties whose names redact alike only the
    last, which replaces the others, is walked), so the floor stays at or
    under `_rendered_floor`.
    Past HTTP_OPERATIONS_WALK_BYTES, where every schema is dropped anyway,
    it is `_schema_present`."""
    budget = budget or _SchemaBudget()
    floor = budget.floor
    if floor.bytes > HTTP_OPERATIONS_WALK_BYTES:
        return _schema_present(document, value)
    if isinstance(value, dict) and isinstance(value.get("$ref"), str):
        resolved, unresolved = _resolve(document, value, seen)
        if unresolved is not None:
            marker = _ref_marker(unresolved)
            floor.bytes += _rendered_floor(marker)  # kept wherever it stands, and not one of the nodes
            return marker
        seen = seen + (value["$ref"],)
        value = resolved
    if not isinstance(value, dict):
        return None
    budget.nodes += 1
    if depth >= SCHEMA_DEPTH_MAX or budget.nodes > SCHEMA_NODES_MAX:
        floor.bytes += _rendered_floor({"truncated": True})
        return {"truncated": True}
    if depth:  # a nested schema is always kept, if only as `{}`; the outermost only when it keeps anything
        floor.bytes += HTTP_OPERATIONS_OPERATION_INDENT
    kept: dict[str, Any] = {}
    kind = value.get("type")
    if isinstance(kind, str):
        kept["type"] = _spec_text(kind)
    elif isinstance(kind, list):
        kept["type"] = [text for text in map(_spec_text, kind[:SCHEMA_ENUM_MAX]) if text]
    if isinstance(value.get("format"), str):
        kept["format"] = _spec_text(value["format"])
    if isinstance(value.get("enum"), list):
        kept["enum"] = [_spec_text(item) if isinstance(item, str) else item for item in value["enum"][:SCHEMA_ENUM_MAX]
                        if item is None or isinstance(item, (str, bool, int, float))]
        if len(value["enum"]) > SCHEMA_ENUM_MAX:
            kept["enum_truncated"] = True
    if isinstance(value.get("required"), list):
        kept["required"] = [text for text in map(_spec_text, value["required"][:SCHEMA_PROPERTIES_MAX]) if text]
    if value.get("nullable") is True:
        kept["nullable"] = True
    floor.bytes += _kept_scalar_bytes(kept)
    properties = value.get("properties")
    if isinstance(properties, dict):
        kept["properties"] = {}
        # islice, not a list: a schema the spec's $refs reach many times may hold
        # hundreds of thousands of properties, and only the first are kept
        named = [(key, item) for name, item in islice(properties.items(), SCHEMA_PROPERTIES_MAX)
                 if isinstance(name, str) and (key := _spec_text(name))]
        last = {key: index for index, (key, _) in enumerate(named)}
        for index, (key, item) in enumerate(named):
            kept["properties"].setdefault(key, {})
            if last[key] == index:  # a later name that redacts alike replaces it: only that one is walked
                floor.bytes += len(key)
                kept["properties"][key] = _schema(document, item, depth + 1, seen, budget) or {}
        if len(properties) > SCHEMA_PROPERTIES_MAX:
            kept["properties_truncated"] = True
    if isinstance(value.get("items"), dict):
        kept["items"] = _schema(document, value["items"], depth + 1, seen, budget) or {}
    extra = value.get("additionalProperties")
    if isinstance(extra, bool):
        kept["additionalProperties"] = extra
    elif isinstance(extra, dict):
        kept["additionalProperties"] = _schema(document, extra, depth + 1, seen, budget) or {}
    for key in ("allOf", "anyOf", "oneOf"):
        if isinstance(value.get(key), list):
            kept[key] = [_schema(document, item, depth + 1, seen, budget) or {}
                         for item in value[key][:SCHEMA_MEMBERS_MAX]]
    return kept


def _kept_scalar_bytes(kept: dict[str, Any]) -> int:
    """`_scalar_floor` of what a schema keeps for itself (its types,
    format, enum and required), before its properties, items and members
    are walked."""
    total = 0
    for key in ("type", "format", "enum", "required"):
        if key in kept:
            value = kept[key]
            total += sum(map(_scalar_floor, value)) if isinstance(value, list) else _scalar_floor(value)
    return total


def _schema_present(document: dict[str, Any], value: Any) -> dict[str, Any] | None:
    """What stands in for `_schema` once a spec's operations are past
    HTTP_OPERATIONS_WALK_BYTES, where cap_http_operations drops every
    schema: None where `_schema` gives None, `{}` where it gives `{}`, and
    otherwise a `truncated` marker, without walking the schema. Only whether
    a schema keeps anything outlives the cap (a Swagger 2 response's
    content types are kept only with a schema), so this keeps `_schema`'s
    test for that and nothing else."""
    if isinstance(value, dict) and isinstance(value.get("$ref"), str):
        value, unresolved = _resolve(document, value, ())
        if unresolved is not None:
            return {"truncated": True}
    if not isinstance(value, dict):
        return None
    kept = (isinstance(value.get("type"), (str, list)) or isinstance(value.get("format"), str)
            or isinstance(value.get("enum"), list) or isinstance(value.get("required"), list)
            or value.get("nullable") is True or isinstance(value.get("properties"), dict)
            or isinstance(value.get("items"), dict) or isinstance(value.get("additionalProperties"), (bool, dict))
            or any(isinstance(value.get(key), list) for key in ("allOf", "anyOf", "oneOf")))
    return {"truncated": True} if kept else {}


def _rendered_floor(value: Any) -> int:
    """At most what `value` renders to as an operation of the bundle
    (`_rendered_size` at HTTP_OPERATIONS_OPERATION_INDENT): 16 bytes for
    each dict, which begins a line of its own, and `_scalar_floor` of each
    key and value."""
    if isinstance(value, dict):
        return (HTTP_OPERATIONS_OPERATION_INDENT + sum(map(_scalar_floor, value))
                + sum(map(_rendered_floor, value.values())))
    if isinstance(value, list):
        return sum(map(_rendered_floor, value))
    return _scalar_floor(value)


def _scalar_floor(value: Any) -> int:
    """At most how many characters json.dumps writes for a string, number,
    boolean or null: a string's length, at least the digits of an integer
    (bit_length, without converting a long one), and the shortest a float
    (`0.0`) or the literals (`null`, `true`) come to."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, bool) or value is None:
        return 4
    if isinstance(value, int):
        return (abs(value).bit_length() - 1) * 3 // 10 + 1 if value else 1
    return 3 if isinstance(value, float) else 0


def _preferred_media(content: Any, memo: dict[Any, Any] | None = None) -> tuple[list[str], Any]:
    """An OpenAPI 3 `content` map's content types and the schema of the one
    a client most likely sends or gets: the first JSON type (`json` in its
    name) with a schema, else the first with one. A map read before with
    the same `memo` (`_media_types`) isn't read again."""
    if not isinstance(content, dict):
        return [], None
    if memo is not None:
        key = ("preferred_media", id(content))
        if key not in memo:
            memo[key] = _preferred_media(content)
        types, schema = memo[key]
        return list(types), schema
    types = _media_types(content)
    entries = [(name, media) for name, media in content.items() if isinstance(media, dict) and "schema" in media]
    preferred = next((media for name, media in entries if isinstance(name, str) and "json" in name.lower()),
                     entries[0][1] if entries else None)
    return types, preferred.get("schema") if preferred else None


def _parameters(document: dict[str, Any], item: dict[str, Any], operation: dict[str, Any],
                swagger: bool, shape: Callable[[dict[str, Any], Any], dict[str, Any] | None] = _schema,
                memo: dict[Any, Any] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """An operation's parameters, its path item's merged in (the
    operation's own winning on the same name and location), each `$ref`
    into the spec resolved: `name`, `in`, `required` (a path parameter is
    always required) and its `schema` (`shape`: `_schema`, or
    `_schema_present` past the spec's budget); an OpenAPI 3 parameter
    without `schema` gives it under `content`, read as a request body's
    (`_preferred_media`, with the spec's `memo`, so a map that `$ref`d
    parameters share is read once). A Swagger 2 `body`
    parameter is the request body instead, returned second. Schemas are
    resolved only for the parameters kept, the first
    HTTP_OPERATION_PARAMETERS_MAX, and the body parameter that wins."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    body_parameter: dict[str, Any] | None = None
    for source in (item.get("parameters"), operation.get("parameters")):
        for raw in source if isinstance(source, list) else []:
            parameter, unresolved = _resolve(document, raw, ())
            if unresolved is not None or not isinstance(parameter, dict):
                continue
            name, where = parameter.get("name"), parameter.get("in")
            if swagger and where == "body":
                body_parameter = parameter
                continue
            if not isinstance(name, str) or where not in PARAMETER_LOCATIONS:
                continue
            merged[(name, where)] = parameter
    parameters: list[dict[str, Any]] = []
    for (name, where), parameter in islice(merged.items(), HTTP_OPERATION_PARAMETERS_MAX):
        if swagger:  # Swagger 2 keeps a parameter's type on the parameter itself
            schema = shape(document, {key: parameter[key] for key in ("type", "format", "enum", "items")
                                      if key in parameter})
        elif "schema" in parameter:
            schema = shape(document, parameter.get("schema"))
        else:  # OpenAPI 3 lets a parameter give its type under `content` instead
            schema = shape(document, _preferred_media(parameter.get("content"), memo)[1])
        entry: dict[str, Any] = {"name": _spec_text(name) or "", "in": where,
                                 "required": where == "path" or parameter.get("required") is True}
        if schema:
            entry["schema"] = schema
        parameters.append(entry)
    body = None if body_parameter is None else {"required": body_parameter.get("required") is True,
                                                "schema": shape(document, body_parameter.get("schema"))}
    return parameters, body


def openapi_operations(document: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """`_openapi_operations`, with each long string of the spec redacted,
    and each `$ref` pointer looked up, once however many of its operations
    share it (`_SPEC_TEXTS`, `_SPEC_POINTERS`)."""
    texts, pointers = _SPEC_TEXTS.set({}), _SPEC_POINTERS.set({})
    try:
        return _openapi_operations(document)
    finally:
        _SPEC_POINTERS.reset(pointers)
        _SPEC_TEXTS.reset(texts)


def _openapi_operations(document: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Each operation in a spec, as http_operations keeps it, and whether the
    list was cut at HTTP_OPERATIONS_MAX: `method`, `path`, `operationId`
    when it has one, and the request and response content types it
    declares (OpenAPI 3: requestBody's and the responses' `content`;
    Swagger 2: the operation's `consumes` and `produces`, else the
    document's). And its inputs and outputs (RC-588): `parameters`
    (`_parameters`), `request_body` (`required`, `content_types` and the
    preferred content type's `schema`) and `responses`, each status code
    with its `content_types` and `schema`. Schemas keep only their shape
    (`_schema`), until what the operations keep is past
    HTTP_OPERATIONS_WALK_BYTES (`_schema_present` after that). Every
    string goes through redact_text; the spec's info, servers, security,
    summaries, descriptions, examples and defaults are not kept."""
    floor = _SPEC_FLOOR.set(_RenderedFloor())
    try:
        return _spec_operations(document)
    finally:
        _SPEC_FLOOR.reset(floor)


def _spec_operations(document: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return [], False
    swagger = isinstance(document.get("swagger"), str)
    operations: list[dict[str, Any]] = []
    floor = _SPEC_FLOOR.get() or _RenderedFloor()  # set by _openapi_operations
    kept_floor = 0  # _rendered_floor of the operations kept
    memo: dict[Any, Any] = {}  # by id: every object in it is the document's, held until this returns
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in OPENAPI_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            if len(operations) >= HTTP_OPERATIONS_MAX:
                return operations, True
            shape = _schema if floor.bytes <= HTTP_OPERATIONS_WALK_BYTES else _schema_present
            record: dict[str, Any] = {"method": method.upper(), "path": _spec_text(path) or "/"}
            operation_id = _spec_text(operation.get("operationId"))
            if operation_id:
                record["operationId"] = operation_id
            parameters, swagger_body = _parameters(document, item, operation, swagger, shape, memo)
            answers = operation.get("responses")
            answers = answers if isinstance(answers, dict) else {}
            responses: dict[str, Any] = {}
            # Each status code as kept, redacted: one a later code that redacts
            # alike replaces keeps its place, and only the later one's schema is
            # walked.
            answered = [(_spec_text(str(code)) or str(code), answer)
                        for code, answer in islice(answers.items(), HTTP_OPERATION_RESPONSES_MAX)]
            last = {code: index for index, (code, _) in enumerate(answered)}
            request_body: dict[str, Any] | None = None
            if swagger:
                requests = _media_types(operation.get("consumes", document.get("consumes")), memo)
                produces = _media_types(operation.get("produces", document.get("produces")), memo)
                response_types = produces
                if swagger_body is not None:
                    request_body = {"required": swagger_body["required"], "content_types": requests,
                                    **({"schema": swagger_body["schema"]} if swagger_body["schema"] else {})}
                for index, (code, answer) in enumerate(answered):
                    answer, _ = _resolve(document, answer, ())
                    schema = (shape(document, answer.get("schema")) if isinstance(answer, dict) and last[code] == index
                              else None)
                    responses[code] = {**({"content_types": produces} if schema and produces else {}),
                                       **({"schema": schema} if schema else {})}
            else:
                body, _ = _resolve(document, operation.get("requestBody"), ())
                requests = []
                if isinstance(body, dict):
                    requests, schema = _preferred_media(body.get("content"), memo)
                    request_body = {"required": body.get("required") is True,
                                    **({"content_types": requests} if requests else {}),
                                    **({"schema": kept} if (kept := shape(document, schema)) else {})}
                response_types = []
                for index, (code, answer) in enumerate(answered):
                    answer, _ = _resolve(document, answer, ())
                    types, schema = (_preferred_media(answer.get("content"), memo) if isinstance(answer, dict)
                                     else ([], None))
                    response_types += types
                    kept = shape(document, schema) if last[code] == index else None
                    responses[code] = {**({"content_types": types} if types else {}),
                                       **({"schema": kept} if kept else {})}
                response_types = _s.dedupe(response_types)[:HTTP_OPERATION_MEDIA_TYPES_MAX]
            if requests:
                record["request_content_types"] = requests
            if response_types:
                record["response_content_types"] = response_types
            if parameters:
                record["parameters"] = parameters
            if request_body is not None:
                record["request_body"] = request_body
            if responses:
                record["responses"] = responses
            operations.append(record)
            kept_floor += _rendered_floor(record)
            floor.bytes = kept_floor
    return operations, False


def probe_openapi(destination: str, timeout: float = OPENAPI_PATH_TIMEOUT_SECONDS,
                  mount_paths: Iterable[str] = (), opener: Any = None) -> dict[str, Any]:
    """One HTTP destination's entry in http_operations: OPENAPI_PATHS asked
    in order, without credentials, `timeout` seconds each, at the origin and
    then under each of `mount_paths` (`spec_mount_paths`: where the
    destination's MCP servers are mounted), and the first spec found kept;
    its `spec_path` is the path it was found at.

    The entry's `status` is the attribute statuses' own: ANSWERED with the
    spec's operations; PARTIAL, SIZE_CAP_EXCEEDED for a spec past
    OPENAPI_MAX_BYTES (the operations in what fits) or past
    HTTP_OPERATIONS_MAX operations; BLIND, PRIVATE_STORE when a path
    answered 401 or 403 and none served a spec (it is not public: no
    credential is ever sent); BLIND, NO_SOURCE_ACCESS when the destination
    didn't answer or answered 5xx; ABSENT when it answered and serves no
    spec at any path. A destination that is not http or https is never
    asked. Never raises. `opener` is what each path is asked through: the
    agent's trust and route (probe_net.py, RC-619) in pod mode and in
    gke-scan; else _SPEC_OPENER.

    An http origin that gives the first path no answer, or a 400, is asked
    over https, and from then on if it answers there (DR-378); the entry
    still names the origin as given."""
    origin = http_origin(destination)
    if origin is None:
        return {"destination": _s.redact_url(destination) or _s.UNPARSEABLE, "status": "BLIND",
                "reason": "NOT_COLLECTED_BY_PACK", "note": "only http and https destinations are asked"}
    # The origin as the bundle names it: through redact_text, as a server's name is.
    entry: dict[str, Any] = {"destination": _s.redact_text(origin)}
    refused: list[str] = []
    failed: list[str] = []
    mounts = [mount for mount in dict.fromkeys(mount_paths) if isinstance(mount, str) and mount.startswith("/")]
    candidates = [mount + path for mount in ["", *mounts[:SPEC_MOUNT_PATHS_MAX]] for path in OPENAPI_PATHS]
    asked = origin
    for index, path in enumerate(candidates):
        status, body, over_cap = fetch_openapi_document(asked + path, timeout, opener)
        if index == 0 and status in (None, 400) and asked.startswith("http://"):
            # Nothing answered over http, or a 400 as a TLS-only port gives
            # a plain request: ask the origin over https, as
            # probe_mcp_server does its server (DR-378), and keep to it if
            # it answers there.
            upgraded = "https://" + asked[len("http://"):]
            answer = fetch_openapi_document(upgraded + path, timeout, opener)
            if answer[0] is not None:
                asked, (status, body, over_cap) = upgraded, answer
        if status is None:
            failed.append(path)
            break  # nothing answered: the same host's other paths won't either
        if status in (401, 403):
            refused.append(path)
            continue
        if status >= 500:
            failed.append(path)
            continue
        if not 200 <= status < 300 or body is None:
            continue
        # One parse at a time (_JSON_PARSE_LOCK), and the document freed
        # before the next: only its operations outlive the lock.
        with _s._JSON_PARSE_LOCK:
            document = parse_openapi_document(body, over_cap)
            found = document is not None
            if found:
                operations, cut = openapi_operations(document)
                version = _spec_text(document.get("openapi")) or _spec_text(document.get("swagger"))
            del document
        if not found:
            continue
        entry.update(status="ANSWERED", spec_path=path, **({"spec_version": version} if version else {}),
                     operations=operations)
        if over_cap:
            entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED", operations_truncated=True,
                         note=f"the spec is larger than {OPENAPI_MAX_BYTES} bytes or "
                              f"{OPENAPI_MAX_ELEMENTS} JSON elements; only the operations in the part read are listed")
        elif cut:
            entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED", operations_truncated=True,
                         note=f"the spec has more than {HTTP_OPERATIONS_MAX} operations; the first are listed")
        return entry
    if refused:
        return {**entry, "status": "BLIND", "reason": "PRIVATE_STORE",
                "note": f"answered 401 or 403 without credentials at {', '.join(refused)}: not public"}
    if failed:
        return {**entry, "status": "BLIND", "reason": "NO_SOURCE_ACCESS",
                "note": f"no answer, or an error status, at {', '.join(failed)}"}
    return {**entry, "status": "ABSENT", "note": "no OpenAPI or Swagger JSON document at " + ", ".join(candidates)}


# What an operation sheds, in order, when http_operations doesn't fit its
# budget (RC-588): first every schema, then the parameters, request body and
# responses, leaving the method, path, operationId and content types, before
# any operation is left out.
OPERATION_DETAIL_KEYS = ("parameters", "request_body", "responses")


def _without_schemas(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _without_schemas(item) for key, item in value.items() if key != "schema"}
    if isinstance(value, list):
        return [_without_schemas(item) for item in value]
    return value


def _field_size(destinations: list[dict[str, Any]]) -> int:
    return (sum(_s._rendered_size({**entry, "operations": []}, HTTP_OPERATIONS_DESTINATION_INDENT)
                for entry in destinations)
            + sum(_s._rendered_size(operation, HTTP_OPERATIONS_OPERATION_INDENT)
                  for entry in destinations for operation in entry.get("operations") or []))


def cap_http_operations(destinations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """http_operations' destinations within HTTP_OPERATIONS_BYTES as the
    bundle renders them (`_rendered_size`). Past the budget every
    operation first sheds its schemas (`schemas_dropped` on each
    destination that had any), then its parameters, request body and
    responses (`details_dropped`), and only then are operations left out:
    every destination entry counts, then each operation in order, a
    destination keeping the operations that fit and saying
    operations_truncated. A destination that sheds anything and was
    ANSWERED is PARTIAL with SIZE_CAP_EXCEEDED."""
    def shrink(step: str, change: Callable[[dict[str, Any]], dict[str, Any]], note: str) -> None:
        for entry in destinations:
            operations = entry.get("operations") or []
            changed = [change(operation) for operation in operations]
            if changed != operations:
                entry["operations"] = changed
                entry[step] = True
                if entry.get("status") == "ANSWERED":
                    entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED", note=note)

    if _field_size(destinations) > HTTP_OPERATIONS_BYTES:
        shrink("schemas_dropped", _without_schemas,
               "the operations' schemas are left out to fit the bundle's budget for http_operations")
    if _field_size(destinations) > HTTP_OPERATIONS_BYTES:
        shrink("details_dropped", lambda operation: {key: value for key, value in operation.items()
                                                      if key not in OPERATION_DETAIL_KEYS},
               "the operations' parameters, request bodies and responses are left out to fit the bundle's "
               "budget for http_operations")
    used = sum(_s._rendered_size({**entry, "operations": []}, HTTP_OPERATIONS_DESTINATION_INDENT)
               for entry in destinations)
    for entry in destinations:
        operations = entry.get("operations") or []
        kept = 0
        for operation in operations:
            size = _s._rendered_size(operation, HTTP_OPERATIONS_OPERATION_INDENT)
            if used + size > HTTP_OPERATIONS_BYTES:
                break
            used += size
            kept += 1
        if kept < len(operations):
            entry["operations"] = operations[:kept]
            entry["operations_truncated"] = True
            if entry.get("status") == "ANSWERED":
                entry.update(status="PARTIAL", reason="SIZE_CAP_EXCEEDED",
                             note="operations past the bundle's budget for http_operations are left out")
    return destinations


def json_element_cut(body: bytes, limit: int) -> int | None:
    """Where `body` passes `limit` elements (json_element_count), or None
    when it doesn't: the byte offset to cut it at so what is kept parses to
    at most `limit` elements."""
    if _s.json_element_count(body) <= limit:
        return None
    seen, chunk = 0, 64 * 1024
    for start in range(0, len(body), chunk):
        part = body[start:start + chunk]
        count = _s.json_element_count(part)
        if seen + count > limit:
            for match in _JSON_STRUCTURE_RE.finditer(part):
                seen += 1
                if seen > limit:
                    return start + match.start()
        seen += count
    return len(body)


# ── the bundle attribute ────────────────────────────────────────────────────

HTTP_OPERATIONS_NO_DESTINATION = "no HTTP destination in the MCP config"
HTTP_OPERATIONS_METHOD = ("GET /openapi.json, /v3/api-docs, /swagger.json and /api-docs on each MCP server's "
                          "origin, without credentials, trusting and routing as the agent does, in pod mode")
# A docker or self scan asks from where its MCP probe asks (DR-376): the
# scanner's own network, trust store and proxy settings.
HTTP_OPERATIONS_SCANNER_METHOD = ("GET /openapi.json, /v3/api-docs, /swagger.json and /api-docs on each MCP "
                                  "server's origin, without credentials, from the scanner's network as its MCP "
                                  "probe asks, in {mode} mode")

Builder = Callable[..., dict[str, Any]]


HTTP_OPERATIONS_NO_HTTP_SERVER = ("no HTTP destination: every MCP server found is a command (stdio) server "
                                  "or carries a credential in its URL, so none has an origin to ask")


def http_operations_attribute(destinations: list[dict[str, Any]], tool_schemas: dict[str, Any],
                              builders: dict[str, Builder], servers: int = 0,
                              method: str = HTTP_OPERATIONS_METHOD) -> dict[str, Any]:
    """http_operations from `probe_openapi`'s entries, one per destination
    with its own status, built with the bundle's `builders` (answered,
    absent, blind, partial). `method` is how the destinations were asked:
    pod mode's by default, HTTP_OPERATIONS_SCANNER_METHOD for a docker or
    self scan (DR-376).

    The attribute's status names the worst gap, as tool_schemas' does: a
    destination that needs a credential (PRIVATE_STORE), one that did not
    answer, before the scan's deadline included (NO_SOURCE_ACCESS), a spec
    cut for size (SIZE_CAP_EXCEEDED). BLIND when no destination served a
    spec and some gap stands; PARTIAL when some served one; ABSENT when
    every destination answered without a spec.

    With no destination, `servers` (how many MCP servers the probe stage
    planned) decides. Some were found but none has an origin to ask (all
    command servers, or URLs carrying a credential): ABSENT, as "no
    destination" is established. None were found: it follows `tool_schemas`
    (the bundle's final one, after the harness reader), since the
    destinations are its servers' origins; where that is BLIND or FAILED
    with no server ("no server" wasn't established: a harness reader that
    couldn't read the MCP config, or RC-520's generic reader with none), so
    is "no destination", BLIND with its reason. Otherwise ABSENT."""
    answered, absent, blind, partial = (builders[name] for name in ("answered", "absent", "blind", "partial"))
    if not destinations:
        if servers:
            return absent(method, "declared", note=HTTP_OPERATIONS_NO_HTTP_SERVER)
        if tool_schemas.get("status") in ("BLIND", "FAILED") and not tool_schemas.get("value"):
            return blind(tool_schemas.get("reason") or "NO_SOURCE_ACCESS", "declared",
                         note="no HTTP destination, and the MCP servers they come from weren't established: "
                              + (tool_schemas.get("note") or "tool_schemas is " + tool_schemas["status"]))
        return absent(method, "declared", note=HTTP_OPERATIONS_NO_DESTINATION)

    def named(status: str, reason: str | None = None) -> list[str]:
        return [entry["destination"] for entry in destinations
                if entry.get("status") == status and (reason is None or entry.get("reason") == reason)]

    refused = named("BLIND", "PRIVATE_STORE")
    unreached = [entry["destination"] for entry in destinations
                 if entry.get("status") == "BLIND" and entry.get("reason") != "PRIVATE_STORE"]
    capped = named("PARTIAL")
    served = named("ANSWERED") + capped
    notes = []
    if refused:
        notes.append("needs a credential, not public: " + ", ".join(refused))
    if unreached:
        notes.append("no answer: " + ", ".join(unreached))
    if capped:
        notes.append("spec cut for size: " + ", ".join(capped))
    reason = ("PRIVATE_STORE" if refused else "NO_SOURCE_ACCESS" if unreached
              else "SIZE_CAP_EXCEEDED" if capped else None)
    if not served:
        if reason:
            return blind(reason, "declared", method=method, note="; ".join(notes))
        return absent(method, "declared",
                      note="no destination serves an OpenAPI or Swagger document: "
                           + ", ".join(entry["destination"] for entry in destinations))
    if reason:
        return partial(destinations, "declared", reason, authored_by="external", method=method,
                       note="; ".join(notes))
    return answered(destinations, "declared", authored_by="external", method=method,
                    note="each operation's method, path, operationId, content types, parameters, request body "
                         "and responses as its spec declares them, schemas by shape only (no descriptions, "
                         "examples or defaults); strings that look like keys are redacted")

