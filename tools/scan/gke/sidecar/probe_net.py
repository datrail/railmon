"""The probes' trust and route (RC-619): what the sidecar's MCP and spec
probes, and gke-scan's spec probes for the same agent, trust and go through.

**The rule: probe what the agent declares, with the trust and the route the
agent uses.** If the agent can reach an MCP server, the scanner reads it, with
no setting naming the server, its CA or its proxy.

**Trust.** The CA settings the common runtimes honour, read from the agent's
environment (`CA_VARIABLES`): Node's NODE_EXTRA_CA_CERTS, OpenSSL's
SSL_CERT_FILE and SSL_CERT_DIR, Python requests' REQUESTS_CA_BUNDLE and
curl's CURL_CA_BUNDLE. Their files, and the agent image's own system bundle
(`SYSTEM_BUNDLES`, the first that exists), are read through the agent's root,
never the sidecar's filesystem. The certificates they hold that the scanner's
own system store lacks are the agent's extra trust, added to that store in one
`ssl` context. A setting whose file is missing or holds no PEM certificate is
skipped with a note: the agent's config is the customer's.

**Route.** HTTPS_PROXY, HTTP_PROXY, ALL_PROXY and NO_PROXY from the same
environment, either case, upper first (as egress_containment.declared_proxy
reads them). An https destination goes through the proxy with CONNECT, so TLS
and the trust above are end to end. NO_PROXY takes an exact host, a `.suffix`
(or a bare domain, which covers its subdomains, as curl reads it), an address,
a CIDR and `*`. A proxy URL carrying credentials is not used: the probes send
no credentials, to a proxy either, so the destination is asked directly and
the entry noted. Only http and https proxies are used; another scheme
(socks5) is noted and skipped. The scanner process's own proxy variables are
never used for a probe.

**To gke-scan.** `ProbeNetwork.report` is what the sidecar adds to the report
it posts: `probe_trust` (the extra certificates as PEM, at most
TRUST_MAX_BYTES, those past it noted and left out) and `probe_route` (the
proxy URLs, never with credentials, and NO_PROXY). gke-scan reads them back
with `from_report`, as untrusted input, and uses them only for that agent's
own probes.

**Override.** `RAIL_PROBE_CA_FILE` (the chart's `probeCa`), read from the
scanner's own filesystem, is added to what is found, for a CA the agent
trusts in a way not listed above.

Like the other modules in tools/scan/gke/sidecar/, it imports nothing of
railmon's and only the standard library.
"""

from __future__ import annotations

import ipaddress
import os
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, OpenerDirector, ProxyHandler, build_opener

CA_VARIABLES = ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
# The image's own system bundle: Debian and Ubuntu, Alpine (both), RHEL and
# Fedora, SUSE. The first that exists is read.
SYSTEM_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                  "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem")
PROXY_VARIABLES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY")
PROBE_CA_FILE_ENV = "RAIL_PROBE_CA_FILE"
# One CA file or bundle read, at most: a system bundle is about 220 KB.
CA_FILE_MAX_BYTES = 1024 * 1024
# The files of one SSL_CERT_DIR read, at most.
CA_DIR_MAX_FILES = 256
# What probe_trust carries to gke-scan, at most, and what the intake takes.
TRUST_MAX_BYTES = 64 * 1024
PROXY_URL_MAX_CHARS = 512
NO_PROXY_MAX_CHARS = 4096

# One run of the body class, which takes neither the marker's dashes nor
# overlaps another quantifier, so an agent's file with a BEGIN marker and no
# END (or a megabyte of them) is read in linear time.
_PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]*?-----END CERTIFICATE-----")


def pem_certificates(data: bytes) -> list[bytes]:
    """The DER of each well-formed PEM certificate in `data`, in order. A
    block that doesn't decode, or that OpenSSL doesn't take as a
    certificate, is left out."""
    found = []
    for match in _PEM_BLOCK.finditer(data):
        try:
            der = ssl.PEM_cert_to_DER_cert(match.group(0).decode("ascii"))
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=der)
        except (ValueError, UnicodeDecodeError, ssl.SSLError):
            continue
        found.append(der)
    return found


def to_pem(certificates: Iterable[bytes]) -> str:
    return "".join(ssl.DER_cert_to_PEM_cert(der) for der in certificates)


def own_store() -> frozenset[bytes]:
    """The certificates of the scanner's own system bundle (the file its
    OpenSSL loads by default), so the agent's copies of them aren't counted
    as extra trust."""
    paths = ssl.get_default_verify_paths()
    for path in (paths.cafile, paths.openssl_cafile):
        if path and os.path.isfile(path):
            try:
                with open(path, "rb") as handle:
                    return frozenset(pem_certificates(handle.read(CA_FILE_MAX_BYTES)))
            except OSError:
                continue
    return frozenset()


# ── trust ───────────────────────────────────────────────────────────────────

@dataclass
class Trust:
    certificates: list[bytes] = field(default_factory=list)   # the extra certificates, DER, in order
    notes: list[str] = field(default_factory=list)

    def add(self, found: Iterable[bytes], known: set[bytes]) -> int:
        added = 0
        for der in found:
            if der not in known:
                known.add(der)
                self.certificates.append(der)
                added += 1
        return added


def discover_trust(env: dict[str, str], read_file: Callable[[str], bytes | None],
                   list_dir: Callable[[str], list[str] | None], own: frozenset[bytes] | None = None) -> Trust:
    """The agent's extra trust: the certificates its CA settings and its
    image's system bundle hold that `own` (the scanner's own store) lacks.
    `read_file` and `list_dir` read the agent's filesystem (through its
    root); each returns None for what can't be read there."""
    own = own_store() if own is None else own
    trust = Trust()
    known = set(own)
    for name in CA_VARIABLES:
        value = (env.get(name) or "").strip()
        if not value:
            continue
        if name == "SSL_CERT_DIR":
            for directory in [d for d in value.split(":") if d]:
                names = list_dir(directory)
                if names is None:
                    trust.notes.append(f"{name}: {directory} isn't a readable directory in the agent's container; "
                                       "skipped")
                    continue
                found: list[bytes] = []
                for entry in sorted(names)[:CA_DIR_MAX_FILES]:
                    data = read_file(directory.rstrip("/") + "/" + entry)
                    if data:
                        found.extend(pem_certificates(data))
                if not found:
                    trust.notes.append(f"{name}: {directory} holds no PEM certificate; skipped")
                trust.add(found, known)
            continue
        data = read_file(value)
        if data is None:
            trust.notes.append(f"{name}: {value} isn't a readable file in the agent's container; skipped")
            continue
        found = pem_certificates(data)
        if not found:
            trust.notes.append(f"{name}: {value} holds no PEM certificate; skipped")
            continue
        trust.add(found, known)
    for path in SYSTEM_BUNDLES:
        data = read_file(path)
        if data is not None:
            trust.add(pem_certificates(data), known)
            break
    return trust


def read_override(env: dict[str, str]) -> list[bytes]:
    """The certificates in RAIL_PROBE_CA_FILE (the chart's `probeCa`), from
    the scanner's own filesystem; none when it isn't set. A set file that
    can't be read, or holds no PEM certificate, raises ValueError: an
    operator's setting, wrong at start."""
    path = (env.get(PROBE_CA_FILE_ENV) or "").strip()
    if not path:
        return []
    try:
        with open(path, "rb") as handle:
            data = handle.read(CA_FILE_MAX_BYTES)
    except OSError as exc:
        raise ValueError(f"{PROBE_CA_FILE_ENV}={path} can't be read: {exc}") from exc
    found = pem_certificates(data)
    if not found:
        raise ValueError(f"{PROBE_CA_FILE_ENV}={path} holds no PEM certificate")
    return found


# ── route ───────────────────────────────────────────────────────────────────

@dataclass
class Route:
    https: str | None = None
    http: str | None = None
    no_proxy: str = ""
    notes: list[str] = field(default_factory=list)

    def proxies(self) -> dict[str, str]:
        return {scheme: url for scheme, url in (("https", self.https), ("http", self.http)) if url}

    def report(self) -> dict[str, str]:
        found = self.proxies()
        if self.no_proxy:
            found["no_proxy"] = self.no_proxy
        return found


def _variable(env: dict[str, str], name: str) -> str:
    return (env.get(name) or env.get(name.lower()) or "").strip()


def usable_proxy(value: str) -> tuple[str | None, str | None]:
    """(proxy URL, None) for a proxy the probes can use, `scheme://host[:port]`;
    (None, why) for one they can't. A bare `host:port` is http, as curl and
    Python read it."""
    if not value:
        return None, None
    if len(value) > PROXY_URL_MAX_CHARS:
        return None, "longer than a proxy URL"
    text = value if "://" in value else "http://" + value
    try:
        parts = urlsplit(text)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None, "not a URL"
    if parts.scheme not in ("http", "https"):
        return None, f"a {parts.scheme} proxy, which the probes don't speak"
    if not host:
        return None, "no host"
    if parts.username is not None or parts.password is not None:
        return None, "it carries credentials, and the probes send none"
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + (f":{port}" if port else ""), None


def discover_route(env: dict[str, str]) -> Route:
    """The proxies the agent's environment sets: HTTPS_PROXY (else ALL_PROXY)
    for https destinations, HTTP_PROXY (else ALL_PROXY) for http ones, and
    NO_PROXY."""
    route = Route(no_proxy=_variable(env, "NO_PROXY")[:NO_PROXY_MAX_CHARS])
    fallback = _variable(env, "ALL_PROXY")
    for scheme, name in (("https", "HTTPS_PROXY"), ("http", "HTTP_PROXY")):
        named = _variable(env, name)
        value, source = (named, name) if named else (fallback, "ALL_PROXY")
        url, why = usable_proxy(value)
        if why:
            route.notes.append(f"{source} isn't used for {scheme} destinations: {why}; they are asked directly")
        setattr(route, scheme, url)
    return route


def bypasses(host: str | None, no_proxy: str) -> bool:
    """Whether NO_PROXY sends `host` direct: `*`; an exact host; a `.suffix`,
    `*.suffix` or a bare domain, which covers the domain and its subdomains;
    an address; a CIDR. A port on an entry is ignored. A host with a port
    (`h:8443`, `[::1]:443`) is matched by its host."""
    if not host or not no_proxy:
        return False
    name = host.strip().lower()
    if name.startswith("["):
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:
        name = name.split(":", 1)[0]
    name = name.rstrip(".")
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        address = None
    for raw in re.split(r"[,\s]+", no_proxy.lower()):
        entry = raw.strip()
        if not entry:
            continue
        if entry == "*":
            return True
        if entry.startswith("["):
            entry = entry[1:].split("]", 1)[0]
        elif entry.count(":") == 1:
            entry = entry.split(":", 1)[0]
        if "/" in entry:
            try:
                if address is not None and address in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
            continue
        entry = entry.lstrip("*").lstrip(".").rstrip(".")
        if not entry:
            continue
        if address is not None:
            try:
                if address == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                pass
            continue
        if name == entry or name.endswith("." + entry):
            return True
    return False


class AgentProxyHandler(ProxyHandler):
    """A ProxyHandler for the agent's proxies and its NO_PROXY alone: never
    the scanner process's own proxy variables (which urllib's default handler
    reads, bypass list included). Empty, it sends everything direct."""

    def __init__(self, route: Route | None = None) -> None:
        self.route = route or Route()
        super().__init__(self.route.proxies())

    def proxy_open(self, req: Any, proxy: str, type: str) -> None:  # noqa: A002 - urllib's name
        if bypasses(req.host, self.route.no_proxy):
            return None
        parts = urlsplit(proxy)
        # An https request through it becomes a CONNECT tunnel (urllib's
        # set_proxy on an https request), so TLS is end to end; an http one
        # is sent to the proxy with its absolute URL.
        req.set_proxy(parts.netloc, "http")
        return None


# ── together ────────────────────────────────────────────────────────────────

@dataclass
class ProbeNetwork:
    """What one agent's probes trust and go through."""
    trust: Trust = field(default_factory=Trust)
    route: Route = field(default_factory=Route)
    override: list[bytes] = field(default_factory=list)

    @property
    def notes(self) -> list[str]:
        return self.trust.notes + self.route.notes

    def context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        extra = self.override + self.trust.certificates
        if extra:
            context.load_verify_locations(cadata=to_pem(extra))
        return context

    def opener(self, *handlers: Any) -> OpenerDirector:
        """An opener under this trust and route, with `handlers` (the probes'
        no-redirect handler)."""
        return build_opener(AgentProxyHandler(self.route), HTTPSHandler(context=self.context()), *handlers)

    def report(self) -> dict[str, Any]:
        """`probe_trust` and `probe_route` for the report to gke-scan: the
        agent's extra certificates (not the override, which gke-scan mounts
        itself) while they fit in TRUST_MAX_BYTES, and the proxies. Empty
        keys are left out."""
        kept, size = [], 0
        for der in self.trust.certificates:
            pem = ssl.DER_cert_to_PEM_cert(der)
            if size + len(pem) > TRUST_MAX_BYTES:
                break
            kept.append(pem)
            size += len(pem)
        if len(kept) < len(self.trust.certificates):
            self.trust.notes.append(f"{len(self.trust.certificates) - len(kept)} of the agent's extra certificates "
                                    f"don't fit in {TRUST_MAX_BYTES} bytes and aren't passed to gke-scan")
        found: dict[str, Any] = {}
        if kept:
            found["probe_trust"] = "".join(kept)
        route = self.route.report()
        if route:
            found["probe_route"] = route
        return found


def from_report(probe_trust: Any, probe_route: Any, override: list[bytes] | None = None) -> ProbeNetwork:
    """gke-scan's ProbeNetwork for one agent, from its report's `probe_trust`
    and `probe_route`, read as untrusted input: a certificate that doesn't
    decode, a proxy with credentials or another scheme, and anything past
    the caps are left out. `override` is gke-scan's own RAIL_PROBE_CA_FILE."""
    network = ProbeNetwork(override=list(override or []))
    if isinstance(probe_trust, str) and len(probe_trust) <= TRUST_MAX_BYTES:
        network.trust.certificates = pem_certificates(probe_trust.encode("ascii", errors="ignore"))
    if isinstance(probe_route, dict):
        for scheme in ("https", "http"):
            value = probe_route.get(scheme)
            if isinstance(value, str):
                setattr(network.route, scheme, usable_proxy(value)[0])
        no_proxy = probe_route.get("no_proxy")
        if isinstance(no_proxy, str):
            network.route.no_proxy = no_proxy[:NO_PROXY_MAX_CHARS]
    return network


def for_agent(env: dict[str, str], read_file: Callable[[str], bytes | None],
              list_dir: Callable[[str], list[str] | None], settings_env: dict[str, str]) -> ProbeNetwork:
    """The sidecar's ProbeNetwork: the agent's trust and route from its
    environment and filesystem, plus the scanner's own RAIL_PROBE_CA_FILE
    (`settings_env`, the scanner's environment). An override that can't be
    read is a note, not a failed scan: the probes go on with the agent's
    trust, and gke-scan, which mounts the same file, refuses to start."""
    trust = discover_trust(env, read_file, list_dir)
    try:
        override = read_override(settings_env)
    except ValueError as exc:
        override = []
        trust.notes.append(f"{exc}; the probes go on without it")
    return ProbeNetwork(trust, discover_route(env), override)
