"""gke-scan's sidecar intake (RC-515): take a sidecar's evidence bundle, check
who sent it, and keep it as that pod's latest report (RC-555).

The sidecar posts to `POST /v1/agents/register` on gke-scan's ClusterIP
Service in rail-system, over HTTPS, with its projected token (audience
gke-scan) as a bearer token. Before anything is kept:

1. **The token.** A TokenReview checks its signature, audience and expiry
   (401 if it fails). It must be a service account's token bound to a pod,
   which a projected token is (403 if not).
2. **The size.** At most 4 MB (MAX_BUNDLE_BYTES), by Content-Length, checked
   before the body is read (413; 411 without a length).
3. **The bundle.** A JSON object with `bundle_version` 1: only v1 is taken
   (422 otherwise). Beside it, the agent's `probe_trust` (a PEM string of at
   most 64 KB) and `probe_route` (an object), RC-619, or neither (422 for
   any other shape). Both are kept beside the report and stripped from it:
   gke-scan uses them only for that agent's own spec probes, which carry no
   credentials, and nothing of them goes to Rail Center.
4. **The key and the pod.** The bundle's `host_id` is this cluster's name, the
   namespace in its `sandbox_name` (namespace/workload) is the token's, and
   the pod UID in its `agent_instance` is the token's (403 if any differs). The
   pod the token names still exists with that UID and carries the label
   rail.datrail.io/scan=true, and the whole `sandbox_name` is the pod's own
   namespace/workload as the Kubernetes API bears it out (workload.py): each
   owner the pod names is read and must exist with that UID and select the
   pod, up to its Deployment, Rollout or CronJob (which must list the Job
   as active), and no other workload may be keyed the same way (403 if
   not). It can't stop someone who may create pods in the namespace from
   making one that, to Kubernetes, is a workload's replica, and gke-scan
   can't tell it apart: pod creation in an enrolled namespace is the trust
   boundary (workload.py).
5. **No agent key.** A post naming `?agent_key=` is refused (422): a report
   is kept under its checked host_id and sandbox_name, never a key it names.
6. **One at a time.** One bundle per pod in flight (409 for a second).

A bundle that fails any check is refused and never kept. One that passes is
kept as the pod's latest report in the report store (reports.py), which
marks its workload changed, and the sidecar gets 202. Nothing a sidecar
sends goes to Rail Center as it is: gke-scan merges the report's in-pod view
with its own cluster view into one bundle per workload (bundle.py) and is
the only writer for the workload's key. When the Kubernetes API can't answer
a check, the answer is 503: it isn't the sidecar's to fix, and the sidecar
retries a 503 with its own backoff (RC-513).

The pod check answers from the cluster reader's copy of the labeled pods
(cluster_reader.py, RC-550) when the copy has the token's pod with its UID,
and otherwise reads the pod from the Kubernetes API: a pod created since the
last watch event, or a namespace not listed yet. The owners up the chain are
always read from the API (workload.py).

Like the sidecar's modules, this one imports nothing of railmon's but two
standard-library helpers loaded by path, workload.py beside it and
tls_reload.py (its certificate, shared with the webhook): the entry point
(gke_scan.py) hands it the Kubernetes client and the report store.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Protocol
from urllib.parse import parse_qsl, urlsplit

REGISTER_PATH = "/v1/agents/register"
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
# RC-619: beside a bundle, the agent's probe trust (PEM, at most
# sidecar/probe_net.py's TRUST_MAX_BYTES) and route, for gke-scan's probes of
# that agent's destinations alone; stripped before the report is kept.
PROBE_TRUST = "probe_trust"
PROBE_ROUTE = "probe_route"
PROBE_TRUST_MAX_BYTES = 64 * 1024
BUNDLE_VERSION = 1
SCAN_LABEL = "rail.datrail.io/scan"
# How long a sidecar may take to send its request, so a slow or stalled
# client can't hold a server thread.
REQUEST_READ_TIMEOUT_SECONDS = 30.0
# A refused body is read and dropped up to this much (IntakeHandler._discard_body).
DISCARD_MAX_BYTES = 2 * MAX_BUNDLE_BYTES
# On SIGTERM, posts in flight get this long (the gke-scan design's shutdown).
SHUTDOWN_GRACE_SECONDS = 10.0


def _workload() -> ModuleType:
    """workload.py beside this file, loaded by path once."""
    module = sys.modules.get("gke_scan_workload")
    if module is None:
        spec = importlib.util.spec_from_file_location("gke_scan_workload", Path(__file__).with_name("workload.py"))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["gke_scan_workload"] = module
        spec.loader.exec_module(module)
    return module


def _tls_reload() -> ModuleType:
    """tls_reload.py, shared with the webhook (tools/scan/gke/), loaded by path once."""
    module = sys.modules.get("gke_tls_reload")
    if module is None:
        spec = importlib.util.spec_from_file_location("gke_tls_reload", Path(__file__).parent.parent / "tls_reload.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules["gke_tls_reload"] = module
        spec.loader.exec_module(module)
    return module


class WatchedPods(Protocol):
    def cached_pod(self, namespace: str, name: str, uid: str) -> dict[str, Any] | None: ...


class KubeAPI(Protocol):
    def token_review(self, token: str, audience: str) -> Any: ...
    def get_pod(self, namespace: str, name: str) -> dict[str, Any] | None: ...
    def get_object(self, api_version: str, plural: str, namespace: str, name: str) -> dict[str, Any] | None: ...


class Reports(Protocol):
    def put(self, pod_uid: str, namespace: str, pod_name: str, workload: str, bundle: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes
    content_type: str = "application/json"
    retry_after: str | None = None
    log: str = ""


def refusal(status: int, error: str, log: str | None = None) -> Answer:
    return Answer(status, json.dumps({"error": error}).encode(), log=log if log is not None else error)


def bearer_token(header: str | None) -> str | None:
    if not header:
        return None
    scheme, _, token = header.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or " " in token:
        return None
    return token


def bundle_pod_uid(bundle: dict[str, Any]) -> str | None:
    """The pod UID the sidecar wrote in its agent_instance attribute."""
    attributes = bundle.get("attributes")
    instance = attributes.get("agent_instance") if isinstance(attributes, dict) else None
    value = instance.get("value") if isinstance(instance, dict) else None
    pod = value.get("pod") if isinstance(value, dict) else None
    uid = pod.get("uid") if isinstance(pod, dict) else None
    return uid if isinstance(uid, str) and uid else None


ACCEPTED = json.dumps({"status": "accepted"}).encode()


class Intake:
    """The checks and the report store, apart from HTTP, so each step is testable."""

    def __init__(self, kube: KubeAPI, reports: Reports, cluster_name: str, audience: str,
                 max_bytes: int = MAX_BUNDLE_BYTES, pods: WatchedPods | None = None):
        self.kube = kube
        self.pods = pods
        self.reports = reports
        self.cluster_name = cluster_name
        self.audience = audience
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._in_flight: set[str] = set()

    def authenticate(self, authorization: str | None) -> tuple[Any, Answer | None]:
        token = bearer_token(authorization)
        if token is None:
            return None, refusal(401, "a bearer token is required")
        try:
            identity = self.kube.token_review(token, self.audience)
        except Exception as exc:  # the Kubernetes API, not the sidecar
            return None, refusal(503, "the token can't be checked now", f"TokenReview failed: {exc}: 503")
        if identity is None:
            return None, refusal(401, f"the token isn't valid for audience {self.audience}")
        if not identity.pod_name or not identity.pod_uid:
            return None, refusal(403, "the token isn't bound to a pod",
                                 f"token for {identity.namespace}/{identity.service_account} names no pod: 403")
        return identity, None

    def check_bundle(self, identity: Any, data: bytes) -> Answer | None:
        """None when the bundle may be kept for this token's pod."""
        try:
            bundle = json.loads(data)
        except (ValueError, UnicodeDecodeError):
            return refusal(422, "the body isn't JSON")
        if not isinstance(bundle, dict):
            return refusal(422, "the body isn't a JSON object")
        probe_trust, probe_route = bundle.get(PROBE_TRUST), bundle.get(PROBE_ROUTE)
        if probe_trust is not None and (not isinstance(probe_trust, str) or len(probe_trust) > PROBE_TRUST_MAX_BYTES):
            return refusal(422, f"{PROBE_TRUST} is a string of at most {PROBE_TRUST_MAX_BYTES} bytes",
                           f"{PROBE_TRUST} refused: 422")
        if probe_route is not None and not isinstance(probe_route, dict):
            return refusal(422, f"{PROBE_ROUTE} is an object", f"{PROBE_ROUTE} refused: 422")
        version = bundle.get("bundle_version")
        if version != BUNDLE_VERSION or isinstance(version, bool):
            return refusal(422, f"only bundle_version {BUNDLE_VERSION} is taken",
                           f"bundle_version {version!r}: 422")
        who = f"{identity.namespace}/{identity.pod_name}"
        host_id = bundle.get("host_id")
        if host_id != self.cluster_name:
            return refusal(403, "the bundle's host_id isn't this cluster's name",
                           f"{who}: host_id {host_id!r}, not {self.cluster_name!r}: 403")
        sandbox_name = bundle.get("sandbox_name")
        namespace = sandbox_name.partition("/")[0] if isinstance(sandbox_name, str) else None
        if namespace != identity.namespace:
            return refusal(403, "the bundle's sandbox_name isn't in the token's namespace",
                           f"{who}: sandbox_name {sandbox_name!r} outside namespace {identity.namespace}: 403")
        uid = bundle_pod_uid(bundle)
        if uid != identity.pod_uid:
            return refusal(403, "the bundle's pod UID isn't the token's",
                           f"{who}: bundle pod UID {uid!r}, token's {identity.pod_uid}: 403")
        try:
            pod = self.watched_pod(identity)
            if pod is None:
                pod = self.kube.get_pod(identity.namespace, identity.pod_name)
        except Exception as exc:
            return refusal(503, "the pod can't be checked now", f"{who}: reading the pod failed: {exc}: 503")
        metadata = pod.get("metadata") if isinstance(pod, dict) else None
        if not isinstance(metadata, dict) or metadata.get("uid") != identity.pod_uid:
            return refusal(403, "the token's pod isn't running", f"{who}: no pod with UID {identity.pod_uid}: 403")
        labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
        if labels.get(SCAN_LABEL) != "true":
            return refusal(403, f"the pod isn't labeled {SCAN_LABEL}=true", f"{who}: not labeled for scanning: 403")
        try:
            expected, how = _workload().sandbox_name(self.kube, identity.namespace, pod)
        except Exception as exc:  # the Kubernetes API, not the sidecar
            return refusal(503, "the pod's workload can't be checked now", f"{who}: reading its owners failed: {exc}: 503")
        if expected is None:
            return refusal(403, "the pod's workload can't be confirmed", f"{who}: workload not confirmed ({how}): 403")
        if sandbox_name != expected:
            return refusal(403, "the bundle's sandbox_name isn't the pod's workload",
                           f"{who}: sandbox_name {sandbox_name!r}, the pod's is {expected!r} ({how}): 403")
        return None

    def watched_pod(self, identity: Any) -> dict[str, Any] | None:
        """The token's pod from the cluster reader's copy, or None to read the API."""
        if self.pods is None:
            return None
        try:
            return self.pods.cached_pod(identity.namespace, identity.pod_name, identity.pod_uid)
        except Exception:  # noqa: BLE001 - the API answers instead
            return None

    def keep_bundle(self, identity: Any, data: bytes) -> Answer:
        """Keep a checked bundle as its pod's latest report: 202."""
        uid = identity.pod_uid
        with self._lock:
            if uid in self._in_flight:
                return refusal(409, "a bundle from this pod is already being taken",
                               f"{identity.namespace}/{identity.pod_name}: a bundle already in flight: 409")
            self._in_flight.add(uid)
        try:
            bundle = json.loads(data)
            # The probe trust and route are kept beside the report, never in
            # it: nothing of them goes on to Rail Center.
            probe_trust, probe_route = bundle.pop(PROBE_TRUST, None), bundle.pop(PROBE_ROUTE, None)
            self.reports.put(uid, identity.namespace, identity.pod_name, bundle["sandbox_name"], bundle,
                             probe_trust, probe_route)
            return Answer(202, ACCEPTED, log="kept as the pod's latest report: 202")
        finally:
            with self._lock:
                self._in_flight.discard(uid)

    def in_flight(self) -> int:
        with self._lock:
            return len(self._in_flight)


def log(message: str) -> None:
    print(f"gke-scan: intake: {message}", file=sys.stderr, flush=True)


class IntakeHandler(BaseHTTPRequestHandler):
    server: "IntakeServer"
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_READ_TIMEOUT_SECONDS
    server_version = "gke-scan"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # one line per post, written below
        return

    def _send(self, answer: Answer) -> None:
        self.send_response(answer.status)
        self.send_header("Content-Type", answer.content_type)
        self.send_header("Content-Length", str(len(answer.body)))
        if answer.retry_after:
            self.send_header("Retry-After", answer.retry_after)
        if answer.status == 405:
            self.send_header("Allow", "POST")
        self.end_headers()
        self.wfile.write(answer.body)

    def _refuse_other(self) -> None:
        path = urlsplit(self.path).path
        self.close_connection = True
        self._send(refusal(405 if path == REGISTER_PATH else 404,
                           "method not allowed" if path == REGISTER_PATH else "not found"))

    do_GET = do_PUT = do_DELETE = do_PATCH = do_HEAD = _refuse_other

    def do_POST(self) -> None:
        intake = self.server.intake
        parts = urlsplit(self.path)
        if parts.path.rstrip("/") != REGISTER_PATH:
            self.close_connection = True
            self._send(refusal(404, "not found"))
            return
        # Nothing is read past the headers until the sender is known, and the
        # connection is closed after each answer, so an unread body can't be
        # taken for the next request.
        self.close_connection = True
        identity, answer = intake.authenticate(self.headers.get("Authorization"))
        if answer is None:
            answer = self._read_and_keep(intake, identity, parts.query)
        else:
            self._discard_body()
        who = f"{identity.namespace}/{identity.pod_name}" if identity is not None else self.client_address[0]
        log(answer.log if answer.log.startswith(who) else f"{who}: {answer.log}")
        self._send(answer)

    def _discard_body(self) -> None:
        """Read and drop a body that won't be used, up to DISCARD_MAX_BYTES,
        so the sender, which writes its whole body before reading the answer,
        gets the answer rather than a reset connection."""
        try:
            left = min(int(self.headers.get("Content-Length", "0")), DISCARD_MAX_BYTES)
            while left > 0:
                chunk = self.rfile.read(min(left, 64 * 1024))
                if not chunk:
                    return
                left -= len(chunk)
        except (ValueError, OSError):
            return

    def _read_and_keep(self, intake: Intake, identity: Any, query: str) -> Answer:
        if "agent_key" in dict(parse_qsl(query, keep_blank_values=True)):
            self._discard_body()
            return refusal(422, "agent_key isn't accepted: a sidecar's bundle is kept under its host_id "
                                "and sandbox_name", "a post naming agent_key: 422")
        if self.headers.get("Transfer-Encoding"):
            return refusal(411, "a Content-Length is required")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return refusal(411, "a Content-Length is required")
        if length < 0:
            return refusal(411, "a Content-Length is required")
        if length > intake.max_bytes:
            self._discard_body()
            return refusal(413, f"bundles are limited to {intake.max_bytes} bytes", f"{length} bytes: 413")
        try:
            data = self.rfile.read(length)
        except OSError as exc:
            return refusal(400, "the body couldn't be read", f"reading the body failed: {exc}: 400")
        if len(data) != length:
            return refusal(400, "the body is shorter than its Content-Length")
        problem = intake.check_bundle(identity, data)
        if problem is not None:
            return problem
        return intake.keep_bundle(identity, data)


class IntakeServer(ThreadingHTTPServer):
    """The intake's HTTPS server: a thread per request, TLS from the chart's
    certificate. `tls` None serves plain HTTP, for tests only."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], intake: Intake, tls: Any | None):
        super().__init__(address, IntakeHandler)
        self.intake = intake
        self.tls = tls

    def get_request(self) -> tuple[Any, Any]:
        conn, address = self.socket.accept()
        if self.tls is not None:
            # Each connection gets the certificate the Secret holds now
            # (tls_reload.py), with its handshake deferred to the request's
            # own thread, under its read timeout, so a client that stalls
            # in it can't hold up the accept loop.
            conn = _tls_reload().wrap_accepted(conn, self.tls)
        return conn, address

    def drain(self, grace: float = SHUTDOWN_GRACE_SECONDS, clock: Callable[[], float] = time.monotonic,
              sleep: Callable[[float], None] = time.sleep) -> int:
        """Wait up to `grace` seconds for posts in flight; how many are left."""
        deadline = clock() + grace
        while self.intake.in_flight() and clock() < deadline:
            sleep(0.05)
        return self.intake.in_flight()


def server_tls_context(cert_file: str, key_file: str) -> Any:
    """The intake's certificate, followed as its Secret is renewed. Raises
    when the files won't load at start."""
    return _tls_reload().ReloadingContext(cert_file, key_file, log=lambda line: log(line))
