"""`railmon gke-scan`: the central GKE service, one per cluster in rail-system.

It runs, in one process:

* the sidecar intake (RC-515), which takes each scan sidecar's evidence
  bundle, checks who sent it, and keeps it as that pod's latest report
  (intake.py, reports.py);
* the cluster reader (RC-550), which lists and watches the enrolled
  namespaces and keeps a copy that the intake's pod check and the builds
  read (cluster_reader.py);
* the builder (RC-555), which merges a workload's cluster view with one
  pod's report into one verified v1 bundle (bundle.py), from the pod spec
  fields (pod_fields.py), the image fields (image_fields.py, registry.py) and
  the MCP servers' fields (mcp_servers.py);
* the scheduler (RC-555), which builds each workload 10 seconds after its
  last change and every interval (scheduler.py);
* the delivery (RC-556), which posts each bundle to Rail Center under
  gke-scan's own credential, resends unchanged content as the same bytes so
  Rail Center answers duplicate, and retries what can be retried
  (delivery.py). gke-scan is the only writer for a workload's key;
* and its telemetry (RC-556): one JSON log line per event, /metrics,
  /healthz and /readyz on their own port (telemetry.py).

Configuration, each flag also read from its environment variable:

* `--cluster-name` / RAIL_CLUSTER_NAME: this cluster's name, the `host_id`
  every sidecar in it reports under (the webhook gives sidecars the same
  value as RAIL_HOST_ID). Required.
* `--center-url` / RAIL_CENTER_URL: Rail Center, where bundles are sent.
  Required. The credential is RAIL_AUTH_MODE's, as for the scanner: `gcp`
  in the cluster, gke-scan's Google identity through Workload Identity, for
  RAIL_AUTH_AUDIENCE.
* `--tls-cert-file`, `--tls-key-file` / RAIL_INTAKE_TLS_CERT_FILE,
  RAIL_INTAKE_TLS_KEY_FILE: the intake's certificate from the chart's CA.
  Required.
* `--listen` / RAIL_INTAKE_LISTEN: host:port, default 0.0.0.0:8443.
* `--audience` / RAIL_INTAKE_AUDIENCE: the audience sidecar tokens must
  carry, default gke-scan.
* `--kube-api-url`, `--kube-token-file`, `--kube-ca-file`: the Kubernetes API
  and gke-scan's credential for it; in a pod, found where Kubernetes mounts
  them.
* `--namespaces` / RAIL_NAMESPACES: the enrolled namespaces, comma-separated,
  or `*` for every namespace. Required.
* `--label-selector` / RAIL_LABEL_SELECTOR: the agent pods, default
  rail.datrail.io/scan=true.
* `--interval` / RAIL_INTERVAL_SECONDS: how often everything is listed again
  and every workload's bundle sent again, default 3600.
* `--registry-access`, `--no-registry-access` / RAIL_REGISTRY_ACCESS: whether
  images are read from their registry, default yes (RC-553).
* `--layer-budget` / RAIL_LAYER_BUDGET: the bytes of image layers read per
  image, default 2Gi; a number of bytes, or with Ki, Mi or Gi (RC-553).
* `--probe-external`, `--no-probe-external` / RAIL_PROBE_EXTERNAL: whether
  API specs are fetched from the upstreams of an agent's MCP servers outside
  the cluster, default no (RC-554). The servers an agent declares are asked
  either way (RC-619).
* `--probe-ca-file` / RAIL_PROBE_CA_FILE: certificates the spec probes trust
  beyond the agent's own, which its sidecar reports (the chart's `probeCa`,
  RC-619); none by default. A set file that can't be read, or holds no PEM
  certificate, exits 2.
* `--external-mcp-servers-file` / RAIL_EXTERNAL_MCP_SERVERS_FILE: the image
  each listed MCP server outside the cluster runs, for its envelope (the
  chart's `gkeScan.externalMcpServers`, RC-619, as JSON); none by default. A
  malformed file, or an image not by digest, exits 2.
* `--data-guardrail-url` / RAIL_DATA_GUARDRAIL_URL: Rail Center's
  /data-guardrail route; none by default, and nothing is sent there.
* `--sidecar-interval` / RAIL_SIDECAR_INTERVAL_SECONDS: the sidecars' scan
  interval, default 3600; a sidecar's report is current for two of them
  (RC-555).
* `--register-without-sidecar`, `--no-register-without-sidecar` /
  RAIL_REGISTER_WITHOUT_SIDECAR: whether a labeled workload with no sidecar
  gets a cluster-only bundle, default no (RC-555).
* `--state-dir` / RAIL_STATE_DIR: where each workload's last accepted bundle
  is kept across restarts, default /var/lib/gke-scan (RC-556). Kept in
  memory only when it can't be written.
* `--metrics-listen` / RAIL_METRICS_LISTEN: host:port for /metrics, /healthz
  and /readyz, default 0.0.0.0:9090 (RC-556).

A flag wins over its variable, and the variable over the default. A missing
required value, or one that doesn't parse, exits 2 naming it.

SIGTERM stops taking posts, building and retrying, gives posts in flight
(sidecars' to the intake, and gke-scan's builds and posts to Rail Center) up
to 8 seconds in all (STOP_GRACE_SECONDS), abandons the rest, and exits
within 10 seconds, well within the chart's 30-second grace period. A bundle waiting for a retry is dropped: the next
gke-scan builds every workload again at start.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import signal
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

HERE = Path(__file__).resolve().parent
SCAN_DIR = HERE.parent.parent
DEFAULT_LISTEN = "0.0.0.0:8443"
DEFAULT_AUDIENCE = "gke-scan"
# gke-scan's post to Rail Center (the gke-scan design's timeouts).
POST_TIMEOUT_SECONDS = 15.0
# On SIGTERM, posts in flight (sidecars' and gke-scan's own) get this long in
# all, so gke-scan exits within 10 seconds, well inside the chart's 30-second
# grace period (RC-556).
STOP_GRACE_SECONDS = 8.0
# The spec probes and image reads of one build share a pool with this deadline.
BUILD_DEADLINE_SECONDS = 60.0
DEFAULT_LABEL_SELECTOR = "rail.datrail.io/scan=true"
DEFAULT_INTERVAL_SECONDS = 3600
DEFAULT_SIDECAR_INTERVAL_SECONDS = 3600
DEFAULT_STATE_DIR = "/var/lib/gke-scan"
DEFAULT_METRICS_LISTEN = "0.0.0.0:9090"
DEFAULT_LAYER_BUDGET = 2 * 1024 ** 3
SIZE_UNITS = {"": 1, "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3,
              "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3}
NAMESPACE_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
TRUE_WORDS = {"1", "true", "yes", "on"}
FALSE_WORDS = {"0", "false", "no", "off"}


def _load(name: str, path: Path) -> ModuleType:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def scanner() -> ModuleType:
    """The scanner (tools/scan/scan_agent_environment.py), for the parts
    gke-scan shares with it: auth_headers, registration_url and the register
    opener, which refuses redirects, its redaction and secret rules, the spec
    prober and evidence_bundle. Its directory goes on sys.path, as when it
    runs as a script, for the modules it imports by name."""
    if str(SCAN_DIR) not in sys.path:
        sys.path.append(str(SCAN_DIR))
    return _load("scan_agent_environment", SCAN_DIR / "scan_agent_environment.py")


def probe_net_module() -> ModuleType:
    """sidecar/probe_net.py, under the name the scanner loads it by."""
    return _load("gke_probe_net", SCAN_DIR / "gke" / "sidecar" / "probe_net.py")


def mcp_servers_module() -> ModuleType:
    return _load("gke_scan_mcp_servers", HERE / "mcp_servers.py")


def intake_module() -> ModuleType:
    return _load("gke_scan_intake", HERE / "intake.py")


def kube_module() -> ModuleType:
    return _load("gke_scan_kube", HERE / "kube.py")


def reader_module() -> ModuleType:
    return _load("gke_scan_cluster_reader", HERE / "cluster_reader.py")


def reports_module() -> ModuleType:
    return _load("gke_scan_reports", HERE / "reports.py")


def bundle_module() -> ModuleType:
    return _load("gke_scan_bundle", HERE / "bundle.py")


def delivery_module() -> ModuleType:
    return _load("gke_scan_delivery", HERE / "delivery.py")


def telemetry_module() -> ModuleType:
    return _load("gke_scan_telemetry", HERE / "telemetry.py")


def scheduler_module() -> ModuleType:
    return _load("gke_scan_scheduler", HERE / "scheduler.py")


@dataclass(frozen=True)
class PostAnswer:
    """What Rail Center answered: `status` is None when nothing answered."""

    status: int | None
    body: bytes = b""
    retry_after: str | None = None
    detail: str = ""


def make_poster(center_url: str, auth_mode: str | None = None, timeout: float = POST_TIMEOUT_SECONDS) -> Any:
    """gke-scan's post of a workload's bundle to Rail Center's register route,
    with gke-scan's credential, never following a redirect. Rail Center files
    it under the bundle's own host_id and sandbox_name: no agent_key is
    sent. Retries and dedupe are RC-556's."""
    scan = scanner()
    opener = scan.registration_opener(None)

    def post(workload: str, data: bytes) -> PostAnswer:
        try:
            credential = scan.auth_headers(auth_mode, timeout)
        except Exception as exc:  # noqa: BLE001 - no credential: nothing is sent anonymously instead
            return PostAnswer(None, detail=f"gke-scan's credential can't be had: {exc.__class__.__name__}: {exc}")
        request = Request(
            scan.registration_url(center_url),
            data=data,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", **credential},
        )
        try:
            with opener.open(request, timeout=timeout) as resp:
                return PostAnswer(resp.status, resp.read(65536), resp.headers.get("Retry-After"))
        except HTTPError as exc:
            headers = exc.headers
            return PostAnswer(exc.code, exc.read(65536),
                              headers.get("Retry-After") if headers is not None else None)
        except (URLError, TimeoutError, OSError) as exc:
            return PostAnswer(None, detail=f"{exc.__class__.__name__}: {exc}")

    return post


def first(*values: str | None) -> str | None:
    for value in values:
        if value is not None and value.strip():
            return value.strip()
    return None


def parse_listen(value: str) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or not 0 <= int(port) < 65536:
        raise ValueError(f"--listen must be host:port, got {value!r}")
    return host.strip("[]") or "0.0.0.0", int(port)


class ConfigError(ValueError):
    """A value gke-scan can't start with; the message names the flag."""


@dataclass(frozen=True)
class Config:
    cluster_name: str
    center_url: str
    tls_cert_file: str
    tls_key_file: str
    listen: tuple[str, int]
    audience: str
    kube_api_url: str | None
    kube_token_file: str | None
    kube_ca_file: str | None
    namespaces: tuple[str, ...]
    label_selector: str
    interval: int
    registry_access: bool
    layer_budget: int
    probe_external: bool
    data_guardrail_url: str | None
    sidecar_interval: int
    register_without_sidecar: bool
    state_dir: str | None = None
    metrics_listen: tuple[str, int] | None = None
    probe_ca: tuple[bytes, ...] = ()
    external_mcp_servers: dict[str, dict[str, Any]] | None = None


def parse_namespaces(value: str) -> tuple[str, ...]:
    names = [name.strip() for name in value.split(",") if name.strip()]
    if names == ["*"]:
        return ("*",)
    if not names or "*" in names:
        raise ValueError("a comma-separated list of namespaces, or * alone")
    for name in names:
        if not NAMESPACE_NAME.match(name):
            raise ValueError(f"{name!r} isn't a namespace name")
    return tuple(dict.fromkeys(names))


def parse_seconds(value: str) -> int:
    if not value.strip().isdigit() or int(value) < 1:
        raise ValueError(f"a whole number of seconds, at least 1, got {value!r}")
    return int(value)


def parse_size(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+)\s*([KMG]i?)?\s*", value)
    if not match or int(match[1]) < 1:
        raise ValueError(f"a number of bytes, or with K, M, G, Ki, Mi or Gi, got {value!r}")
    return int(match[1]) * SIZE_UNITS[match[2] or ""]


def parse_bool(value: str) -> bool:
    word = value.strip().lower()
    if word in TRUE_WORDS:
        return True
    if word in FALSE_WORDS:
        return False
    raise ValueError(f"true or false, got {value!r}")


def parse_probe_ca_file(value: str) -> tuple[bytes, ...]:
    return tuple(probe_net_module().read_override({"RAIL_PROBE_CA_FILE": value}))


def parse_external_servers_file(value: str) -> dict[str, dict[str, Any]]:
    try:
        with open(value, encoding="utf-8") as handle:
            text = handle.read(1024 * 1024)
    except OSError as exc:
        raise ValueError(f"{value} can't be read: {exc}") from None
    try:
        return mcp_servers_module().parse_external_servers(text)
    except ValueError as exc:
        raise ValueError(f"{value}: {exc}") from None


def parse_http_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"an http or https URL, got {value!r}")
    return value


def parse_config(argv: list[str] | None, env: Any) -> Config:
    """The flags, then their variables, then the defaults. ConfigError names
    every required value that's missing, or the first one that won't parse."""
    args = build_parser().parse_args(argv)

    def value(flag: str, variable: str | None) -> str | None:
        return first(getattr(args, flag.lstrip("-").replace("-", "_")), env.get(variable) if variable else None)

    def parsed(flag: str, variable: str | None, parse: Any, default: Any) -> Any:
        raw = getattr(args, flag.lstrip("-").replace("-", "_"))
        if isinstance(raw, bool):  # --x / --no-x
            return raw
        text = first(raw, env.get(variable) if variable else None)
        if text is None:
            return default
        try:
            return parse(text)
        except ValueError as exc:
            raise ConfigError(f"{flag}/{variable}: {exc}") from None

    required = {"--cluster-name": "RAIL_CLUSTER_NAME", "--center-url": "RAIL_CENTER_URL",
                "--tls-cert-file": "RAIL_INTAKE_TLS_CERT_FILE", "--tls-key-file": "RAIL_INTAKE_TLS_KEY_FILE",
                "--namespaces": "RAIL_NAMESPACES"}
    missing = [f"{flag}/{variable}" for flag, variable in required.items() if not value(flag, variable)]
    if missing:
        raise ConfigError(f"{', '.join(missing)} required")
    selector = parsed("--label-selector", "RAIL_LABEL_SELECTOR", lambda text: text, DEFAULT_LABEL_SELECTOR)
    try:
        reader_module().parse_selector(selector)
    except ValueError as exc:
        raise ConfigError(f"--label-selector/RAIL_LABEL_SELECTOR: {exc}") from None
    return Config(
        cluster_name=str(value("--cluster-name", "RAIL_CLUSTER_NAME")),
        center_url=str(value("--center-url", "RAIL_CENTER_URL")),
        tls_cert_file=str(value("--tls-cert-file", "RAIL_INTAKE_TLS_CERT_FILE")),
        tls_key_file=str(value("--tls-key-file", "RAIL_INTAKE_TLS_KEY_FILE")),
        listen=parsed("--listen", "RAIL_INTAKE_LISTEN", parse_listen, parse_listen(DEFAULT_LISTEN)),
        audience=value("--audience", "RAIL_INTAKE_AUDIENCE") or DEFAULT_AUDIENCE,
        kube_api_url=value("--kube-api-url", None),
        kube_token_file=value("--kube-token-file", None),
        kube_ca_file=value("--kube-ca-file", None),
        namespaces=parsed("--namespaces", "RAIL_NAMESPACES", parse_namespaces, ()),
        label_selector=selector,
        interval=parsed("--interval", "RAIL_INTERVAL_SECONDS", parse_seconds, DEFAULT_INTERVAL_SECONDS),
        registry_access=parsed("--registry-access", "RAIL_REGISTRY_ACCESS", parse_bool, True),
        layer_budget=parsed("--layer-budget", "RAIL_LAYER_BUDGET", parse_size, DEFAULT_LAYER_BUDGET),
        probe_external=parsed("--probe-external", "RAIL_PROBE_EXTERNAL", parse_bool, False),
        data_guardrail_url=parsed("--data-guardrail-url", "RAIL_DATA_GUARDRAIL_URL", parse_http_url, None),
        sidecar_interval=parsed("--sidecar-interval", "RAIL_SIDECAR_INTERVAL_SECONDS", parse_seconds,
                                DEFAULT_SIDECAR_INTERVAL_SECONDS),
        register_without_sidecar=parsed("--register-without-sidecar", "RAIL_REGISTER_WITHOUT_SIDECAR",
                                        parse_bool, False),
        state_dir=value("--state-dir", "RAIL_STATE_DIR") or DEFAULT_STATE_DIR,
        metrics_listen=parsed("--metrics-listen", "RAIL_METRICS_LISTEN", parse_listen,
                              parse_listen(DEFAULT_METRICS_LISTEN)),
        probe_ca=parsed("--probe-ca-file", "RAIL_PROBE_CA_FILE", parse_probe_ca_file, ()),
        external_mcp_servers=parsed("--external-mcp-servers-file", "RAIL_EXTERNAL_MCP_SERVERS_FILE",
                                    parse_external_servers_file, None),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="railmon gke-scan",
        description="gke-scan, the central GKE service: merges each workload's cluster view with its scan "
                    "sidecar's report into one evidence bundle and sends it to Rail Center "
                    "(tools/scan/gke/central_service/README.md).")
    parser.add_argument("--cluster-name", help="This cluster's name, the host_id sidecars report under. "
                        "Also RAIL_CLUSTER_NAME.")
    parser.add_argument("--center-url", help="Rail Center's URL. Also RAIL_CENTER_URL; the credential is "
                        "RAIL_AUTH_MODE's (gcp in the cluster).")
    parser.add_argument("--listen", help=f"host:port for the intake. Also RAIL_INTAKE_LISTEN; default {DEFAULT_LISTEN}.")
    parser.add_argument("--tls-cert-file", help="The intake's certificate. Also RAIL_INTAKE_TLS_CERT_FILE.")
    parser.add_argument("--tls-key-file", help="The intake's private key. Also RAIL_INTAKE_TLS_KEY_FILE.")
    parser.add_argument("--audience", help="The audience sidecar tokens must carry. Also RAIL_INTAKE_AUDIENCE; "
                        f"default {DEFAULT_AUDIENCE}.")
    parser.add_argument("--kube-api-url", help="The Kubernetes API; default the in-cluster one.")
    parser.add_argument("--kube-token-file", help="gke-scan's token for the Kubernetes API; default its "
                        "service account's.")
    parser.add_argument("--kube-ca-file", help="The Kubernetes API's CA; default its service account's.")
    parser.add_argument("--namespaces", help="The enrolled namespaces, comma-separated, or * for all. "
                        "Also RAIL_NAMESPACES. Required.")
    parser.add_argument("--label-selector", help="The agent pods. Also RAIL_LABEL_SELECTOR; default "
                        f"{DEFAULT_LABEL_SELECTOR}.")
    parser.add_argument("--interval", help="Seconds between full relists and resends. Also "
                        f"RAIL_INTERVAL_SECONDS; default {DEFAULT_INTERVAL_SECONDS}.")
    parser.add_argument("--registry-access", action=argparse.BooleanOptionalAction, default=None,
                        help="Read images from their registry. Also RAIL_REGISTRY_ACCESS; default yes.")
    parser.add_argument("--layer-budget", help="Bytes of image layers read per image (Ki, Mi, Gi allowed). "
                        "Also RAIL_LAYER_BUDGET; default 2Gi.")
    parser.add_argument("--probe-external", action=argparse.BooleanOptionalAction, default=None,
                        help="Also fetch API specs from the upstreams of MCP servers outside the cluster (the "
                        "servers the agents declare are asked either way). Also RAIL_PROBE_EXTERNAL; default no.")
    parser.add_argument("--probe-ca-file", help="PEM certificates the spec probes trust beyond each agent's own. "
                        "Also RAIL_PROBE_CA_FILE; default none.")
    parser.add_argument("--external-mcp-servers-file", help="JSON naming the image of MCP servers outside the "
                        "cluster, for their envelope. Also RAIL_EXTERNAL_MCP_SERVERS_FILE; default none.")
    parser.add_argument("--data-guardrail-url", help="Rail Center's /data-guardrail route. Also "
                        "RAIL_DATA_GUARDRAIL_URL; default none.")
    parser.add_argument("--sidecar-interval", help="The sidecars' scan interval in seconds. Also "
                        f"RAIL_SIDECAR_INTERVAL_SECONDS; default {DEFAULT_SIDECAR_INTERVAL_SECONDS}.")
    parser.add_argument("--register-without-sidecar", action=argparse.BooleanOptionalAction, default=None,
                        help="Send a cluster-only bundle for a labeled workload with no sidecar. Also "
                        "RAIL_REGISTER_WITHOUT_SIDECAR; default no.")
    parser.add_argument("--state-dir", help="Where each workload's last accepted bundle is kept across restarts. "
                        f"Also RAIL_STATE_DIR; default {DEFAULT_STATE_DIR}.")
    parser.add_argument("--metrics-listen", help="host:port for /metrics, /healthz and /readyz. Also "
                        f"RAIL_METRICS_LISTEN; default {DEFAULT_METRICS_LISTEN}.")
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        config = parse_config(argv, os.environ)
    except ConfigError as exc:
        print(f"gke-scan: {exc}", file=sys.stderr)
        return 2
    intake = intake_module()
    kube = kube_module()
    try:
        client = kube.KubeClient(config.kube_api_url, config.kube_token_file, config.kube_ca_file)
        context = intake.server_tls_context(config.tls_cert_file, config.tls_key_file)
    except (ValueError, OSError, kube.KubeError) as exc:
        print(f"gke-scan: {exc}", file=sys.stderr)
        return 2
    address, cluster_name, audience = config.listen, config.cluster_name, config.audience
    scan = scanner()
    reports_mod, bundle_mod, scheduler_mod = reports_module(), bundle_module(), scheduler_module()
    telemetry = telemetry_module().Telemetry(redact=scan.redact_text, redact_url=scan.redact_url)
    # Every line gke-scan writes is a JSON event (telemetry.py): the intake's
    # own lines too.
    intake.log = telemetry.logger("intake")
    scheduler_box: list[Any] = []

    def changed(workloads: set[str] | frozenset[str]) -> None:
        if scheduler_box and workloads:
            scheduler_box[0].changed(workloads)

    store = reports_mod.ReportStore(config.sidecar_interval, on_change=changed)
    reader = reader_module().ClusterReader(client, config.namespaces, config.label_selector, config.interval,
                                           on_change=lambda event: changed(event.workloads),
                                           log=telemetry.logger("reader"), on_event=telemetry.event)
    registry = _load("gke_scan_registry", HERE / "registry.py")
    enforcement = _load("gke_scan_enforcement", HERE / "enforcement.py")
    image_reader = registry.RegistryReader(config.layer_budget) if config.registry_access else None
    sources = bundle_mod.Sources(
        image_reader=image_reader,
        enforcement=enforcement.EnforcementCheck(client, config.interval),
        probe_pool=lambda: scan._probe_pool().ProbePool(workers=4, deadline=time.monotonic() + BUILD_DEADLINE_SECONDS))
    builder = bundle_mod.BundleBuilder(cluster_name, reader, store, scan, sources,
                                       registry_access=config.registry_access, probe_external=config.probe_external,
                                       register_without_sidecar=config.register_without_sidecar,
                                       probe_ca=list(config.probe_ca),
                                       external_mcp_servers=config.external_mcp_servers)
    delivery = delivery_module().Delivery(make_poster(config.center_url), config.interval, config.state_dir,
                                          event=telemetry.event)

    def tick() -> None:
        """Each scheduler tick: the liveness /healthz reads, then the report sweep."""
        telemetry.heartbeat()
        live = {str((pod.get("metadata") or {}).get("uid"))
                for pod in reader.objects(reader_module().AGENT_PODS)}
        store.expire(live if reader.synced() else None)

    scheduler = scheduler_mod.Scheduler(builder.build, delivery.deliver, reader.copy_age, config.interval,
                                        expire=tick, log=telemetry.logger("scheduler"), events=telemetry.event,
                                        forget=delivery.forget)
    scheduler_box.append(scheduler)
    telemetry.ready_check = reader.listed_once
    telemetry.extra.append(lambda: [("gke_scan_deliveries_waiting", {}, float(delivery.waiting()))])
    if image_reader is not None:
        telemetry.extra.append(lambda: [("gke_scan_registry_reads_total", {"kind": kind, "result": result,
                                                                           "cache": cache}, float(n))
                                        for (kind, result, cache), n in image_reader.read_counts().items()])
    server = intake.IntakeServer(address, intake.Intake(client, store, cluster_name, audience, pods=reader), context)
    try:
        health = telemetry_module().HealthServer(config.metrics_listen, telemetry)
    except OSError as exc:
        server.server_close()
        print(f"gke-scan: --metrics-listen {config.metrics_listen[0]}:{config.metrics_listen[1]}: {exc}",
              file=sys.stderr)
        return 2

    def stop(signum: int, frame: Any) -> None:
        scheduler.stop()
        delivery.stop()
        threading.Thread(target=server.shutdown, name="gke-scan-shutdown", daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    telemetry.event("start", message=f"intake listening on {address[0]}:{address[1]} for cluster {cluster_name}, "
                                     f"audience {audience}", cluster=cluster_name)
    telemetry.event("start", message=f"reading {', '.join(config.namespaces)} for pods matching "
                                     f"{config.label_selector}, listing again every {config.interval}s",
                    namespaces=list(config.namespaces), interval=config.interval)
    telemetry.event("start", message=f"metrics, /healthz and /readyz on "
                                     f"{config.metrics_listen[0]}:{config.metrics_listen[1]}",
                    state_dir=str(delivery.state_dir) if delivery.state_dir else None)
    health.start()
    reader.start()
    scheduler.start()
    delivery.start()
    try:
        server.serve_forever()
    finally:
        scheduler.stop()
        delivery.stop()
        reader.stop()
        deadline = time.monotonic() + STOP_GRACE_SECONDS
        left = server.drain(STOP_GRACE_SECONDS)
        builds = scheduler.drain(max(0.0, deadline - time.monotonic()))
        while delivery.in_flight() and time.monotonic() < deadline:
            time.sleep(0.05)
        retries = delivery.in_flight()
        server.server_close()
        health.shutdown()
        health.server_close()
        abandoned = [f"{left} post(s) from sidecars"] if left else []
        abandoned += [f"{builds} build(s) or post(s) to Rail Center"] if builds else []
        abandoned += [f"{retries} retried post(s) to Rail Center"] if retries else []
        waiting = delivery.waiting()
        telemetry.event("stop", abandoned=abandoned, dropped_retries=waiting,
                        message="stopped" + (f"; {' and '.join(abandoned)} still in flight were abandoned"
                                             if abandoned else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
