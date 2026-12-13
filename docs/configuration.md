# Configuration

Every setting is an environment variable; RailMon loads no `.env` file
itself. [`.env.example`](../.env.example) lists every variable the image's
commands read; the GKE scanner, sidecar and webhook list theirs in their own
READMEs under [`app/scan/gke/`](../app/scan/gke/README.md). Each command's
`--help` lists its flags. The ones you are most likely to set:

| Variable | Read by | Default | What it does |
| --- | --- | --- | --- |
| `RAIL_HOST_ID` | `scan` (`--host-id`), collector heartbeat | none | Names the host in the evidence bundle and the registration; the same value the RailGuard proxy and the other Rail components on the host use. No fallback is invented: unset, the bundle fails its contract and `scan` exits 2 unless `--no-evidence-bundle` is given and no RailDash URL is set. The collector's heartbeat `collector_id` is it (else the hostname), `:`, and the collector's PID. |
| `RAIL_AGENT_KEY` | `scan` (`--agent-key`) | none | The agent's key in RailDash, sent as `?agent_key=` with the bundle. With `--register` a single scan also sends it to Rail Center as `?agent_key=`, since a v1 bundle names no key (an OpenShell sandbox's name, the RailDash default for `openshell:<sandbox>`, is not sent there); there it must match `^[a-z0-9][a-z0-9._-]{0,63}$`. RailDash needs it when the bundle carries no deployment pair (`RAIL_DEPLOYMENT` plus `RAIL_NAMESPACE`, or a Compose project and service). |
| `RAIL_RAILDASH_URL` | `scan`, `openshell` (`--raildash-url`) | none | RailDash's base URL. For `scan`, setting it is the request to deliver each evidence bundle to RailDash's `/v1/evidence-bundles`; `openshell` posts under `/v1/openshell/sandboxes/`. |
| `RAIL_RAILDASH_TOKEN` | `scan`, collector `--webhook`, `openshell` | none | RailDash's local write token (`X-RailDash-Token`): the `RAILDASH_TOKEN` RailDash runs with, or else the contents of its persisted `<db path>.token`. Stable across RailDash restarts, except that an in-memory RailDash database without `RAILDASH_TOKEN` gets a new one on every start; RailDash never prints it. The collector sends it on every webhook batch and heartbeat (see [Delivery and credentials](collector.md#delivery-and-credentials)). |
| `RAIL_RAILDASH_TOKEN_FILE` | collector `--webhook`, `openshell` | none | A file holding that token instead, re-read on every batch and heartbeat. Not with `RAIL_RAILDASH_TOKEN`. |
| `RAIL_HEARTBEAT_INTERVAL` | collector `--webhook` | `60` | Seconds between heartbeats, for tests (0.1 to 3600; anything that is not a positive number means 60). RailDash treats a collector with no heartbeat for 3 minutes as stopped. |
| `RAIL_SCAN_INTERVAL_IN_SECONDS` | `scan` (`--interval`) | unset: scan once and exit | Keeps `scan` running and scans again on this interval (3600 if the value is not a number). Set but empty counts as set, so it scans every 3600 seconds. With a RailDash URL, the first scan waits up to 120 s for RailDash to answer (after a reboot both start together). |
| `RAIL_CENTER_URL` | `scan --register` (`--center-url`), `forward` | none | Rail Center's base URL. `scan --register` sends it the evidence bundle at `/v1/agents/register` (needs a Rail Center that accepts the evidence bundle there). |
| `RAIL_AUTH_MODE` | collector `--webhook`, `forward`, `scan --register` | `none` | The credential to present: `none`, `bearer` or `gcp`. See [Delivery and credentials](collector.md#delivery-and-credentials) for `RAIL_AUTH_TOKEN`, `RAIL_AUTH_TOKEN_FILE` and `RAIL_AUTH_AUDIENCE`. |
| `RAIL_OBSERVED_FILE` | `scan` (`--observed-file`) | none | AgentSight snapshot, or `collect`'s destinations summary, summarised into observed reach. A file not there yet reads as `BLIND`. |
| `RAIL_LISTEN_FILE` | `scan` (`--listen-file`), `listen` | none | The listener JSON lines (listensnoop's shape): where `listen` appends and `scan` reads. |
| `RAIL_FILES_FILE` | `scan` (`--files-file`), `files` | none | The file-open JSON lines (filesnoop's shape): where `files` appends and `scan` reads. |
| `RAIL_FILE_CONTENT` | `collect`, `files`, `scan` (`--file-content`) | `off` | `on` names the served fields a written file holds; see [What a written file holds](sensors.md#what-a-written-file-holds-rail_file_content). Needs `RAIL_FILE_CONTENT_DIR`; `files` with `RAIL_FILES_SOURCE=filesnoop` run directly (no `RAIL_FILES_CONTAINER`) doesn't read files. |
| `RAIL_FILE_CONTENT_DIR` | `collect` (`--file-content-dir`), `files`, `scan` (`--file-content-dir`) | none | RailMon's state directory for it: the install key and served values (`collect`) and each written path's results (`files`); `scan` only reads it. |
| `RAIL_FILE_CONTENT_RESCAN` | `files` | `10` | Seconds between checks of written files' times, to read a rewritten one again. |
| `RAIL_FILE_CONTENT_ROOT` | `files` without `RAIL_FILES_CONTAINER` | `/proc/1/root` | The agent's root to read written files through, when `files` runs in the agent's PID namespace. |
| `RAIL_LISTEN_SOURCE`, `RAIL_FILES_SOURCE` | `listen`, `files` | `agentsight` | `listensnoop` / `filesnoop` runs your own probe from `LISTENSNOOP_PATH` / `FILESNOOP_PATH` instead; see [The probe behind `listen` and `files`](sensors.md#the-probe-behind-listen-and-files). |
| `RAIL_TARGET_MANIFEST` | `scan` (`--target-manifest`) | none | The multi-agent target manifest; see [docs/multi-agent-targets.md](multi-agent-targets.md). |
| `RAIL_EVIDENCE_BUNDLE_OUTPUT` | `scan` (`--evidence-bundle-output`) | `.rail/railmon/evidence-bundle.json` | Where the evidence bundle is written. |
| `RAIL_SANITIZE` | `scan`, `collect` | on | Every evidence bundle is sanitized before it is written or sent: a person's git identity is removed and login names are replaced by pseudonyms. And every record of a model conversation is, before `collect` writes or sends it: see [Sanitized conversation text](collector.md#sanitized-conversation-text). `off` turns both off, and the bundle says `mode: none`; anything but `on`, `off` or nothing stops the scan and the collector. See [Sanitization](../app/scan/README.md#sanitization). |
| `RAIL_SANITIZE_POLICY_FILE` | `scan`, `collect`, `lookup` | `/etc/rail/sanitize.json`, where there is one | A policy file of your own, laid over the default policy (`app/scan/sanitize.default.json`). A path named here with no file behind it stops the scan and the collector. `lookup` reads it for the lookup file's path. |
| `AGENTSIGHT_PATH` | collector (`--agentsight`) | `SSLSNIFF_PATH`, else `bin/agentsight` if it exists, else `/usr/local/bin/agentsight`; the image sets its own | The AgentSight probe binary. |
| `RAIL_COLLECT_SUMMARY_FILE` | `collect` (`--summary-file`) | none | Where `collect` keeps its destinations summary for `scan`'s `RAIL_OBSERVED_FILE`: each host it forwarded requests to, with counts, no paths. |
| `RAIL_COLLECT_CONTAINER` | `collect` | none | Capture one container's agent, or with `openshell:<sandbox>` an OpenShell sandbox's: see [Following a container](collector.md#following-a-container). |
| `RAIL_OPENSHELL_SANDBOX` | `openshell` (`--sandbox`) | the name in `AGENT_CONTAINER=openshell:<sandbox>` | The OpenShell sandbox whose policy and denials `openshell` posts; see [An OpenShell sandbox's policy and denials](sensors.md#an-openshell-sandboxs-policy-and-denials). |
| `RAIL_OPENSHELL_INTERVAL` | `openshell` (`--interval`) | `60` | Seconds between polls (5 to 3600). |
| `RAIL_OPENSHELL_POLICY_FILE` | `openshell`, `scan` | none | Where `openshell` writes each policy it reads and `scan` reads it, to carry an OpenShell sandbox's allow-list in `egress_containment` (DR-266). |
| `OPENSHELL_CLI` | `openshell` (`--openshell`) | `openshell`; the image carries a pinned one | The OpenShell CLI it runs. |

A flag always wins over its variable. `scan` exits 2 when the evidence bundle
it built fails its contract, when a delivery (`--register` or RailDash) fails,
or when the feature file cannot be written.

An interval scan whose evidence bundle has not changed since the previous
scan re-sends that bundle, `bundle_id` and all, so RailDash answers
`duplicate` and keeps one ASP for it instead of one per interval. The bundle's
`collected_at` is then when that content was first collected. A restarted
`scan` starts afresh and sends a new bundle once.

## Platforms

Collection is Linux-only (see the [README](../README.md#platforms-and-security)).
The image builds for x86_64 and arm64 (Apple Silicon under Docker
Desktop, arm64 Linux) and carries AgentSight's build for each. It is one
pinned AgentSight release, checked against its SHA-256 at build time (the
Dockerfile's `AGENTSIGHT_VERSION`; [CONTRIBUTING.md](../CONTRIBUTING.md) says how
to bump it).

## What each sensor needs, and what it says when something is missing

At start, `collect`, `listen` and `files` check their capabilities and (for
`listen` and `files`) tracefs, and print one `start-up check:` line per missing
piece (`RAIL_PREFLIGHT=0` skips it). A supervisor following a container says
why it is waiting: Docker unreachable, no such container, or the agent's
processes out of sight. Neither check blocks a sensor.

| Missing | What it says | The fix |
| --- | --- | --- |
| `BPF` and `PERFMON` (Linux 5.8+; `SYS_ADMIN` covers both, and is the one before 5.8) | `start-up check: missing capabilities BPF and PERFMON (or SYS_ADMIN) …` | `cap_add` them, or run privileged |
| `SYS_ADMIN` (or `CHECKPOINT_RESTORE`) for `collect` following a container, to read the agent's `/proc/<pid>/map_files` | `start-up check: missing capability SYS_ADMIN: collect reads the agent's memory maps …` | `cap_add: [SYS_ADMIN]` |
| tracefs (`listen`, `files`), without `SYS_ADMIN` to mount it | `start-up check: the kernel's tracing folder isn't visible …` | mount `/sys/kernel/tracing:/sys/kernel/tracing:ro` |
| Docker socket or `DOCKER_HOST` | `no Docker access …`, `no permission on the Docker socket …`, `Docker at DOCKER_HOST=… doesn't answer` | mount `/var/run/docker.sock`, or point `DOCKER_HOST` at a Docker API proxy |
| The agent's container | `no container named …` | check the name in `RAIL_COLLECT_CONTAINER`, `RAIL_LISTEN_CONTAINER` or `RAIL_FILES_CONTAINER` (the stack's `AGENT_CONTAINER`) against `docker ps` |
| The host's PID namespace | `the agent's process (host pid N) isn't visible here …` | `pid: host` |
| `SYS_ADMIN` (or `CHECKPOINT_RESTORE`), seen while following | `can't read the agent's memory maps …` | `cap_add: [SYS_ADMIN]` |
| Ptrace access to the agent (`collect`) | `can't list the agent's memory maps …` | `cap_add: [SYS_PTRACE]`, or run privileged |
