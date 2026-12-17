# RailMon

> **Just want to run DatRail?** Start at
> [datrail-project](https://github.com/datrail/datrail-project#quick-start):
> one `docker compose up -d` runs RailMon, RailDash and a demo agent
> together. This README covers RailMon on its own.

RailMon observes what an AI agent is set up to use and what it actually
does. It has two halves:

- **Capture.** A Rust collector on AgentSight's eBPF TLS probe records the
  agent's HTTPS calls, model and MCP-over-HTTPS calls included, as structured
  interactions. Two more eBPF probes record the sockets it listens on and
  the files it opens to read, write or run.
- **Scan.** Python commands read the agent's environment, skills, model
  endpoint and egress containment, together with what the probes recorded.
  Each scan builds one evidence bundle. `--interval` repeats the scan on a
  schedule and delivers each bundle to RailDash, Rail Center or both, so
  nobody has to re-run it by hand.

[RailDash](https://github.com/datrail/raildash) turns each evidence bundle
into an Agent Security Profile (ASP): what the agent is set up to use and was
observed doing. Once an ASP is locked as the baseline, later scans that
differ from it are drift.
These terms are defined in the
[DatRail glossary](https://github.com/datrail/datrail-project/blob/master/docs/glossary.md).

```mermaid
flowchart LR
  agent[Agent process] -->|TLS calls| probe[AgentSight eBPF probe]
  probe --> collector[RailMon collector]
  agent -->|listen, bind, accept, open, execve| process[AgentSight process probe]
  process -->|listen, files JSONL| scanner[railmon scan]
  collector -->|JSONL| file[Capture file]
  collector -->|webhook| dash[RailDash or Rail Center]
  scanner -->|evidence bundle| dash
```

## Install

The image is `ghcr.io/datrail/railmon`, for x86_64 and arm64. A release tag
`v0.1.0-mN` publishes it as `ghcr.io/datrail/railmon:0.1.0-mN`; pin that tag
(see [CHANGELOG.md](CHANGELOG.md) for what each holds). To build it yourself:

```bash
git clone https://github.com/datrail/railmon.git
cd railmon
docker build -t railmon .
```

## Quick start

The collector requires Linux, a BTF-enabled kernel, and eBPF privileges:

```bash
make demo
```

The demo builds the container, scans itself, starts a local HTTPS target,
captures its traffic, and writes `out/features.json` and `out/capture.jsonl`.
For direct collection on the host, without the image:

```bash
make fetch-agentsight
cargo build --release
sudo ./target/release/railmon --agentsight bin/agentsight \
  --mode http --output capture.jsonl
```

`railmon` with a command (`railmon collect`, `railmon scan`, …) is the
container image's entrypoint, so those commands work only inside the
container, e.g. `docker run --rm --privileged --pid host railmon collect …`.
There is no `sudo railmon collect` on the host: there the native build above
runs the collector directly, with collector flags and no command.

`scan`, `skills`, `forward`, `openshell` and `lookup` need no eBPF privileges:

```bash
docker run --rm -e RAIL_HOST_ID=my-host railmon scan --mode self
docker run --rm railmon skills --help
docker run --rm railmon forward --help
```

`scan` needs a host id (`RAIL_HOST_ID` or `--host-id`) to build its evidence
bundle; without one it exits 2.

## Commands

`docker run --rm railmon help` lists them, and each takes `--help`;
`docker run --rm railmon --help` gives the collector's flags.

| Command | What it does | Reference |
| --- | --- | --- |
| `collect` (default) | Captures the agent's TLS traffic as HTTP interactions, to a file or a webhook | [docs/collector.md](docs/collector.md) |
| `scan` | Reads the agent's setup and the probes' files, builds an evidence bundle, delivers it to RailDash or registers it with Rail Center | [app/scan/README.md](app/scan/README.md) |
| `scanner-agent` | A proof of concept: finds the MCP tool lists and API specs an agent uses, with fixed tools and, with `--model`, a model choosing the calls, and writes them to a folder; sends nothing beyond the model endpoint | [app/scan/scanner_agent.py](app/scan/scanner_agent.py) |
| `listen` | Records the sockets the agent opens to accept traffic | [docs/sensors.md](docs/sensors.md#listening-sockets) |
| `files` | Records the files the agent opens to read, write or run | [docs/sensors.md](docs/sensors.md#opened-files) |
| `openshell` | Posts an OpenShell sandbox's policy and denials to RailDash (opt-in) | [docs/sensors.md](docs/sensors.md#an-openshell-sandboxs-policy-and-denials) |
| `forward` | Sends captured interactions on to Rail Center | [app/forward/README.md](app/forward/README.md) |
| `skills` | Inventories OpenClaw and NemoClaw `SKILL.md` files | [app/skills/README.md](app/skills/README.md) |
| `lookup` | Prints the value a pseudonym in a sanitized bundle stands for | [app/scan/README.md](app/scan/README.md#the-lookup-file) |
| `gke-scan` | The central GKE service: one merged bundle per workload | [app/scan/gke/README.md](app/scan/gke/README.md) |
| `demo` | A self scan and a local offline capture, for a first run | [tools/local-demo/README.md](tools/local-demo/README.md) |

Several agents in one sandbox: [docs/multi-agent-targets.md](docs/multi-agent-targets.md).
On GKE: the [`railmon-gke` chart](deploy/helm/railmon-gke/README.md).

## Configuration

Every setting is an environment variable (a flag always wins over its
variable); RailMon loads no `.env` file itself. The ones you are most likely
to set are `RAIL_HOST_ID`, `RAIL_RAILDASH_URL` with `RAIL_RAILDASH_TOKEN`,
`RAIL_CENTER_URL` with `RAIL_AUTH_MODE`, and `RAIL_SCAN_INTERVAL_IN_SECONDS`.
[docs/configuration.md](docs/configuration.md) describes them and the rest,
and [`.env.example`](.env.example) lists every one.

## Sanitized conversation text

The text of a model conversation is sanitized before the collector writes or
sends a record of it, and every evidence bundle is sanitized before `scan`
writes or sends it. Both are on with no setting; `RAIL_SANITIZE=off` turns
both off. What is removed, what is kept and how to tune it:
[docs/collector.md](docs/collector.md#sanitized-conversation-text) for
records and [app/scan/README.md](app/scan/README.md#sanitization) for bundles.

## Platforms and security

Collection is Linux-only and needs root or the relevant BPF capabilities.
WSL2 works as Linux; Docker Desktop observes its Linux VM rather than native
macOS processes. What each sensor needs, and what it says when something is
missing, is in [docs/configuration.md](docs/configuration.md#what-each-sensor-needs-and-what-it-says-when-something-is-missing).

Captured bodies are not guaranteed complete, and only the text of a model
conversation is sanitized: a capture file may still hold credentials and
private data. Protect capture files as sensitive, limit the monitored
process, and do not run raw mode against a shared sink.
Read [SECURITY.md](SECURITY.md) and report vulnerabilities privately through
GitHub Security Advisories.

## Development

| Path | What it holds |
|---|---|
| `src/` | The collector (Rust), shipped in the image |
| `app/` | The Python the image runs: `scan` (with `gke`), `listen`, `collect`, `forward`, `openshell`, `skills` |
| `python/` | Standalone packages other components install or vendor: [`asp_spelling`](python/asp_spelling/README.md), the one spelling RailDash and Rail Center read ASP values in, and [`rail_sanitize`](python/rail_sanitize/README.md), the sanitizer's shared markers, pseudonym and text rules |
| `schemas/` | The bundle schemas the scanner loads, and the vectors both languages test against |
| `deploy/` | The GKE chart and manifests |
| `tools/` | Development and demo scripts (`local-demo`, which the stack's demo agent runs) |
| `tests/` | The acceptance scripts and their fixtures; `tests/unit/` holds the unit tests and theirs |
| `docs/` | The reference pages linked above |

```bash
make test-python
make test-rust
make test
```

`make test-rust` runs formatting, Clippy, and Rust tests. `make demo` is a
separate privileged integration check and is not run by ordinary CI.
[CONTRIBUTING.md](CONTRIBUTING.md) says what is ours and what is
AgentSight's, and how to send a change.

## Related projects

- [RailDash](https://github.com/datrail/raildash) turns evidence bundles into
  ASPs, baselines and drift.
- [datrail-project](https://github.com/datrail/datrail-project) installs and
  runs the whole stack.
- [RailGuard](https://github.com/datrail/railguard) carries the agent's
  identity on its requests and enforces policy on them.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
