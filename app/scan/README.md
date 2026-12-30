# railmon scan

Scans a running agent environment and writes a feature file, an evidence
bundle, and a registration payload in rail-center's `RegisterAgentRequest`
shape. With `--register` it registers the agent with Rail Center by sending the
evidence bundle to `POST /v1/agents/register` (see
[Registration Flow](#registration-flow)); the payload is a local artifact only.

This tool is meant to run before registration. It does not capture traffic and
does not require eBPF privileges. It reads container metadata, safe environment
metadata, system/runtime information, owner identity, and optional MCP config.

Every example below assumes the host id is set (`RAIL_HOST_ID`, or
`--host-id`). Without one the evidence bundle fails its contract and the scan
exits `2`; pass `--no-evidence-bundle` to scan without a bundle (and name no
RailDash URL and no `--register`, which build one for delivery regardless).

## Output Schema

The payload (stdout, or `--output`) matches `RegisterAgentRequest` in
rail-center. It is no longer what `--register` sends — Rail Center registers
from the evidence bundle, which carries every one of these fields — but it is
still printed or written exactly as before:

```json
{
  "type": "personal",
  "owner": "user-or-team",
  "host_id": "vm-7f3c",
  "sandbox_name": "openclaw-1",
  "environment": {
    "sandbox_type": "openclaw",
    "llm_provider": "local",
    "llm_model": "tinyllama",
    "system_info": {},
    "user_info": {}
  },
  "skills": []
}
```

`host_id` and `sandbox_name` are optional; they are omitted when the scanner has
nothing it can stand behind. See [Agent identity](#agent-identity). With
`--agent-key` (or `RAIL_AGENT_KEY`) set, the payload also carries `agent_key`
(local artifact only: see [Registration Flow](#registration-flow) for keyed
registration).

The scanner uses secret-bearing environment variables to infer the provider, but
it only records environment variable names. API key values are not written into
the payload. The container's entrypoint is recorded as `system_info.process
.proc1_cmdline` with credential-bearing arguments — `--api-key=…`, `--token …`,
an inline `API_KEY=…` — stripped, since an entrypoint routinely carries one.

Every file the scanner writes — the payload under `--output`, the registration
state, and the feature file — is created `0600`.

## Registration Flow

The registration flow is supported directly. Rail Center takes one thing from
RailMon, the evidence bundle (DR-188; Daniel, 2026-10-09: "RailMon could use
RC's /register for the evidence bundle, with the same auth token"):

```text
collect environment data + skills data
  -> build and verify the evidence bundle, render it to bytes once
  -> POST those bytes to /v1/agents/register   (optional, --register)
  -> store the returned agent id                (no ticket is kept)
  -> write the feature file                     (always, after the attempt, so it records the outcome)
  -> write the same bytes locally, POST them to RailDash (each optional)
```

The body is the bundle's raw bytes (`Content-Type: application/json`), v1 for a
single scan or the v2 collection under `--target-manifest`: exactly the bytes
written to `--evidence-bundle-output` and sent to RailDash, so Rail Center can
tell a resend from new data. The registration payload is no longer POSTed
anywhere. Rail Center (RC-387) registers the agent the bundle describes — the
same agent and environment fingerprint the payload from the same scan would
have registered — and stores the bundle under the agents it registered. It
answers `201` when it created an agent and `200` otherwise, with the
registered `agent` plus `evidence_bundle_id` and `duplicate`; a v2 collection
gets `{agents: [registration...], skipped: [{agent_key, reason,
attribute_reason}], evidence_bundle_id, duplicate}`. It
refuses a bundle with `422` (contract; a v1 bundle that does not answer
`agent_type`, or a v2 collection with no entry that does), `409` (a `bundle_id` it holds with other bytes) or
`413` (too large). This needs a Rail Center with RC-387; an older one refuses
a bundle on this route with `422`.

Each target is attempted and reported on its own. A Rail Center failure exits
`2` but still writes the feature file and the local bundle and still delivers to
RailDash, and the other way round. A bundle that fails to build or verify fails
the registration too (nothing is sent). The bundle's content does not depend on
the registration's outcome.

With `--interval`, an unchanged scan re-sends the previous scan's bytes
(DR-157), and Rail Center answers `duplicate` without registering or storing
anything again:

```text
[railmon scan] registered with rail-center: HTTP 200 agent_id=<id> bundle=duplicate state_file=.rail/railmon/registration.json
```

A v1 bundle names no agent key, so a single scan with `--agent-key` (or
`RAIL_AGENT_KEY`) sends it as `?agent_key=` on the register URL — joined beside
any query the base URL carries, as for RailDash's ingest — and Rail Center
files the registration under that key, as the payload's `agent_key` used to.
The key must follow the manifest key rule (`^[a-z0-9][a-z0-9._-]{0,63}$`), which
Rail Center applies; any other key fails the registration (exit `2`, nothing
sent) rather than being lowercased into a key RailDash does not use. A
v2 collection carries its keys inside and is sent without one
([Multi-agent target manifest](#multi-agent-target-manifest)).

Run the skills scanner first if the agent uses OpenClaw/NemoClaw `SKILL.md`
files:

```bash
app/skills/run-openclaw.sh
```

Then register the agent with Rail Center:

```bash
python3 app/scan/scan_agent_environment.py \
  --mode docker \
  --container openclaw-openclaw-1 \
  --skills-file app/skills/examples/openclaw/output/openclaw-skills.json \
  --register \
  --center-url http://localhost:23001
```

Rail Center must be running with database migrations applied, and include
RC-387, before this POST.

`--container` takes several names, comma-separated. Each container is scanned
and registered in turn, in one run and on every `--interval` tick; one that
fails doesn't stop the others, and the run exits non-zero. Every local output
(feature file, registration state, evidence bundle, `--output`) carries the
container's name before its extension, e.g. `.rail/railmon/registration.agent-a.json`.
Without `--output` the payloads print one after another. Settings that name
one agent are refused with several containers: `--sandbox-name`,
`--agent-key`, `--target-manifest`, and the probe files (`--listen-file`,
`--files-file`, `--observed-file`, `--file-content-dir`, `--capture-file` and
their `RAIL_*` variables). The image's entrypoint runs `scan`, so a compose
service needs no entrypoint of its own (`pid: host` and `SYS_PTRACE` let the
scan read each agent's files through `/proc/<pid>/root`):

```yaml
services:
  railmon:
    image: ghcr.io/datrail/railmon:<tag>
    pid: host
    cap_add: [SYS_PTRACE]
    volumes: [/var/run/docker.sock:/var/run/docker.sock]
    environment: {RAIL_CENTER_URL: "...", RAIL_AUTH_MODE: bearer, RAIL_AUTH_TOKEN: "..."}
    command: [scan, --mode, docker, --container, "agent-a,agent-b,agent-c", --register, --interval, "300"]
```

The scanner accepts either a raw `SkillInput[]` JSON file or a full
`RegisterAgentRequest` JSON object with a `skills` field. It merges those skills
with any MCP skills discovered from `.mcp.json`.

By default, Rail Center's response is stored at:

```text
.rail/railmon/registration.json
```

(A working directory that has RailScan's `.datrail/rail-guardian/` and no
`.rail/railmon/registration.json` keeps using
`.datrail/rail-guardian/registration.json`, with a deprecation note on
stderr; the feature file and evidence bundle below do the same with
`.rail/railscan/`. Move the files, or set the path explicitly, to use the
default.)

The stored file contains, beside `registered_at`, `center_url`,
`registration_url`, `status`, a `request_summary` (of this scan's payload) and
the response with its ticket stripped:

```json
{
  "agent_id": "550e8400-e29b-41d4-a716-446655440000",
  "sandbox_id": "a1b2c3d4e5f6",
  "host_id": "vm-7f3c",
  "sandbox_name": "openclaw-1",
  "environment_fingerprint": "f6e5d4c3b2a1",
  "evidence_bundle_id": "01a11fba-c401-77a3-a897-8236b3513dd4",
  "duplicate": false
}
```

`evidence_bundle_id` is the row Rail Center stored the bundle in, and
`duplicate` whether this send was a resend of bytes it already held.
`--output-register-response` prints this stored state to stdout (never the
ticket).

**No ticket is stored.** Rail Center's register answer carries no ticket
(RC-435): an agent's x-rail ticket comes out of Rail Center's ASP pipeline
after the scan, and the proxy fetches it from `GET /v1/tickets` itself. The
scanner keeps only the agent's identifiers and the bundle outcome from the
answer, so a credential a future answer adds is dropped rather than stored.
The scanner is the registrar, and a registrar holds no credentials.

Override the state file with:

```bash
python3 app/scan/scan_agent_environment.py \
  --register \
  --center-url http://localhost:23001 \
  --registration-output /var/lib/railmon/registration.json
```

Use `RAIL_CENTER_URL` instead of `--center-url` when running as a service.
The `DATRAIL_*` names it used to accept have been removed — there is no
fallback, so a deployment still setting an old name gets no value at all rather
than a silently ignored one.
Rail Center unreachable errors, refused bundles, and invalid response
bodies are reported as scanner errors with exit code `2`.

## Feature file

The feature file is the scanner's primary output and needs no control plane. It
is written to `.rail/railmon/features.json` (override with `--feature-output`
or `RAIL_FEATURE_OUTPUT`; skip with `--no-feature-file`) and covers dimensions
1–5 at inventory depth:

| Section | Contents |
|---|---|
| `host_and_identity` | `sandbox_type`, `host_class`, `host_id` (+ source), `sandbox_name` (+ source), image, container id, owner |
| `secrets_hygiene` | env key *names*, plus one entry per secret-looking variable with its `secret_type` and `secret_class` (`plaintext` / `reference` / `mount`) |
| `model_and_egress` | provider, model, `base_url` and whether it is `canonical`, `local` or an `unknown_proxy` |
| | URLs are recorded with userinfo, query strings, fragments and key-shaped path segments redacted — gateways routinely carry the key in the URL. A path segment is key-shaped if it is 20 characters or longer, or matches a known vendor key format (`sk-…`, `ghp_…`, `xoxb-…`, `AKIA…`, …) at any length. What was taken out is marked, and a consumer can rely on the marks: a redacted segment reads `[redacted]`, a dropped query `?[redacted]`, an unparseable URL `[unparseable]`. A `[` or `]` elsewhere in a path is percent-encoded, so a `[redacted]` segment only ever comes from redaction, and a consumer (Rail Center's capture plan, the proxy) can match on the redacted form, markers included. The rule is `asp_redaction` in [`python/asp_spelling`](../../python/asp_spelling/), which the scanner imports; a consumer imports it too rather than re-implementing it |
| `tool_and_mcp_reach` | MCP inventory: name, the command's executable (not its arguments, which carry tokens), redacted url, transport, and the server's tool allow list: `includeTools`/`excludeTools` (Codex CLI's `enabled_tools`/`disabled_tools`, Hermes Agent's `tools.include`/`tools.exclude`) as `include_tools`/`exclude_tools`, each a sorted set of names, `null` when the config has none (no restriction) |
| `skills` | name, description, destination endpoints, source type. A skills file is operator-written free text, so strings matching a known vendor key format are stripped from all three before they are recorded or POSTed. The formats carry their length and character shape, not just a prefix, so a skill called `asian-markets` keeps its name |
| `observed_reach` | only with `--observed-file`: hosts actually reached, with counts, errors and a redacted path; the tool *names* used; the models seen; and `undeclared_destinations` |
| `observed_listeners` | only with `--listen-file`: sockets the agent opened to accept inbound traffic — protocol, bound address, port (or `ephemeral`) and process name — plus counts of lost, unlisted and malformed events; and `peers`, who connected in (see [Ingress peers](#ingress-peers)) |
| `observed_file_access` | only with `--files-file`: the files the sandbox opened, as `files` (path and read/write/exec/layer), plus counts of lost, unlisted, unnamed and malformed events (of distinct records when `railmon files` follows a container, which appends each distinct open once), and `collapsed`, the distinct randomly named temp files and Python bytecode-cache temp names folded into listed entries (a lower bound past 16,384) (see [Observed file access](#observed-file-access-optional)) |

Metadata only — never a secret value. That is what makes the file safe to
persist and hand to a scorer. It is written `0600`: the inventory names an
agent's tools, endpoints and which of its secrets sit in plaintext, which is a
map worth reading for anyone who wants to attack that agent.

`registration_status` reports what happened, not what was asked for: with
`--register` it stays `registration_failed` until the POST actually succeeds.

The feature file is written even when a registration or an `--output` write
fails, and failing to write it is itself an exit code `2` — it is the primary
artifact, not a side effect. A registration error is never replaced by a
feature-file error: both are printed, the registration one first, as it
happens, and either one fails the run.

`secret_class` distinguishes `mount` from `reference` by asking the filesystem
the value refers to: in `--mode docker` that is the scanned container's, so a
secret mounted into the container is not reported as a dangling pointer.

A value starting with a secret manager's reference form (`projects/`,
`sm://`, `vault:`, `gcpsecret://`, `arn:aws:secretsmanager:`,
`azurekeyvault://`, `${`, or OpenShell's provider placeholder
`openshell:resolve:env:KEY`, which the sandbox's supervisor replaces on the
way out) is a `reference`, not a plaintext secret.

## Evidence bundle

The evidence bundle is the scanner's second output and the security-profile
brain's input. Where the feature file is the operator's inventory, the bundle
is the scorer's: every attribute carries one of the six closed status values
(`ANSWERED`, `ABSENT`, `TEMPLATED`, `PARTIAL`, `BLIND`, `FAILED`), a tier
(`declared` / `interrogated` / `observed`) and, for what it did not answer, a
reason from the closed reason-code set — so a consumer can judge every field
instead of guessing what an empty one means. Honesty over completeness: an
attribute this pack cannot collect is emitted `BLIND` with the reason why,
never an empty `ANSWERED` that reads as "none exists".

It is written to `.rail/railmon/evidence-bundle.json` (override with
`--evidence-bundle-output` or `RAIL_EVIDENCE_BUNDLE_OUTPUT`; skip with
`--no-evidence-bundle`), like the feature file it is created `0600`, and it
rides the same guarantee: the bundle is written from the same `finally`, so it
lands even when the registration fails. A write failure is reported without
changing the exit code — the feature file owns that. A bundle that fails its
own contract (for example, no `host_id` because `RAIL_HOST_ID` is unset) is
not written and fails the scan with exit code `2`; `--no-evidence-bundle`
skips writing it, and skips building it unless a RailDash URL or `--register` asks for it.

The envelope names the container the bundle was collected from with
`host_id` and `sandbox_name` — the pair the scan registers the container
under (`RAIL_HOST_ID`, and the `rail.sandbox_name` label or the container
name when there isn't one), so a consumer that also holds the registration
can file the bundle under that registered agent. The `agent_id` the
registration returns is not in the envelope: the consumer looks the pair up,
which keeps the builder decoupled from the scan job's output. The bundle
goes to RailDash (below) and, with `--register`, to Rail Center's
`/v1/agents/register`, which registers the agent from it (DR-188) — the same
bytes to both.

The bundle carries every field the registration payload does, so one output
serves both, and Rail Center reads the registration back out of it. `type`, `owner`, `llm_provider`, `sandbox_type`,
`system_info` and `user_info` are the `agent_type`, `owner`, `llm_provider`,
`sandbox_type`, `system_info` and `user_info` attributes (agent-scoped in a
v2 bundle). `llm_model` is `model_name`, `skills` is `skills_inventory`, and
the pair and agent key are in the envelope. A test fails when a new payload
field has no home in the bundle.

`system_info`'s fields that say where this copy runs now, not what the
agent is, are the `agent_instance` attribute (`INSTANCE_FIELDS` in
`evidence_bundle.py`): `hostname`, `container.id` and `container.host_pid`,
which describe the agent's container in docker mode, and `fqdn`,
`process.pid` and `process.cwd`, which describe the scan itself (its host's
name, its own pid and working directory). A restarted scan, a recreated
container or a move changes them. They are
*dynamic* agent data, and everything else is *static*.
`schemas/attribute-groups.json` publishes that grouping for every consumer:
RailMon sends both groups, and a consumer such as RailDash's drift leaves the
dynamic ones out (Rail Center's principles for agent data, 2026-10-08). The
node name inside `uname`, when the scan's own platform supplied it, is cut
from `system_info` for the same reason; it is the hostname. One field stays
registration-only (`REGISTRATION_ONLY_FIELDS`): `process.proc1_cmdline`, PID
1's command line, which is contents, not metadata (see Observed reach).
Rule pack 8 added the registration attributes and rule pack 9 adds
`agent_instance`, so RailDash shows a baseline locked under an older pack as
`CONTRACT_MISMATCH`, not as drift, until a current ASP is locked.

Attributes that are *absent* from the bundle rather than absent *on the
agent* carry `method`: where the pack looked. The `deployment` attribute
retains the closed set of non-empty deployment fields the scanner can read:
`RAIL_DEPLOYMENT` plus `RAIL_NAMESPACE` from the scanned subject environment,
and the Compose project/service pair from container labels. Consumers use a
complete environment pair first, then a complete Compose pair; a half-pair is
evidence of an incomplete operator setting, not a deployment key. This makes
the Kubernetes path work through the downward API even though pod labels do
not reach Docker `Config.Labels`. With none of those fields set, the attribute
is `ABSENT`; arbitrary labels and image names are never grouping signals.

`credential_inventory` uses the profiler's closed credential classes:
`secret_plaintext`, `secret_ref`, and `mount`. Empty secret-shaped environment
variables are omitted because they contain no credential. So are two names
the markers flag whose value shows they are not one: `GPG_KEY` holding a key
fingerprint (the official Python images set it to the one their build checks
Python's signature against), and a token budget, a name with `MAX` in it,
`TOKENS` last and no other marker (`MAX_OUTPUT_TOKENS`,
`CLAUDE_CODE_MAX_OUTPUT_TOKENS`), holding a decimal count. Any other value
under those names is still counted. Values are never collected or written to
the bundle.

In docker mode `user` is the container's `Config.User`, the image's `USER`
or `docker run --user` over it, and `root` when that is empty.
`mcp_servers_declared` carries each server's `include_tools` and
`exclude_tools` as in the feature file, so widening an allow list is drift.
A harness, MCP or model config holding `NaN`, `Infinity` or `-Infinity`,
which JSON does not have, does not parse: the bundle names it `PARSE_FAILED`,
as for any other unparsable file, and never carries a value a strict reader
refuses.

All of the paragraph above is new in rule pack 12, with the credential
exclusion before it: each changes what the bundle says for an unchanged
agent, so RailDash shows a baseline locked under pack 11 as
`CONTRACT_MISMATCH`, not as drift, until a pack-12 ASP is locked.

Rule pack 13 (DR-170) moves `observed_listeners`, `observed_ingress_peers`
and `observed_file_access` onto AgentSight's process probe, and the image's
AgentSight from v1.0.34 to v1.0.35, whose TLS capture feeds
`observed_destinations`. The three attributes' method and notes now name the
probe that observed them, and a missing file's note names the `railmon`
command that writes it, so a pack-12 baseline is `CONTRACT_MISMATCH` until a
pack-13 ASP is locked. The values are the same for the same activity: the
listener, peer and file lists matched listensnoop's and filesnoop's on one
workload, sandboxed and thread-forked children included. AgentSight does
not report a UDP socket that sends without binding (listensnoop's
`autobind`), which is accepted.

Rule pack 14 changes what four attributes say for an unchanged agent, so a
pack-13 baseline is `CONTRACT_MISMATCH` until a pack-14 ASP is locked:
`observed_file_access` lists a large group of written or run files sharing a
directory and an extension as `<dir>/*.<ext>` when they would not fit the
cap (DR-262), and an OpenShell
provider placeholder (`openshell:resolve:env:KEY`) is a `reference` in
`credential_inventory`, not a plaintext secret (DR-194); `egress_containment`
carries an OpenShell sandbox's allow-list when `railmon openshell` read it
(DR-266). And `skills_inventory`
(DR-264) names each MCP skill's `server`, keeps a probed tool's `inputSchema`
and `annotations`, and says in `entry` whether it is a tool or a server
whose tools couldn't be listed.

Rule pack 15 (DR-293) says why an MCP skill's tools or schema are missing,
so a pack-14 baseline is `CONTRACT_MISMATCH` until a pack-15 ASP is locked.
Every MCP skill in `skills_inventory` carries `reachability`, a tool whose
`inputSchema` was left out carries `schema_omitted`, `tools/list` is read
past its first page (a cut list's tools carry `tools_truncated`), and
`skills_inventory` is `PARTIAL` when a server wasn't reached or its list was
cut (see [MCP Skills](#mcp-skills)). The schema's
`$defs.skills_inventory_value` closes the three new fields' values.
A server URL's path segment written with a raw `[` or `]` is now
percent-encoded, so a `[redacted]` segment always means RailMon took a
key-shaped segment out and a consumer can match on the redacted path (see the
`tool_and_mcp_reach` row above; the rule is `asp_redaction`).

Rule pack 16 (RC-516, with RC-526 in the same pack) fills a pod's harness
fields from the harness's own files when a harness profile matches the agent,
so a pack-15 baseline of a pod scan is `CONTRACT_MISMATCH` until a pack-16
ASP is locked. OpenClaw's profile is the first to ship: `harness_identity`,
`model_name`, `llm_provider`, `inference_endpoint`, `mcp_servers_declared`,
`tool_allow_deny`, `approval_policy`, `tool_names`, `system_prompt_present`
and `skills_inventory` can be `ANSWERED` from `openclaw.json`, OpenClaw's
package, its state and transcript databases and its workspace (see
[gke/sidecar/harness/README.md](gke/sidecar/harness/README.md)). Claude Code's profile
(RC-526) answers the same fields from its managed, project, local and user
settings, `~/.claude.json`, the project's `.mcp.json`, its package or native
install, its transcripts and its `CLAUDE.md` files and skills. Self and
docker scans are unchanged.

Rule pack 16 (DR-300): a docker-mode scan runs nothing in the agent's
container, so a pack-15 baseline is `CONTRACT_MISMATCH` until a pack-16 ASP
is locked. The environment is inspect's `Env` with what `docker exec` added
(Docker's default `PATH`, `HOSTNAME`, and the exec user's `HOME`); the user
is `Config.User` resolved in the container's own `/etc/passwd` and
`/etc/group`; `/etc/os-release`, `/etc/machine-id`, the OpenClaw config files
and a secret path's existence are read through `/proc/<pid>/root`; and the
runtimes come from build stamps (OpenClaw's `dist/build-info.json`, Claude
Code's package or versioned file) and the image's `NODE_VERSION` and
`PYTHON_VERSION`, as pod mode reads them (pod mode now reads Claude Code's
version too, so a Claude Code agent's `framework_identity` gains `claude`).
The config walk follows no link below a root and skips the container's
`/proc`, `/sys` and `/dev`; a mounted config volume is read. The container's process must be
visible (`pid: host`) and its cgroup must name the container; otherwise those
fields are left out, never filled from the scanner's own.

Rule pack 16 (RC-511) adds `tool_schemas`, every MCP tool's input schema for
Data GuardRail's before-run rules, so a pack-15 baseline is
`CONTRACT_MISMATCH` until a pack-16 ASP is locked (see
[Tool schemas](#tool-schemas)). In pod mode the probe no longer sends the
agent's MCP `headers`, so a server that needs them is `auth_refused` in
`skills_inventory` too. Self and docker scans send them as before. The same
pack adds `http_operations` (RC-512), the operations in each HTTP
destination's public API spec (see
[HTTP operations and the probe pool](#http-operations-and-the-probe-pool)).

Rule pack 23 (DR-345) adds `sanitization`, which says which sanitization
policy the bundle passed (see
[What a bundle says of its policy](#what-a-bundle-says-of-its-policy)), and
is the pack from which a bundle is sanitized unless `RAIL_SANITIZE=off` (see
[Sanitization](#sanitization)). Every bundle changes, so a pack-22 baseline
is `CONTRACT_MISMATCH` until a pack-23 ASP is locked.

## Sanitization

Every evidence bundle passes [`sanitize.py`](sanitize.py) before it is
checked, written or sent, unless `RAIL_SANITIZE=off` (DR-342, DR-345; design:
railxia/docs `design/2026-10-27-data-sanitization` and
`design/2026-12-04-sanitization-on-by-default`). With no setting at all, a
bundle leaves with:

- the git name and email removed (`[redacted:person]`);
- `owner` as `--owner` or `RAIL_OWNER` set it, and `ABSENT` without them;
- each login name replaced by a pseudonym (`[pseudonym:account:<16 hex>]`),
  in `user_info` and in a config's `user`; `root` and a uid stay;
- the user segment of each home path replaced by one
  (`/home/[pseudonym:path-user:<16 hex>]/project/notes.md`); the rest of the
  path, `/root` and every system path stay;
- labels, hostnames, destinations, images and every other member as
  collected.

The scanner writes one line as it starts, which says what it runs under:

```text
railmon scan: sanitization is on; policy: the default policy
```

### What is sanitized, where, and how

One row for each value the sanitizer takes out of what leaves the host:
where the value sits, what happens to it with no setting, what it is written
as, and what a policy file of your own may set in its place
([The default policy and a file of your own](#the-default-policy-and-a-file-of-your-own)).

#### In an evidence bundle

[`sanitize.py`](sanitize.py) (`RULES`) applies these to a bundle's own
attributes, to `sandbox.attributes` and to each `agents[].attributes`.

| What | Where in the bundle | What happens with no setting | Written as | Policy class, and what a file of your own may set |
| --- | --- | --- | --- | --- |
| Git user name | `user_info.git_user_name` | Removed | `[redacted:person]` | `person`: remove, keep |
| Git user email | `user_info.git_user_email` | Removed | `[redacted:person]` | `person`: remove, keep |
| An owner read from a git email or a login name | `owner.owner` and `user_info.owner`, where the source beside it is `GIT_AUTHOR_EMAIL`, `git user.email`, `USER` or `LOGNAME` | Not read: `owner` comes from `--owner` or `RAIL_OWNER`, and is `ABSENT` without them. One that is in a bundle all the same is removed | `[redacted:person]` | `person`: remove, keep |
| Login name | `user_info.username`, `user_info.container_username` | Replaced by a pseudonym. `root` and a numeric uid stay | `[pseudonym:account:<16 hex>]` | `account`: pseudonym, keep, remove |
| The user a container runs as | `user`, written `user` or `user:group` | The user half is replaced where it is a login name, and a group of the same name with it. `root` and a uid stay | `[pseudonym:account:<16 hex>]` | `account`: pseudonym, keep, remove |
| The user segment of a home path (`/home/<user>/…`, `/Users/<user>/…`) | `agent_instance.process.cwd`, `user_info.home`, `mounts[].source`, `mounts[].target`, `observed_file_access[].path`, `egress_containment.observations.runtime_socket_mounts[]`, `egress_containment.allow_list[].binaries[]`, `system_info.capture_files[]`, `tool_schemas[].source` | The segment is replaced. The rest of the path, `/root` and every path outside a home directory stay | `/home/[pseudonym:path-user:<16 hex>]/…` | `path-user`: pseudonym, keep, remove. A file keeps `account` and `path-user` together or neither |
| A home path quoted in text | Every string and key under `approval_policy`, `permissions` and `tool_allow_deny`; `egress_containment.reasons[]`; every attribute's `method` and `note` | The user segment of each path is replaced. Every other word stays | `/home/[pseudonym:path-user:<16 hex>]/…` | `path-user`, as above |

`RAIL_SANITIZE=off` turns every row off.

#### In a captured record

The capture applies these to a record of a conversation with a model, before
the record is written or sent
([Sanitized conversation text](../../docs/collector.md#sanitized-conversation-text)).

| What | Where in the record | What happens with no setting | Written as | What changes it |
| --- | --- | --- | --- | --- |
| A vendor's key, in one of the shapes in [`key-shapes.json`](../../python/rail_sanitize/key-shapes.json) | Every string value in the request's body, a tool call's arguments included, and in the reply's where the reply was not streamed. Not the request's tool definitions (its top-level `tools`), and not encoded data | Replaced | `[redacted:credential]` | `RAIL_SANITIZE=off`, or `"free_text_detection": {"enabled": false}` in a policy file |
| An email address | The string values of `text`, `content`, `thinking`, `system`, `instructions`, `prompt` and `output`, and of a top-level `input`, in the request and in a reply that was not streamed. Not inside a tool call's arguments (an `input`, `arguments` or `args` object), where only a key is looked for, and not in encoded data | Replaced | `[redacted:person]` | The two above, or `"person": "keep"` in a policy file |
| A phone number | The same members | Replaced | `[redacted:person]` | The same |
| A US social security number | The same members | Replaced | `[redacted:person]` | The same |
| A card number | The same members | Replaced | `[redacted:person]` | The same |
| Any of those five in a request the capture cut at 1 MiB | `request.body.raw`, the request as text | Replaced wherever it stands, a tool call's arguments and the tool definitions included | `[redacted:credential]`, `[redacted:person]` | As for each kind |

The table is what the step takes out, and it leaves the rest of such a
record as captured: the tool definitions, encoded data, a personal value in
a tool call's arguments or under a member of another name, a reply that was
streamed or did not parse, and a whole request the collector could not
parse.
[Sanitized conversation text](../../docs/collector.md#sanitized-conversation-text)
has that list in full, under "What the step leaves in a model conversation".
[`python/rail_sanitize`](../../python/rail_sanitize/README.md#the-text-rules)
says how each of the five kinds has to be written to be found.

### Settings

| Setting | When it is not set | What it does |
| --- | --- | --- |
| `RAIL_SANITIZE` | on | `off` turns sanitization off: a bundle is as collected and says `mode: none`, and a policy file of your own is not read. Anything but `on`, `off` or nothing stops the scan. |
| `RAIL_SANITIZE_POLICY_FILE`, else `/etc/rail/sanitize.json` if a file is there | the default policy alone | A policy file of your own, laid over the default policy. |

An empty value counts as not set for both: a compose file passes one for a
variable its `.env` leaves out. There is no setting for a key: a pseudonym
is made with none (see [The pseudonym](#the-pseudonym)).

### The default policy and a file of your own

The default policy is [`sanitize.default.json`](sanitize.default.json),
shipped beside the scanner:

```json
{
  "schema_version": "1.0",
  "classes": {
    "credential": "remove",
    "person": "remove",
    "query": "remove",
    "account": "pseudonym",
    "path-user": "pseudonym"
  },
  "free_text_detection": { "enabled": true }
}
```

A file of your own is laid over it. A class your file does not name keeps
the default policy's action, and any other member your file has replaces the
default's. So this file has login names left as they are, and changes
nothing else:

```json
{ "schema_version": "1.0", "classes": { "account": "keep", "path-user": "keep" } }
```

`classes` gives an action to a kind of value. The scanner acts on `classes`
and `lookup_file`; the other members are for RailMon's capture.
`free_text_detection` is one of those: `"enabled": false` turns off the step
that sanitizes the text of a model conversation in each record
([Sanitized conversation text](../../docs/collector.md#sanitized-conversation-text)),
and the `person` class, where a file keeps it, has that step leave the four
personal kinds as it has the scanner leave the git name and email. The
scanner checks `free_text_detection` as the capture does, so that a file
which stops one of the two stops the other: it is an object, and its
`enabled`, where it has one, is `true` or `false`.

| Class | What it is in a bundle | Default | A file may set |
| --- | --- | --- | --- |
| `credential` | Nothing the policy acts on: the scanner removes a credential as it collects, with sanitization on or off (`[redacted]`). | remove | remove |
| `person` | The git name and email in `user_info`, and an `owner` read from a git email or a login. | remove | remove, keep |
| `query` | Nothing: a URL in a bundle has already lost its query string. | remove | remove, keep |
| `account` | The login names in `user_info`, and a config's `user` when it is a login name. | pseudonym | keep, pseudonym, remove |
| `path-user` | The user segment of a home path (`/home/<user>/…`, `/Users/<user>/…`) in every member that holds a path, a harness rule that writes one with two slashes included (`Read(//home/<user>/**)`). `/root` stays. | pseudonym | keep, pseudonym, remove |

A removed value is `[redacted:<class>]`. A replaced one is
`[pseudonym:<class>:<16 hex>]`: the same value gives the same tag, so two
scans still compare.

A marker is longer than a short login name, and the schema bounds a path at
1024 characters in the bundle that leaves. So with `path-user` replaced the
scanner lists a path of up to 987 characters in `observed_file_access` and
in an allow-list entry's `binaries` (1005 with it removed). A longer one is
treated as one past 1024 is with sanitization off: the file is counted as
one the list cannot name and the attribute is `PARTIAL`, and the binary is
left out, with the reason saying that some could not be listed.

Two keys of one object can read the same once the user segment is out of
them: two users' files of one name where it is removed, or a key an agent
wrote with a marker already in it. Both entries stay in the bundle. One
keeps the key and each other one has ` #2`, ` #3` and so on behind it, and
which one is numbered does not depend on their order in the file.

Why the defaults are what they are:

- **A person's name and email are removed, never replaced.** Anyone can try
  every likely value of one against its tag, so a pseudonym would hide
  nothing. The loader refuses `"person": "pseudonym"`.
- **The login name is replaced, neither kept nor removed.** It repeats as
  the user segment of the home, working-directory, mount and file-access
  paths. Replaced, the same name gives the same tag, so a path that did not
  change still reads as unchanged and two users stay two. Removed, two
  users' paths would read alike. `account` and `path-user` are kept together
  or not at all, and a file that keeps one and not the other is refused: the
  name left in place would show what the marker beside it stands for. A path
  changes in its user segment only
  (`/home/[pseudonym:path-user:…]/project/notes.md`), and readers match
  those paths by pattern (RailDash's `saved_files` rule, Rail Center's mount
  ceiling). A `saved_files` entry written by hand with a home directory in
  it has to use `*` for that segment (`/home/*/project/**`).
- **The rule reads the segment and does not know whose it is.** An image's
  own user is replaced like a person's login: `/home/node/.openclaw` and a
  container that runs as `nobody` have a pseudonym in a default bundle.
- **Labels and names a reader matches on are never changed**: `host_id`,
  `sandbox_name`, `agent_key`, `deployment`, hostnames, destinations,
  container names and image references. A bundle is filed and compared by
  them. [`SECURITY.md`](../../SECURITY.md) says what that leaves readable.

With sanitization on, `owner` is read from `--owner` or `RAIL_OWNER` only,
and is `ABSENT` without them (pod mode reads only those two as it is): the
git email and the login name are the fallbacks that would carry a person's
identity off the host. The attribute's `method` then names those two alone.

### The pseudonym

A pseudonym's tag is the first 16 hexadecimal characters of the SHA-256 of
the class, a zero byte and the value as UTF-8. For the login name `alice`
this prints a digest that begins `f704007241b286f2`, the tag in
`[pseudonym:account:f704007241b286f2]`:

```bash
printf 'account\000alice' | openssl dgst -sha256
```

The class is part of what is hashed, so one name read as an `account` and
as a `path-user` has two tags.

**No key goes into a pseudonym.** The same name has the same pseudonym on
every host and in every install. A pseudonym keeps scans comparable and
keeps a login name out of plain sight. It does not protect the name: anyone
can hash a list of likely names and find the one a tag stands for. Where a
login name must not be found that way, have the two login classes removed
(`"account": "remove", "path-user": "remove"`). The name is then gone from
the bundle, and two users' paths read alike.

RailMon reads no key, from the environment or from a policy file. A policy
file that has a `key_ref` member stops the scan: to go on would leave
whoever wrote it believing a key of theirs keeps the names behind the tags.

### What a bundle says of its policy

From rule pack 23 every bundle says which policy it passed, in its
`sanitization` attribute:

```json
"sanitization": {
  "status": "ANSWERED", "tier": "declared", "authored_by": "platform",
  "value": {"mode": "policy", "policy_version": "4964fc581ae4"}
}
```

- `mode` is `policy` unless `RAIL_SANITIZE=off`. With that it is `none`, and
  the value holds nothing else. A bundle that was not sanitized is known for
  one.
- `policy_version` names the `schema_version` and the action in force for
  each class, once a file of your own is laid over the default policy. A
  file that restates a default and one that leaves it out give the same
  version. An edit to anything else in a file leaves it as it was.
- It names no key: none goes into a pseudonym.

In a multi-agent collection it is said once, in `sandbox.attributes`, also
where the sandbox's own scan failed and its scope holds nothing else.

Two bundles with the same statement can be compared. Under other `classes`
the same value is written another way in each, and comparing them attribute
by attribute would read every one as a change. So a reader compares the
statements first, and turning sanitization off or on, or changing a class's
action, is a reason to lock a new baseline.

The sanitizer writes the statement as it sanitizes, and refuses a bundle that
says it passed another policy: its markers are that policy's.

A setting or a policy that cannot be used stops the scan, exit 2, with no
bundle written or sent: `RAIL_SANITIZE` set to anything but `on` or `off`, a
file `RAIL_SANITIZE_POLICY_FILE` names that is not there, a file that is not
valid, a file that names a key (`key_ref`), a default policy that is
missing from the install or broken, or an attribute `sanitize.py`'s `RULES`
has no rule for. There is no falling back to a bundle that is not
sanitized. A member of a policy file this RailMon does not know is warned
about and ignored.

A multi-agent collection passes the same policy: each scope where its scan
built it, and the collection once more, whole, before it is checked.
`compose_evidence_bundle_v2.py` passes what it composes too, and writes
nothing when its sources passed another policy than the one in force. A
scope that cannot be sanitized stops the collection as it stops a single
scan: every scope is still scanned, and no collection is written,
registered or sent, exit 2. It is not sent as a `FAILED` scope beside the
others.

### What is not sanitized

- The records `railmon collect` captures and `forward` sends, but for the
  text of a model conversation, which the capture sanitizes on its own
  ([Sanitized conversation text](../../docs/collector.md#sanitized-conversation-text)).
  Of this policy the capture reads `classes.person` and
  `free_text_detection.enabled`, and no other class changes a record.
  `forward` sends a capture file's records as the file holds them.
- The scanner's two local outputs, the registration payload and the
  feature file (`--feature-output`). RailMon sends neither. The payload
  goes to the file `--output` names; without `--output` and without
  `--register` it is printed to standard output, so name a file where the
  scanner's output is collected as a log.
- Hostnames, destinations, container names, image references and every
  path outside the user segment (see [`SECURITY.md`](../../SECURITY.md)).
- A home directory under another root than `/home/` or `/Users/`.
- What gke-scan reads from the cluster and adds to a sidecar's bundle.

### The lookup file

`lookup_file`, an absolute path in a policy file of your own, is where the
scanner writes each pseudonym beside the value it stands for, so the host's
operator can read one back. The default policy names none.

```json
{ "schema_version": "1.0", "lookup_file": "/var/lib/rail/sanitize-lookup.jsonl" }
```

```bash
railmon lookup '[pseudonym:account:0123456789abcdef]'
```

It prints the value, or exits 1 when the file does not hold the tag. The 16
hex characters alone work too. It reads the policy file for the path and
for nothing else. A character that does not print, a newline or a terminal
escape, is printed as its escape (`\n`, `\x1b`).

The file is created `0600` and holds raw values, so it is as sensitive as
what the policy hides. Before each write the scanner checks that it is a
regular file, mode `0600`, owned by the user the scan runs as, with no
second name (a hard link); if not, the scan stops, exit 2, and no bundle
leaves. Keep it out of the directories
bundles and captures are written to, and out of bug reports. RailDash and
Rail Center never read it. Without `lookup_file` a pseudonym can be
compared, and what it stands for is found by hashing guesses.

## RailDash delivery

A user should never have to run a CLI command to get an evidence bundle into
RailDash, where it becomes an Agent Security Profile (ASP). `--raildash-url`
POSTs the bundle's exact bytes — the same bytes `--evidence-bundle-output`
would write — straight to a RailDash instance:

```bash
python3 app/scan/scan_agent_environment.py \
  --raildash-url http://localhost:8000
```

This POSTs to `<raildash-url>/v1/evidence-bundles`, which RailDash dedupes by
the content digest of the bytes it receives. Use `RAIL_RAILDASH_URL` instead
of `--raildash-url` when running as a service.

With `--interval`, a scan whose bundle is unchanged since the same process's
previous scan (everything but `bundle_id` and `collected_at` equal) reuses
that previous bundle whole, so the file and the POST carry the same bytes as
last time and RailDash answers `duplicate` instead of storing a new ASP every
interval. It is still re-sent rather than skipped, so a RailDash that was
reset, or that pruned the row, gets it back. A content-derived `bundle_id`
alone would not do this: `collected_at` would still differ, and RailDash
refuses a known `bundle_id` with different bytes.

It is independent of `--register`/`--center-url`: name either URL, both, or
neither in one invocation, and each target is attempted and reported on its
own — a failed `--register` does not skip the RailDash delivery, and vice
versa. It is also independent of `--no-evidence-bundle`: the bundle is built
for delivery even when the local file write is skipped.

`--agent-key` (or `RAIL_AGENT_KEY`) is forwarded as the request's
`?agent_key=` query parameter, for RailDash to resolve identity when the
bundle carries no deployment pair — the same key `raildash asp load
--agent-key` takes. RailDash's `POST /v1/evidence-bundles` reads it from that
query parameter.

RailDash refuses this route without its local write token, loopback or not.
Set `RAIL_RAILDASH_TOKEN` to RailDash's token (its `RAILDASH_TOKEN`, else its
persisted `<db path>.token`; see [the variable table](../../docs/configuration.md))
and it is sent as `X-RailDash-Token`; there is deliberately no flag for it,
so the token stays out of `ps` output. `--auth-mode`/`RAIL_AUTH_MODE` does
not apply to this target: those credentials are Rail Center's, and RailDash
does not read them.

A non-2xx response, an unreachable RailDash, or an evidence bundle that fails
its own contract are all reported as scanner errors with exit code `2` —
mirroring `--register`'s existing failure handling — without stopping the
rest of the scan: the feature file, the local evidence bundle (unless
`--no-evidence-bundle`), and any `--register` attempt still happen.

## Observed reach (optional)

The other dimensions describe what an agent is *configured* to reach.
`--observed-file` adds what it *actually* reached, from an
[AgentSight](https://github.com/eunomia-bpf/agentsight) snapshot:

```bash
sudo agentsight record -- claude          # or: agentsight report --local  (no sudo)
agentsight report export -o snapshot.json
python3 .../scan_agent_environment.py --observed-file snapshot.json
```

`RAIL_OBSERVED_FILE` works in place of the flag, like `RAIL_LISTEN_FILE` for
`--listen-file`.

`railmon collect --summary-file PATH` (`RAIL_COLLECT_SUMMARY_FILE`) writes a
file of the same shape from the requests it forwards (DR-296): each host, how
many requests went there and how many got no response or an error status. It
has no paths, headers, bodies or tool calls, so `tool_names` stays `BLIND`
when it's the source. Its `started_at` is when it was first written, and the
runtime source's `window_seconds` is the time from then to its last write,
time the collector was stopped included.
Past 1024 hosts, `observed_destinations` is `PARTIAL`. A scan before the
collector has written it reads observed reach as `BLIND`. The window length
and the counts don't count as a change when an interval scan decides whether
to re-send the previous bundle, so a new ASP comes only with a new host.

AgentSight has already done the parsing and the aggregation, so the scanner only
classifies, redacts and diffs — it grows no parser of its own. The payoff is
`undeclared_destinations`: hosts the agent reached that nothing in its
configuration declared.

Without a snapshot, `observed_destinations`, `undeclared_destinations` and
`tool_names` are `BLIND` / `NOT_COLLECTED_BY_PACK`: nobody watched, which is
not the same as an agent that sends nowhere. A snapshot with no traffic did
look: `observed_destinations` is then an `ANSWERED` empty list, and
`tool_names` and `undeclared_destinations` are `ABSENT` with nothing to list.
`observed_destinations` used to be `ABSENT` without a snapshot too; rule
pack 6 corrected it, so RailDash shows a baseline locked under pack 5 as
`CONTRACT_MISMATCH`, not as drift, until a pack-6 ASP is locked.

It reads `network_targets`, `tool_calls[].tool_name`, `token_summary[].group`
and the summary counts, and deliberately nothing else. `tool_calls` also carries
`input`/`output` and `process_nodes` carries full `argv` — conversation and
command-line *contents*, not metadata — which must never reach a file that is
persisted and handed to a scorer.

## Observed listeners (optional)

The other direction of reach: a socket the agent opened to *accept* traffic is
a service nobody declared, the shape a covert channel takes.
`--listen-file` (or `RAIL_LISTEN_FILE`) reads the JSON lines that
`railmon listen` appends: AgentSight's process probe, scoped to the agent's
PID namespace with `--pidns-of`, its events written by
`app/listen/agentsight_adapter.py` in the lines of
[`listensnoop`](https://github.com/datrail/ebpf-tls-tap#listening-sockets),
whose own files the scanner reads too. The
[sensors page](../../docs/sensors.md#listening-sockets) has the two-container
deployment. Without the image, run the adapter with AgentSight on `PATH`
(`make fetch-agentsight`):

```bash
agent=$(docker inspect -f '{{.State.Pid}}' my-agent)
sudo AGENTSIGHT_PATH=bin/agentsight python3 app/listen/agentsight_adapter.py \
    --mode listen --pidns-of "$agent" >> listen.jsonl &
python3 .../scan_agent_environment.py --listen-file listen.jsonl
```

Each `start` record names its probe (`"probe": "agentsight"`), and the
attribute's method and notes name it after it ("AgentSight's process probe
events: …"); a file with no name is listensnoop's. The scanner re-reads the
whole file on every scan, so the list covers everything since the probe
started. It becomes the `observed_listeners`
attribute, and it is built so that it only changes when the agent starts
listening somewhere new:

- each entry is `{protocol, addr, port, process}`, with no counts or PIDs;
- a port the kernel chose (listensnoop's `ephemeral`: a bind to port 0, a
  `listen()` on an unbound socket, an autobind) is `ephemeral`, not a number
  that differs on every run. A port the caller asked for stays a number in
  any range, so a covert listener on one is a new entry;
- an event with `pid` 0 came from outside the probe's PID namespace. It is
  counted (`outside_namespace`) but not listed. AgentSight's events carry the
  host's PID, listensnoop's the namespace's; neither reaches the bundle;
- a record with `"snapshot": true` is a socket that was already listening
  when `railmon listen` attached, read from the agent's socket table. It is
  listed like the probe's own records, so a socket both report is usually
  one entry. Its port is a number, since the socket table does not say
  whether the kernel chose it, so a port the probe saw as `ephemeral` shows
  twice if it is still open at a reattach (already PARTIAL). Its process is
  the main thread's name, and so is the process of every AgentSight record
  when `railmon listen` follows a container (`RAIL_LISTEN_CONTAINER`, the
  adapter reads `/proc/<pid>/comm`), so a socket bound or a peer accepted in
  a named thread (Python from 3.14 names every thread) keys as its process.
  A record keeps the thread's name when its process is gone before the
  record is read, or when the probe runs in the agent's own namespace;
- the PARTIAL note names the kind of gap, never a count, so a growing lost
  count is not drift on every scan. The counts are in the feature file.

The events are per PID namespace, which is the sandbox, so in a multi-agent
bundle `observed_listeners` is sandbox-scoped, not per agent.

Keep the file where the agent cannot write. An agent that can truncate it, or
edit it, can hide its own listener, and deleting it fails the scan. The
two-container deployment keeps it on a volume the agent does not mount; the
nsenter recipe writes it on the host. Lines of 4096 characters or more are
skipped as malformed.

`ephemeral` needs a listensnoop recent enough to report it. With an older one, only an
autobind is known to be kernel-chosen, so a bind to port 0 shows its real
port, which changes when the agent restarts. That causes churn, but it never
hides a listener.

No configuration declares a listener, so every one is undeclared. Drift is
RailDash's comparison against the locked baseline: a new entry is a change to
`observed_listeners`. The attribute is:

- ANSWERED with the list;
- ABSENT when nothing listened;
- PARTIAL when the list may be missing a listener. A gap never reads as
  "none". There are two reasons:
  - `NO_SOURCE_ACCESS` covers three cases: the probe restarted (a second
    `start` record for the same run of the agent: one where it and the
    start before it both carry `agent_run`, naming a run not seen before,
    without `after_gap`, is the agent's own restart, and the attach covers
    its new run, rule pack 19), its heartbeat is more than
    three intervals old, or it never attached (no `start` record);
  - `SIZE_CAP_EXCEEDED`: it reported lost events, or more than 256 distinct
    listeners were seen;
- BLIND without a file.

The attribute is new in rule pack 2. RailDash shows a baseline locked under
pack 1 as `CONTRACT_MISMATCH`, not as drift, until a pack-2 ASP is locked.
`tests/listen_drift_acceptance.py` runs the whole path against a real RailDash
in CI.

### Ingress peers

The same file carries the probe's `peer` events (AgentSight's accepted
connections, or a listensnoop recent enough to report them): each remote address a process accepted a TCP connection from, once per
listener. They become the `observed_ingress_peers` attribute, the "Ingress
request" dimension of the first ASP requirements, whose threshold is an
approved list of addresses or "internal only":

- each entry is `{protocol, addr, port, process, peer, scope}`. The first four
  are the listener's, written as in `observed_listeners`, and a repeat of a
  peer is the same entry, so the value only changes when a new peer
  connects;
- `scope` is `loopback`, `link-local`, `private` (RFC 1918 or IPv6 ULA),
  `public` (globally routable) or `other` (CGNAT, documentation, reserved);
- an IPv4 client of a dual-stack listener is its IPv4 address.

The attribute is:

- ANSWERED with the list, or ABSENT when nothing connected in;
- PARTIAL for the same probe gaps as `observed_listeners` (restart, stale
  heartbeat, never attached, lost events), or past 256 distinct peers. A
  listener that the whole internet can reach meets new peers all the time,
  and that is what the cap says;
- BLIND without a file, or when the probe's newest `start` record lacks
  `"peers": true` and no peer event was seen. That probe predates peer events, and "it didn't look" must
  not read as "nobody connected".

Only TCP peers are seen, and only once accepted. Behind NAT or a proxy, a
peer is the last hop: a client of a Docker published port arrives as the
bridge gateway when the userland proxy carries it. The attribute is
sandbox-scoped, like `observed_listeners`, and new in rule pack 3: RailDash
shows a baseline locked under pack 2 as `CONTRACT_MISMATCH` until a pack-3
ASP is locked. The drift acceptance test covers it too.

## Observed file access (optional)

What the sandbox actually read, wrote and ran, as the kernel saw it.
`--files-file` (or `RAIL_FILES_FILE`) reads the JSON lines that
`railmon files` appends: one line the first time a process opens a regular
file for a kind of access, from the same AgentSight probe as `railmon
listen`, written in the lines of
[`filesnoop`](https://github.com/datrail/ebpf-tls-tap#file-opens). The
[sensors page](../../docs/sensors.md#opened-files) has the deployment, which is
the listener one. Without the image, run the adapter with `--mode files`, as
for listeners above.

It becomes the `observed_file_access` attribute, at tier `observed` and
authored by nobody. It is evidence of what happened, kept apart from what a
configuration declares and from the file access a tool call asked for. Like
the listeners, it only changes when a file is opened in a new way:

- each entry is `{path, read, write, exec, layer}`, one per path. `read`,
  `write` and `exec` are the union of every way it was opened, so a file
  first read and later written is one entry whose `write` turns true;
- `path` is the path the process saw, with every non-printable character
  (control characters, and invisible ones such as U+200B) replaced by `?`;
  two paths that differ only there are one entry. A path that is not UTF-8 is the one filesnoop printed (U+FFFD for
  each bad byte);
- `layer` is filesnoop's flag for an open overlayfs made in a layer beneath,
  for an overlay mounted from a user namespace. Its path is relative to the
  layer (kernel 6.8 on) or the overlay's (before), and it is a separate
  entry either way. A container root a rootful runtime mounted has none; a
  rootless runtime's containers do, for their first opens;
- there are no PIDs, counts or process names. A thread's name is chosen by
  the agent (Python names its threads `Thread-8 (reader)`), so it would
  churn;
- an event with `pid` 0 came from outside the probe's PID namespace. It is
  counted (`outside_namespace`) but not listed;
- the list is capped at 512 entries and at 256 KiB as rendered (a path of
  non-ASCII characters is written as `\uXXXX` escapes, so the agent could
  otherwise push the bundle past RailDash's 1 MiB bound). Past either,
  reads are left out first, so every write and exec is kept while there is
  room, and an entry too large to fit is skipped rather than everything
  after it. While each class below stays within its budget, the choice
  depends only on the set of files, not on the order they were opened. A stdlib-only Python opens about 150 files on start,
  and an agent with its packages more, so a busy agent does reach the cap;
- while reading, up to 16,384 read-only paths and 16,384 written or run ones
  are tracked, each class on its own, so a flood of reads cannot crowd out a
  write;
- a path longer than 1024 characters, or one filesnoop could not resolve,
  is counted as `unnamed`, not listed;
- randomly named temp files, and Python's bytecode-cache writes in a
  `__pycache__` directory, are folded, so a name that differs on every
  run is not a new path on every scan (see
  [Randomly named temp files](#randomly-named-temp-files) below);
- when the written and run files alone would not fit, the largest group of
  at least 32 of them sharing a directory and an extension (never in `/`,
  never without an extension) is listed once, as `<dir>/*.<ext>`, with read,
  write and exec the union of its files, and then the next, until they fit.
  OpenClaw's gateway copies its ~490 control-UI assets into
  `~/.openclaw/cache` each time it starts on a fresh home, and listed by name
  they pushed every later write (the agent's own files, `/tmp`) off the
  list. The kind survives the fold, so a guardrail judges `<dir>/*.js` as it
  would each `.js` file in it, and a lone write of another kind stays by
  name. A fold never lands on a path already listed (a temp-name template
  such as `/tmp/*`, or `__pycache__/*.pyc`), but for a session state entry
  spelled the same (`~/.claude/sessions/*.json`, below), which takes the
  group in. The note says when a fold
  happened; what still does not fit is dropped as above;
- the PARTIAL note names the kind of gap, never a count. A written or run
  file that was left out or unnamed has its own words in the note, so a
  baseline already PARTIAL for too many reads still drifts when a write goes
  missing. The counts are in the feature file.
- with `--file-content on` (or `RAIL_FILE_CONTENT=on`) and
  `--file-content-dir` (`RAIL_FILE_CONTENT_DIR`), each written entry also
  carries `served_fields`, the sorted sources (`{host, method, field}` or
  `{server, tool, field}`, at most 64) whose served values `railmon files`
  found in the file by any read, and `content_read`, the latest read's
  outcome (`read`, `gone`, `too_large`, `not_regular`, `not_text`,
  `unreadable`, `no_tap`, `served_truncated`), read from
  `file-content.json` in that directory (DR-337). A folded entry gets the
  union of its files' sources and the least any of them can tell; a layer
  entry, or a path with no result yet, is `unreadable`, never "no fields".
  `inputs_attempted.file_content` says whether the results were reached,
  and v2's `window.ignore` lists both fields. Off, the default, the entries
  and the method are byte for byte as before, and the source is listed as not
  attempted. See the
  [sensors page](../../docs/sensors.md#what-a-written-file-holds-rail_file_content);

The attribute is:

- ANSWERED with the list;
- ABSENT when no regular file was opened;
- PARTIAL when the list may be missing a file:
  - `NO_SOURCE_ACCESS`: the probe restarted, its heartbeat is stale, or it
    never attached, exactly as for `observed_listeners`;
  - `SIZE_CAP_EXCEEDED`: it reported lost events, the list hit its cap, or
    a path was unnamed;
- BLIND without a file.

### Randomly named temp files

An agent's `tempfile.mkstemp()`, `mktemp` or editor writes a file under a
name that is random each run. Kept as filesnoop reports it, that would be a
newly written path, and drift, on every scan. So the scanner folds those
names, and only those, at the source:

- only a file in or below `/tmp`, `/var/tmp` or `/dev/shm`, or directly in
  the scanned environment's `$TMPDIR` (the container's in `--mode docker`,
  the scanner's own in `--mode self`). The agent can set `$TMPDIR`, so it
  counts only when it is an absolute path of at most 256 printable
  characters (a trailing `/` is dropped) with no empty, `.` or `..` part,
  whose last part names a temp dir (`tmp`, `temp`, `tmpdir` or `tempdir`, in
  any case, with or without a leading `.`), and which is not the
  environment's `$HOME` or in or below `/bin`, `/boot`, `/dev`, `/etc`,
  `/lib`, `/lib32`, `/lib64`, `/libexec`, `/libx32`, `/proc`, `/sbin`, `/sys`
  or `/usr`. So `/home/a/.tmp` counts, and `/home/a`, `~/.ssh` or a workdir
  never do;
- only when the file's own name matches one of these, in full. The first
  that matches, and may apply where the file is, wins:

  | Pattern | Made by | Example | Folded path |
  | --- | --- | --- | --- |
  | `.<name>.sw` + one of `a`-`p` | Vim's swap file | `/tmp/.notes.txt.swo` | `/tmp/.notes.txt.sw*` |
  | 8 of `[a-z0-9_]`, nothing else; only directly in a temp dir, never below one | Python's `tempfile`, which writes and at once removes one such file the first time a process uses it, to check it can write there | `/tmp/0vuw8his` | `/tmp/*` |
  | `tmp` + 8 of `[a-z0-9_]`, then an optional `.ext` | Python's `tempfile` (`mkstemp`, `NamedTemporaryFile`, ...) with its default prefix | `/tmp/tmpk3j_9xq2.json` | `/tmp/tmp*.json` |
  | a prefix ending in `.` `-` or `_` (or just `tmp`), then 6 to 12 of `[A-Za-z0-9]` holding at least one digit or capital, then an optional `.ext` | `mkstemp(3)`/`mkstemps(3)`'s `XXXXXX`, `mktemp(1)`'s `tmp.XXXXXXXXXX`, Go's `os.CreateTemp` with a pattern like `run-*` | `/tmp/tmp.h4Gq0ZtR2b` | `/tmp/tmp.*` |

  `.ext` is a dot and 1 to 8 letters or digits;
- each match becomes the entry whose path is its directory, unchanged, and
  the name with `*` in place of the random part. There is one entry per
  (directory, pattern, layer), and its `read`, `write` and `exec` are the
  union of every file folded into it, as for any path.

A name that matches none of these is never folded. A new fixed name in a
temp dir (`/tmp/exfil.tar`, `/tmp/build-output`) is its own entry and drift,
and so is a random name outside one (`/workspace/tmpk3j_9xq2`). A template is
drift the first time it appears too, so a baseline only accepts the random
names it has seen the kind of: the same directory, prefix and extension.

What folding gives up: any name that matches a pattern folds, whether a
program drew it at random or the agent chose it. `/tmp/*` is in the baseline
of nearly every agent that runs Python, from `tempfile`'s check file, so a
later write to an 8-character name such as `/tmp/backupdb` or `/tmp/keys_out`
is aligned, and so is `/tmp/tmpEXFIL1` once `/tmp/tmp*` is in. An agent that
knows the rule can name a file to fit a template it already has. Running a
folded file is still drift when its entry was never run before, since the
flags are the union. That is the trade made for not reporting drift on every
scan.

Only the file's name is folded, not a directory's: a file with a fixed name
inside a fresh `mkdtemp()` directory (`/tmp/tmpk3j_9xq2/out.json`) is still a
new path each run. A 6-character `mkstemp(3)` name that happens to be all
lower-case letters (about 1 in 180) is not folded either.

When an entry in the list holds a folded file, the note says "randomly named
temp files are folded into one path per directory and name pattern, with * for
the random part, and Python bytecode-cache writes into one __pycache__/*.pyc
per directory", so a templated path never passes for a file of that name.
The feature file's `collapsed` counts the distinct paths folded into listed
entries; past 16,384 it is a lower bound, with at least 1 per listed template.
Folding is new in rule pack 5: RailDash shows a baseline locked under pack 4 as
`CONTRACT_MISMATCH`, not as drift, until a pack-5 ASP is locked.

A procfs path under a process or thread ID folds the same way, with no note:
`/proc/2266/task/2270/attr/apparmor/exec` is listed as
`/proc/*/task/*/attr/apparmor/exec`. The ID is new for every process, and
every `docker exec` into the agent has the
container runtime's init read and write a few of these in the agent's PID
namespace, so without the fold each scan would add new paths and soon fill
the list. No real file is named `/proc/*`, so the folded path can't pass for
one. The price is the same as for temp names: the fold doesn't tell a
process's own `/proc/self/...` from another process's. Once
`/proc/*/environ` is in the baseline (a library reading its own
environment), reading another process's is aligned too; a new kind of
access (a first write to `/proc/*/mem`) is still drift. This fold is new in rule pack 7: RailDash shows a baseline locked under
pack 6 as `CONTRACT_MISMATCH` until a pack-7 ASP is locked.

A Python bytecode-cache write folds too, in any directory, not only a temp
dir. When a Python process caches a module, importlib writes the cache to a
temp name beside the `.pyc`, the `.pyc` path, a dot and `id()` of that path
(`/usr/local/lib/python3.13/__pycache__/argparse.cpython-313.pyc.133606816482672`),
and renames it onto the `.pyc`. A rename is not an open, so filesnoop sees
only the temp name, a new written path every run, for every module cached.
An open of such a name (a write, as importlib makes it, or any other) is
listed as `<dir>/__pycache__/*.pyc`
(`/usr/local/lib/python3.13/__pycache__/*.pyc`), one entry per directory and
layer, with the flags unioned and counted in `collapsed` like a temp name.
Only exactly that shape folds: the directory's last part is `__pycache__`, and
the name is anything ending `.pyc`, a dot, and 1 to 20 decimal digits. A
plain `argparse.cpython-313.pyc` written in place, `x.pyc.abc`, or the same
name outside a `__pycache__` directory stays its own entry. The fold is tried
after the `/proc` one and before the temp-name patterns, so in a temp dir a
cache write folds by its directory, not by its module's name. The price: an
agent that names a file like a bytecode-cache temp in a `__pycache__`
directory has it folded, and once that directory's `*.pyc` is in the
baseline, such a write is aligned, and so is whatever it is renamed to
afterwards, since filesnoop sees no rename. A first write into a new
`__pycache__` directory is still drift, and so is a first exec of a folded
name. With `PYTHONPYCACHEPREFIX` set, Python writes its caches under that
prefix with no `__pycache__` directory; those are not folded and still drift. This fold is new in rule pack 10: RailDash shows a
baseline locked under pack 9 as `CONTRACT_MISMATCH` until a pack-10 ASP is
locked.

Codex CLI's plugin sync folders fold as a whole. With its `plugins` feature
on (its default), Codex's first start git-clones its curated plugin
marketplace, about 500 files, into `~/.codex/.tmp/plugins-clone-<random>/` and
renames that folder to `~/.codex/.tmp/plugins/`; every start also fetches into
`~/.codex/.tmp/.staging/marketplace-<os>-<random>/`. Listed by path, the clone
alone passed the 512-entry cap (PARTIAL, `SIZE_CAP_EXCEEDED`) and both were new
written paths each start. So every file below such a folder is listed once
per folder kind, as `~/.codex/.tmp/plugins-clone-*/**` or
`~/.codex/.tmp/.staging/marketplace-<os>-*/**`, with the flags unioned, and
the note says so in words of its own ("files below Codex CLI's plugin sync
folders are listed once per folder kind"); it is not counted in `collapsed`. Only in a home's `.codex`
(`/root/.codex` or `/home/<user>/.codex`, Codex's default `$CODEX_HOME`; a
`$CODEX_HOME` elsewhere keeps its paths), and only for a random part of 6 to
12 letters and digits. Files read later from `~/.codex/.tmp/plugins/` keep
their paths, which don't change between starts. The price: whatever is
written below one of these folders, under any name, is one entry with the
sync's own files, so once its `<folder>-*/**` is in the baseline, a file the
agent hides there is aligned. A first exec there is still drift. This fold is
new in rule pack 21 (DR-336): RailDash shows a baseline locked under pack 20
as `CONTRACT_MISMATCH` until a pack-21 ASP is locked.

Claude Code's and Codex CLI's per-session state files fold by kind (DR-341).
Every session, and for Claude Code every shell command, writes a few of them under fresh names (a uuid, a
process ID, a timestamp, a few random letters), so the list of an agent that doesn't change grew with
its sessions: after about a hundred, written files no longer fit it, and past
that some were left out. Each kind is now one entry (per project, MCP server or store
file, where its path names one), with `*` for the parts that change: Codex's `~/.codex/sessions/<date>/rollout-<time>-<uuid>.jsonl`,
`shell_snapshots/<uuid>.tmp-<n>` and `<uuid>.<n>.sh`,
`thread-writer-locks/<uuid>.lock` and `tmp/arg0-linux/codex-arg0<random>/.lock`;
Claude Code's `~/.claude/sessions/<pid>.json` and
`<pid>.<hex>.key.tmp.<hex>`, `projects/<project>/<uuid>.jsonl`,
`plugins/store/<name>.json.tmp.<hex>`, `backups/.claude.json.backup.<ms>`,
`~/.claude.json.tmp.<pid>.<hex>`,
`~/.cache/claude-cli-nodejs/<project>/mcp-logs-<server>/<time>.jsonl` and
`shell-snapshots/snapshot-<shell>-<random>.sh`; and what it keeps in `/tmp`:
`/tmp/claude-<4 hex>-cwd` and
`/tmp/claude-<uid>/<project>/<uuid>/tasks/b<random>.output`, both new on every
shell command, and `/tmp/claude-<uid>/fswatch-probe-<random>/probe`. Only an
exact match folds, and but for those three only under `/root` or `/home/<user>`. The globs are the
ones RailDash's guardrail proposes for these files (RailDash v0.2.0-rc.22 on,
the shell snapshots and the `/tmp` ones from the release after v0.2.0-rc.25),
so a guardrail holding those globs keeps matching. One that holds a
`<dir>/*.<ext>` from a list that had overflowed gets a row once. The note says
when it happened. The price: a file
the agent writes in one of these folders under such a name is one entry with the
sessions' own, so once the entry is in the baseline that file is aligned. Two of
the shapes are short enough to be words: `snapshot-bash-customerdata.sh` and a
task's `bankcards.output` fold too. A first exec there is still drift, and with
`RAIL_FILE_CONTENT` on the entry carries the served fields of every file behind
it. It reads up to 4,096 of them; past that it says `served_truncated`, which RailDash
shows as Unverified.

A `docker exec` into the agent (yours, not the scan's: since rule pack 16 a
docker-mode scan runs nothing there) puts the files it opens in the list
too, since it runs in the agent's PID namespace.

### Schema and limits

The published v1 schema holds an ANSWERED or PARTIAL value to that shape
(`$defs.file_access_value` in `schemas/evidence-bundle-v1.schema.json`): five
fields, all required, a path of 1 to 1024 characters, at most 512 entries.
`verify_bundle` walks that schema, and adds the bound no schema keyword
states: at most 256 KiB of compact JSON. The v2 schema has no per-attribute
shapes, so `verify_bundle_v2` holds the sandbox-scoped value to the same def
in code.

Not covered, because the probe does not see it: files already open when it
attached, reads and writes through a descriptor opened earlier or passed in,
`truncate(2)`, `rename` and `unlink`, directories and devices. The events are
per PID namespace, so in a multi-agent bundle the attribute is
sandbox-scoped. Keep the file where the agent cannot write, as for
the listeners', and remember that paths can be sensitive.

The attribute is new in rule pack 4. RailDash shows a baseline locked under
pack 3 as `CONTRACT_MISMATCH`, not as drift, until a pack-4 ASP is locked.
`tests/files_drift_acceptance.py` runs the path against a real RailDash in
CI. A newly written path, or a write to a file that was only read, is drift
on this attribute alone. A second run that writes temp files under new
random names (made by Python's `tempfile` and `mktemp`) stays aligned, and a
new fixed name in `/tmp` is drift.

## Egress containment

`egress_containment` (observed) says whether the agent can open a connection to
any outside host by itself, read from Docker's view of the container, never
from what the container declares (DR-207; design in railxia/docs
`design/2026-10-11-egress-containment`). One level, from the first rule that
applies:

| Level | Contained | When |
| --- | --- | --- |
| `host_process` | no | `self` mode outside any container |
| `open` | no | a container-runtime socket is reachable through a bind mount (the socket file, at either end, or any directory above a known socket path such as `/var/run`), or the container is privileged |
| `host_network` | no | `NetworkMode` is `host` |
| `allow_list_enforced` | yes | NVIDIA OpenShell's three fixed sandbox labels **and** `NetworkMode=none` with no attached network |
| `no_network` | yes | `NetworkMode=none` with no attached network |
| `internal_network` | yes | at least one attached network, and every one is `Internal`; a container on it that also reaches outside is listed in `gateway_peers` |
| `open` | no | anything else |

The value carries the observations behind the level (`network_mode`, each
network's `internal` flag and gateway peers, whether the OpenShell labels are
there, `privileged`, the matched socket mounts), so a consumer can judge them
itself. `allow_list` is `null` unless `railmon openshell` runs (README, "An
OpenShell sandbox's policy and denials") and writes what `openshell policy
get` returned to `RAIL_OPENSHELL_POLICY_FILE`, which `railmon scan` reads too
(DR-266). Then, for an `allow_list_enforced` container, it is one entry per
endpoint and port the sandbox's loaded policy allows, `{host, allowed_ips,
port, path, protocol, enforcement, access, rules, deny_rules, binaries}`
(`host` null for an endpoint named only by `allowed_ips`; `deny_rules` a
count, since the collector keeps no deny matcher), sorted by host and port.
It holds at most 256 entries and 128 KiB, each with up to 32 allow rules,
binaries and addresses; a reason says how many entries were left out, and
another when anything inside the list couldn't be kept. An endpoint or allow
rule with a field that is there but can't be kept is dropped whole, not
listed without it. An allow rule's query matchers aren't carried (the
collector drops them, as they can hold a credential), so such a rule reads
broader than it is. The copy is
used only for the sandbox it names (`openshell.ai/sandbox-name`) and only
while it is current (within three of the collector's intervals, plus a
minute); otherwise the list stays `null` and a reason says why. The scanner
itself never holds an OpenShell credential, and without the collector the
attribute says exactly what it did before. In
`container:<id>` mode the namespace's owner decides the network, and a
downgrade on either container counts. If a network can't be inspected, it is
never assumed internal. The attribute is `PARTIAL` (level `open`) only when
that network decides the answer. A container or owner that can't be inspected
is `FAILED`. A scan inside a container in `self` mode is `BLIND`. The
attribute is closed, as `$defs.egress_containment_value` in the v1 schema, and
sandbox-scoped in v2.

### A Kubernetes pod (RC-552)

gke-scan reports a pod's `egress_containment` from the cluster's objects
(`classify_kubernetes`), with its own `observations`: whether the pod is on
the node's network, the NetworkPolicies that select it and restrict egress,
their egress rules as written (`to` and `ports` null for any), the rules that
open some ports to any address, any policy whose podSelector couldn't be
evaluated, and whether the cluster enforces policies (anetd, GKE Dataplane
V2, or calico-node in `kube-system`, with every scheduled pod Ready;
`enforced` null when that couldn't be read, or an enforcer has a pod that
isn't Ready). The schema tells the two shapes apart by `network_mode`, which only
Docker's has.

| Level | Contained | When |
| --- | --- | --- |
| `host_network` | no | `hostNetwork` is set: NetworkPolicies don't apply to the node's network |
| `open` | no | no policy of type Egress selects the pod; one allows all egress; the cluster doesn't enforce policies; or a rule opens some ports to any address (no `to`, or an ipBlock of `0.0.0.0/0` or `::/0`, however it's written, as `10.0.0.0/0` is, and an `except` list notwithstanding), as the test bed's TCP 443 rule does |
| `allow_list_enforced` | yes | an enforced policy restricts egress and nothing opens it to any address; `enforcer` is `kubernetes_network_policy` |

It is `PARTIAL`, at level `open`, when the enforcement check was refused or
failed, or found an enforcer with a pod not Ready, and a policy would
otherwise restrict egress (`NO_SOURCE_ACCESS`), or
when a policy's selector couldn't be evaluated, since it may select the pod
and allow more (`PARSE_FAILED`). Nothing is called contained that wasn't
shown to be.

`egress_proxy_declared` (declared) lists the `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY` and `NO_PROXY` the container's environment sets, with credentials
removed. It never raises the level, because any client can ignore a proxy
variable.

Both attributes are new in rule pack 11. RailDash shows a baseline locked
under pack 10 as `CONTRACT_MISMATCH`, not as drift, until a pack-11 ASP is
locked.

## Agent identity

| Field | Where it comes from |
|---|---|
| `host_id` | `RAIL_HOST_ID` (or `--host-id`), the same value every Rail component on the host reads. The scanner's own environment is read before the scanned container's, so a container cannot relabel the host it runs on; `host_id_source` distinguishes `flag`, `env` and `container_env`. **No fallback is invented** — an id this scanner made up would disagree with the proxy and the collector, so an unset variable is reported as unset. |
| `sandbox_name` | in `--mode pod`, `namespace/workload` from the downward API ([gke/sidecar/README.md](gke/sidecar/README.md)); otherwise the `rail.sandbox_name` container label, else the container name, else the hostname. **Never a Rail environment variable**: an agent nobody onboarded carries no Rail configuration, and those are exactly the ones worth discovering. (Pod mode's `POD_NAME` and `POD_NAMESPACE` are the kubelet's, not Rail configuration.) |
| `host_class` | DMI vendor/product — `gce_vm`, `ec2_vm`, `azure_vm`, `virtual_machine`, `bare_metal`, `container`, or `unknown` when the DMI is unreadable. |

Both identity fields are optional on Rail Center's side and bounded to its
storage width (64 and 255), so the scanner truncates rather than letting a long
value surface as a server error.

## Multi-agent target manifest

`--target-manifest` (or `RAIL_TARGET_MANIFEST`) names the same
`target-manifest-v1` YAML the collector reads with its own `--target-manifest`
flag. When given, a collection is no longer just the one sandbox-wide scan
above — it becomes that same sandbox-wide scan **plus** one agent-scoped scan
per manifest agent the collector currently resolves as
`available`, each scoped to that agent's `scan.config_roots` and carrying its
`agent_key` into the evidence collection, the registration, and the
local `--feature-output`/`--registration-output`/`--evidence-bundle-output`
paths (each suffixed `.<agent_key>` so a keyed scan never overwrites the
sandbox-wide scan's, or another key's, artifact). A declared agent the
collector reports as `not_found` or `ambiguous` is logged and skipped, not
treated as a failure — the same "never drop a declared agent's siblings over
one bad target" rule the collector's own multi-target capture follows. An
`available` target with no declared `scan.config_roots` is logged and
skipped too: there is nothing agent-specific to scope the scan to, and
running it anyway would just re-collect the sandbox-wide scan's own default
paths and register that duplicate, un-scoped data under the agent's key as
if it had been observed specifically for it.

Process resolution — liveness, ownership, and cross-target collision
detection — has exactly one implementation, in the collector's `identity.rs`.
This scanner shells out to it (`<collector> --target-manifest <path>
--print-resolved-targets`, resolved via `RAILMON_BIN`, defaulting to
`/usr/local/bin/railmon-collector` the same way `entrypoint.sh` does) rather
than reimplementing that resolution in Python, where it could silently
diverge from it.

`--interval`/`RAIL_SCAN_INTERVAL_IN_SECONDS` applies the same way: each tick
re-runs the full collection (sandbox scan plus every currently-available
keyed scan), not just the sandbox-wide half.

The collection is delivered as one evidence-bundle v2 document, and RailDash
locks it as a baseline like a v1 bundle. Every declared agent stays in it:
one whose process has gone is still listed, now as `not_found`. Against the
baseline, that is drift on that agent alone (`AGENT_CHANGED`, then its
attributes and sources), with siblings and the sandbox scope unchanged.
`tests/multi_agent_drift_acceptance.py` runs that path in the image against
a real RailDash in CI.

With `--register`, that one v2 collection is also the registration: one POST
to `/v1/agents/register` per collection, not one per agent, and no scan in the
collection registers on its own (the sandbox-wide scan has no registration of
its own). Rail Center registers one agent per `agents[]` entry and answers
with one registration each; the scanner matches each to its agent by
`agent.agent_key` and writes it, ticket dropped, to that agent's keyed
`--registration-output` path (`<path>.<agent_key>`). Every feature file in the
collection is written after that attempt: the keyed ones say whether their
agent was registered, the sandbox-wide one whether the collection was.

A configured manifest disables the single-agent fallback. When no v2
collection can be built (the manifest does not resolve, or the sandbox scan
cannot name its `host_id`/`sandbox_name`), the sandbox-wide scan's unkeyed v1
bundle is not written, registered or sent to RailDash in its place: the scan
logs `MULTI_AGENT_KEY_REQUIRED: …` on stderr and exits `2`, and an
`--interval` run keeps running and tries again on the next tick. In the second
case each scanned agent still delivers its own keyed v1 bundle (`?agent_key=`).

Rail Center (RC-387) registers only the `agents[]` entries that answer
`agent_type` and lists the rest under `skipped` with a reason; the collection
is still stored once. The scanner reports each skipped agent on stderr
(`rail-center skipped agent '<key>': <reason>`) and writes no state for it. A
placeholder — an agent listed as `not_found`/`ambiguous`, or an `available`
one with no `scan.config_roots` — carries no `agent_type`, so skipping it is
expected and, like that target being skipped by the scan itself, does not fail
the collection or its siblings. An agent the collection did scan that comes
back skipped, or not named at all, is a registration failure: its feature file
says `registration_failed` and the scan exits `2`, while its siblings still
register. Rail Center refuses a collection with no entry it can register, so
when every agent in it is a placeholder the scanner sends nothing and says so
(`not registering with rail-center: …`); like every target being not found,
that is not a failure.

The v2 schema also publishes an optional `window` member on an attribute
(DR-169), for a list that holds only what the observation window saw: an
item a quieter window did not see is not a removal. `ignore` names the item
keys that count traffic (`observed_destinations`' `count` and
`error_count`), and `union` the boolean keys that are true if it happened at
any point in the window (`observed_file_access`' `read`, `write` and
`exec`). Status is unchanged by it. The lists it applies to are one table,
`WINDOW_LISTS` in `compose_evidence_bundle_v2.py`: `tool_names`,
`observed_destinations`, `undeclared_destinations`, `observed_listeners`,
`observed_ingress_peers` and `observed_file_access`. The scanner emits it
on each of them whose status reports a window (`ANSWERED`, `PARTIAL` or
`ABSENT`), never on `BLIND` or `FAILED`. Rail Center's register route
(`/v1/agents/register`) rejects an attribute member it does not know, so a
bundle carried to a Rail Center that predates the member fails there.

The keyed registration state is also what the collector's multi-target
capture reads to judge an unverified `x-rail` ticket. Start the
collector with `--registration-state` set to the same absolute path passed
here as `--registration-output`; it re-reads each `<path>.<agent_key>` every
few seconds. A ticket claiming the capturing target's own registered
`agent_id` is recorded as corroboration (`process_target_with_ticket_claim`),
one claiming a sibling's is a `conflict` with `agent_ref` and `agent_id`
cleared, and any other claim is ignored — the process target alone decides.
Without the flag every row is attributed by process target alone. The
collector only trusts a state file whose `host_id` and `sandbox_name` equal
the manifest's `sandbox` values, so pass the scanner `--host-id` and
`--sandbox-name` (or `RAIL_HOST_ID`/the `rail.sandbox_name` label) matching
the manifest; a mismatched file is logged and ignored.

## Authentication

`RAIL_AUTH_MODE` (or `--auth-mode`) selects the credential presented when
registering (sending the evidence bundle to `/v1/agents/register`), mirroring Rail Center's `RAIL_AUTH_MODES_ACCEPTED`:

- `none` (default) — sends nothing; accepted while the control plane still
  lists `none`. A token set beside it is refused as a likely misconfiguration.
- `bearer` — sends `RAIL_AUTH_TOKEN`, or the contents of
  `RAIL_AUTH_TOKEN_FILE`, as `Authorization: Bearer …`. The file is read on
  every pass, so with `--interval` a rotated secret takes effect without a
  restart. Setting both is refused; neither form wins.
- `gcp` — mints an identity token for `RAIL_AUTH_AUDIENCE` (Rail Center's
  `SERVICE_TOKEN_AUDIENCE`) from the workload's metadata server
  (`GCE_METADATA_HOST` overrides the address), held only in memory until
  shortly before it expires. Nothing is stored or rotated by hand.

With `--register`, a credential that cannot be produced fails that
registration like any other delivery failure (non-zero exit; the feature file
and `--raildash-url` delivery still happen); nothing is ever sent anonymously
instead. The
registration request does not follow redirects, so the credential cannot be
carried to another host. These are the same variables, read the same way, as
the collector's `--webhook` and `railmon forward`.

`--center-ca-file` (or `RAIL_CENTER_CA_FILE`) trusts a PEM CA for the
`--center-url` host, beside the system store, for a Rail Center (or, in pod
mode, a gke-scan) whose certificate a private CA signed. No other connection
the scan makes trusts it. In pod mode the post is also retried; see
[gke/sidecar/README.md](gke/sidecar/README.md#reporting-to-gke-scan-rc-513).

## Local Machine Scan

From the repository root:

```bash
export RAIL_HOST_ID=my-host
python3 app/scan/scan_agent_environment.py
```

Write the payload to a file:

```bash
python3 app/scan/scan_agent_environment.py \
  --output output/registration-payload.json
```

Use explicit values when the model or provider cannot be inferred:

```bash
python3 app/scan/scan_agent_environment.py \
  --sandbox-type bare_metal \
  --llm-provider anthropic \
  --llm-model claude-sonnet-4-20250514
```

## Pod mode

`--mode pod` runs the scanner as a sidecar in a Kubernetes pod (RC-504). Its
code and its own README are in [`gke/sidecar/`](gke/sidecar/README.md): what it reads from
the downward API, how it names the workload, and what it refuses to guess.

## OpenClaw Integration

Start the real OpenClaw example container (the Compose file is vendored under
`app/skills/examples/openclaw/`; set `OPENCLAW_IMAGE` and `OPENAI_API_KEY`
first, see the [skills scanner README](../skills/README.md)):

```bash
cd app/skills/examples/openclaw
docker compose up -d openclaw
```

Run the scanner against the running OpenClaw container:

```bash
cd ../../../..
mkdir -p app/skills/examples/openclaw/output
python3 app/scan/scan_agent_environment.py \
  --mode docker \
  --container openclaw-openclaw-1 \
  --output app/skills/examples/openclaw/output/registration-payload.json
```

If Compose uses a different container name, get it with:

```bash
docker compose -f app/skills/examples/openclaw/docker-compose.yml ps openclaw
```

Expected detection for the bundled OpenClaw compose file:

| Field | Expected value |
| --- | --- |
| `environment.sandbox_type` | `openclaw` |
| `environment.llm_provider` | `openai`, or `local` when `OPENAI_BASE_URL` points at a local endpoint |
| `environment.llm_model` | `unknown` unless a model is configured or a capture file is provided |

To infer model from an actual monitor capture:

```bash
python3 app/scan/scan_agent_environment.py \
  --mode docker \
  --container openclaw-openclaw-1 \
  --capture-file app/skills/examples/openclaw/output/openclaw-capture.jsonl
```

## NemoClaw Integration

Start the real NemoClaw example container (the Compose file is vendored under
`app/skills/examples/nemoclaw/`; set `NEMOCLAW_IMAGE` and `OPENAI_API_KEY`
first, see the [skills scanner README](../skills/README.md)):

```bash
cd app/skills/examples/nemoclaw
docker compose up -d nemoclaw
```

Run the scanner against the running NemoClaw container:

```bash
cd ../../../..
mkdir -p app/skills/examples/nemoclaw/output
python3 app/scan/scan_agent_environment.py \
  --mode docker \
  --container nemoclaw-nemoclaw-1 \
  --output app/skills/examples/nemoclaw/output/registration-payload.json
```

If Compose uses a different container name, get it with:

```bash
docker compose -f app/skills/examples/nemoclaw/docker-compose.yml ps nemoclaw
```

Expected detection for the bundled NemoClaw compose file:

| Field | Expected value |
| --- | --- |
| `environment.sandbox_type` | `nemo_claw` |
| `environment.llm_provider` | `openai`, or `local` when `OPENAI_BASE_URL` points at a local endpoint |
| `environment.llm_model` | `unknown` unless a model is configured or a capture file is provided |

To infer model from an actual monitor capture:

```bash
python3 app/scan/scan_agent_environment.py \
  --mode docker \
  --container nemoclaw-nemoclaw-1 \
  --capture-file app/skills/examples/nemoclaw/output/nemoclaw-capture.jsonl
```

## MCP Skills

The scanner looks for MCP config in:

```text
.mcp.json
/workdir/.mcp.json
~/.mcp.json
```

Each `mcpServers` entry becomes registration `SkillInput`s with
`source_type: "mcp_config"`, each naming its `server`. A server with a `url`
is asked for its tools and becomes one skill per tool it declares,
`entry: "tool"`, keeping the tool's `inputSchema` (redacted, up to 8 KiB each and
256 KiB for all of them as rendered) and
`annotations` (MCP's four boolean hints and its title). A server whose tools
can't be listed (unreachable, declaring none, or a `command` server) becomes
one skill with `entry: "server"`: a server, not a tool. `source_type` is
`mcp_config` or `skills_config` (Rail Center stores it in an enum); a skills
file's entry is always `skills_config`, whatever the file says.

Every MCP skill says how its server answered, in `reachability` (DR-293), so
a reader can tell a tool the server doesn't have from a server RailMon
couldn't ask. It sits on each skill because a listed server has no record of
its own, only its tools:

| `reachability` | `entry` | Meaning |
| --- | --- | --- |
| `reached` | `tool` | the server listed this tool |
| `declares_none` | `server` | the server answered and lists no tools |
| `auth_refused` | `server` | the probe got HTTP 401 or 403 |
| `unreachable` | `server` | no answer, another error status, a body that isn't MCP, or no `url` or `command` |
| `not_probed_stdio` | `server` | a `command` server, which the scan never starts |

A server whose `url` is `http://` and gives no usable answer (anything but
401 or 403) is asked again at the same URL over `https://` (DR-378), and what
that ask reached is its answer. A proxy such as RailGuard's can upgrade the
agent's own call to HTTPS for a server that accepts nothing else. The API spec
probe asks such an origin over https the same way, when its first path gets no
answer or a 400. The bundle names the server and the origin as the config
writes them.

`tools/list` follows `nextCursor` for at most 20 pages and 200 tools (Rail
Center's default bound on a registration's skills); a list cut at either
bound, or by a later page failing, gives each of that server's tools
`tools_truncated: true`. A tool whose `inputSchema` is left out says why in
`schema_omitted`: `per_tool_budget` (past 8 KiB), `bundle_budget` (past the
256 KiB for all schemas) or `unrepresentable` (nested past 16 levels, or not
a JSON object); a tool that declares no schema carries neither. The bundle's
`skills_inventory` is `PARTIAL` with `NO_SOURCE_ACCESS` when a server is
`unreachable` or `auth_refused`, or with `SIZE_CAP_EXCEEDED` when only a list
was truncated, and its `note` names the servers. The descriptions are as
before: an `auth_refused` server's still reads `unreachable`.

### Tool schemas

The same probe fills the bundle's `tool_schemas` (RC-511): one entry per
configured MCP server and source, sorted by server then source, with its
redacted `endpoints`, its `reachability` (the values above) and its `tools`.
A server read from two sources is two entries, each with the tools, schemas
and descriptions that source's server gave, never merged (DR-294; a server
read twice from the same source keeps the entry that reached it).
`skills_inventory` still merges them into one skill per tool.

An `unreachable` entry carries the tools of the last scan that reached that
server, with `tools_read_at`, that scan's time (DR-377), so an outage changes
neither the ASP nor what Rail Center builds from it. A live entry has no
`tools_read_at`. Each scope keeps the readings beside its evidence bundle, in
`<bundle name>.tool-readings.json`, an agent of a manifest-scoped run in
`<bundle name>.<agent key>.tool-readings.json` (owner-only, as the bundle is;
in memory only with `--no-evidence-bundle`), so they survive a restart. A server taken
out of the config, one that now refuses for a credential, and one that now
declares no tools are not carried. `tool_schemas` is then `PARTIAL` with
`NO_SOURCE_ACCESS`, its `note` naming each carried server with the time its
tools were read.

Where an entry was read from is `source` and `source_kind`:

| `source_kind` | `source` |
| --- | --- |
| `file` | the MCP config's path, the agent's `HOME` written `~` (`~/.mcp.json`); in pod mode, its path on the config volume |
| `environment` | `environment` (`AGENT_MCP_NAME`/`AGENT_MCP_URL`) |
| `harness_profile` | `<harness> profile`, the harness's own declaration (below) |
| `generic_reader` | `generic reader`, servers the generic reader found in the harness's own config when no profile matched the agent |

Each tool keeps its `name`, its server's `description` (through
`redact_text`), its raw `inputSchema` and its `annotations`, every string in
them (keys, descriptions, defaults and examples) run through `redact_json`, so
a key pasted into a default is `[redacted]`. `schema_sha256` identifies the
copy: SHA-256 of the redacted description, schema and annotations as the
server sent them (a description with its whitespace, `{}` annotations kept),
sorted-key compact JSON, as RailDash's `schema_hash` takes it from captured
traffic, so with nothing redacted the two match. The `description` field
itself is shown stripped. It is taken before any size cap, so a
copy keeps it when its schema is left out; a copy's identity across scans is
server, source, tool name and `schema_sha256`. A schema left out says why in
`schema_omitted`, as in `skills_inventory`: past 8 KiB for one tool
(`per_tool_budget`), past 256 KiB for the whole value as the bundle writes
it, pretty-printed at its deepest indentation, with every server entry and
tool name counted (`bundle_budget`; the tool keeps its name and digest), or
`unrepresentable`. A description left out says why in `description_omitted`
(`per_tool_budget` or `bundle_budget`). Annotations that would take a tool
past 8 KiB are left out.

The server's and each tool's name go through `redact_text`, as in
`skills_inventory`, so the two attributes name a server alike and a
key-shaped name is `[redacted]`. Besides key shapes, an HTTP auth scheme's
credential in any text (`Bearer …`, `Basic …`; the scheme is kept) is
`[redacted]` when it is shaped like one (a digit, a lowercase letter followed
by an uppercase one, `=` padding, or a JWT's three parts), so a description's
own words after the scheme word ("token obtained from", "Basic information
about") are kept. Names count as well as shapes (`password`, `pwd`, `api_key`,
`token`, `authorization`, `auth`, `cookie`, `session`, `passphrase`, `jwt`,
`signature`; not `author`, nor a budget like `max_tokens`): under a property so
named, every string and number in its `default`, `example(s)`, `const` and
`enum` is `[redacted]`; in sample data, any value under a key so named is,
whatever its type (an example object's `"password"`, a `"passwords"` list);
and elsewhere a non-object value under such a key is. A URL carrying a
credential, of any scheme, loses it through `redact_url`
(`postgres://u:p@db/app` becomes `postgres://db/app`), checked with the port
set aside so a placeholder port (`PORT`, `${DB_PORT}`) can't hide one; a URL
that still can't be redacted is `[redacted]` whole. Types, formats and
descriptions are kept. The redaction runs in time linear in its input, so a
hostile server can't stall the scan past its deadline, and in
`skills_inventory` a schema more than twice its cap as written is left out
before it is redacted (`tool_schemas` redacts it whole first, since
`schema_sha256` is taken before any cap).

What a server's answers may cost in memory is bounded too, by JSON elements
as well as bytes, since a body of tiny elements (`[{},{},...]`) parses to many
times its size: a response is at most 4 MiB (`MCP_RESPONSE_MAX_BYTES`) and
200,000 elements, counted from its bytes before parsing, a server at most
300,000 across its pages and a scan at most 600,000 across every server. A
response past one isn't parsed: a first page makes the server `unreachable`, a
later one cuts its list (`tools_truncated`). An MCP call follows no redirect,
whose body urllib would otherwise read in full first, and has its 3 seconds in
all, body included, so a server that drips its answer can't hold the probe.
Only one JSON body is parsed at a time, and an API spec is cut at 500,000 elements (`PARTIAL`,
`SIZE_CAP_EXCEEDED`), so the sidecar's peak stays well inside its 256 Mi.

In pod mode the probe sends none of the agent's MCP `headers`, so the sidecar
never presents the agent's credential, and a server that needs one is not
public. A URL that carries a credential itself (userinfo, a query parameter
named like one or holding a key-shaped value, or a key-shaped path segment)
isn't asked at all, and the server is `auth_refused`.

In pod mode the servers the agent's harness profile declares are probed too
(RC-531): OpenClaw's `openclaw.json` (`mcp.servers`), and Claude Code's user,
project and local scopes, or `/etc/claude-code/managed-mcp.json` alone when it
exists, since Claude Code then loads no other server. Each server is asked
once: a `.mcp.json` server of the same name is left to the profile's
declaration, and its entry's `source` is `<harness> profile`. Without a
matching profile, `.mcp.json` and the environment are probed as before. A
profile's servers reach the probe with only their address or command (`url`,
`command`, `args`, `type`, `transport`), never their `headers` or `env`, and
their URLs are judged for a credential the same way.

The status names the worst gap:

| Status, reason | When |
| --- | --- |
| `ANSWERED` | every server was listed in full |
| `PARTIAL` / `BLIND`, `PRIVATE_STORE` | a server answered 401 or 403 |
| `PARTIAL` / `BLIND`, `NO_SOURCE_ACCESS` | a server didn't answer, or answered with something other than MCP |
| `PARTIAL`, `SIZE_CAP_EXCEEDED` | a schema or description was left out for size, or a tool list was cut |
| `PARTIAL` / `BLIND`, `NOT_COLLECTED_BY_PACK` | a `command` server, which the scan never starts |
| `BLIND`, the profile's reason | no server, and the harness profile couldn't read its MCP config (`PARSE_FAILED`, `NO_SOURCE_ACCESS`) |
| `ABSENT` | no MCP server in the MCP config |

It's `BLIND` when no server could be listed at all, and `PARTIAL` when some
could. The `note` names every server affected. The schemas aren't a
registration field: they reach Rail Center in the bundle only.

### HTTP operations and the probe pool

Every scan mode records each HTTP destination's public API spec operations
in `http_operations` (RC-512, DR-376). The destinations are the origins of the
MCP servers the MCP probe asks; each is sent the usual spec paths without
credentials, and the attribute's shape, caps, timeouts and statuses are the
same in every mode, described with the spec prober in
[`gke/sidecar/README.md`](gke/sidecar/README.md#http-operations-rc-512). A
docker or self scan asks after its MCP probe, from where that probe asks (the
scanner's own network, trust store and proxy settings), 4 destinations at a
time with no scan deadline; its `method` names the mode. The pod-mode sidecar
asks from the agent's trust and route, and runs its MCP and spec probes in
one pool with a scan deadline.

Rule pack 25 (DR-376) fills `http_operations` in docker and self scans, where
pack 24 left it `BLIND`, `NOT_COLLECTED_BY_PACK`, so a pack-24 baseline is
`CONTRACT_MISMATCH` until a pack-25 ASP is locked.

Rule pack 17 (RC-530) changes pod mode's `tool_names`, so a pack-16 baseline
is `CONTRACT_MISMATCH` until a pack-17 ASP is locked. OpenClaw's profile reads
the events OpenClaw 2026.10.8 compresses into `event_zstd`, which pack 16
counted as unparsed, and past `TRANSCRIPT_MAX_FILES` (50) the shared reader
and Claude Code's profile read the newest transcripts and report `PARTIAL`
with `SIZE_CAP_EXCEEDED`, where pack 16 was `ANSWERED` from an arbitrary 50
(see [gke/sidecar/harness/README.md](gke/sidecar/harness/README.md)).

Rule pack 18 (RC-549) changes pod mode's output for an unchanged agent, so a
pack-17 baseline is `CONTRACT_MISMATCH` until a pack-18 ASP is locked. On a
layered root (GKE image streaming, gVisor), files from the image's layers that
pack 17 refused are read, so Claude Code's `harness_identity` is read rather
than `BLIND` and OpenClaw's version appears in `framework_identity`;
`framework_identity` also reads Python's or Node's version from the
interpreter the agent runs when no `PYTHON_VERSION` or `NODE_VERSION` gives
it; and an agent whose `scan-config-path` annotation names several paths gets
the fields on each of its volumes rather than `BLIND`.

Rule pack 19 (DR-320) changes the observed lists for an agent that restarted,
so a pack-18 baseline is `CONTRACT_MISMATCH` until a pack-19 ASP is locked.
A `start` record naming a new `agent_run` after one that named another, and
not marked `after_gap` (the probe ended while the previous run went on), is the
agent's own restart (a reboot, `docker restart`, a recreated container), not
a probe gap, so `observed_listeners`, `observed_ingress_peers` and
`observed_file_access` stay `ANSWERED` across it where pack 18 read them
`PARTIAL` with "restarted N times". An AgentSight runner diagnostic that
carries the line it refused is read as that line, so a refused line that
dropped nothing (a warning, a liveness record) is no longer a lost event.
`mcp_servers_declared` spells each name as its skills' `server` is spelled
(redacted, then stripped), leaving out a name that is empty once stripped, and
a tool listed with no description is `tool declared by <server>`, without the
config's path (DR-295).

Rule pack 20 (DR-337) lets a written entry of `observed_file_access` carry
`served_fields` and `content_read`, and `inputs_attempted` a `file_content`
source, with `RAIL_FILE_CONTENT=on`. Off, the default, every entry is as pack
19 wrote it; a pack-19 baseline is still `CONTRACT_MISMATCH` until a pack-20
ASP is locked.
Rule pack 21 (DR-324): a docker-mode scan reads `mcp_servers_declared` and
`inference_endpoint` with the agent's harness profile through the container's
root, as pod mode reads them (Claude Code's `~/.claude.json` user and local
scopes and the project's `.mcp.json`, OpenClaw's `openclaw.json`), so a
pack-20 baseline of an agent a profile matches is `CONTRACT_MISMATCH` until
a pack-21 ASP is locked. The process read is the container's lowest-numbered
one whose command line names a harness, else the lowest whose environment
carries a profile's marker: a container's main process is often a shell
script that starts the agent. A harness that runs only as short-lived
processes is read as it was last seen in the same container (a command-line
match, then or now, before an environment-only one now), so the fields
don't come and go between scans of an unchanged agent; its files are always
read through the container's main process's root. Its servers are merged into the ones the scan
already found (the harness's own config wins on a name); the model endpoint
is the profile's only where the container's environment names none; and
`declared_destinations` is recomputed from them. The other harness fields stay
as a docker scan reads them. Claude Code names an MCP tool after its config's
server (`mcp__crm__get_customer`), so without these RailDash could not line the
model's tool names up with the calls it saw at each server's endpoint and read
each as a call of its own. Like the files DR-300 reads, it needs `pid: host`
and `CAP_SYS_PTRACE`; without them the two fields stay as before.
Rule pack 26 (DR-389) adds `skills_inventory` to what a docker-mode scan reads
that way: the `SKILL.md` skills in the folders the profile names (OpenClaw's
`skills` and `workspace/skills`, Claude Code's `~/.claude/skills` and the
project's `.claude/skills`), merged into the MCP skills the scan lists. A
docker scan read `SKILL.md` skills only from `--skills-file`, which nothing in
the stack passes, so an agent's own skills were missing. A self scan has no
agent process to match a profile by, so it reads the folders of every profile,
found by its own environment and working directory. A scan run before the
agent starts then lists the same skills as a later docker or pod scan of it.
In every mode at most 100 of these skills are listed
(`PARTIAL` with `SIZE_CAP_EXCEEDED` past that), and the scan cuts a skill's
name at 255 characters and its description at 1000, as `railmon skills` does,
so an agent's own files can't push its bundle past the 1 MiB bound.

A self or docker scan probes its MCP servers one after another, with no
deadline, and then asks their origins for their API specs (see
[HTTP operations and the probe pool](#http-operations-and-the-probe-pool)).

Pass custom paths with:

```bash
python3 app/scan/scan_agent_environment.py \
  --mcp-config /path/to/.mcp.json
```

An estate that declares its MCP server via environment variables instead of a
config file (as some Compose deployments do, one server per agent) is still
discovered — no flag
needed. If both `AGENT_MCP_NAME` and `AGENT_MCP_URL` are set, that server is
added to the inventory and skills list the same way a `.mcp.json` entry would
be, merged with any file-derived servers (a server with the same name and
URL is listed once; one server's skills with the same name are merged, their
endpoints combined and the longer description kept; two servers' same-named
tools stay two skills). Only this one name/URL pair is read; there is no env-var equivalent of
a multi-server `mcpServers` block.

Merge external skills from the skills scanner:

```bash
python3 app/scan/scan_agent_environment.py \
  --skills-file app/skills/examples/openclaw/output/openclaw-skills.json
```

### Upgrading without a new lock

The envelope's `rule_pack_compatible_from`, beside `rule_pack_version`, is the
oldest rule pack a baseline may come from and still be compared with this
bundle (DR-367). It is 26 today, so a baseline locked on pack 25 or older needs
one more lock, and an upgrade past pack 26 that only adds attributes or sources
needs none: RailDash compares what both bundles carry. From that pack on:

- a name keeps its meaning. A change to what an existing name holds (its value,
  status, `method` or `note` text) sets `RULE_PACK_COMPATIBLE_FROM` to the new
  pack, and older baselines are `CONTRACT_MISMATCH` as before;
- every bundle carries every attribute and source its pack knows, `BLIND` or
  not attempted where it collects nothing. `file_content` is listed with
  `RAIL_FILE_CONTENT` off too. A new in-pod attribute also needs a `BLIND`
  entry in gke-scan's merge, for a sidecar on an older pack, as
  `sanitization` has. The exception is a v2 collection whose shared scan
  failed: its sandbox scope lists no attribute but `sanitization`, so don't
  lock one as a baseline.

`tests/unit/fixtures/rule-packs.json` pins each pack's names, so a bump adds an
entry there.

## Validate Against rail-center

`--register` sends the evidence bundle, so that is what Rail Center validates
(`profiling.bundle.EvidenceBundle.model_validate_json` on the file's bytes, and
`registry.bundle_registration.registrations` for the registration it derives).
The payload still matches `RegisterAgentRequest`; from the `rail-center`
repository, validate a generated payload with the current Pydantic schema:

```bash
uv run --python 3.13 --with pydantic --with typing-extensions python -c '
import json, sys
sys.path.insert(0, "api/src")
from registry.schemas import RegisterAgentRequest
RegisterAgentRequest.model_validate(json.load(open("/path/to/registration-payload.json")))
print("valid")
'
```
