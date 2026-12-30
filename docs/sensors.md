# Listen, files and openshell

`railmon listen` and `railmon files` record the sockets an agent opens and
the files it opens, from AgentSight's process probe; `railmon openshell` reads
an OpenShell sandbox's policy and denials. `railmon scan` turns what they
record into bundle attributes, which [the scanner's README](../app/scan/README.md)
describes. Every setting is also in [configuration.md](configuration.md).

## Listening sockets

An agent that opens a port is offering a service nobody declared.
`railmon listen` runs AgentSight's process probe scoped to the agent's PID
namespace (`--pidns-of`), and writes its events in the lines of
[listensnoop](https://github.com/datrail/ebpf-tls-tap#listening-sockets).
It appends one line per socket the agent opens
to accept traffic to `RAIL_LISTEN_FILE`, which an interval scan turns into
the bundle's `observed_listeners`, and a line per new client address that
connects in, which becomes `observed_ingress_peers`. A new listener, or a new
peer, is drift in RailDash. Use
two containers beside the agent, sharing a volume the agent does not mount:

```bash
docker volume create rail-listen
docker run -d --name rail-listen --restart unless-stopped --privileged --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock -v rail-listen:/data \
  -e RAIL_LISTEN_CONTAINER=my-agent -e RAIL_LISTEN_FILE=/data/listen.jsonl \
  railmon listen
docker run -d --name rail-scan --pid host --cap-add SYS_PTRACE -v rail-listen:/data:ro \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e RAIL_LISTEN_FILE=/data/listen.jsonl -e RAIL_RAILDASH_URL=... -e RAIL_RAILDASH_TOKEN=... \
  railmon scan --mode docker --container my-agent --interval 300
```

The scan runs nothing in the agent's container. Docker inspect is the only
Docker call it makes, so the socket can be a read-only Docker API proxy. It reads the agent's
`/etc/os-release`, `/etc/passwd`, runtime build stamps and config files
through the container's root, `/proc/<pid>/root`, which takes the host PID
namespace (`--pid host`) and, for an agent that doesn't run as root,
`SYS_PTRACE`. Without them the scan still runs and says on stderr that
those fields are left out.

With `RAIL_LISTEN_CONTAINER`, a supervisor in the host PID namespace waits for
the agent container and runs the probe beside itself, scoped to the
container's PID namespace. The agent sees and can signal neither. When the
container's PID changes (the agent restarted) the supervisor restarts the
probe on the new namespace, and when the probe exits it attaches again.
Each attach's `start` record names the agent's run (`agent_run`: the host's
boot ID and the PID and start time of the container's init process), so an
attach to a new run (after a reboot, `docker restart` or an upgrade that
recreates the agent) is not read as a gap the agent ran through, and the
lists stay as they were. A probe that restarts while the agent runs on is
still a gap. Each event counted as lost is logged with its cause.
Start `listen` before the scan: it creates the file, and a scan fails while
the file is missing. The file holds one agent's records:
`listen.jsonl.container` names the agent it was written for, and when
`listen` starts for another `RAIL_LISTEN_CONTAINER`, it moves the old file to
`listen.jsonl.previous` and begins a fresh one, so the new agent's bundle never
lists the previous agent's sockets (one generation is kept, so switching
back starts that agent fresh too). `files` does the same with its file. A
scan that runs before they have (the three start together) fails that
interval rather than read the previous agent's file, and the next reads the
fresh one.

The probe runs with two options:
- `--pidns-of` the agent, so only the agent's namespace is recorded,
  including a PID namespace nested inside it (a sandboxed tool call) and a
  process `docker exec` starts there;
- a heartbeat every 60 seconds (`RAIL_LISTEN_HEARTBEAT`).

The probe itself does not report sockets that are already listening when it
attaches, and an agent that listens as soon as it starts usually beats it. So
at each attach the supervisor also reads the agent's socket table and records
every TCP socket listening and every UDP socket bound but not connected that a
process in the agent's PID namespace holds, marked `"snapshot": true`. The
scan treats those records like the probe's. A snapshot cannot tell whether
the kernel chose the port, so such a port is listed by number.

The probe can still crash or restart, and anyone who can reach the host's
PID namespace can kill it; without the supervisor (below) it runs in the
agent's PID namespace, where the agent can kill it too. A socket opened and closed while it was down is
missed, so any restart leaves a gap, and the
scan says so: `observed_listeners` goes PARTIAL, which is drift, for a
probe gap in three cases (and also for lost events or past 256 distinct
listeners):
- a second start record;
- a heartbeat older than three intervals;
- no start record at all (the probe never attached).

A restart never reads as "no new listeners". The note counts restarts, so
each one is a single drift: accepting it in RailDash stays aligned until the
next restart. Without `RAIL_LISTEN_CONTAINER` (the probe scoped to the
namespace `listen` itself runs in, e.g. `--pid container:<agent>`) there is
no snapshot: sockets already listening when it starts are not recorded, so
start it before the agent. Only the `listen`
container is privileged. The agent can't reach the
volume, so it can't edit its own record.
See
[the scanner's README](../app/scan/README.md#observed-listeners-optional)
for what the attribute holds.

## Opened files

`railmon files` does the same for files, from the same AgentSight probe,
written in the lines of
[filesnoop](https://github.com/datrail/ebpf-tls-tap#file-opens): a line the
first time a process opens a regular file to read, write or run it. An interval scan turns those lines into the bundle's
`observed_file_access`: what the kernel saw the sandbox open, kept apart from
anything a configuration declares or a tool call asked for. A newly written
path is drift in RailDash. A randomly named temp file (Python's `tempfile`,
`mkstemp`, `mktemp`, a Vim swap file) under `/tmp`, `/var/tmp`, `/dev/shm` or
in the agent's `$TMPDIR` is first folded into one templated path such as
`/tmp/tmp*`, so a new random name each run is not drift, while a new name
that fits no pattern, like `/tmp/exfil.tar`, still is. A Python
bytecode-cache write (importlib's `<module>.pyc.<digits>` temp name in a
`__pycache__` directory, in any directory) folds into
`<dir>/__pycache__/*.pyc` the same way, so an agent that names a file like
one there has it folded too. A `/proc` path under
a process or thread ID is listed with `*` for the ID, so the container
runtime's init for each `docker exec` into the agent is one entry, not a new
one per process. So are the few files runc sets up a process with
(`setgroups`, the id maps, the `attr` security labels) when named without
`/proc`, as `/1003/setgroups` is in an OpenShell sandbox, where runc opens
them through a procfs of its own. Nothing below or beside them folds, since
a `/proc` path is never a saved file to the Data Guardrail; an agent that
can write to `/` and names a file exactly like one of them (`/5/setgroups`)
has that write folded into runc's entry. The deployment is the
listener one with its own variables (`RAIL_FILES_CONTAINER`, `RAIL_FILES_FILE`,
`RAIL_FILES_HEARTBEAT`), and the scan reads both files:

```bash
docker run -d --name rail-files --restart unless-stopped --privileged --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock -v rail-listen:/data \
  -e RAIL_FILES_CONTAINER=my-agent -e RAIL_FILES_FILE=/data/files.jsonl \
  railmon files
docker run -d --name rail-scan --pid host --cap-add SYS_PTRACE -v rail-listen:/data:ro \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e RAIL_LISTEN_FILE=/data/listen.jsonl -e RAIL_FILES_FILE=/data/files.jsonl \
  -e RAIL_RAILDASH_URL=... -e RAIL_RAILDASH_TOKEN=... \
  railmon scan --mode docker --container my-agent --interval 300
```

The same supervisor keeps the probe attached across agent restarts and kills.
The probe reports each file again for every new process, so the supervisor
appends only the first record of each distinct access (the same path, access
and open flags), counting what the file already holds. An agent that starts a
process per task then adds lines only when it opens something new, and the
scan, which reads the whole file each interval, stays as fast as on day one.
Each restart, a stale heartbeat or no start record makes the attribute
PARTIAL, as for listeners. The probe does not report files already open when
it attaches, so start `files` before the agent. It reports paths, never file
content, but paths can be sensitive; the volume holding them should be as
private as the agent's own files. See
[the scanner's README](../app/scan/README.md#observed-file-access-optional)
for what the attribute holds and how it is bounded.

## What a written file holds (`RAIL_FILE_CONTENT`)

With `RAIL_FILE_CONTENT=on` (default `off`) and one `RAIL_FILE_CONTENT_DIR`
shared by `collect` and `files` and mounted read-only by `scan`, a written
entry of `observed_file_access` also says which *served fields* the file
holds: fields of responses the agent received whose values appear in it
(DR-337). `collect` walks each JSON response body from a host that is not a
model provider (an MCP tool result's text parsed as JSON when it is) and
keeps, for each string or number of 6 to 256 characters and 1 to 8 words,
an HMAC-SHA256 under an install key generated once in that directory, with
the host, method and JSON field path it came from (`email`,
`profiles[].ref`; a map key that is data, such as an email, a phone or an
id, is `{}`: `customers{}.ssn`), or the MCP server's host, tool and field;
never a URL path or a value. A model API path (`/chat/completions`,
`/messages`, `/responses`) on another host is skipped only when its reply is
shaped like a model's, so a mail API's `/me/messages` counts. Past 65,536
values the least recently served go first.
`files` reads each file the probe saw opened for writing, through the
agent's root (links resolve inside it), about 2 seconds after the write and
again when its modification or change time moves, or when `collect` writes
served values newer than the ones it was matched against and the file was
changed (its ctime) after those (checked every `RAIL_FILE_CONTENT_RESCAN` seconds, 10
by default), so a note written right after the fetch, before `collect`'s
next write, is still matched. It follows up to 16,384 written paths; a new
one past that frees paths holding no served field first (gone ones before
others), and a path holding one only after all of those. It reads a regular text file of
at most 1 MiB, every run of 1 to 8 words digested the same way and matched.
The content is dropped after the match. The entry then carries
`served_fields`, the sources found by any read (it only grows while the path is followed), and
`content_read`, the latest read's outcome: `read`, `gone`, `too_large`,
`not_regular`, `not_text`, `unreadable` (a layer entry, or a path not read
yet), `no_tap` (`collect` kept nothing) or `served_truncated` (a field may be
missing: the file was modified less than 24 hours after the newest dropped
value was last served, or the entry's files, several for one like
`~/.claude/sessions/*.json`, number more than 4,096 or hold more than 64
distinct fields). No value, digest, size or hash is
in the bundle, and the directory's files are 0600. The bundle's
`inputs_attempted` lists a `file_content` source: attempted while it is on, and
not attempted while it is off, when written entries carry neither field.

## The probe behind `listen` and `files`

Both run AgentSight's process probe (`agentsight debug process -- -m 0
--pidns-of <agent pid> [--trace-net] --heartbeat N`) from the image's pinned
release, the same binary `collect` uses.
[`app/listen/agentsight_adapter.py`](../app/listen/agentsight_adapter.py)
writes its events as listensnoop's and filesnoop's lines, and each start
record names the probe, `"probe": "agentsight"`, which the bundle repeats in
the attribute's method and notes. A missing or stopped heartbeat makes the
attribute PARTIAL. `RAIL_AGENTSIGHT_PROCESS` overrides how it is run
(default `$AGENTSIGHT_PATH debug process --`), and `agentsight_adapter.py
--mode listen|files --input capture.jsonl` adapts a saved capture.

One gap against listensnoop is accepted: AgentSight does not report a UDP
socket that sends without binding first (listensnoop's `autobind`).
`RAIL_LISTEN_SOURCE=listensnoop` with `LISTENSNOOP_PATH`, or
`RAIL_FILES_SOURCE=filesnoop` with `FILESNOOP_PATH`, runs your own build of
[ebpf-tls-tap](https://github.com/datrail/ebpf-tls-tap)'s probe instead,
entered into the agent's PID namespace with `nsenter`; the image does not
ship them.

## An OpenShell sandbox's policy and denials

`railmon openshell` is opt-in. It reads what only OpenShell knows about a
sandbox and posts it to RailDash (`RAIL_RAILDASH_URL`, with the token):

- **The policy.** Each interval it runs `openshell policy get <sandbox>
  --full -o json`, the effective policy the sandbox has loaded, with its
  revision. It posts the policy when the revision or hash changes, and at
  least every 30 minutes, so RailDash can tell a current policy from a
  stopped collector. A post carries the revision, the source and each rule's
  endpoints, binaries and allow rules (method and path or tool), and no
  other field, so no credential a policy carries leaves the process.
- **The denials.** Each interval it runs `openshell logs <sandbox> --source
  sandbox -n 2000 --since <window>` and posts each `DENIED` `NET:OPEN` and
  `HTTP:<method>` line once, deduplicated by the line's hash. The window
  reaches 30 s back past the last line seen. The CLI has no resume cursor
  and the gateway keeps 2,000 lines a sandbox, so a batch is marked PARTIAL
  in four cases: the first poll, a poll that no longer reaches the last line
  seen, a full buffer that starts after it, or a failed poll. A post
  RailDash refuses is kept and sent with the next one.

It runs only `openshell policy get` and `openshell logs`. Anything else is
refused in code. It needs the OpenShell CLI's own configuration
(`~/.config/openshell`). On a local gateway that configuration is a Platform
Admin credential, so anyone who takes over this process holds the gateway.
It needs no Docker socket, privilege or host PID namespace. RailDash shows
the policy on the agent's Egress line and the denials as **Blocked by
OpenShell**. Without the collector, the user imports the policy file into
RailDash instead.

With `RAIL_OPENSHELL_POLICY_FILE` set, each policy it reads, every interval,
is also written to that file, for `railmon scan` (with the same variable) to
carry the sandbox's allow-list in `egress_containment` to Rail Center as
agent data read from OpenShell itself (DR-266). The file holds the post's
fields, how many rules and binaries it couldn't read, the sandbox's name and
when it was read; the scanner uses it only while it is current.
