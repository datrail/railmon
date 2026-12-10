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

## Quick start

The collector requires Linux, a BTF-enabled kernel, and eBPF privileges:

```bash
git clone https://github.com/datrail/railmon.git
cd railmon
make demo
```

The demo builds the container, starts a local HTTPS target, captures its
traffic, and writes `out/capture.jsonl`. For direct collection:

```bash
make fetch-agentsight
cargo build --release
sudo ./target/release/railmon --agentsight bin/agentsight \
  --mode http --output capture.jsonl
```

In `--mode http` a request is paired with its own reply. AgentSight names
each record's TLS connection (OpenSSL, BoringSSL and GnuTLS agents) and
reassembles HTTP per connection, giving a request and its reply one exchange
id, so two connections busy on one thread, as a Node agent runs them, each get
their own reply. An exchange AgentSight ends without a reply (its connection
closed or went idle, or the capture lost bytes) is written at once as an
interaction with `"incomplete": true` and no response, and so is a WebSocket
message the agent sent. An agent that closes the connection once it has a
streamed reply's last event, before the chunk that ends the reply arrives
(OpenClaw does, after a turn's final answer), still gets its reply: when the
close falls between two chunks, the reply is recorded as captured and marked
`"ended_at_close": true`. A close inside a chunk leaves the reply cut, so it
is written as incomplete. One still unanswered after `--pending-timeout`
seconds (600, ten minutes, by default) is written the same way, and the
collector logs how many it wrote and how many responses matched no request.
When the probe loses records (its ring buffer was full, or a truncated record
broke a message's framing), AgentSight stops pairing each connection it names
that was affected, until the connection closes or goes idle, rather than
guess where the lost bytes belonged. Its requests in flight are written as
incomplete, later ones on it are not captured, and the collector logs a
warning: at once, then at most once a minute while losses go on.

A capture that names no connection (a rustls agent such as Codex, or an
older probe) is paired by thread instead: a request with the next response
on its thread. A read from another connection (a WebSocket frame, say) that
arrives between two chunks of a chunked reply is kept out of that reply, so
the reply still comes through whole. Two HTTP connections busy on one thread
can still lose a reply or pair it with the wrong response there, as can a
foreign read landing in the middle of a chunk or a reply that is not chunked
([#70](https://github.com/datrail/railmon/issues/70)).

A compressed HTTP/1 reply (`Content-Encoding` gzip, x-gzip, deflate, br or
zstd, chunked or sized by `Content-Length`) is de-chunked and decoded before it
is parsed, so a streamed gzip SSE reply is recorded as the SSE text the agent's
SDK reads. Its recorded headers are those of the decoded message: no
`Content-Encoding` or `Transfer-Encoding`, and `Content-Length` set to the
decoded length. A reply that cannot be decoded (a corrupt or truncated body, a
stacked coding list, a header block split across reads, or a decoded message
past 1 MiB) is recorded as captured, still encoded.

### Sanitized conversation text

A record of a conversation with a model is sanitized before it is written to
`--output` or sent to the webhook (DR-352). It is on with no setting, and the
collector says so in a log line as it starts:

```text
sanitization is on; policy: the default policy; the record step is on: the text of a model conversation is sanitized before a record is written or sent
```

In such a record's request, and in its reply where the reply was not
streamed:

- a vendor's key is replaced by `[redacted:credential]` wherever it stands,
  a tool call's arguments included;
- an email address, a phone number, a US social security number and a card
  number are replaced by `[redacted:person]` in what people and the model
  wrote: the string values of `text`, `content`, `thinking`, `system`,
  `instructions`, `prompt` and `output`, and of a top-level `input`.

[`python/rail_sanitize`](python/rail_sanitize/README.md#the-text-rules) says
how each of the five has to be written to be found, and what is not.
[What is sanitized, where, and how](app/scan/README.md#what-is-sanitized-where-and-how)
has each of them in one table, beside what is taken out of an evidence
bundle.

A record is a model conversation when one of four things holds: its request
went to a model provider's host; it went to a model API's path and its reply
has a model's shape; the request has a model request's shape, a JSON object
with a `model` member and a `messages` or an `input` member; or it went to a
model API's path and carries a conversation, a JSON object with a
`messages`, an `input` or a `contents` member. The last two need no reply,
so a request to a gateway, or to a model host of your own, is sanitized
where its reply was an error or never came. The fourth needs no `model`
member either: a request to Gemini or to an Azure OpenAI deployment names
its model in the path, and a request the capture cut can have lost the
member. Every other record leaves as captured, an API call and an MCP call
among them.

A reply can be recorded with no request. The collector drops a request whose
headers it could not decode, which happens on an HTTP/2 connection that was
open before the capture attached, and writes a `null` in its place. Nothing
of that request leaves, and the host and the path went with it, so such a
record is a model conversation where its reply has a model's shape, and the
reply is read as any other is.

What the step leaves in a model conversation:

- **A tool call's arguments, but for a vendor's key.** Under an `input`,
  `arguments` or `args` object nothing but a key is looked for, so a
  recipient in `to` stays the recipient and a `path` stays the path.
  RailDash keys its data-action and file-access rows on those values.
- **The request's tool definitions**, its top-level `tools`. RailDash learns
  tool schemas from them.
- **A streamed reply, and a reply that did not parse.** A model streams a
  few characters at a time, so a value is rarely whole inside one event.
  What a streamed reply said comes back whole in the history of the agent's
  next request, and is read there.
- **Encoded data**: a string over 256 characters made only of the characters
  base64 uses, or a `data:` URL of one.
- **A personal value under a member of another name.** The eight names above
  are the whole list. A provider that puts what people wrote under another,
  as Cohere's v1 chat API does with `message` and `preamble`, has only a key
  removed there.
- **Everything in the record that is not such a string**: each key, each
  number, the structure, and with them the method, the path, the headers,
  `request_size`, `response_size`, the timestamps and `interaction_id`. The
  destinations summary and the served values (`RAIL_FILE_CONTENT`) read each
  record before the step, so neither changes.

A request past the 1 MiB the capture keeps of a message is cut. It is no
longer JSON, and is recorded as text (`{"raw": "…"}`). The step reads that
text whole: the five kinds are removed wherever they stand in it, a tool
call's arguments and the tool definitions included, since in a text it
cannot tell them apart. It reads a text this way only where the capture cut
the request: the parser marked it (`body_truncated`), or its
`Content-Length` is more than the text that was kept.

A whole request the collector could not parse is also recorded as text, and
is left as captured, all of it. One with a lone surrogate escape is such a
request (`\ud83d`, half of an emoji, which a Node agent writes when it
slices a string inside one). RailDash parses that text again and reads its
tool definitions and its tool calls from it, so the step does not change a
text it cannot tell them apart in.

| To | Set |
| --- | --- |
| Turn sanitization off, for records and evidence bundles alike | `RAIL_SANITIZE=off` |
| Turn this step off and leave bundles sanitized | `"free_text_detection": {"enabled": false}` in a policy file of your own |
| Keep the four personal kinds, and still remove a key | `"classes": {"person": "keep"}` in that file |

The policy file is the scanner's (`RAIL_SANITIZE_POLICY_FILE`, else
`/etc/rail/sanitize.json`; see
[Sanitization](app/scan/README.md#sanitization)). The collector finds and
checks it as the scanner does, and a file the scanner stops on stops the
collector as it starts.

**A rule that cannot run stops the capture.** A record the step fails on is
not written and not sent. The records before it are delivered, the log names
the rule and the record (its `interaction_id`, or its timestamp where it has
none) and no value, and the collector exits with an error. No record leaves
as captured in its place. Whatever starts the collector again, the
supervisor behind `RAIL_COLLECT_CONTAINER` or a container's restart policy,
starts a new capture: it goes on with the records that follow, the record
that failed is not sent, and the same text sent again stops it again.

**`--mode raw` does not start while the step is on.** Raw mode writes each
captured event as it is, before a request is paired with its reply, so there
is no conversation to recognise. The collector's error names the two
settings above that turn the step off.

The step does not make a capture file safe to share.
[SECURITY.md](SECURITY.md) lists what it does not find.

### Following a container

`railmon collect` with `RAIL_COLLECT_CONTAINER=<name or id>` (and the Docker
socket mounted, `--pid host`, `--privileged`) chooses the processes itself:

- it finds the first process in the container that maps a `libssl.so`, or
  whose executable has TLS built in — Node, Bun and other runtimes bundle
  OpenSSL or BoringSSL, so `--comm node` finds no library to hook and
  captures nothing;
- it opens that file through the kernel's link to it
  (`/proc/<pid>/map_files/…` or `/proc/<pid>/exe`), holds it open, and runs
  the collector with `--binary-path` set to its own link to the held file
  (`/proc/<supervisor pid>/fd/<n>`) and `--process-tree` set to the
  container's init, so a process that lives only seconds (Claude Code in
  print mode) is still attached after it exits, and so is every later one
  running the same binary (DR-325). The container's processes that use that file
  are captured, a child that starts a session of its own included (OpenClaw's
  CLI runs each turn that way); the host's and `docker exec`'s processes are
  not, unless one exits before the collector reads its first record, which
  is then let through rather than lost;
- when that TLS is built into the agent's executable (Claude Code, Codex,
  Node), it also holds the container's own `libssl.so.3` or `libssl.so.1.1`
  from its usual library directories and passes it as
  `--extra-binary-path`, a second probe beside the first, so the tools the
  agent runs (curl, git or python from a shell tool) are captured too
  (DR-339). The lookup resolves every link inside the container's root
  (`openat2`, Linux 5.6 or later), and it attaches again when that library
  appears or is replaced while the agent runs. A process that uses some other
  TLS library (one bundled with a Conda or venv Python, say) is not captured;
- it attaches again when the container restarts or is recreated, so the PID
  never has to be looked up.

**An agent in an OpenShell sandbox.** Every variable or flag that names the
agent's container (`RAIL_COLLECT_CONTAINER`, `RAIL_LISTEN_CONTAINER`,
`RAIL_FILES_CONTAINER`, `scan --container`) also takes `openshell:<sandbox>`.
OpenShell names the sandbox's workload container after an id it generates,
and the name changes when the sandbox is recreated. So RailMon finds the one
running container labelled `openshell.ai/sandbox-name=<sandbox>` and
`openshell.ai/isolation-role=sandbox` again on every attach and every scan.
While none runs, the supervisors wait and a scan fails, and the next interval
tries again. Several running containers are logged as an error, and none of
them is attached to; `collect` keeps an attach it already has. A scan's
`sandbox_name` defaults to the sandbox's name, which a recreate keeps. So does
the agent key sent to RailDash (a sandbox name that isn't a valid agent key gets
no default key), since RailDash keys an OpenShell agent by its key alone. With
`--register`, Rail Center gets no key unless `--agent-key` or `RAIL_AGENT_KEY`
names one, and files the agent as `default` under the sandbox's
`sandbox_name`, the key a proxy that sends none asks for. The
bundle is otherwise the one a scan of that container's name gives.

Its log names the process and file it chose. A collector that keeps exiting
right after it starts ends the supervisor with the collector's status. It
refuses `--pid`, `--uid`, `--comm`, `--binary-path`, `--extra-binary-path`, `--session`,
`--process-tree` and `--target-manifest`; leave `RAIL_COLLECT_CONTAINER`
unset to pass those yourself.

`railmon` with a command (`railmon collect`, `railmon scan`, …) is the
container image's entrypoint, so those commands work only inside the
container, e.g. `docker run --rm --privileged --pid host railmon collect …`.
There is no `sudo railmon collect` on the host: there the native build above
runs the collector directly, with collector flags and no command.

Other commands do not require eBPF privileges:

```bash
docker build -t railmon .
docker run --rm -e RAIL_HOST_ID=my-host railmon scan --mode self
docker run --rm railmon skills --help
docker run --rm railmon forward --help
```

`scan` needs a host id (`RAIL_HOST_ID` or `--host-id`) to build its evidence
bundle; without one it exits 2 (see [Configuration](#configuration)).

For the command suite run `docker run --rm railmon help`, and for collector
options `docker run --rm railmon --help` (inside the container `railmon` is the
image's entrypoint; a native build's `./target/release/railmon --help` shows
the collector options only). [`.env.example`](.env.example) lists supported configuration.

## Architecture

```mermaid
flowchart LR
  agent[Agent process] -->|TLS calls| probe[AgentSight eBPF probe]
  probe --> collector[RailMon collector]
  scanner[Environment and skill scanners] --> output[Local observations]
  agent -->|listen, bind, accept, open, execve| process[AgentSight process probe]
  process -->|listen, files JSONL| scanner
  collector -->|JSONL| file[Capture file]
  collector -->|webhook| dash[RailDash or Rail Center]
```

The probe attaches to supported TLS libraries and emits JSONL; the collector
normalizes HTTP interactions, redacts credential headers, sanitizes the text
of a model conversation, and assigns stable content-derived interaction IDs. Output can remain local for
[RailDash](https://github.com/datrail/raildash) or be forwarded to a configured
endpoint.

The collector's `--webhook`, `railmon forward` and `scan --register` present
the credential `RAIL_AUTH_MODE` names, matching Rail Center's
`RAIL_AUTH_MODES_ACCEPTED`: `none` (default) sends nothing; `bearer` sends
`RAIL_AUTH_TOKEN`, or the contents of `RAIL_AUTH_TOKEN_FILE`, re-read on every
batch or scan so a rotated secret needs no restart (setting both is refused);
`gcp` mints an identity token for `RAIL_AUTH_AUDIENCE` from the workload's
service account via the metadata server and keeps it only in memory. A
credential that cannot be produced stops the collector at startup, drops a
later batch, and fails a scan's registration; nothing is ever sent anonymously
instead. A token set beside `none` is refused as a likely
misconfiguration. RailDash's webhook ignores the header, so the default needs
no change for a local stack.

RailDash's own credential is separate. With `RAIL_RAILDASH_TOKEN`, or
`RAIL_RAILDASH_TOKEN_FILE` (re-read on every batch, so a rotated token needs
no restart; setting both is refused), every webhook batch also carries
RailDash's local write token in `X-RailDash-Token`, beside whatever
`RAIL_AUTH_MODE` puts in `Authorization`. RailDash's guardrails count only
captures that carry it. It goes to whatever `--webhook` names, so set it only
when the webhook is RailDash. The collector then also posts a heartbeat,
`{"collector_id", "taps_attached", "sent_at"}`, every 60 s while at least one
tap is attached, so RailDash can tell a quiet agent from a stopped collector.
The first goes one interval after start, none goes while every manifest
target is down, and none goes without the token, since RailDash refuses those.
Its URL is the webhook's scheme, host and port with the path
`/webhook/heartbeat`; a webhook path ending in `/webhook/http-interactions`
keeps whatever prefix comes before it (`/raildash/webhook/http-interactions`
becomes `/raildash/webhook/heartbeat`). It uses the webhook's 10 s timeout and
follows no redirect, and presents the same `RAIL_AUTH_MODE` credential as a
batch; a heartbeat whose credential can't be produced is skipped, never sent
without it. A failed heartbeat (any non-2xx) is logged once until the
outcome changes and never stops capture. A token that can't be read stops the
collector at startup and later drops the batch, like a credential, and the
token never appears in a log line. Logs name the heartbeat URL without its
userinfo, query or fragment.

To monitor several agents in one sandbox, each attributed separately, see
[docs/multi-agent-targets.md](docs/multi-agent-targets.md).

### Listening sockets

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
[the scanner's README](app/scan/README.md#observed-listeners-optional)
for what the attribute holds.

### Opened files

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
[the scanner's README](app/scan/README.md#observed-file-access-optional)
for what the attribute holds and how it is bounded.

### What a written file holds (`RAIL_FILE_CONTENT`)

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
yet), `no_tap` (`collect` kept nothing) or `served_truncated` (the file was
modified less than 24 hours after the newest dropped value was last served,
so a field may be missing). No value, digest, size or hash is
in the bundle, and the directory's files are 0600. The bundle's
`inputs_attempted` lists a `file_content` source while it is on. Off, entries
are exactly as before. A deployment that registers with Rail Center keeps it
off until Rail Center's bundle schema takes the two fields.

### The probe behind `listen` and `files`

Both run AgentSight's process probe (`agentsight debug process -- -m 0
--pidns-of <agent pid> [--trace-net] --heartbeat N`) from the image's pinned
release, the same binary `collect` uses.
[`app/listen/agentsight_adapter.py`](app/listen/agentsight_adapter.py)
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

### An OpenShell sandbox's policy and denials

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

## Configuration

Every setting is an environment variable; RailMon loads no `.env` file
itself. [`.env.example`](.env.example) lists every variable the code reads.
The ones you are most likely to set:

| Variable | Read by | Default | What it does |
| --- | --- | --- | --- |
| `RAIL_HOST_ID` | `scan` (`--host-id`), collector heartbeat | none | Names the host in the evidence bundle and the registration; the same value RailProxy and the other Rail components on the host use. No fallback is invented: unset, the bundle fails its contract and `scan` exits 2 unless `--no-evidence-bundle` is given and no RailDash URL is set. The collector's heartbeat `collector_id` is it (else the hostname), `:`, and the collector's PID. |
| `RAIL_AGENT_KEY` | `scan` (`--agent-key`) | none | The agent's key in RailDash, sent as `?agent_key=` with the bundle. With `--register` a single scan also sends it to Rail Center as `?agent_key=`, since a v1 bundle names no key (an OpenShell sandbox's name, the RailDash default for `openshell:<sandbox>`, is not sent there); there it must match `^[a-z0-9][a-z0-9._-]{0,63}$`. RailDash needs it when the bundle carries no deployment pair (`RAIL_DEPLOYMENT` plus `RAIL_NAMESPACE`, or a Compose project and service). |
| `RAIL_RAILDASH_URL` | `scan`, `openshell` (`--raildash-url`) | none | RailDash's base URL. For `scan`, setting it is the request to deliver each evidence bundle to RailDash's `/v1/evidence-bundles`; `openshell` posts under `/v1/openshell/sandboxes/`. |
| `RAIL_RAILDASH_TOKEN` | `scan`, collector `--webhook`, `openshell` | none | RailDash's local write token (`X-RailDash-Token`): the `RAILDASH_TOKEN` RailDash runs with, or else the contents of its persisted `<db path>.token`. Stable across RailDash restarts, except that an in-memory RailDash database without `RAILDASH_TOKEN` gets a new one on every start; RailDash never prints it. The collector sends it on every webhook batch and heartbeat (see [Architecture](#architecture)). |
| `RAIL_RAILDASH_TOKEN_FILE` | collector `--webhook`, `openshell` | none | A file holding that token instead, re-read on every batch and heartbeat. Not with `RAIL_RAILDASH_TOKEN`. |
| `RAIL_HEARTBEAT_INTERVAL` | collector `--webhook` | `60` | Seconds between heartbeats, for tests (0.1 to 3600; anything that is not a positive number means 60). RailDash treats a collector with no heartbeat for 3 minutes as stopped. |
| `RAIL_SCAN_INTERVAL_IN_SECONDS` | `scan` (`--interval`) | unset: scan once and exit | Keeps `scan` running and scans again on this interval (3600 if the value is not a number). Set but empty counts as set, so it scans every 3600 seconds. With a RailDash URL, the first scan waits up to 120 s for RailDash to answer (after a reboot both start together). |
| `RAIL_CENTER_URL` | `scan --register` (`--center-url`), `forward` | none | Rail Center's base URL. `scan --register` sends it the evidence bundle at `/v1/agents/register` (needs a Rail Center that accepts the evidence bundle there). |
| `RAIL_AUTH_MODE` | collector `--webhook`, `forward`, `scan --register` | `none` | The credential to present: `none`, `bearer` or `gcp`. See above for `RAIL_AUTH_TOKEN`, `RAIL_AUTH_TOKEN_FILE` and `RAIL_AUTH_AUDIENCE`. |
| `RAIL_OBSERVED_FILE` | `scan` (`--observed-file`) | none | AgentSight snapshot, or `collect`'s destinations summary, summarised into observed reach. A file not there yet reads as `BLIND`. |
| `RAIL_LISTEN_FILE` | `scan` (`--listen-file`), `listen` | none | The listener JSON lines (listensnoop's shape): where `listen` appends and `scan` reads. |
| `RAIL_FILES_FILE` | `scan` (`--files-file`), `files` | none | The file-open JSON lines (filesnoop's shape): where `files` appends and `scan` reads. |
| `RAIL_FILE_CONTENT` | `collect`, `files`, `scan` (`--file-content`) | `off` | `on` names the served fields a written file holds; see [What a written file holds](#what-a-written-file-holds-rail_file_content). Needs `RAIL_FILE_CONTENT_DIR`; `files` with `RAIL_FILES_SOURCE=filesnoop` run directly (no `RAIL_FILES_CONTAINER`) doesn't read files. |
| `RAIL_FILE_CONTENT_DIR` | `collect` (`--file-content-dir`), `files`, `scan` (`--file-content-dir`) | none | RailMon's state directory for it: the install key and served values (`collect`) and each written path's results (`files`); `scan` only reads it. |
| `RAIL_FILE_CONTENT_RESCAN` | `files` | `10` | Seconds between checks of written files' times, to read a rewritten one again. |
| `RAIL_FILE_CONTENT_ROOT` | `files` without `RAIL_FILES_CONTAINER` | `/proc/1/root` | The agent's root to read written files through, when `files` runs in the agent's PID namespace. |
| `RAIL_LISTEN_SOURCE`, `RAIL_FILES_SOURCE` | `listen`, `files` | `agentsight` | `listensnoop` / `filesnoop` runs your own probe from `LISTENSNOOP_PATH` / `FILESNOOP_PATH` instead; see [The probe behind `listen` and `files`](#the-probe-behind-listen-and-files). |
| `RAIL_TARGET_MANIFEST` | `scan` (`--target-manifest`) | none | The multi-agent target manifest; see [docs/multi-agent-targets.md](docs/multi-agent-targets.md). |
| `RAIL_EVIDENCE_BUNDLE_OUTPUT` | `scan` (`--evidence-bundle-output`) | `.rail/railmon/evidence-bundle.json` | Where the evidence bundle is written. |
| `RAIL_SANITIZE` | `scan`, `collect` | on | Every evidence bundle is sanitized before it is written or sent: a person's git identity is removed and login names are replaced by pseudonyms. And every record of a model conversation is, before `collect` writes or sends it: see [Sanitized conversation text](#sanitized-conversation-text). `off` turns both off, and the bundle says `mode: none`; anything but `on`, `off` or nothing stops the scan and the collector. See [Sanitization](app/scan/README.md#sanitization). |
| `RAIL_SANITIZE_POLICY_FILE` | `scan`, `collect`, `lookup` | `/etc/rail/sanitize.json`, where there is one | A policy file of your own, laid over the default policy (`app/scan/sanitize.default.json`). A path named here with no file behind it stops the scan and the collector. `lookup` reads it for the lookup file's path. |
| `AGENTSIGHT_PATH` | collector (`--agentsight`) | `SSLSNIFF_PATH`, else `bin/agentsight` if it exists, else `/usr/local/bin/agentsight`; the image sets its own | The AgentSight probe binary. |
| `RAIL_COLLECT_SUMMARY_FILE` | `collect` (`--summary-file`) | none | Where `collect` keeps its destinations summary for `scan`'s `RAIL_OBSERVED_FILE`: each host it forwarded requests to, with counts, no paths. |
| `RAIL_COLLECT_CONTAINER` | `collect` | none | Capture one container's agent, or with `openshell:<sandbox>` an OpenShell sandbox's: see [Following a container](#following-a-container). |
| `RAIL_OPENSHELL_SANDBOX` | `openshell` (`--sandbox`) | the name in `AGENT_CONTAINER=openshell:<sandbox>` | The OpenShell sandbox whose policy and denials `openshell` posts; see [An OpenShell sandbox's policy and denials](#an-openshell-sandboxs-policy-and-denials). |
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

## Platforms and security

Collection is Linux-only and needs root or the relevant BPF capabilities. WSL2
works as Linux; Docker Desktop observes its Linux VM rather than native macOS
processes. The image builds for x86_64 and arm64 (Apple Silicon under Docker
Desktop, arm64 Linux) and carries AgentSight's build for each. It is one
pinned AgentSight release, checked against its SHA-256 at build time (the
Dockerfile's `AGENTSIGHT_VERSION`; [CONTRIBUTING.md](CONTRIBUTING.md) says how
to bump it).

### What each sensor needs, and what it says when something is missing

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
| The agent's container | `no container named …` | check `AGENT_CONTAINER` (`docker ps`) |
| The host's PID namespace | `the agent's process (host pid N) isn't visible here …` | `pid: host` |
| `SYS_ADMIN` (or `CHECKPOINT_RESTORE`), seen while following | `can't read the agent's memory maps …` | `cap_add: [SYS_ADMIN]` |
| Ptrace access to the agent (`collect`) | `can't list the agent's memory maps …` | `cap_add: [SYS_PTRACE]`, or run privileged |

Before these checks the same gaps read as "no process … loads libssl", "make
sure your kernel supports BPF" or "waiting for container … to run".

Captured bodies are not guaranteed complete, and only the text of a model
conversation is sanitized
([Sanitized conversation text](#sanitized-conversation-text)): a capture file
may still hold credentials and private data. Protect capture files as
sensitive, limit the monitored process, and do not run raw mode against a
shared sink.
Read [SECURITY.md](SECURITY.md) and report vulnerabilities privately through
GitHub Security Advisories.

## Development

| Path | What it holds |
|---|---|
| `src/` | The collector (Rust), shipped in the image |
| `app/` | The Python the image runs: `scan` (with `gke`), `listen`, `collect`, `forward`, `openshell`, `skills` |
| `python/` | Standalone packages other components install or vendor (`asp_spelling`, `rail_sanitize`) |
| `schemas/` | The bundle schemas the scanner loads, and the vectors both languages test against |
| `deploy/` | The GKE chart and manifests |
| `tools/` | Development and demo scripts (`local-demo`, which the stack's demo agent runs) |
| `tests/` | The acceptance scripts and their fixtures; `tests/unit/` holds the unit tests and theirs |

```bash
make test-python
make test-rust
make test
```

`make test-rust` runs formatting, Clippy, and Rust tests. `make demo` is a
separate privileged integration check and is not run by ordinary CI.

[`python/asp_spelling`](python/asp_spelling/README.md) is the one spelling
RailDash and Rail Center read ASP values in (`root` and `0` are one user). It
is a standalone, standard-library-only package that `make test-python` tests;
the RailMon image doesn't use it.

[`python/rail_sanitize`](python/rail_sanitize/README.md) is the markers a
sanitized value is written as, the pseudonym, and the rules that find a
vendor's key, an email address, a phone number, a US social security number
or a card number in free text: the part of the sanitizer other components
share. It is a standalone, standard-library-only package too, and the scanner
loads it by path from there.

## Related projects

- [RailDash](https://github.com/datrail/raildash) turns evidence bundles into
  ASPs, baselines and drift.
- [datrail-project](https://github.com/datrail/datrail-project) installs and
  runs the whole stack.
- [RailGuard](https://github.com/datrail/railguard) carries the agent's
  identity on its requests and enforces policy on them.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
