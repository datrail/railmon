# The collector

`railmon collect` (and a native build's `railmon` with collector flags) runs
AgentSight's eBPF TLS probe and turns what it records into HTTP interactions.
This page is its reference: how requests and replies are paired, what is
sanitized, how it follows a container, and how it delivers. Every setting is
also in [configuration.md](configuration.md).

```mermaid
flowchart LR
  agent[Agent process] -->|TLS calls| probe[AgentSight eBPF probe]
  probe --> collector[RailMon collector]
  collector -->|JSONL| file[Capture file]
  collector -->|webhook| dash[RailDash or Rail Center]
```

The probe attaches to supported TLS libraries and emits JSONL; the collector
normalizes HTTP interactions, redacts credential headers, sanitizes the text
of a model conversation, and assigns stable content-derived interaction IDs.

## Pairing requests and replies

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

## Sanitized conversation text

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

[`python/rail_sanitize`](../python/rail_sanitize/README.md#the-text-rules) says
how each of the five has to be written to be found, and what is not.
[What is sanitized, where, and how](../app/scan/README.md#what-is-sanitized-where-and-how)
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
[Sanitization](../app/scan/README.md#sanitization)). The collector finds and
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
[SECURITY.md](../SECURITY.md) lists what it does not find.

## Following a container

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

## Delivery and credentials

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
