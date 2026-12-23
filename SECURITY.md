# Security Policy

RailMon captures decrypted TLS traffic from AI-agent processes. It sees request
and response bodies in the clear, and it runs with the privileges eBPF needs. A
weakness here can expose the contents of somebody's agent conversations. We
treat reports accordingly.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use the repository's **Security** tab to open a private vulnerability report.

Please include what an attacker can do (not only what is wrong), the version or
image digest, the smallest reproduction you have, and whether you have told
anyone else.

## What to expect

| | |
| --- | --- |
| Acknowledgement | within 3 working days |
| First assessment | within 10 working days |
| Progress | at least every 10 working days until it closes |

We ask for **90 days** before public disclosure and will usually be much
faster. If a fix will take longer we will say so and agree a date rather than
let it lapse quietly. You will be credited unless you would rather not be.

## Scope

In scope: this repository, its published image, and its release workflow.

Out of scope, but tell us anyway if it looks serious: AgentSight and other
upstream dependencies (report upstream; we will help), and anything requiring
an attacker who already has root — RailMon needs `CAP_BPF` or root to attach at
all, and that is assumed.

## What this component does and does not protect

This is the part worth reading before reporting, because it defines what a
vulnerability here means.

- **Credential headers are stripped before anything leaves the process.**
  `Authorization`, `x-api-key`, `Cookie` and others are redacted by AgentSight's
  analyzer chain, and RailMon additionally scrubs `api-key`, `x-goog-api-key`
  and `proxy-authorization`, which that chain does not cover. The raw wire text
  is discarded rather than carried through, for every message the parser
  recognises. An SSL event it does *not* recognise — a `CONNECT` to a forward
  proxy, which is exactly where `Proxy-Authorization` appears — passes through
  with its wire text intact, so credential header *lines* in that text are
  scrubbed separately. Two classes of event, both covered.
  **If a credential header reaches the output, that is a vulnerability — report
  it.**
- **Bodies are written as captured, except the text of a model conversation.**
  The sanitizer's record step changes one kind of record, a conversation with
  a model, before it is written to the output file or sent to the webhook
  ([docs/collector.md](docs/collector.md#sanitized-conversation-text)). It is on unless
  `RAIL_SANITIZE=off`, or a policy file of your own sets
  `free_text_detection.enabled` to `false`, and a log line says which as
  the collector starts. In the request of such a record, and in its reply
  where the reply was not streamed, a vendor's key is replaced by
  `[redacted:credential]` wherever it stands, and an email address, a phone
  number, a US social security number and a card number are replaced by
  `[redacted:person]` in the text people and the model wrote. **If one of
  those five, written in a form the rules read
  ([`python/rail_sanitize`](python/rail_sanitize/README.md#the-text-rules)),
  is in such a place in a record that was written or sent with the step on,
  that is a vulnerability — report it.**

  Whatever else of a body is captured is written through unchanged, including
  anything secret inside it. *The output file is as sensitive as the traffic
  it captured.* It is not a sanitised artifact and must not be treated as
  one. The step does not find:
  - *Anything outside a model conversation.* The body of an API call or an
    MCP call leaves as captured: an OAuth `client_secret` in a form post, a
    token in a JSON payload. So does a model conversation the step does not
    recognise: one to a host that is not a listed provider's, whose request
    does not have a model request's shape, and whose path is not a model
    API's. At a model API's path it is one whose request has no `messages`,
    `input` or `contents` member and whose reply was an error or never
    arrived. And so does a reply recorded with no request (the collector
    drops a request whose headers it could not decode, on an HTTP/2
    connection open before it attached) unless that reply has a model's
    shape: an error from a model API is then left as captured.
  - *A streamed reply, or a reply that did not parse.* All of it is left as
    captured. What a streamed reply said is read when it comes back in the
    history of the agent's next request, and not before.
  - *A personal value in a tool call's arguments.* Only a vendor's key is
    looked for there, because a reader of the record keys on a recipient or
    a path.
  - *A personal value under a member the step does not name.* The four
    personal kinds are looked for in the string values of `text`, `content`,
    `thinking`, `system`, `instructions`, `prompt` and `output`, and of a
    top-level `input`. Under any other name only a key is: Cohere's v1 chat
    API, for one, sends a message as `message` and a system prompt as
    `preamble`.
  - *Headers, the path and its query.* The step changes bodies. A key in a
    query string or a path segment stays; credential headers are the bullet
    above.
  - *A value no rule reads.* A credential in no vendor's shape. A name, a
    place, a date of birth or a postal address. An email address with a
    quoted name. A phone number written as bare digits, in three groups with
    only spaces between them, or in a national form outside North America
    with no `+`. A social security number without its dashes. A card number
    with other separators, of a network whose numbers begin otherwise, or
    right after a digit and a `.`, where it is read as the fraction of a
    decimal number. An identity number of another country.
  - *Encoded data.* A string over 256 characters made only of the characters
    base64 uses, or a `data:` URL of one, is not read.
  - *A value with a JSON escape inside it, in a request the capture cut.* A
    request past 1 MiB is recorded as text, and the rules read that text
    between one escape and the next.
  - *A whole request the collector could not parse.* It is recorded as text
    too, and unless the capture cut it the step leaves all of it as
    captured, since a reader that parses the text again reads its tool
    definitions and tool calls. A request with a lone surrogate escape is
    one (`\ud83d`, half of an emoji), which an agent writes when it
    slices a string inside an emoji.

  The rules read how a value is written, so they also remove what only looks
  like one: a number in a card number's form that passes the checksum, a
  part number in the form of a social security number, anything in the form
  of a phone number, and the `git@host` of a repository address.

  A rule that cannot run stops the capture: the record it failed on is not
  written and not sent, and no record leaves as captured in its place. The
  log names the rule and the record, and no value. A collector that is
  started again goes on with later records and does not send that one.

  Bodies are, separately, often **incomplete**: an HTTP/1.1 response that is
  neither chunked nor sized by `Content-Length` is recorded from its first SSL
  read only, and a chunked reply past 1 MiB is dropped whole, leaving its
  request incomplete (on agentsight 1.0.14 chunked replies were cut to their
  first read too: 81 of 532 bytes on one Anthropic-shaped stream). A
  compressed HTTP/1 reply is decoded only while the decoded message stays
  within 1 MiB; past that, or when it fails to decode, it is recorded still
  encoded. Do not read capture as a completeness guarantee in either
  direction — it is neither sanitised throughout nor whole.
- **`--mode raw` is not a redacted mode, and does not start while the record
  step is on.** It forwards analyzer events directly, before a request is
  paired with its reply, so the step has no conversation to recognise in
  them. With the step on the collector refuses to start in raw mode, and its
  error names the two settings that turn the step off
  (`free_text_detection.enabled` and `RAIL_SANITIZE`). With the step off,
  credential header lines in raw wire text are scrubbed and nothing else is;
  this mode exists for debugging and should not be pointed at a shared sink.
- **Sanitization covers the scanner's evidence bundle, and in it a person's
  name and email and login names.** It is on unless `RAIL_SANITIZE=off`
  ([`app/scan/README.md`](app/scan/README.md#sanitization)): the git
  name and email are removed from a bundle, `owner` is not read from a git
  email or a login, and a login name and the user segment of a home path are
  replaced by a pseudonym. A policy file of your own can keep or remove the
  login name. **If one of those values is in a bundle that says it passed a
  policy which removes or replaces it, that is a vulnerability — report
  it.** Sanitization does not cover:
  - *A login name behind a pseudonym.* A pseudonym is a SHA-256 of the
    class and the name with no key, so one name has one pseudonym on every
    install. It keeps the name out of plain sight and keeps scans
    comparable. It is not protection: anyone who has the bundle can hash a
    list of likely names and find the one a tag stands for. Where a login
    name must not be found that way, have the two login classes removed in
    a policy file of your own
    ([`app/scan/README.md`](app/scan/README.md#the-pseudonym)).
  - *The capture, but for the text of a model conversation.* Of the policy
    the capture reads two members: `classes.person`, which keeps or removes
    the four personal kinds, and `free_text_detection.enabled`. The login
    classes change no interaction record. `forward` sends a capture file's
    records as the file holds them, so each was sanitized, or was not, when
    it was written. The bullets above are all that protects a record.
  - *The scanner's local outputs.* The registration payload and the
    feature file (`--feature-output`) are written as collected, and RailMon
    sends neither. Without `--output` and without `--register` the payload
    is printed to standard output, so it is in whatever collects the
    scanner's log.
  - *Internal names.* A bundle keeps the machine's hostname, container names
    and ids, image references, network names, destinations and every path
    outside the user segment, with sanitization on or off, because the
    readers of a bundle match on them. A sanitized bundle still describes
    the environment by name. Where a policy file keeps the two login classes
    it carries the login name too.
  - *A home directory under another root.* The user segment is read where a
    path begins with `/home/` or `/Users/`. A path that holds a home
    directory further in keeps the name: a bind source Docker Desktop on
    Windows reports as `/run/desktop/mnt/host/c/Users/<user>/…`, or a
    Windows path (`C:\Users\<user>\…`).
  - *What gke-scan adds.* The central GKE service applies no policy to the
    bundle it merges. What a pod's sidecar reported has passed the sidecar's
    policy; what gke-scan reads from the cluster has passed none. The merged
    bundle's `sanitization` is the sidecar's, so it is a statement about the
    sidecar's attributes only. Where the sidecar's report holds none, a
    sidecar image whose RailMon writes no statement, the merged bundle's
    `sanitization` is `BLIND`: what its attributes passed is not known.
  - *A host with `RAIL_SANITIZE=off`.* Nothing is sanitized there, and its
    bundles say so: `sanitization` is `mode: none`.

  The lookup file, where a policy file names one, undoes the policy for
  whoever reads it: it holds each value beside its tag. The scanner creates
  the lookup file `0600` and stops rather than write to one with another
  mode, another owner or a second name (a hard link). Keep it on the agent
  host and out of anything shared.
