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
- **Bodies are not redacted at all.** Whatever of a body is captured is written
  through unchanged, including anything secret inside it — an OAuth
  `client_secret` in a form post, a token in a JSON payload. *The output file is
  as sensitive as the traffic it captured.* It is not a sanitised artifact and
  must not be treated as one.

  Bodies are, separately, often **incomplete**: an HTTP/1.1 response that is
  neither chunked nor sized by `Content-Length` is recorded from its first SSL
  read only, and a chunked reply past 1 MiB is dropped whole, leaving its
  request incomplete (on agentsight 1.0.14 chunked replies were cut to their
  first read too: 81 of 532 bytes on one Anthropic-shaped stream). A
  compressed HTTP/1 reply is decoded only while the decoded message stays
  within 1 MiB; past that, or when it fails to decode, it is recorded still
  encoded. Do not read capture as a completeness guarantee in either
  direction — it is neither redacted nor whole.
- **`--mode raw` is not a redacted mode.** It forwards analyzer events directly.
  Credential header lines in raw wire text are scrubbed, but this mode exists
  for debugging and should not be pointed at a shared sink.
- **A sanitization policy covers the scanner's evidence bundle, and in it a
  person's name and email and, where the policy turns them on, login names.**
  With a policy file ([`tools/scan/README.md`](tools/scan/README.md#sanitization-policy-optional))
  the git name and email are removed from a bundle, `owner` is no longer read
  from a git email or a login, and with the `account` and `path-user` classes
  on a login name and the user segment of a home path are replaced by a keyed
  pseudonym. **If one of those values is in a bundle the policy was applied
  to, that is a vulnerability — report it.** The policy does not cover:
  - *The capture.* Interaction records, the capture file and what `forward`
    sends are not changed by the policy. The bullets above are all that
    protects them.
  - *Internal names.* A bundle keeps the machine's hostname, container names
    and ids, image references, network names, destinations and every path
    outside the user segment, with or without a policy, because the readers
    of a bundle match on them. A sanitized bundle still describes the
    environment by name. Without the two login classes it carries the login
    name too.
  - *A home directory under another root.* The user segment is read where a
    path begins with `/home/` or `/Users/`. A path that holds a home
    directory further in keeps the name: a bind source Docker Desktop on
    Windows reports as `/run/desktop/mnt/host/c/Users/<user>/…`, or a
    Windows path (`C:\Users\<user>\…`).
  - *What gke-scan adds.* The central GKE service applies no policy to the
    bundle it merges. What a pod's sidecar reported has passed the sidecar's
    policy, where it has one; what gke-scan reads from the cluster has
    passed none.
  - *A host with no policy file.* Nothing is sanitized there, and a bundle
    does not say whether it passed a policy.

  The key a pseudonym is made with, and the lookup file where the policy
  names one, undo the policy for whoever reads them: with the key, a tag can
  be matched against guessed values, and the lookup file holds each value
  beside its tag. The scanner creates the lookup file `0600` and stops
  rather than write to one with another mode, another owner or a second
  name (a hard link). Keep both on the agent
  host and out of anything shared.
