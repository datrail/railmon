# Contributing to RailMon

RailMon is [DatRail](https://github.com/datrail)'s agent monitor. Its Rust
collector spawns AgentSight, pairs the HTTP it reconstructs into
interactions, attributes each one to an agent from its `x-rail` ticket, and
forwards them: what the agent actually did. Its Python commands (`scan`,
`skills`, `listen`, `files`, `openshell`, `forward`) record the agent's setup
and what the process probe saw, and deliver them. The
[README](README.md) maps them.

## What is ours and what is upstream's

Read this before proposing a change, because it decides where a fix belongs.

The hard part — reconstructing HTTP from raw SSL reads and writes, SSE
reassembly, gzip, chunked transfer-encoding, truncation, credential redaction —
is **AgentSight's**, consumed as the `agentsight-capture` library. Keeping a
second copy of it in step with upstream would be all cost.

What is ours: **pairing** (by AgentSight's `http_exchange_id`, or a FIFO per
`(pid, tid)` for a capture that names no connection), **attribution** (reading
the `x-rail` ticket), the **Rail Center schema**, and **delivery**, plus two
byte-level stages in front of AgentSight's HTTP/1 parser: keeping another
connection's reads out of a chunked reply when the capture names no
connection (`src/http1_guard.rs`) and decoding a compressed reply before the
parser turns its bytes into text (`src/http1_decode.rs`).

A parsing bug most likely belongs upstream. Say so in the issue and we will
help route it.

The probe binary is a pinned AgentSight release: the Dockerfile's
`AGENTSIGHT_VERSION`, `AGENTSIGHT_SHA256` and `AGENTSIGHT_SHA256_ARM64` build
arguments name the tag and the SHA-256 of its `agentsight` (x86-64) and
`agentsight-aarch64` assets, and the image build fails if the download does
not match. `make fetch-agentsight` reads the same values for the host's
architecture. Taking a newer release is one edit of those three lines (the hashes are on the
release's asset list, `gh release view <tag> --repo eunomia-bpf/agentsight
--json assets`), in a PR whose CI builds and runs the image with it.

## The one thing that will get a change declined

**A credential must not reach the output.** The chain redacts header values and
`HTTPParser` is constructed with `disable_raw_data()` so the original wire text
never travels; `message_body` drops `raw_data`, `body_hex` and `data_hex` — though only on the
paired path, since `--mode raw` serialises the event directly, which is why the
redactor is an analyzer in the chain rather than a step in pairing. Both were once wrong at the same time, and the tests
could not see it because they fed the pairing stage synthetic data.

If you touch the analyzer chain, verify against a probe that emits a real bearer
token and check the token appears nowhere in the output — in **both** `--mode
http` and `--mode raw`. Raw mode does not start while the sanitizer's record
step is on, so run that half with `RAIL_SANITIZE=off`.

**Nor may the text of a model conversation leave as captured while the record
step is on.** The step runs in `Sink::emit`, after the two local readers and
before the file write and the webhook push, on every row shape the sink
writes. If you touch it, `src/model_api.rs` or a row's shape, run
`tests/record_step_acceptance.py` (as root, against the built collector): it
replays planted values through the single-target loop and through keyed
capture and reads both outputs. A text rule lives twice, in
`python/rail_sanitize` and in `src/sanitize.rs`, held together by
`python/rail_sanitize/vectors.json`: change both with a case there, and move
`TEXT_RULES_VERSION` in both.

## Development

```bash
make test          # cargo fmt --check, clippy -D warnings, cargo test, and the Python checks and tests
make fetch-agentsight   # only needed to run outside the container
```

## Testing the seam, not just the parts

Every defect this collector has shipped lived at the boundary between our code
and the library, where no unit test reached:

- the probe emits an **envelope** with sslsniff fields nested under `data`;
  feeding it to a parser expecting them flat produced a collector that ran
  happily and captured nothing;
- `timestamp_ns` is `bpf_ktime_get_ns()` — nanoseconds since **boot**. Dropping
  the conversion dated every interaction to 1970, and latency still looked
  correct because the offset cancels in a subtraction.

So: drive the real binary against a fake probe emitting real envelopes, and
assert against an external oracle — the host's actual uptime, the consumer's
actual schema — not against what the code currently does.

## Sending a change

- One coherent change per pull request; the message says *why*.
- Branch from `master`, **sign off your commits** (`git commit -s`,
  [DCO](https://developercertificate.org/)), no CLA.
- CI runs `make test` (the `test` job) and builds and tests the image (the
  `image` job: amd64 on a pull request, both architectures on a release tag),
  beside the scan-sidecar image and the GKE chart. `test` and `image` are
  required checks.
- A maintainer reviews the pull request's head commit and records the result
  as the `rail-review` status on that commit. It is a required check: a pull
  request merges only once it passes, and every new push needs a new review.
  When yours is ready, mark it ready for review or ask on the pull request.

## Reporting a vulnerability

Not here — see [SECURITY.md](SECURITY.md).
