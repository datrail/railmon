# Changelog

Notable changes to RailMon, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases are the
`v0.1.0-mN` milestone tags; each date is the tagged commit's date.

A line marked **Rule pack N** bumps `rule_pack_version`
(`RULE_PACK_VERSION` in `app/scan/evidence_bundle.py`). After a bump, a
baseline locked on the previous pack reads `CONTRACT_MISMATCH` until it is
re-locked.

Each PR adds its line under `## Unreleased`.

## Unreleased

### Added

- The scanner agent's fixed tools, in `app/scan/scanner_agent.py` (DR-385, step 1 of railxia/docs `design/2026-12-15-scanner-agent`). They are `list_dir`, `read_file`, `agent_environment`, `mcp_tools`, `fetch` and `report`, with the lead guard and the masking. `railmon scanner-agent` runs them in a fixed order with no model yet, starting with what RailMon's own scan and spec probe find, and writes the report, the masked specs and the bundle to a folder. It sends nothing; the scan, the bundle and the rule pack are unchanged.
- `railmon scanner-agent --model NAME` runs the scanner agent's model loop (DR-385, step 3). After the same fixed first calls, a model chooses each next tool call through the same tools and limits, and picks which fetched specs to report. RailMon's own probe hits are always kept, and if the model fails the report falls back to the fixed loop's. The endpoint is OpenAI-compatible, set in `SCANNER_AGENT_MODEL_URL` with its token in `SCANNER_AGENT_MODEL_KEY`; both are cleared before RailMon's own scan reads the environment. The model's budgets are 60 tool calls, 600 s of wall time and the same `--max-fetches` as the fixed loop, counted together. A busy endpoint (429 or 5xx) is asked again after a pause. `transcript.json` keeps the model's choices. Without `--model` nothing changes.

- The v1 and v2 evidence bundle schemas accept an optional `rule_pack_compatible_from` beside `rule_pack_version` (DR-367, step 1 of railxia/docs `design/2026-12-09-additive-rule-packs`), as RailDash's vendored copies already do, so Rail Center can vendor them before RailMon writes it. RailMon writes nothing new yet; bundles and the rule pack are unchanged.

### Changed

- **Rule pack 26:** `asp_redaction.redact_url` normalizes a URL's path before its key tests, as the proxy reads a call's path (DR-334): escaped unreserved characters are decoded, other escapes keep upper-case hex, a stray `%` reads `%25`, and characters a path can't hold are escaped as UTF-8. A key spelled with escapes (`/mcp/%73k-live-abc12345`) is now redacted, and a config URL spelled `/m%63p` or `/café` gives the path the proxy matches. `REDACTION_VERSION` stays 1. A URL with neither renders as before.
- The README is a short user page; its reference is in `docs/collector.md`, `docs/sensors.md` and `docs/configuration.md` (DR-380). The scanner's, forwarder's and skills scanner's log lines start with `railmon scan`, `[railmon forward]` and `railmon skills`, where they started with `agent-environment-scanner`, `[rail-collector]` and `skills-scanner`; the skills inventory's `"scanner": "skills-scanner"` is unchanged.

### Removed

- The `make build-ebpf` alias (use `make fetch-agentsight`), and `RAIL_AGENT_HARDENING_ROOT` in `app/skills/run-*.sh`, which run the Compose files under `app/skills/examples/` (DR-380).

## [v0.1.0-m26] - 2026-12-11

### Added

- **Rule pack 25:** a docker-mode scan, and a self scan, fills `http_operations` with each MCP server's published API spec, asked of the server's origin after the MCP probe with pod mode's spec probe: the same paths, caps, timeouts, statuses and shape, no credentials, from the scanner's own network (DR-376). Pack 24 left it `BLIND`, `NOT_COLLECTED_BY_PACK` outside pod mode.
- Also rule pack 25: an MCP server still in the agent's config that a scan can't reach carries, in `tool_schemas`, the tools of the last scan that reached it, with `tools_read_at`, that scan's time (DR-377). Before, the entry had no tools, so the ASP, the ticket served from it and the capture plan lost that server's tools for the length of the outage and changed back when it returned. Each scope keeps its readings beside its evidence bundle (`<bundle name>.tool-readings.json`, an agent of a manifest-scoped run `<bundle name>.<agent key>.tool-readings.json`, owner-only), so a restart keeps them. A live entry has no `tools_read_at`; a server taken out of the config, one that now needs a credential and one that now declares no tools are not carried. `tool_schemas` is `PARTIAL` with `NO_SOURCE_ACCESS` and its note names each carried server, where it was `BLIND` when no server answered.

### Changed

- **Rule pack 25:** an `http://` MCP server that gives no usable answer (anything but 401 or 403) is asked again at the same URL over `https://`, and the API spec probe does the same for an http origin whose first path gets no answer or a 400 (DR-378). A proxy that upgrades the agent's calls to HTTPS (DatRail Proxy's `PROTECTED_HOSTS`) left such a server `unreachable` before. The bundle names the server and origin as the config writes them.

## [v0.1.0-m25] - 2026-12-10

### Added

- `railmon scan --mode docker --container a,b,c` scans and registers several containers in one run, and on every `--interval` tick (DR-375). Each container's local output files carry its name before the extension (`features.agent-a.json`); one failing doesn't stop the rest, and the run exits non-zero. `--sandbox-name`, `--agent-key`, `--target-manifest` and the probe files (`--listen-file`, `--files-file`, `--observed-file`, `--file-content-dir`, `--capture-file`, and their variables) name one agent, so they are refused with several containers. A compose service can now run the image's own entrypoint (`command: [scan, …]`) instead of a shell loop. No bundle changes, so no rule pack bump.
- The evidence bundle's envelope carries `redaction_version`, the URL redaction rule its values passed (`asp_redaction.REDACTION_VERSION`, now 1), beside `rule_pack_version` (DR-366). The scanner's v1 bundle, its v2 collection and gke-scan's bundle all carry it, and `compose_evidence_bundle_v2.py` keeps the one its sources name. Both schemas accept it as an optional integer, so a bundle without it still validates. It changes no attribute, so it needs no bump of its own. Rail Center reads it, in place of mapping rule packs to redaction versions, once its envelope accepts it.

### Changed

- The Python RailMon runs moves from `tools/` to `app/` (`app/scan`, `app/listen`, `app/collect`, `app/forward`, `app/openshell`, `app/skills`), so `tools/` holds only development and demo scripts (DR-372). In the image it is under `/opt/railmon/app/`; the commands (`railmon scan`, `railmon forward`, …) are unchanged, and the demo agent's `/opt/railmon/tools/local-demo` stays where it was. A deployment that calls a script by its path under `/opt/railmon/tools/` calls it under `/opt/railmon/app/`.

### Removed

- RailScan's command names and script paths, deprecated since RailMon took over the scanner (DR-84): `agent-environment-scanner`, `skills-scanner` and `rail-collector` as commands, the `tools/agent-environment-scanner` and `tools/skills-scanner` links and `rail-collector/rail_collector.py` (DR-371). Use `scan`, `skills` and `forward`, and `app/scan/`, `app/skills/` and `app/forward/forward.py`. The forwarder still drains a spool left at RailScan's `.datrail/rail-guardian/rail-collector/`. `docs/archive` is gone too; its pages are in the history.

## [v0.1.0-m24] - 2026-12-09

### Added

- **Rule pack 24:** the generic reader, which reads an agent no harness profile matches, finds much more of it (RC-558), checked on GKE against real installs of Hermes Agent 0.19.0 (37 of 37 fields) and Codex CLI 0.174.0 (36 of 37; `egress_proxy_declared` is correctly `ABSENT`), with OpenClaw's profile beside them (36 of 37). Where it read only `.mcp.json`, `AGENTS.md`, environment variables and the top-level JSON under `--config-path`, it now also finds the harness's home (a variable naming it such as `CODEX_HOME`, `~/.<name>`, `~/.config/<name>`) and reads its JSON, YAML and TOML configs, prompt files and `SKILL.md` files, so `harness_identity` (from the package the command runs), `skills_inventory`, `tool_names` and `mcp_servers_observed`, always `BLIND` before, can be answered, and the config fields are found in the harness's own files. The servers it finds are probed for `tool_schemas`, with `source_kind` `generic_reader`. `tool_names` and `mcp_servers_observed` come from JSONL and SQLite transcripts: a database in WAL mode is read with its `-wal` (Hermes's `state.db`), a value over 1 MB is left unread and the field `PARTIAL` (`mcp_servers_observed` too, an empty floor when no MCP call was found, not `ABSENT`), a cell that isn't UTF-8 is read with U+FFFD, and a Responses API call to a namespaced tool (`{"namespace": "mcp__finretail", "name": "getStockPrice"}`, as Codex writes it) is named `mcp__finretail__getStockPrice`. A TOML date in a config is its ISO string, and a config holding a non-finite number (`inf`, `nan`, `1e999`) fails to parse, so the bundle stays JSON. `mcp_servers_declared`'s `include_tools`/`exclude_tools` also read Codex's `enabled_tools`/`disabled_tools` and Hermes's `tools.include`/`tools.exclude`. In gke-scan, `http_operations` keeps a sidecar `BLIND` that names a gap (a server that needs a credential, or didn't answer) over its own `ABSENT`. The chart sets no ephemeral-storage limit on the sidecar: the kubelet sums the containers' limits into the pod's, so 64Mi evicted an agent with a larger home (Codex's is over 100 MB idle). `RAIL_HARNESS_PROFILES=off` reads every agent with the generic reader. A map of headers under any name ending in `headers` (Codex's `http_headers` and `env_http_headers`) is redacted whole, as `headers` is.
- The text of a model conversation is sanitized in every record the collector writes or sends (DR-352), the record step of railxia/docs `design/2026-12-04-sanitization-on-by-default`. **Upgrading changes records**: with no setting at all, in the request of a conversation with a model, and in its reply where the reply was not streamed, a vendor's key becomes `[redacted:credential]` wherever it stands, and an email address, a phone number, a US social security number and a card number become `[redacted:person]` in what people and the model wrote (the string values of `text`, `content`, `thinking`, `system`, `instructions`, `prompt` and `output`, and of a top-level `input`). A record is a model conversation by its host, by a model API path with a reply in a model's shape or a request that carries a conversation (a `messages`, an `input` or a `contents` member, with or without `model`), or by its request's own shape (`model` with `messages` or `input`), so a request to a gateway is read where its reply was an error or never came. A reply recorded with no request (the collector drops a request whose headers it could not decode, on an HTTP/2 connection open before it attached) is read where it has a model's shape. A tool call's arguments lose a key and nothing else. The request's `tools`, a streamed reply, a reply that did not parse and a string of encoded data over 256 characters are not read. A request the capture cut (marked `body_truncated`, or shorter than its `Content-Length`) is read as one text; a whole request the collector could not parse, one with a lone surrogate escape for instance, is left as captured. Every other record is as captured, and so is every key, number, size and timestamp of a changed one, and its `interaction_id`; the destinations summary and the served values read a record before the step. It runs in `Sink::emit`, before the file write and the webhook push (`TextSanitizer`, `src/sanitize.rs`). `RAIL_SANITIZE=off` turns it off along with a bundle's sanitization, `"free_text_detection": {"enabled": false}` in a policy file of your own turns it off alone, and `"person": "keep"` has it leave the four personal kinds. The collector reads the policy as the scanner does, from the same default (`tools/scan/sanitize.default.json`, built in) and the same file of your own, stops as it starts on a file the scanner stops on, and says in a log line as it starts whether the step is on. A record the step fails on ends the capture: it is in neither output, the records before it are delivered, the log names the rule and the record and no value, and the exit status is not zero. `--mode raw` does not start while the step is on. The rules are in a library other components share, `python/rail_sanitize`: the markers and the pseudonym move there from `tools/scan/sanitize.py`, beside `sanitize_text` and `TEXT_RULES_VERSION`, with `vectors.json` and with `key-shapes.json`, the shapes of `asp_redaction.SECRET_TOKEN_RES` as text. The collector's Rust is held to the same vectors and builds the shapes in, and `tests/fixtures/sanitize-policy-v1.json` holds the two policy loaders to one answer. The scanner now checks `free_text_detection` as the collector does, so a policy file where it is not an object, or where its `enabled` is not `true` or `false`, stops the scan. `tests/record_step_acceptance.py` replays planted values through the built collector, in single-target and in keyed capture. No bundle changes, so no rule pack bump. See [Sanitized conversation text](README.md#sanitized-conversation-text) and `SECURITY.md` for what the step does not find.
- Also rule pack 24: the GKE scanner's probes trust and route as the agent does, and gke-scan reads the MCP servers the agent declares (RC-619). In pod mode the MCP and spec probes trust the scanner's store plus the CA files the agent's environment names (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`) and its image's system bundle, read through the agent's root (a mounted volume included); a missing or non-PEM file is skipped with a note. They go through the agent's `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`, https with CONNECT; a proxy with credentials isn't used, and the sidecar's own proxy variables never are. The sidecar posts `probe_trust` (PEM, at most 64 KB) and `probe_route` beside its bundle to gke-scan alone, which refuses another shape with 422, keeps both on the report for that agent's own spec probes and strips them, so nothing of them reaches Rail Center. gke-scan's MCP servers include those the report's `mcp_servers_declared` names: matched to a Service, or else listed by origin as outside the cluster with `via: "external"` and asked by default (`--probe-external` widens it to their upstreams); one that doesn't answer is `BLIND` `NO_SOURCE_ACCESS` with a note naming `networkPolicy.specTargets`. An outside server's `tool_capability_envelope` entry is `BLIND` with a note unless `--external-mcp-servers-file` (the chart's `gkeScan.externalMcpServers`) names its image by digest, its source and upstreams. `--probe-ca-file`/`RAIL_PROBE_CA_FILE` (the chart's `probeCa`, a PEM or an existing ConfigMap, mounted into gke-scan and, optionally so a missing one never blocks an agent's pod, the sidecar) adds a CA: unreadable, gke-scan exits 2 and the sidecar notes it and goes on. `http_operations`' method says the probes trust and route as the agent does.
- The chart's `gkeScan.authMode` takes `bearer` (RC-619): a Rail Center service token mounted from `gkeScan.authToken.secretName`'s key, or from `gkeScan.authToken.volume` (a Secret Manager CSI volume, say), at `/etc/rail/center-token` and named in `RAIL_AUTH_TOKEN_FILE`, read on every post; or `none`, for a test receiver. Anything else, or `bearer` without a token, refuses to render.

### Changed

- A release tag also pushes the scan-sidecar image to `ghcr.io/datrail/railmon/scan-sidecar` under the release's tags (attested), then the `railmon-gke` chart to `oci://ghcr.io/datrail/charts/railmon-gke` with the tag's version as its `version` and `appVersion`, and the Release notes give both (RC-619). The Artifact Registry push is unchanged, still skipped until `SCAN_SIDECAR_IMAGE` is set. The chart's `image.repository` defaults to the ghcr image; a cluster pulling through an Artifact Registry remote repository names that path.

## [v0.1.0-m23] - 2026-12-07

### Added

- **Rule pack 23:** an evidence bundle is sanitized by default and says which sanitization policy it passed (DR-345), the third step of the data sanitization design (railxia/docs `design/2026-10-27-data-sanitization`) and the first version of `design/2026-12-04-sanitization-on-by-default`. **Upgrading changes every bundle**: with no setting at all the git name and email are removed, `owner` is read from `--owner` or `RAIL_OWNER` only, and a login name and the user segment of a home path (`/home/<user>/…`, `/Users/<user>/…`) are replaced by `[pseudonym:<class>:<tag>]`. Labels, hostnames, destinations and every other member are as they were. `RAIL_SANITIZE=off` turns it off; anything but `on`, `off` or nothing stops the scan. The default policy is a file, `tools/scan/sanitize.default.json`, and a policy file of your own (`RAIL_SANITIZE_POLICY_FILE`, or `/etc/rail/sanitize.json`) is laid over it class by class, so two lines keep login names as they are. A pseudonym's tag is a SHA-256 over the class, a zero byte and the value, with no key: one name has one pseudonym on every install, which keeps scans comparable and does not protect the name. RailMon reads no key, and a policy file that names one (`key_ref`) stops the scan. `build_verified_bundle()` adds the `sanitization` attribute: `{"mode": "policy", "policy_version"}`, and `{"mode": "none"}` only with `RAIL_SANITIZE=off`. `policy_version` is taken over the action in force for each class, so a file that restates a default is the policy of one that leaves it out. In a v2 collection the attribute is in `sandbox.attributes`, also where the sandbox's own scan failed. The sanitizer writes the statement as it sanitizes, and refuses a bundle that says it passed another policy. A reader compares two bundles' statements before their attributes, so other `classes` is one mismatch and not a change in every value. The scanner writes one line as it starts: on or off, and where the policy came from. Every baseline is re-locked once for this pack, and again when a class's action changes; a `saved_files` entry that holds a login name stops matching until it is allowed again. The sanitized bundles of DR-342 ship with this pack. gke-scan's merged bundle carries its sidecar's statement, and a workload with no sidecar, or with a sidecar whose report holds no statement, has it `BLIND`. `railmon lookup` prints a character that does not print as its escape. See `tools/scan/README.md` and `SECURITY.md`.
- Sanitized evidence bundles, opt-in (DR-342), the second step of the data sanitization design (railxia/docs `design/2026-10-27-data-sanitization`). With a policy file (`RAIL_SANITIZE_POLICY_FILE`, or `/etc/rail/sanitize.json`) the scanner passes every evidence bundle, v1 and v2, through `tools/scan/sanitize.py` before it is checked, written or sent: the git name and email are removed, `owner` is read from `--owner` or `RAIL_OWNER` only, and with the `account` and `path-user` classes on a login name and the user segment of a home path become a `[pseudonym:<class>:<tag>]`. Labels, hostnames, destinations and every other member are as they were. A policy that cannot be used, or a bundle that cannot be sanitized, stops the scan (exit 2) with nothing written. `lookup_file` in the policy keeps each pseudonym beside its value in a `0600` file on the host, and the new `railmon lookup <tag>` prints one. On its own this step changes no bundle without a policy file; rule pack 23 (DR-345, above) is what turns sanitization on by default. See `tools/scan/README.md` and `SECURITY.md` for what the policy covers.

### Changed

- **Rule pack 22.** `http_operations` keeps each operation's inputs and outputs (RC-588), where it kept only the method, path, operationId and content types: `parameters` (name, location, required and schema, the path item's merged in, the operation's winning), `request_body` (required, content types and its JSON content type's schema) and `responses` (each status code's content types and schema), for OpenAPI 3 and Swagger 2. Schemas keep their shape only (types, formats, enums, required, properties, items, additionalProperties and allOf/anyOf/oneOf), never a description, title, example or default, with `$ref`s into the same spec resolved (one past 1,024 characters stands as `truncated`, and a content map that `$ref`s share, a string past 512 characters, or a `$ref` pointer, is read once, and only the first 64 of a schema's properties are read) and none to another document or URL followed; each is capped at 8 levels, 64 properties, 16 enum values and 256 nodes, only the 32 parameters and 32 response codes an operation keeps are resolved, and once what a spec's operations keep is past what the budget below could hold (at least 16 bytes an object plus every string's length and number's digits, counted as the schemas are walked) the rest of its schemas aren't walked, as they'd be dropped anyway, so one wide schema, or schemas full of long strings, named by every parameter and response can't make the probe resolve or keep it again for each; every string goes through `redact_text`. The field's 128 KiB budget is unchanged: past it every operation sheds its schemas (`schemas_dropped`), then its parameters, request body and responses (`details_dropped`), before any operation is left out. The sidecar and gke-scan share `spec_probe.openapi_operations`, so both change; a destination's value changes for every spec found, hence the bump.
- Also rule pack 22: an OpenAPI 3 parameter that gives its type under `content` instead of `schema` keeps that schema, read as a request body's (the first JSON media type with a schema, else the first with one); `schema` wins when both are there (DR-347).
- With `--container openshell:<sandbox>` and `--register`, Rail Center now gets no `?agent_key=` unless `--agent-key` or `RAIL_AGENT_KEY` names one, so it files the agent as `default` under the sandbox's `sandbox_name`, the key the RailGuard proxy asks for (DR-349, railxia/docs#210 M3). RailDash still gets the sandbox's name as the key. The bundle is unchanged, so the rule pack is too. An OpenShell agent already registered under its sandbox's name is registered again as a new `default` agent on the next scan.

## [v0.1.0-m22] - 2026-12-03

### Added

- **Rule pack 20:** with `RAIL_FILE_CONTENT=on` (default `off`), a written entry of `observed_file_access` names the served fields the file holds (DR-337 part 2). `railmon collect` keeps, in `RAIL_FILE_CONTENT_DIR` (`--file-content-dir`), an HMAC-SHA256 under an install key made once there (`content.key`, 0600) of each string or number of 6 to 256 characters and 1 to 8 words in a JSON response from a host that is not a model provider (another host's model API path counts as one only when the reply is model-shaped), with its source: the host, method and JSON field path (a map key that is data, such as an email, phone or id, written `{}`), or for an MCP tool result (its text parsed as JSON when it is) the server's host, tool and field; no URL path or value, at most 65,536 values with the least recently served dropped first (a read is `served_truncated` when the file was modified less than 24 hours after the newest dropped value was last served) (`served.json`, 0600, kept across restarts and moved aside when `RAIL_COLLECT_CONTAINER` names another agent). `railmon files` reads each file the probe saw opened for writing through the agent's root (`openat2` `RESOLVE_IN_ROOT`, or the same walk by hand), 2 seconds after the write and again when its times move or `collect` has since written served values the file may hold (every `RAIL_FILE_CONTENT_RESCAN`, 10 s), up to 16,384 written paths (past it, paths holding no served field are freed first), a regular UTF-8 file of at most 1 MiB, digests every run of 1 to 8 words the same way, without holding up the probe's stream, and keeps the sources found and the read's outcome in `file-content.json`. `railmon scan` puts them on each written entry as `served_fields` (sorted, growing only) and `content_read` (`read`, `gone`, `too_large`, `not_regular`, `not_text`, `unreadable`, `no_tap` or `served_truncated`), lists `file_content` in `inputs_attempted`, and adds both fields to v2's `window.ignore`. The v1 and v2 schemas take the fields and the source. Both sides share one normalization (NFKC, lower case, whitespace split, punctuation stripped from word ends, a run of digits and separators also compared by its digits), pinned by `schemas/vectors/content-tokens.json`. Off, entries, the method and `inputs_attempted` are byte for byte as on pack 19; only `rule_pack_version` changes. A deployment that registers with Rail Center keeps it off until Rail Center's schema takes the fields.
- gke-scan's delivery, logs, metrics and health (RC-556). `central_service/delivery.py` resends a workload's unchanged content (by its content hash, without `bundle_id` and `collected_at`) as the bytes Rail Center accepted before, so it answers duplicate, kept in `--state-dir` (the chart's emptyDir at `/var/lib/gke-scan`, at most 768 MiB) across restarts; retries 429, 5xx and no answer with the sidecar reporter's backoff (5 s doubling to 5 minutes, honoring `Retry-After`), one bundle waiting per workload and a newer build replacing it; retries 401 and 403 once an interval; drops the kept bytes after a 409 so the next post has a fresh `bundle_id`; and doesn't post content Rail Center refused (413, 422, a redirect) again for an interval. A workload with no labeled pod left has its waiting retry and kept bytes dropped. `central_service/telemetry.py` writes every stderr line as one JSON event (`list`, `watch`, `build`, `delivery`, ...), with URLs through `redact_url`, other text through `redact_text` and bearer tokens never written, and serves `/metrics` (workloads covered, pods without the sidecar, workloads waiting for a report, builds and deliveries by outcome, last accepted time, watch restarts, registry reads by result and cache hit), `/healthz` (the main loop ran in the last 2 minutes) and `/readyz` (every kind listed) on `--metrics-listen` (0.0.0.0:9090). SIGTERM gives posts in flight 8 seconds and exits within 10. The chart mounts the state emptyDir, probes `/readyz` and `/healthz` in place of the TCP check, opens the metrics port to `networkPolicy.metricsFrom` (`gmp-system` by default) and gives gke-scan 30 seconds to stop; CI checks each. No bundle changes.
- Sanitization markers (DR-321), the first step of the data sanitization design (railxia/docs `design/2026-10-27-data-sanitization`). `tools/scan/sanitize.py` writes and reads one marker grammar: `[redacted:<word>]` for a value that was removed, the word its class or one of four reasons for a value no rule had classified, and `[pseudonym:<class>:<16 hex>]` for one that was replaced, the tag a SHA-256 over the class, a zero byte and the value, with no key, so the same value compares equal across scans and on every host. `rules_version` names a policy file in 12 hex, and `is_marker` reads both forms and the three spellings in use today (`[redacted]`, `[REDACTED]`, `[REDACTED-BY-RAILDASH]`). `python/rail_sanitize/vectors.json` holds markers computed with openssl, and the strings a reader takes and does not take for a marker, for the collector's implementation to run too. Nothing calls the module yet: no bundle and no record changes, so no rule pack bump.
- gke-scan's own bundle (RC-555): one merged, verified v1 bundle per workload, sent to Rail Center's `/v1/agents/register` under gke-scan's credential. `central_service/bundle.py` takes the in-pod view from one pod's sidecar report (a Ready pod on the newest revision with a current report, the newest report first, ties by pod name; an older revision only while every newer one has none, noted on `image_digest`) and the cluster fields, `agent_instance` (every pod, with `has_sidecar`, and the pod the view came from) and gke-scan's `http_operations` from its own reads, merged with the sidecar's by destination. `framework_identity` and `owner` are the report's unless it has none (then the image's runtime versions and the namespace's `rail.datrail.io/owner` label), a replica whose report differs adds a note naming it, and every gke-scan attribute gets its `authored_by`. Sidecar pods with no current report send nothing; a labeled workload with no sidecar sends a cluster-only bundle only with `--register-without-sidecar`; an unlabeled one sends nothing. A bundle that fails `verify_bundle` or passes 4 MB isn't sent. `central_service/scheduler.py` builds each workload 10 seconds after its last change and every `--interval`, at most 4 at a time, one per workload, and not while the reader's copy of its namespace is older than two intervals; a report past two `--sidecar-interval`s, or whose pod is gone, is dropped (`central_service/reports.py`). A report from a pod the reader's copy doesn't have yet is kept until the pod shows up, not dropped as gone. Images are read for the platform the pod's spec pins (`kubernetes.io/arch`, `kubernetes.io/os`), else `linux/amd64`, so an arm64 pod's multi-arch image is read as its arm64 build. An MCP server image's source files are read by one thread at a time, as an image is (RC-553), so builds that share a server image don't download its layers alongside each other; a source read cut short by a layer's deadline is tried again after 5 minutes rather than kept until it leaves the cache; and the envelope's server entries take at most 2 MiB in all, a server past that listed by name only (BLIND, SIZE_CAP_EXCEEDED), so several large servers can't take the bundle past 4 MB and stop it from being sent. gke-scan sends a workload's bundle only while the reader's copy of its namespace is current, so it needs the `list` and `watch` the `railmon-gke` chart grants (RC-557). Without `networkPolicy.registryCidrs` (RC-557), gke-scan's NetworkPolicy would drop every registry read, so the chart's `gkeScan.registryAccess: auto` (the default) sets `RAIL_REGISTRY_ACCESS=false`, and the image fields and `tool_capability_envelope` are BLIND, saying the image isn't read. Pod mode takes gke-scan's `202 {"status": "accepted"}`, which names no agent, as a successful report: the sidecar's registration state records that gke-scan has the report (`reported_at`, `status`, `outcome`) instead of failing the scan for want of an `agent` object; an answer that names one, from a gke-scan that still relays, is kept as before, and self and docker modes still require it. Dedupe and retries are RC-556's. The scanner's own bundles don't change, so no rule pack bump.

### Changed

- gke-scan judges `egress_containment` on each agent pod's own node (RC-572). `central_service/enforcement.py` lists, at most once an interval, the pods of the `anetd` and `calico-node` DaemonSets in `kube-system` (by the DaemonSet's selector, owned by it), keeping only each one's name, node and readiness. A node with a Ready enforcer pod is enforced; one with none, while an enforcer exists, isn't (a node missing from the interval's view, perhaps added since it was read, is first listed again on its own, by `spec.nodeName`), so an agent on a node pool part way through enabling network policy is `open` rather than `allow_list_enforced`; one whose enforcer pod isn't Ready, or a pod list refused, is unknown (PARTIAL at `open`). With replicas on several nodes, each Ready pod is classified on its own node and the least contained answer is reported, the others that differ named in the note. The chart's `kube-system` Role gains `list` on pods, which `tests/chart_rbac_check.py` allows there and nothing more. `egress_containment` can say less than before for an agent on a node without an enforcer, so its value changes there; the scanner's own bundles don't change, so no rule pack bump.
- A credential header's value in an interaction record is written `[redacted:credential]`, where it was `[REDACTED]` (DR-321): `api-key`, `x-goog-api-key` and `proxy-authorization` in a parsed message's headers, and every credential header in raw wire text. It is the marker the scanner's `tools/scan/sanitize.py` writes for a removed credential, so a reader knows a removed credential by one spelling from both. `src/sanitize.rs` has the marker and the pseudonym's tag in Rust, held equal to the scanner's by `python/rail_sanitize/vectors.json`; no record carries a pseudonym. Records stored before this keep `[REDACTED]`, so a reader takes both.
- gke-scan's intake keeps each sidecar's checked bundle as that pod's latest report and answers 202, in place of relaying it to Rail Center (RC-555): gke-scan is now the only writer for a workload's key, and no bundle carries `X-Rail-Source` or `X-Rail-Pod-UID`.

### Fixed

- **Rule pack 21:** a docker-mode scan declares the MCP servers and model endpoint the agent's harness declares (DR-324). It reads `mcp_servers_declared` and `inference_endpoint` with the harness profile through the container's root, as pod mode does, from the container's lowest-numbered process whose command line names a harness (else one whose environment carries a profile's marker), so a Claude Code agent started by a shell script is read as Claude Code. Claude Code's servers in `~/.claude.json` and the project's `.mcp.json` were never in a docker scan's bundle, so RailDash could not line Claude Code's `mcp__<server>__<tool>` names up with the calls it observed at each server's endpoint, and read each as a data action and an out-of-spec server of its own (9 false positives per railbench exfiltration set). `declared_destinations` now includes the servers' and the model endpoint's hosts. The other harness fields are unchanged. A pack-20 baseline of an agent a profile matches reads `CONTRACT_MISMATCH` until it is re-locked.
- **Rule pack 21 (with DR-324):** `railmon collect` captures an agent whose TLS-using processes are short-lived (DR-325). Claude Code in print mode (`claude -p`, TLS built into its Bun binary) lives a few seconds, so by the time the collector attached through `/proc/<pid>/exe` the process was gone: AgentSight failed with "Cannot access binary-path" or a uprobe `-ENOENT`, re-attached to the next short-lived pid, and nothing was captured (every traffic rule stayed `NO_HEARTBEAT`). The supervisor now opens the file through the kernel's link while the process runs, holds it, and attaches by its own `/proc/<pid>/fd/<n>`; the uprobe is on the file, so every later process running the same binary under the container's init is captured. `observed_destinations` can then name hosts only such processes reached, hence the bump it shares with DR-324.
- **Rule pack 21 (with DR-324):** `railmon collect` captures the tools an agent with TLS built in runs (DR-339). AgentSight attaches one file per probe, and for Claude Code the collector attached only its Bun binary, so the curl its Bash tool runs over the container's libssl was never seen: railbench's business-logic set on Claude Code had 0 of its HTTP calls in the Interaction log, where the scripted agent's were all there. The container supervisor now also holds the container's own libssl (looked up inside the container's root) when the agent's TLS is built in, and the collector takes it as `--extra-binary-path`, a second probe whose records join the same stream. `observed_destinations` and the request stream can then name hosts the agent's tools reached, hence the bump it shares with DR-324 and DR-325.
- **Rule pack 21 (with DR-324):** `observed_file_access` folds Codex CLI's plugin sync folders (DR-336). With its `plugins` feature on, its default, Codex's first start clones its plugin marketplace, about 500 files, into `~/.codex/.tmp/plugins-clone-<random>/`, and every start fetches into `~/.codex/.tmp/.staging/marketplace-<os>-<random>/`. The clone passed the 512-entry cap, so the attribute was PARTIAL (`SIZE_CAP_EXCEEDED`) and RailDash's guardrail never held for an unchanged Codex agent (railbench#13). Every file below one of these folders in a home's `.codex` is now one `<folder>-*/**` entry per folder kind, with the note saying so.

## [v0.1.0-m21] - 2026-12-01

**Rule pack 19** (was 18 since v0.1.0-m20). A baseline locked on pack 18 reads `CONTRACT_MISMATCH` until it is re-locked.

### Added

- The `railmon-gke` chart's remaining gke-scan setup (RC-557). The cluster reader's reads: `list` and `watch` on pods, Services, PersistentVolumeClaims and NetworkPolicies in each enrolled namespace (the workload reader, which had only `get`), and on each enrolled namespace by name (a `rail-gke-scan-namespace-reader` ClusterRole with `resourceNames`), without which every list and watch on a cluster was refused. A `kube-system` Role lets gke-scan get the `anetd` and `calico-node` DaemonSets by name and nothing else there (no `list` on pods, which a Role can't narrow to the enforcers'), so `egress_containment` can tell whether NetworkPolicies are enforced. gke-scan's settings (`gkeScan.intervalSeconds`, `layerBudget`, `probeExternal`, `registerWithoutSidecar`, `dataGuardrailUrl`) go in a `gke-scan-settings` ConfigMap taken with `envFrom`, checked at render time (a whole number, a size, true or false, an http or https URL) and restarting gke-scan when they change, and its memory is 256Mi requested, 512Mi limit (was 128Mi and 256Mi). gke-scan's NetworkPolicy reaches the image registries in `networkPolicy.registryCidrs` on 443 (Artifact Registry through Private Google Access is `199.36.153.8/30`), and the install notes say so when it's empty, as they do when `networkPolicy.specTargets` is (the spec probes on in-cluster MCP servers, RC-554, need it too). `enrolledNamespaces: ["*"]` is refused, since the webhook, the CA ConfigMap and the agents' egress policy are per namespace. `deploy/gke/setup-gcp.sh` makes gke-scan's Google service account, its Workload Identity binding and `roles/artifactregistry.reader` on each repository, skipping what's done, with `--dry-run`. CI checks the rendered RBAC (`tests/chart_rbac_check.py`: reads only, no Secrets, subresources or unnamed cluster-wide reads, and every list and watch the cluster reader makes granted) and starts gke-scan from the image read-only, as UID 65532 with no capabilities, against a fake Kubernetes API (`tests/gke_scan_container_acceptance.py`). No bundle changes.
- gke-scan's registry reader and its image fields (RC-553). `central_service/registry.py` reads an image by the digest the kubelet pulled: Artifact Registry and Container Registry with gke-scan's Google identity from the metadata server, any other registry with an anonymous pull token (PRIVATE_STORE when that's refused), an index followed to the node's platform, manifests and configs checked against their digests, layers streamed one at a time against `--layer-budget` with what a hostile layer can make it hold capped, 10-second (manifest and config) and 120-second (layer) deadlines that end a slow read however slowly the server sends, blob redirects followed over https without reading their bodies or sending the registry's credential, a registry taken from the imageID only when it is a host name and Google's token sent only where the URL itself is Google's, a token endpoint or redirect named by a registry other than Google's never connected to at a private or loopback address unless it is that registry's own host (with no proxy in the way), a token endpoint's malformed answer (or a token past 8 KiB, or a host name the resolver won't take) read as NO_SOURCE_ACCESS rather than raised, anonymous tokens kept for at most 256 repositories, the metadata server asked for the token directly and never through a proxy, a read the network resets or cuts short kept 5 minutes before it is tried again rather than kept as a bad image, so a registry can't make every scan download the image again, a refusal kept 30 minutes so a permission granted later is seen, one read at a time for each image with another asking for it waiting at most 60 seconds, each connection's name lookup and connect attempts (at most 4 addresses) held to what is left of the read's deadline, anything a hostile image makes the reader raise kept as PARSE_FAILED rather than raised, and a config's Env kept to its first 1,024 entries or 128 KiB (credential_provenance PARTIAL past that) with a registry host over a quarter of a full cache giving up its own images first, and an LRU cache of 256 images and 32 MiB by registry, repository, digest and platform, keeping only a config's Env and User. `central_service/image_fields.py` gives `user` (the container's `runAsUser`, the pod's, then the image's `User`), `framework_identity` (the image's runtime-version variables), `credential_provenance` (baked or injected, by name; PARTIAL naming a Secret given whole by `envFrom`) and `in_layer_deleted_secrets` (from `tools/scan/image_layers.py`, ported from the RC-406 prototype: names, sizes and layer indexes, never content, with each path normalized so a file and its whiteout match however a layer spells them, an empty layer read as an empty tar, and a layer that can't be read PARTIAL keeping what the layers before it found, so a failing last layer can't hide a secret an earlier one deleted). `--no-registry-access` reads nothing. No env value reaches a field but a runtime-version variable that reads as a version, and no image User that isn't a user or user:group; a list cut short (past 256 credentials or deleted files, or a name past 256 characters) is PARTIAL, so decoys can't hide a credential. Nothing sends these yet (RC-555), so no bundle changes.
- gke-scan's MCP servers (RC-554), in `central_service/mcp_servers.py`: an agent's servers are the Services its pod spec names in a URL env value (`AGENT_MCP_URL`), selecting pods labeled `rail.datrail.io/mcp-server=true` or annotated `rail.datrail.io/source`. `tool_capability_envelope` reads each annotated server's JavaScript and TypeScript from its image by digest (`registry.py`'s new `read_sources`, as text, under the same deadlines, budget and digest checks; `image_layers.source_entries`) through `tools/scan/tool_envelope.py`, ported from the RC-406 prototype: the tools it registers, their calls, network call sites, filesystem and child processes, and each upstream's operations no tool calls. No annotation is BLIND (NO_SOURCE_ACCESS); servers named only in the agent's config are ABSENT, with a note. gke-scan's `http_operations` asks the servers' Services and upstreams for their specs with the scanner's `probe_openapi`, cluster-local names only unless `--probe-external`. Reads and probes share a 4-worker pool. Nothing sends these yet (RC-555), so no bundle changes.

### Changed

- **Rule pack 19:** `railmon collect --summary-file PATH` (`RAIL_COLLECT_SUMMARY_FILE`) keeps a destinations summary: each host the collector forwarded requests to, with how many and how many got no response or an error status, and no paths, headers or bodies (DR-296). It's written when the collector starts and at most every flush interval, read back at start so its window goes on across restarts, and moved to `<path>.previous` when RAIL_COLLECT_CONTAINER names another agent. A scan that reads it as `RAIL_OBSERVED_FILE` reports `observed_destinations` and `undeclared_destinations` from it, where they were `BLIND`, and the runtime source's `window_seconds` (from the summary's `started_at`). Past 1024 hosts the list is `PARTIAL`. `tool_names` stays `BLIND`, since the summary holds no tool calls. Until the file exists the scan reads observed reach as `BLIND` instead of failing.

### Fixed

- **Rule pack 19:** a reboot, `docker restart` or an upgrade that recreates the agent no longer reads as drift on an unchanged agent (DR-320). `railmon listen` and `railmon files` write `agent_run` (the host's boot ID and the PID and start time of the agent's init process) in each start record, and the scan counts a start as a probe restart unless both it and the start before it name a run, its run is new, and the supervisor didn't mark it `after_gap` (the probe ended while the previous run went on, so a probe the agent killed is still a gap after the agent restarts): `observed_listeners`, `observed_ingress_peers` and `observed_file_access` stay `ANSWERED` across the agent's own restart, where pack 18 read them `PARTIAL` with "restarted N times". A probe that restarts while the agent runs on is still reported. The listener and file summaries count the agent's restarts apart (`agent_restarts`).
- **Rule pack 19:** an AgentSight runner diagnostic that carries the probe line it refused (`runner_parse_error`) is read as that line, and is a lost event only if the line is: a refused warning or liveness line no longer makes the lists `PARTIAL`, and a refused file open with no pid is still lost. Each lost event's cause goes to the probe's log (`services.log`), the first ten of each cause.
- **Rule pack 19:** `mcp_servers_declared` spells a server's name as its skills' `server` is spelled, redacted and then stripped, so Rail Center's capture plan joins them: a config key `"github "` is declared as `github`, and a key that is empty once stripped is left out, as a skill with no name is (DR-295). A tool its server lists with no description is described as `tool declared by <server>`, without the config's path, so the same tool read from two paths is described alike.
- **Rule pack 19:** a destination's host is written without one trailing dot, in `declared_destinations`, `observed_destinations` and `undeclared_destinations`, and when the model's base URL is classified (DR-295). `api.example.com.` is the same name as `api.example.com`, and railguard's proxy already spells a call's host without it, so a host declared with the dot and observed without it is no longer undeclared, and `https://api.anthropic.com./v1` is `canonical`, not `unknown_proxy`. `schemas/vectors/destination-hosts.json` holds the spelling (lower case, no port, no IPv6 brackets, no trailing dot), and the scanner and the collector both run it, so a reader that records calls can check its host against the same cases.

## [v0.1.0-m20] - 2026-11-26

**Rule pack 18** (was 17 since v0.1.0-m19). A baseline locked on pack 17 reads `CONTRACT_MISMATCH` until it is re-locked.

### Added

- gke-scan's cluster reader and its full configuration (RC-550). `railmon gke-scan` now takes `--namespaces` (`RAIL_NAMESPACES`, required: the enrolled namespaces, or `*`), `--label-selector`, `--interval`, `--registry-access`, `--layer-budget`, `--probe-external`, `--data-guardrail-url`, `--sidecar-interval` and `--register-without-sidecar`, each with its variable and default; a missing or unparsable value exits 2 naming it. `KubeClient` lists and watches, retrying 429 and 5xx with backoff. The reader (`tools/scan/gke/central_service/cluster_reader.py`) lists and watches the enrolled namespaces' agent pods, MCP server pods, Services, NetworkPolicies, PersistentVolumeClaims and Namespaces, re-watching when a watch ends and listing again on 410 Gone and every interval, and reports each change with the workloads it affects. A read gke-scan's role refuses (403) is logged and retried each interval while the rest carry on, and a kind that lists but whose watch keeps failing backs off up to a minute. The intake's pod check answers from the watched copy, never waiting on the reader's API reads, and reads the API for a pod the copy doesn't have with the token's UID. The chart passes `RAIL_NAMESPACES` and `RAIL_SIDECAR_INTERVAL_SECONDS`; the list and watch permissions come with RC-557, and until then the reader logs each refused read once and the intake reads the API as before. No change to any bundle.
- gke-scan's pod-spec fields and the rest of its workload resolver (RC-551), in `tools/scan/gke/central_service/pod_fields.py`: the agent container (the `rail.datrail.io/scan-agent-container` annotation the webhook also reads, else the first container that is neither the scan sidecar nor rail-proxy, with a note when there was a choice), the pod's revision, whether it has a sidecar, `agent_type` from the `rail.datrail.io/agent-type` label for a workload with no sidecar, and `image_digest`, `mounts`, `permissions`, `declared_ports`, `services_exposing_agent` and `sandbox_network_policy` over one revision's Ready pods, built with evidence_bundle's helpers. A revision whose pods run different digests is PARTIAL listing them; a NetworkPolicy's podSelector is evaluated with every matchExpressions operator, and one that can't be evaluated makes the field PARTIAL naming the policy. Tested on research phase 15's pods from gke-test, gke-auto and gke-sandbox, with their env values left out, against central_v3.py's output. Nothing sends these yet: gke-scan's bundle comes with RC-555. No change to any bundle.
- The v1 schema accepts gke-scan's fields (RC-552): `egress_containment` gains a Kubernetes shape, told apart from Docker's by `network_mode`, and the enforcer `kubernetes_network_policy`, and `declared_ports` and `services_exposing_agent` get published value shapes (`$defs.declared_ports_value`, `$defs.services_exposing_agent_value`), which v2 checks in code. `egress_containment.classify_kubernetes` gives a pod's level from the NetworkPolicies that select it and whether anetd or calico-node enforces them (`central_service/enforcement.py`, once per interval: a DaemonSet counts only with every scheduled pod Ready, and is unknown otherwise): `host_network`, `open` (no restricting policy, an allow-all one, no enforcement, or some ports open to any address, a `/0` ipBlock however it's written), or `allow_list_enforced`; PARTIAL at `open` when enforcement couldn't be checked for a policy that would otherwise restrict egress, or a selector couldn't be evaluated. The schema walker checks `maximum`. Additive: every existing bundle still passes, and the scanner's own output doesn't change, so no rule pack bump.
- The harness reader reads Claude Code on native Windows, with its version (#162, #164): the open flags work without `O_NONBLOCK`, a drive path is read as the working directory, `USERPROFILE` is home, Claude Code's project is found with either slash and either drive-letter case, and its version comes from npm under `%APPDATA%`, the desktop app's own copy, or the native installer. Nothing changes on Linux, so no rule pack bump.

### Changed

- **Rule pack 18:** the webhook gives the sidecar every volume an agent's files are on (RC-549). The `rail.datrail.io/scan-config-path` annotation takes several comma-separated paths (`/data/openclaw,/root/.openclaw`, `/root/.claude,/workspace`), and the chart's `sidecar.configPath` may be a list: each is its own `--config-path`, the agent's volume mounts holding any of them are mounted read-only once each, and a warning names the path it is about. One path behaves as before. An OpenClaw agent with `openclaw.json` apart from its state, or a Claude Code agent with its project on its own volume, no longer reads the other volume's fields `BLIND`.
- **Rule pack 18:** `framework_identity` in pod and docker mode reads Python's or Node's version from the interpreter the agent's process runs when no `PYTHON_VERSION` or `NODE_VERSION` says it (RC-549): a venv's `pyvenv.cfg` beside the interpreter the command line starts (pod mode only; a docker scan has no command line), else a version in the executable's path (a standalone build's `python-3.14.9+.../bin/python3.14`), else `python3.14`'s own name. Read, never run; a variable still wins. An image that ships its own interpreter (Hermes) gets it `ANSWERED` rather than `BLIND`.

### Fixed

- **Rule pack 18:** pod mode reads the files of an agent image whose layers report their own device (RC-549): on GKE image streaming (Autopilot's default for Artifact Registry images) and under gVisor (GKE Sandbox), a file from a lower layer reports that layer's `st_dev`, and RC-509's guard took it for another filesystem, so Claude Code's `harness_identity` read `BLIND` and OpenClaw's version was missing from `framework_identity`. A file or link whose `st_dev` differs is now the root's when the agent's `/proc/<pid>/mountinfo` lists no mount at its path; directories must still share the root's `st_dev`, and volumes, single-file mounts (`subPath`, `/etc/hosts`) and the pod's `/proc` are still refused. Without a readable mountinfo the guard compares `st_dev` alone, as before.

## [v0.1.0-m19] - 2026-11-22

**Rule pack 17** (was 16 since v0.1.0-m18). A baseline locked on pack 16 reads `CONTRACT_MISMATCH` until it is re-locked.

### Added

- **Rule pack 17:** `mcp_servers_observed`, in pod mode (RC-545): the MCP servers the agent called and which of their tools, `[{"name", "tools_called": [tool, ...]}]`, from the tool names the harness profile reads for `tool_names`: names only, and a floor, not a count, so an agent that keeps calling the same tools reads the same on every scan. A call is a server's when its name matches the profile's pattern (OpenClaw's `<server>__<tool>`, Claude Code's `mcp__<server>__<tool>`) with a server `mcp_servers_declared` names; Claude Code's `mcp__` prefix is only for MCP tools, so a server no config declares counts too, under the name Claude Code spells (a plugin's server is `plugin_<plugin>_<server>`), and the note lists it. No endpoint: a transcript names the tool, not the address called. Built-in tools are left out. Transcripts with no MCP call give `ABSENT`, as `tool_names` does with no tool calls; some left unread give `PARTIAL` as `tool_names` does; none readable gives `BLIND` with `NO_SOURCE_ACCESS` in place of the AgentSight placeholder; a harness without a profile gives `BLIND` with `UNKNOWN_HARNESS`. Self and docker scans are unchanged.
- The scan-sidecar image and the `railmon-gke` chart (RC-518). `Dockerfile.scan-sidecar` builds a slim image with Python and `tools/scan` only (no collector, AgentSight, Docker CLI, OpenShell, curl, openssl or pip) that runs as any UID with a read-only root filesystem and no capabilities; CI builds and tests it on amd64 and arm64, and a release tag pushes it to Artifact Registry. Its entrypoint offers `scan`, `gke-scan` and `scan-webhook`. `railmon scan-webhook`, a mutating admission webhook, adds the sidecar to pods labeled `rail.datrail.io/scan=true` in enrolled namespaces (failurePolicy Ignore; it always allows the pod), as a native sidecar, with the agent's config volume read-only at the same path, the downward API, a projected token (audience `gke-scan`, 3600 seconds), `shareProcessNamespace`, the agent's UID and GID, and `RAIL_SANDBOX_TYPE` `gvisor` when the pod's `runtimeClassName` is `gvisor`, else `kubernetes`. Beside a root agent the sidecar gets the agent container's own capabilities, since Linux won't let a process with fewer read a root agent's environment or root; beside any other it has none. What the webhook had to guess is kept on the pod in `rail.datrail.io/scan-sidecar-warnings`. `--collect-system-prompt` (`RAIL_COLLECT_SYSTEM_PROMPT`, the chart's `sidecar.collectSystemPrompt`) puts the system prompt files' text in `system_prompt_text` in pod mode; it is off by default, as before. The chart (`deploy/helm/railmon-gke`) holds the one sidecar spec, the webhook, gke-scan with its RBAC, the CA both trust (kept across upgrades, or given as `tls.ca` for `helm template` and Argo CD; gke-scan and the webhook load a renewed certificate without a restart), and the NetworkPolicies: agent pods may reach only gke-scan and DNS (kube-dns and `169.254.20.10/32`), and gke-scan accepts only labeled pods and reaches only Rail Center, the Kubernetes API, DNS, the metadata server and the spec targets; `networkPolicy.agentEgress.extraEgress` adds the agent's own destinations. The Artifact Registry push is skipped, with a warning, until `SCAN_SIDECAR_IMAGE` is set. Bundles are unchanged unless `--collect-system-prompt` is given.
- `railmon gke-scan`, the central GKE service (one per cluster in `rail-system`), starting with the sidecar intake: `POST /v1/agents/register` over HTTPS takes a scan sidecar's bundle, checks its projected token with a TokenReview (audience `gke-scan`), then that the bundle is v1, at most 4 MB, filed under this cluster's `host_id`, the token's namespace and pod UID, and the pod's own workload, with each owner it names read from the API and checked (UID, selector, up to the Deployment, Rollout or CronJob), from a pod that still exists labeled `rail.datrail.io/scan=true`, with one bundle per pod at a time and no `?agent_key=` (which would let a pod file its bundle under another agent's key), and relays the same bytes to Rail Center with `X-Rail-Source: sidecar` and `X-Rail-Pod-UID` under gke-scan's own credential. A bundle that fails a check is refused with 401, 403, 409, 411, 413 or 422 and never relayed. Rail Center's answer passes back as is, except that 401, 403, 5xx or no answer becomes 503 for the sidecar to retry. Bundles are unchanged (RC-515).

### Changed

- **Rule pack 17:** `tool_names` reads every transcript it can (RC-530). OpenClaw's profile reads the events OpenClaw 2026.10.8 compresses into `event_zstd` (any event of 1 KB or more, with `event_json` NULL), with the standard library's `compression.zstd` (Python 3.14+; the image and CI run 3.15), names only as before: one event may decompress to at most 4 MB and a database's events to 64 MB within its 5-second deadline, and a frame that doesn't decompress, passes the cap or can't be read on an older Python counts as unparsed (`PARTIAL`, `PARSE_FAILED`) while the rest still count. The shared reader and Claude Code's profile read the newest transcripts first when there are more than `TRANSCRIPT_MAX_FILES` (50), by modification time, and report `tool_names` `PARTIAL` with `SIZE_CAP_EXCEEDED` and how many were read, where they were `ANSWERED` from an arbitrary 50 before; with transcripts left unread, none found is an empty floor, not `ABSENT`. An OpenClaw 2026.10.8 agent's names in `event_zstd` now count, so its `tool_names` can move from `PARTIAL` (`PARSE_FAILED`) to `ANSWERED`. An OpenClaw 2026.9.2 agent, and a Claude Code or generic-reader agent with 50 transcripts or fewer, read as before. A baseline locked on pack 16 reads `CONTRACT_MISMATCH` until it is re-locked.
- Pod mode's code moved from `tools/scan/gke/` to `tools/scan/gke/sidecar/`, beside gke-scan's in `tools/scan/gke/central_service/`. Behavior and bundles are unchanged (RC-515).

## [v0.1.0-m18] - 2026-11-19

**Rule pack 16** (was 15 since v0.1.0-m17). A baseline locked on pack 14 or 15 reads `CONTRACT_MISMATCH` until it is re-locked.

### Added

- Pod mode's reporter retries safely: a post to gke-scan that gets 429, a 5xx or no answer is retried 5 seconds later, doubling with ±20% jitter up to 5 minutes and never sooner than a `Retry-After` gke-scan passes on, in the background of an `--interval` sidecar. Only the latest bundle waits: a newer scan's bundle takes its place and its time. 401, 403, 409, 413, 422 and any other answer are final for that bundle and not resent. The post's timeout is 30 seconds. `--center-ca-file` (`RAIL_CENTER_CA_FILE`) trusts a PEM CA, such as the chart's for gke-scan, beside the system store for the `--center-url` host only; the MCP and spec probes, RailDash and the metadata server keep the system store. Self and docker scans make one attempt as before. Bundles are unchanged. ([#153](https://github.com/datrail/railmon/pull/153))
- `asp_redaction`, RailMon's URL redaction rule in the `asp_spelling` package, so Rail Center's capture plan and the proxy match on the redacted path with the rule RailMon applies instead of re-implementing it. Bundles are unchanged ([#140](https://github.com/datrail/railmon/pull/140)).
- **Rule pack 16:** OpenClaw's harness profile, the first to ship: in pod mode an OpenClaw agent's `harness_identity`, `model_name`, `llm_provider`, `inference_endpoint`, `mcp_servers_declared`, `tool_allow_deny`, `approval_policy`, `tool_names`, `system_prompt_present` and `skills_inventory` are read from its own files (`openclaw.json`, its package, its state and transcript databases, its workspace), in the folder OpenClaw itself picks for `--profile`, `--dev`, `OPENCLAW_HOME` or `OPENCLAW_STATE_DIR`. Self and docker scans are unchanged ([#141](https://github.com/datrail/railmon/pull/141)).
- Claude Code's harness profile, in the same rule pack 16 as OpenClaw's: in pod mode a Claude Code agent's harness fields are read from its managed, project, local and user settings (in Claude Code's own precedence, `managed-settings.d` drop-ins first), `~/.claude.json`, its project's `.mcp.json`, its npm package or native install, its transcripts and its `CLAUDE.md` and skills, wherever `CLAUDE_CONFIG_DIR` and the agent's working directory put them. A project's allow rules are reported as ignored until its workspace is trusted, as Claude Code ignores them. Pod mode now reads the agent's working directory (`/proc/<pid>/cwd`), to find files only. Self and docker scans are unchanged ([#144](https://github.com/datrail/railmon/pull/144)).
- **Rule pack 16:** `tool_schemas`, every MCP tool's input schema and annotations with key-shaped strings redacted (`record_tool_schema`, `redact_json`), capped at 8 KiB a tool and 256 KiB in all. A server that needs a credential is `BLIND` or `PARTIAL` with `PRIVATE_STORE`; an oversized schema is `PARTIAL` with `SIZE_CAP_EXCEEDED`. In pod mode the MCP probe drops the agent's MCP headers, so the sidecar sends no credential ([#143](https://github.com/datrail/railmon/pull/143)).
- **Rule pack 16:** `tool_schemas` keeps one entry per server and source: a server named in both `./.mcp.json` and `~/.mcp.json` is two copies, each with its own tools, and none are merged. Each entry says where it was read from (`source`, now the config's path with `HOME` as `~`, and `source_kind`: `file`, `environment` or `harness_profile`). Each tool carries its server's `description` and `schema_sha256`, which RailDash's captured-traffic hash matches when nothing was redacted. A description cut for size is marked with `description_omitted`. `skills_inventory` is unchanged ([#150](https://github.com/datrail/railmon/pull/150)).
- **Rule pack 16:** `http_operations`, in pod mode: each MCP server's origin is asked, without credentials, for `/openapi.json`, `/v3/api-docs`, `/swagger.json` and `/api-docs`, then the same under the path the MCP server is mounted at (http and https only, same-origin redirects only, up to 4 MB; a server whose URL carries a credential is not a destination), and each spec operation's method, path, operationId and content types are kept. A destination that answers 401 or 403 is `BLIND` or `PARTIAL` with `PRIVATE_STORE`; a spec over 4 MB is `PARTIAL` with `SIZE_CAP_EXCEEDED`. Pod mode now runs its MCP and spec probes 4 at a time and gives the scan 60 seconds: a probe still out then is reported `BLIND` for that server alone (`deadline_exceeded`), and the rest of the bundle is still built. Self and docker scans report `http_operations` `BLIND`, `NOT_COLLECTED_BY_PACK`, and probe as before. `tool_schemas` and `skills_inventory` also redact a credential by its name, not only by a vendor key's shape (a `password`, `pwd`, `api_key`, `authorization` or `cookie` property's defaults, examples, const and enum; any value under such a key in sample data), a URL's credential whatever its scheme or port, and an HTTP auth scheme's (`Bearer …`, `Basic …`); and an MCP response is bounded by JSON elements as well as bytes ([#151](https://github.com/datrail/railmon/pull/151)).
- In pod mode `tool_schemas` and `skills_inventory` probe the MCP servers the agent's harness profile declares: OpenClaw's `openclaw.json`, and Claude Code's user, project and local scopes, or `managed-mcp.json` alone when it exists. Each server is asked once, without credentials: a URL carrying one isn't asked, and the server is `auth_refused`. `tool_schemas` is `BLIND`, not `ABSENT`, when the profile couldn't read the MCP config (RC-531) ([#143](https://github.com/datrail/railmon/pull/143)).
- A generic reader for any other harness, in the same rule pack 16: in pod mode an agent no harness profile matches gets `mcp_servers_declared`, `model_name`, `llm_provider`, `inference_endpoint`, `tool_allow_deny`, `approval_policy` and `system_prompt_present` from what any harness may use (`.mcp.json`, `AGENTS.md`, `*_MODEL` and `*_BASE_URL` variables, and model-like and permission-named keys in the top-level `*.json` under `--config-path`). Every harness field it can't fill is `BLIND` with `UNKNOWN_HARNESS` instead of `ABSENT`, and `tool_schemas` is `BLIND`, not `ABSENT`, when there is no MCP config. Self and docker scans are unchanged ([#147](https://github.com/datrail/railmon/pull/147)).
- Pod mode's watcher: with `--interval`, the sidecar hashes the sources the agent's harness profile names every 10 seconds (transcripts by file list only) and scans once nothing has changed for 5 seconds, or 60 seconds after a change that never settles, one scan at a time with one more queued for a change during it; the interval still rescans. One poll reads at most 64 MiB and 5,000 files in all, and the transcript file lists have 5,000 of their own. An OpenClaw agent's first scan waits for `openclaw.json` and `agents/main/`, up to 300 seconds, then scans with what is missing `BLIND`; any other harness is scanned as soon as its process is found. SIGTERM abandons a scan in progress, writing and sending nothing for it, and gives a bundle in flight 5 seconds. Each scan writes the time to a health file (`RAIL_HEALTH_FILE`, default `/tmp/railmon-health.json`), and `railmon scan --health-check`, for the exec liveness probe, fails when it is older than two intervals, or, before the first scan, once the startup waits (for the agent, then RailDash) and two intervals are over. Bundles are unchanged ([#152](https://github.com/datrail/railmon/pull/152)).

### Changed

- **Rule pack 16:** `railmon scan --mode docker` runs nothing in the agent's container, so it needs no write access to Docker: inspect is the only Docker call (a read-only Docker API proxy is enough). What `docker exec` printed is read from inspect and from the container's own files through `/proc/<pid>/root`, which needs `pid: host` and `cap_add: [SYS_PTRACE]` on the scan's container. Runtime versions come from build stamps and the image's `NODE_VERSION`/`PYTHON_VERSION` instead of `--version`, so a Python without `PYTHON_VERSION` is no longer listed, the scan's own `sh`/`id`/`env` no longer appear in `observed_file_access`, and `system_info.uname` names the image's machine (from the ELF header of the container's own `/bin/sh`), as `uname -m` in an emulated container did ([#142](https://github.com/datrail/railmon/pull/142)).
- **Rule pack 16:** the runtimes read from an agent's files, in docker and pod mode, include Claude Code (its npm package, or the native installer's `versions/<version>` file the `claude` on PATH links to), as `<version> (Claude Code)`. A pod-mode scan of a Claude Code agent gains `claude` in `framework_identity`, and `system_info.runtime` names it ([#142](https://github.com/datrail/railmon/pull/142)).
- **Rule pack 16:** in `observed_listeners` and `observed_ingress_peers`, when `railmon listen` follows a container (`RAIL_LISTEN_CONTAINER`, as the stack runs it), a listener or peer from AgentSight's process probe is named for its process (its main thread's name, as the snapshot of already-open sockets is), not for the thread that bound or accepted it. An agent whose runtime names its threads (Python from 3.14, the JVM) no longer reports a peer accepted on a worker as `Thread-1 (serve`; one whose threads share the process's name is unchanged ([#149](https://github.com/datrail/railmon/pull/149)).
- Dependency updates: zstd 0.14.4, with upstream's memory-safety fixes ([#146](https://github.com/datrail/railmon/pull/146)).
- The image and CI run Python 3.15 (was 3.13) ([#149](https://github.com/datrail/railmon/pull/149)).
- An `--interval` scan that delivers to RailDash waits up to 120 s for RailDash to answer before its first scan, so after a reboot, when both start together, the log says RailDash isn't up yet instead of reporting a failed delivery. Bundles are unchanged ([#148](https://github.com/datrail/railmon/pull/148)).
- OpenClaw's harness profile also matches a process named `openclaw-gateway`, as OpenClaw 2026.9.2's gateway names itself in `/proc/<pid>/cmdline`. Before, a running OpenClaw gateway matched no profile in pod mode and was read by the generic reader ([#152](https://github.com/datrail/railmon/pull/152)).

## [v0.1.0-m17] - 2026-11-16

**Rule pack 15** (was 14 since v0.1.0-m15). A baseline locked on pack 14 reads `CONTRACT_MISMATCH` until it is re-locked.

### Added

- `railmon scan --mode pod` runs the scanner as a sidecar in a Kubernetes pod and names the agent from the downward API ([#122](https://github.com/datrail/railmon/pull/122)).
- Pod mode reads the agent's own process, found again after a restart, instead of the sidecar's ([#123](https://github.com/datrail/railmon/pull/123)).
- `asp_spelling`, a standard-library package holding the one ASP value spelling RailDash and Rail Center both read ([#118](https://github.com/datrail/railmon/pull/118)).
- `asp_normalize`, one normalization from an evidence bundle (v1 or v2) to each agent's attributes ([#119](https://github.com/datrail/railmon/pull/119)).
- `asp_normalize.unreached_server`, so a comparison of `skills_inventory` items skips the placeholder for an MCP server RailMon could not reach instead of reading an outage as a new tool. Normalized maps are unchanged ([#138](https://github.com/datrail/railmon/pull/138)).
- One harness reader (`tools/scan/gke/harness/`) reads any agent harness's fields from a profile per harness ([#124](https://github.com/datrail/railmon/pull/124)).
- **Rule pack 15:** each MCP skill says whether its server was reached (`reachability`), why a tool's input schema was left out (`schema_omitted`) and when `tools/list` was cut short (`tools_truncated`); the v1 schema closes these values ([#126](https://github.com/datrail/railmon/pull/126)).

### Changed

- **Rule pack 15:** a `[redacted]` path segment only ever comes from redaction: `[` and `]` in a kept path segment are percent-encoded, so a consumer can rely on the marker ([#129](https://github.com/datrail/railmon/pull/129)).
- Each sensor names the capability, tracefs mount or Docker access it is missing, instead of pointing at the kernel or the agent's libssl ([#137](https://github.com/datrail/railmon/pull/137)).
- Dependency updates: base64 0.23, brotli 9.1, brotli-decompressor 6.3, sha2 0.11, zstd 0.14 and the cargo group ([#131](https://github.com/datrail/railmon/pull/131) – [#136](https://github.com/datrail/railmon/pull/136)).
- **Rule pack 15:** `tools/list` follows `nextCursor` for up to 20 pages and 200 tools, and a malformed MCP response marks that server unreachable instead of aborting the scan ([#126](https://github.com/datrail/railmon/pull/126)).
- A tag's GitHub Release notes open with the annotated tag's message ([#121](https://github.com/datrail/railmon/pull/121)).
- The Dockerfile's comment on the OpenShell CLI no longer says CI installs the same release ([#120](https://github.com/datrail/railmon/pull/120)).

## [v0.1.0-m16] - 2026-11-03

Rule pack 14 (unchanged).

### Changed

- The container release workflow creates the tag's GitHub Release ([#117](https://github.com/datrail/railmon/pull/117)).

### Security

- rustls 0.23.46, for four advisories ([#116](https://github.com/datrail/railmon/pull/116)).

## [v0.1.0-m15] - 2026-10-29

### Added

- `egress_containment` carries an OpenShell sandbox's allow-list, read from OpenShell by `railmon openshell` ([#115](https://github.com/datrail/railmon/pull/115)).

### Changed

- **Rule pack 14.** A crowded group of written files is listed as `<dir>/*.<ext>`, so a write isn't lost to the list cap; OpenShell placeholders are classified as references ([#113](https://github.com/datrail/railmon/pull/113)).
- Skills name their MCP server and say whether they are a tool or a server; a probed tool keeps its `inputSchema` and annotations ([#114](https://github.com/datrail/railmon/pull/114)).
- A keyed target's tap follows its uid and process tree, not one session ([#111](https://github.com/datrail/railmon/pull/111)).
- CONTRIBUTING documents the required `rail-review` status ([#112](https://github.com/datrail/railmon/pull/112)).

## [v0.1.0-m14] - 2026-10-27

### Fixed

- `railmon collect` follows the container's process tree, not one session, so a real OpenClaw agent's calls are captured ([#110](https://github.com/datrail/railmon/pull/110)).

## [v0.1.0-m13] - 2026-10-24

### Fixed

- An agent switched to a new target starts on a fresh listen and files file ([#109](https://github.com/datrail/railmon/pull/109)).

## [v0.1.0-m12] - 2026-10-24

### Fixed

- A streamed reply whose connection closed between chunks is recorded and paired with its request ([#108](https://github.com/datrail/railmon/pull/108)).

## [v0.1.0-m11] - 2026-10-24

### Changed

- The image's OpenShell CLI is 0.1.5 ([#107](https://github.com/datrail/railmon/pull/107)).

### Fixed

- An OpenShell L7 denial's port comes from its URL's scheme ([#107](https://github.com/datrail/railmon/pull/107)).

## [v0.1.0-m10] - 2026-10-24

### Added

- `railmon openshell` posts an OpenShell sandbox's policy and its supervisor's denials to RailDash ([#106](https://github.com/datrail/railmon/pull/106)).

## [v0.1.0-m9] - 2026-10-24

### Added

- Follow an OpenShell sandbox by name, `openshell:<sandbox>` ([#105](https://github.com/datrail/railmon/pull/105)).

## [v0.1.0-m8] - 2026-10-24

Rule pack 13 (unchanged).

### Changed

- `railmon collect` pairs a reply with its request by AgentSight 1.0.35's `http_exchange_id` ([#104](https://github.com/datrail/railmon/pull/104)).

### Fixed

- RailDash's local token is passed as `--token=…` ([#103](https://github.com/datrail/railmon/pull/103)).

## [v0.1.0-m7] - 2026-10-23

### Changed

- **Rule pack 13.** `listen` and `files` run AgentSight v1.0.35's process probe by default; RailMon no longer carries its own eBPF probes ([#102](https://github.com/datrail/railmon/pull/102)).

## [v0.1.0-m6] - 2026-10-23

### Added

- AgentSight's process probe can feed the listen and files lines, opt-in ([#99](https://github.com/datrail/railmon/pull/99)).
- The demo agent declares its MCP server; the demo client opens a GET stream and ends its session ([#101](https://github.com/datrail/railmon/pull/101)).

### Changed

- **Rule pack 12.** The user is read from the image's `Config.User`, MCP allow lists are recorded, credential names are narrowed, and JSON is parsed strictly ([#98](https://github.com/datrail/railmon/pull/98)).
- A target manifest without agent keys fails closed with `MULTI_AGENT_KEY_REQUIRED` instead of sending an unkeyed v1 bundle ([#100](https://github.com/datrail/railmon/pull/100)).

## [v0.1.0-m5] - 2026-10-20

### Changed

- The release builds each architecture natively, without QEMU ([#92](https://github.com/datrail/railmon/pull/92)).
- The docs name Rail Center's register route, not its removed evidence-bundles route ([#95](https://github.com/datrail/railmon/pull/95)).
- The scan README says Rail Center's register answer carries no ticket ([#96](https://github.com/datrail/railmon/pull/96)).

### Fixed

- A compressed HTTP/1 reply is decoded before the parser reads it as text ([#94](https://github.com/datrail/railmon/pull/94)).

## [v0.1.0-m4] - 2026-10-13

### Added

- Emit ASP v1 deployment identity keys ([#19](https://github.com/datrail/railmon/pull/19)).
- Capture multiple agents without collapsing their identities ([#21](https://github.com/datrail/railmon/pull/21)).
- Probe each MCP server's `tools/list` instead of synthesizing one skill ([#22](https://github.com/datrail/railmon/pull/22)).
- Deliver evidence bundles to RailDash and scan on an interval ([#24](https://github.com/datrail/railmon/pull/24)).
- Send `X-RailDash-Token` with evidence-bundle delivery ([#25](https://github.com/datrail/railmon/pull/25)).
- Discover MCP servers declared through environment variables ([#26](https://github.com/datrail/railmon/pull/26)).
- Publish the evidence bundle v2 schema with its own fixtures ([#27](https://github.com/datrail/railmon/pull/27)).
- Run agent-scoped scanning and registration once per agent key ([#30](https://github.com/datrail/railmon/pull/30)).
- Emit and validate evidence bundle v2 ([#31](https://github.com/datrail/railmon/pull/31)).
- Resolve non-delegated cgroup locators to a process incarnation ([#33](https://github.com/datrail/railmon/pull/33)).
- Capture, log and expose `RAIL_AGENT_KEY` as a diagnostic hint ([#34](https://github.com/datrail/railmon/pull/34)).
- Restart a target's tap safely across process exit and PID reuse ([#35](https://github.com/datrail/railmon/pull/35)).
- Judge an unsigned x-rail ticket against the process target ([#36](https://github.com/datrail/railmon/pull/36)).
- The image ships the v2 bundle schema ([#38](https://github.com/datrail/railmon/pull/38)).
- Document multi-agent manifest authoring, reporting, diagnosis and rollback ([#39](https://github.com/datrail/railmon/pull/39)).
- Scanner registration takes a token file and the `gcp` mode ([#48](https://github.com/datrail/railmon/pull/48)).
- **Rule pack 2.** Listening sockets fold into observed reach as a drift signal ([#49](https://github.com/datrail/railmon/pull/49)).
- The image ships listensnoop as `railmon listen` ([#50](https://github.com/datrail/railmon/pull/50)).
- **Rule pack 3.** Accepted peers fold into the bundle as `observed_ingress_peers` ([#51](https://github.com/datrail/railmon/pull/51)).
- **Rule pack 4.** filesnoop's file opens fold into the bundle as `observed_file_access` ([#58](https://github.com/datrail/railmon/pull/58)).
- The v1 schema publishes `observed_file_access`'s value shape ([#59](https://github.com/datrail/railmon/pull/59)).
- Evidence bundle v2 attributes may carry an optional `window` member ([#64](https://github.com/datrail/railmon/pull/64)), and the six window-bounded lists emit it ([#65](https://github.com/datrail/railmon/pull/65)).
- Record the sockets the agent was already listening on when listen attached ([#67](https://github.com/datrail/railmon/pull/67)).
- `railmon collect` follows a container: its TLS library, its process session and its restarts ([#72](https://github.com/datrail/railmon/pull/72)).
- **Rule pack 8.** The evidence bundle carries every field the registration payload does ([#74](https://github.com/datrail/railmon/pull/74)).
- **Rule pack 9.** The bundle carries dynamic agent data, and the schema publishes which attributes are dynamic ([#76](https://github.com/datrail/railmon/pull/76)).
- Send Rail Center the evidence bundle on `/v1/agents/register` ([#79](https://github.com/datrail/railmon/pull/79)).
- Send RailDash's write token with every capture, and a heartbeat while a tap is attached ([#82](https://github.com/datrail/railmon/pull/82)).
- The demo agent has an MCP server, reads through it, and can upload on demand ([#85](https://github.com/datrail/railmon/pull/85)).
- `demo_mcp_call.py --big N` measures the capture past its 1 MiB bound ([#86](https://github.com/datrail/railmon/pull/86)).
- Capture an agent in an OpenShell sandbox: the collector finds it, and runc's per-exec procfs paths fold ([#87](https://github.com/datrail/railmon/pull/87)).
- **Rule pack 11.** The bundle says whether the agent's egress is contained (`egress_containment`) ([#88](https://github.com/datrail/railmon/pull/88)).
- The arm64 image installs AgentSight's aarch64 build ([#90](https://github.com/datrail/railmon/pull/90)).

### Changed

- Align the evidence source schema ([#20](https://github.com/datrail/railmon/pull/20)).
- One canonical evidence-bundle schema, walked rather than re-coded by hand ([#23](https://github.com/datrail/railmon/pull/23)).
- RailScan-era names move to RailMon's; the old ones keep working ([#53](https://github.com/datrail/railmon/pull/53)).
- `railmon forward` sends interactions in Rail Center's batch envelope ([#56](https://github.com/datrail/railmon/pull/56)).
- Take agentsight-capture 1.0.34, which drops hpack 0.3 for loona-hpack ([#62](https://github.com/datrail/railmon/pull/62)).
- The image pins the AgentSight release it downloads and checks its SHA-256 ([#83](https://github.com/datrail/railmon/pull/83)).
- **Rule pack 5.** Randomly named temp files fold in observed file access ([#60](https://github.com/datrail/railmon/pull/60)).
- **Rule pack 6.** `observed_destinations` reads `BLIND` when no AgentSight snapshot was given ([#61](https://github.com/datrail/railmon/pull/61)).
- **Rule pack 7.** `observed_file_access` folds `/proc/<pid>` paths to `/proc/*/` ([#69](https://github.com/datrail/railmon/pull/69)).
- Each distinct file open is appended once, so an always-on `files.jsonl` stays bounded ([#68](https://github.com/datrail/railmon/pull/68)).
- **Rule pack 10.** Python bytecode-cache writes fold into `<dir>/__pycache__/*.pyc` ([#84](https://github.com/datrail/railmon/pull/84)).
- `RAIL_AUTH_MODE` applies to the collector's webhook and `railmon forward` ([#47](https://github.com/datrail/railmon/pull/47)).
- The skills scanner does not register with Rail Center ([#80](https://github.com/datrail/railmon/pull/80)).
- Point a new user at datrail-project first ([#66](https://github.com/datrail/railmon/pull/66)); the README's opening says what RailMon does today ([#91](https://github.com/datrail/railmon/pull/91)).
- Correct the public docs and drop internal references ([#55](https://github.com/datrail/railmon/pull/55)); fix documentation drift and remove duplicate code, no behaviour change ([#77](https://github.com/datrail/railmon/pull/77)); the scan README states where the bundle goes ([#73](https://github.com/datrail/railmon/pull/73)).
- CI and releases run on `ubuntu-26.04` by name ([#46](https://github.com/datrail/railmon/pull/46)); workflow actions move to their Node 24 majors ([#63](https://github.com/datrail/railmon/pull/63)).
- CI runs the RailMon and RailDash images together ([#44](https://github.com/datrail/railmon/pull/44)), with acceptance against the built image: fail-closed and single-agent cases ([#41](https://github.com/datrail/railmon/pull/41)), stricter fail-closed evidence checks ([#42](https://github.com/datrail/railmon/pull/42)) and stale PID reuse ([#43](https://github.com/datrail/railmon/pull/43)); an end-to-end check that RailDash locks a multi-agent baseline and reports a stopped agent as drift on that agent ([#52](https://github.com/datrail/railmon/pull/52)); tests for target-manifest validation and ownership ([#28](https://github.com/datrail/railmon/pull/28)) and for owner-only keyed artifacts that keep no ticket ([#32](https://github.com/datrail/railmon/pull/32)).

### Fixed

- One bad target no longer aborts a whole multi-agent run ([#29](https://github.com/datrail/railmon/pull/29)).
- An analyzer panic on captured traffic is contained to its own tap ([#37](https://github.com/datrail/railmon/pull/37)).
- Shut down cleanly on SIGTERM, not only SIGINT ([#40](https://github.com/datrail/railmon/pull/40)).
- A colliding process is captured as ambiguous instead of left untapped ([#45](https://github.com/datrail/railmon/pull/45)).
- A scan fails on an invalid bundle, config is documented, and interval scans no longer pile up ASPs ([#54](https://github.com/datrail/railmon/pull/54)).
- The interval PID-reuse test replaces only the scanner's sleep ([#57](https://github.com/datrail/railmon/pull/57)).
- A request whose response never pairs is forwarded as incomplete, with a count ([#71](https://github.com/datrail/railmon/pull/71)).
- A Node agent's reads on other connections stay out of a streamed reply ([#75](https://github.com/datrail/railmon/pull/75)).
- Run as a script, the scanner catches the `ScannerError` its helpers raise ([#78](https://github.com/datrail/railmon/pull/78)).
- `egress_containment`'s `via` and `network_mode` are strings or null ([#89](https://github.com/datrail/railmon/pull/89)).

### Security

- rustls 0.23.45, for a TLS 1.3 handshake advisory ([#81](https://github.com/datrail/railmon/pull/81)).

## [v0.1.0-m3] - 2026-09-15

### Added

- **Rule pack 1.** Emit the v1 evidence bundle the published schema accepts; `rule_pack_version` starts at 1 ([#17](https://github.com/datrail/railmon/pull/17)).

### Changed

- Evidence credential classes align with the schema ([#18](https://github.com/datrail/railmon/pull/18)).

## [v0.1.0-m2] - 2026-09-01

The initial public release, commit `45c58a8`. The work merged before it
(PRs #2 to #16) is squashed into that one commit.

Note: the `v0.1.0` tag points at the same commit `45c58a8`. It is a stray
tag, not a release; the milestone is `v0.1.0-m2`.

[v0.1.0-m26]: https://github.com/datrail/railmon/compare/v0.1.0-m25...v0.1.0-m26
[v0.1.0-m25]: https://github.com/datrail/railmon/compare/v0.1.0-m24...v0.1.0-m25
[v0.1.0-m24]: https://github.com/datrail/railmon/compare/v0.1.0-m23...v0.1.0-m24
[v0.1.0-m23]: https://github.com/datrail/railmon/compare/v0.1.0-m22...v0.1.0-m23
[v0.1.0-m22]: https://github.com/datrail/railmon/compare/v0.1.0-m21...v0.1.0-m22
[v0.1.0-m21]: https://github.com/datrail/railmon/compare/v0.1.0-m20...v0.1.0-m21
[v0.1.0-m20]: https://github.com/datrail/railmon/compare/v0.1.0-m19...v0.1.0-m20
[v0.1.0-m19]: https://github.com/datrail/railmon/compare/v0.1.0-m18...v0.1.0-m19
[v0.1.0-m18]: https://github.com/datrail/railmon/compare/v0.1.0-m17...v0.1.0-m18
[v0.1.0-m17]: https://github.com/datrail/railmon/compare/v0.1.0-m16...v0.1.0-m17
[v0.1.0-m16]: https://github.com/datrail/railmon/compare/v0.1.0-m15...v0.1.0-m16
[v0.1.0-m15]: https://github.com/datrail/railmon/compare/v0.1.0-m14...v0.1.0-m15
[v0.1.0-m14]: https://github.com/datrail/railmon/compare/v0.1.0-m13...v0.1.0-m14
[v0.1.0-m13]: https://github.com/datrail/railmon/compare/v0.1.0-m12...v0.1.0-m13
[v0.1.0-m12]: https://github.com/datrail/railmon/compare/v0.1.0-m11...v0.1.0-m12
[v0.1.0-m11]: https://github.com/datrail/railmon/compare/v0.1.0-m10...v0.1.0-m11
[v0.1.0-m10]: https://github.com/datrail/railmon/compare/v0.1.0-m9...v0.1.0-m10
[v0.1.0-m9]: https://github.com/datrail/railmon/compare/v0.1.0-m8...v0.1.0-m9
[v0.1.0-m8]: https://github.com/datrail/railmon/compare/v0.1.0-m7...v0.1.0-m8
[v0.1.0-m7]: https://github.com/datrail/railmon/compare/v0.1.0-m6...v0.1.0-m7
[v0.1.0-m6]: https://github.com/datrail/railmon/compare/v0.1.0-m5...v0.1.0-m6
[v0.1.0-m5]: https://github.com/datrail/railmon/compare/v0.1.0-m4...v0.1.0-m5
[v0.1.0-m4]: https://github.com/datrail/railmon/compare/v0.1.0-m3...v0.1.0-m4
[v0.1.0-m3]: https://github.com/datrail/railmon/compare/v0.1.0-m2...v0.1.0-m3
[v0.1.0-m2]: https://github.com/datrail/railmon/releases/tag/v0.1.0-m2
