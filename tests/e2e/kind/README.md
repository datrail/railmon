# e2e on kind

DR-343's E1 (scanner half) and E3 (scanner half), the kind suite RC-558 plans.
Five workload cases (a Deployment with 2 replicas, a StatefulSet, a bare pod, a
ReplicaSet with no Deployment, a CronJob), each twice: with the scan sidecar
written out by hand (`manual/`) and labelled only, for the webhook
(`labelled/`). WireMock stands in for Rail Center. Beside them, `modes.py`'s mock agents,
one per mode the scanner has to tell apart (a full OpenClaw, skills and no MCP
server, no declared policy, a config that doesn't parse, an agent no profile
knows, Claude Code, and five MCP servers: answering, locked, spec only,
unreachable, a key in the URL), each checked field by field against the
statuses, reasons and values it must produce. `mock_mcp.py` is the MCP server.
`scan_kind_e2e.py` says what is checked.

```sh
tests/e2e/kind/up.sh
python3 tests/e2e/kind/scan_kind_e2e.py
tests/e2e/kind/down.sh
```

Needs Docker, kind, kubectl and helm. CI runs it on amd64 (`ci.yml`,
`scan-sidecar` job).

| File | What it is |
|---|---|
| `workloads.py` | the five cases; `python3 workloads.py` writes `labelled/` |
| `render_manual.py` | writes `manual/` from `sidecar-spec.json` with the webhook's own patch |
| `sidecar-spec.json` | the chart's sidecar spec for `values.yaml`; `up.sh` refuses to run when it no longer matches |
| `values.yaml` | railmon-gke on kind: `clusterName` kind-e2e, WireMock as `centerUrl`, bearer auth, a 20-second sidecar interval |
| `wiremock.yaml` | Rail Center's stand-in: registrations accepted only with the test token |
| `test-token` | that token, a fixed value that is no credential |
| `modes.py` | the mock agents and the fields each must produce; `python3 modes.py` prints their manifests, `--materialize DIR` their files |
| `mock_mcp.py` | the mock MCP server, one behaviour per port, with a journal of what it was sent; runs in rail-test from the scan image |
| `agent-config.yaml` | the stub agents' OpenClaw config, the fixture `scan_sidecar_acceptance.py` uses |

## Adding a mode

Add it to `modes.py`'s `MODES`: the agent's command name, its files by mount
path, `expect`, the in-pod fields it drives, and `values`, checks of what was
extracted. An MCP server goes through `mock_mcp.py`'s Services, never a name
kind may or may not resolve. Check `expect` and `values` against the scanner
before relying on them: `python3 mock_mcp.py` serves on 127.0.0.1, and
`python3 modes.py --materialize DIR --mcp-base http://127.0.0.1` writes the
files a local `railmon scan --mode pod` can read, pointed at it.
