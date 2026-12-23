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
Three of the mock agents declare an MCP server outside the cluster (RC-611,
RC-619): by a name outside the cluster's, over https under a CA only the
agent's `NODE_EXTRA_CA_CERTS` names. One is plug and play, one listed in
`gkeScan.externalMcpServers` by its image's digest (read from a mock
registry), and one reached only through the agent's `HTTPS_PROXY`.
`scan_kind_e2e.py` says what is checked.

```sh
tests/e2e/kind/up.sh
python3 tests/e2e/kind/scan_kind_e2e.py
tests/e2e/kind/down.sh
```

Needs Docker, kind, kubectl, helm and openssl. CI runs it on amd64 (`ci.yml`,
`scan-sidecar` job).

kind's network plugin enforces NetworkPolicy, and the chart's
`rail-scan-agent-egress` lets an enrolled pod reach only gke-scan and DNS:
`values.yaml` and `external-egress.yaml` add what the mock agents reach. The
chart has no setting for a registry's CA, so `up.sh` patches gke-scan's
`SSL_CERT_FILE` to the mock registry's.

| File | What it is |
|---|---|
| `workloads.py` | the five cases; `python3 workloads.py` writes `labelled/` |
| `render_manual.py` | writes `manual/` from `sidecar-spec.json` with the webhook's own patch |
| `sidecar-spec.json` | the chart's sidecar spec for `values.yaml`; `up.sh` refuses to run when it no longer matches |
| `values.yaml` | railmon-gke on kind: `clusterName` kind-e2e, WireMock as `centerUrl`, bearer auth, a 20-second sidecar interval |
| `wiremock.yaml` | Rail Center's stand-in: registrations accepted only with the test token |
| `test-token` | that token, a fixed value that is no credential |
| `modes.py` | the mock agents and the fields each must produce; `python3 modes.py` prints their manifests, `--materialize DIR` their files |
| `mock_mcp.py` | the mock MCP server, one behaviour per port, with a journal of what it was sent and from where; also the external servers' https port, a CONNECT-only proxy and the registry; runs in rail-test from the scan image |
| `mock_image.py` | the listed external server's image (its JavaScript, never run), built byte for byte the same; `python3 mock_image.py` prints the reference `values.yaml` must name |
| `certs.sh` | the test certificates, made fresh for each new cluster: the agents' CA, the registry's CA, and theirs |
| `coredns_hosts.py` | puts the external names in CoreDNS's Corefile, answered with mock_mcp's https Service |
| `external-egress.yaml` | the external agents' egress: straight to the server, or only to the proxy |
| `agent-config.yaml` | the stub agents' OpenClaw config, the fixture `scan_sidecar_acceptance.py` uses |

## Adding a mode

Add it to `modes.py`'s `MODES`: the agent's command name, its files by mount
path, `expect`, the in-pod fields it drives, and `values`, checks of what was
extracted. An MCP server goes through `mock_mcp.py`'s Services, never a name
kind may or may not resolve; `mcp-unreachable` and `unknown-harness` (whose
fixture server, `finretail-mcp-server`, doesn't resolve) use a name that never
does, on purpose. Check `expect` and `values` against the scanner before
relying on them: `python3 mock_mcp.py` serves on 127.0.0.1, and
`python3 modes.py --materialize DIR --mcp-base http://127.0.0.1` writes the
files a local `railmon scan --mode pod` can read, pointed at it.

The `external-*` modes need more than that:

- `tests/e2e/kind/certs.sh CERTS`, then `python3 mock_mcp.py --tls-dir CERTS`,
  which adds the https port (8443) and the registry (5443).
- The three `mock_mcp.EXTERNAL_HOSTS` names and `mock_image.REGISTRY`
  resolving to 127.0.0.1, in `/etc/hosts`.
- The agent's environment, which `--materialize` doesn't write:
  `NODE_EXTRA_CA_CERTS=CERTS/agent-ca.crt` for the sidecar's trust.
- `external-proxied` can't be checked this way: `mock_mcp.py`'s proxy
  connects only to port 443, and the local https port is 8443. kind checks it.
