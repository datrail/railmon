# railmon-gke

RailMon's scanner on a GKE cluster (RC-518): one release per cluster, in
`rail-system`.

| Part | What it does |
|---|---|
| gke-scan | Takes each sidecar's bundle, checks the pod that sent it, and merges it with the cluster's view into one bundle per workload for Rail Center ([`central_service/`](../../../tools/scan/gke/central_service/README.md)) |
| The admission webhook | Adds the scan sidecar to pods labeled `rail.datrail.io/scan=true` in enrolled namespaces ([`webhook/`](../../../tools/scan/gke/webhook/README.md)) |
| The sidecar spec | The one definition of the sidecar, in the `rail-scan-sidecar-spec` ConfigMap, which the webhook reads |
| A CA | Signs gke-scan's and the webhook's certificates; each enrolled namespace gets its certificate in the `rail-scan-ca` ConfigMap, which the sidecar trusts gke-scan with |
| NetworkPolicies | Agent pods reach only gke-scan and DNS; gke-scan accepts only labeled pods |

All three containers run the scan-sidecar image (`Dockerfile.scan-sidecar`):
Python and `tools/scan`, read-only root filesystem, no capabilities.

## Install

```sh
helm install railmon-gke deploy/helm/railmon-gke -n rail-system --create-namespace \
  --set clusterName=gke-test \
  --set gkeScan.centerUrl=https://rail-center.example.com \
  --set gkeScan.gcpServiceAccount=gke-scan@PROJECT.iam.gserviceaccount.com \
  --set 'enrolledNamespaces={gke-test}' \
  --set 'networkPolicy.railCenterCidrs={203.0.113.10/32}' \
  --set "networkPolicy.kubeApiCidrs={$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')/32}" \
  --set image.digest=sha256:...
```

Then label an agent's pod template `rail.datrail.io/scan: "true"`. New pods
get the sidecar; running pods get it when they restart.

gke-scan's Kubernetes service account must be bound to its Google service
account through Workload Identity (`roles/iam.workloadIdentityUser`), and that
account must be one Rail Center accepts. [`deploy/gke/setup-gcp.sh`](../../gke/setup-gcp.sh)
does the Google side ([below](#gke-scans-google-identity)).

[`ci/test-values.yaml`](ci/test-values.yaml) is a complete example; CI lints
and renders the chart with it.

## gke-scan's Google identity

```sh
deploy/gke/setup-gcp.sh --project PROJECT --cluster-name gke-test --cluster-location us-central1 \
  --repository us-docker.pkg.dev/PROJECT/agents \
  --repository us-central1-docker.pkg.dev/OTHER_PROJECT/mcp-servers
```

It checks that the cluster has Workload Identity, creates the Google service
account (`railmon-gke-scan` unless `--service-account` names another), lets
the chart's `rail-system/gke-scan` Kubernetes service account act as it, and
gives it `roles/artifactregistry.reader` on each repository the agents' and
MCP servers' images are in, so gke-scan can read them by digest. It then
prints the chart's `gkeScan.gcpServiceAccount`, and what Rail Center needs:
to accept that account's bundles for this cluster's `host_id` only (RC-519).
Each step is skipped when it's already done, and `--dry-run` prints what it
would change. Images in other registries are read with an anonymous token,
and need nothing here.

## gke-scan's settings

The chart puts gke-scan's settings in the `gke-scan-settings` ConfigMap, which
the Deployment takes with `envFrom`; a change restarts gke-scan. Each is
checked when the chart renders, so a value gke-scan would refuse at start is
refused at install.

| Value | Variable | Default |
|---|---|---|
| `gkeScan.intervalSeconds` | `RAIL_INTERVAL_SECONDS` | `3600`: seconds between full lists of the cluster, and between each workload's builds |
| `gkeScan.layerBudget` | `RAIL_LAYER_BUDGET` | `2Gi`: bytes of image layers read per image, plain or with `K`, `M`, `G`, `Ki`, `Mi`, `Gi` |
| `gkeScan.probeExternal` | `RAIL_PROBE_EXTERNAL` | `false`: also fetch API specs from the upstreams of MCP servers outside the cluster. In-cluster MCP servers' Services and upstreams, and every MCP server an agent declares, are asked either way, and every spec target needs its egress in `networkPolicy.specTargets` |
| `gkeScan.registerWithoutSidecar` | `RAIL_REGISTER_WITHOUT_SIDECAR` | `false`: send a cluster-only bundle for a labeled workload with no sidecar. Leave it off until Rail Center keeps an agent's skills for such a bundle (RC-519) |
| `gkeScan.dataGuardrailUrl` | `RAIL_DATA_GUARDRAIL_URL` | empty: nothing is sent to `/data-guardrail`. Otherwise an http or https URL with a host |

## The probes' CA and MCP servers outside the cluster (RC-619)

The sidecar's MCP and spec probes, and gke-scan's for the same agent, trust
the CAs the agent does and go through its proxy, found from the agent's
environment and image with no value set
([`tools/scan/gke/sidecar/README.md`](../../../tools/scan/gke/sidecar/README.md#trust-and-route-rc-619)).
`probeCa` adds a CA the agent trusts some other way: `probeCa.pem` renders
the `rail-probe-ca` ConfigMap in this namespace and each enrolled one, or
`probeCa.configMap.name` and `.key` name a ConfigMap that already exists in
each. It is mounted read-only into gke-scan and the sidecar at
`/etc/rail/probe-ca` and named in `RAIL_PROBE_CA_FILE`. When it can't be
read, gke-scan exits 2 at start. The sidecar's volume is optional, so a
ConfigMap missing from an enrolled namespace never keeps an agent's pod from
starting: its probes go on without the CA, and the bundle's notes say so.

gke-scan finds an agent's MCP servers from its sidecar report, those outside
the cluster included. Nothing in the cluster says what an outside server
runs, so its `tool_capability_envelope` entry is BLIND with a note unless
`gkeScan.externalMcpServers` lists it:

```yaml
gkeScan:
  externalMcpServers:
    - url: https://mcp.example.com            # its origin, as the agent reaches it
      image: us-docker.pkg.dev/p/r/mcp@sha256:...   # by digest
      source: github.com/org/repo@8f9d2ce#mcp-server  # optional
      upstreams: [https://api.example.com]    # optional
```

The list is rendered into the `gke-scan-external-mcp-servers` ConfigMap,
mounted into gke-scan as `RAIL_EXTERNAL_MCP_SERVERS_FILE`, and a change
restarts gke-scan. An image not by digest, or a `url` that isn't http or
https, is refused at render.

`gkeScan.resources` asks for 256Mi and limits gke-scan to 512Mi: it holds the
cluster reader's copy, each pod's latest sidecar report and the image cache
in memory. The load run (RC-558) sets these from what it measures.

`enrolledNamespaces` names each namespace; `*` is refused. The webhook's
namespace selector, the CA ConfigMap the sidecar trusts gke-scan with and the
agents' egress policy are made per namespace, so the chart can't cover a
namespace it doesn't know. gke-scan's own `--namespaces '*'` still works
outside the chart.

## gke-scan's health, metrics and state

gke-scan serves `/metrics`, `/healthz` and `/readyz` over plain HTTP on
`gkeScan.metricsPort` (9090), inside the cluster only
([`central_service/`](../../../tools/scan/gke/central_service/README.md#delivery-logs-metrics-and-health-rc-556)).
Its readiness probe is `/readyz`, which passes once every kind in every
enrolled namespace has been listed, so a namespace gke-scan may not read
keeps it out of its Service where you'll see it. Its liveness probe is
`/healthz`, which fails once its main loop hasn't run for 2 minutes. The
kubelet's probes come from the node, which GKE's NetworkPolicy enforcement
allows; `networkPolicy.metricsFrom` says who else may reach the port, by
default Google Cloud Managed Service for Prometheus' collectors in
`gmp-system`, and nothing when it's empty.

Each workload's last accepted bundle is kept in an emptyDir at
`/var/lib/gke-scan` (1Gi; gke-scan keeps under 768 MiB there), so a
restarted gke-scan resends unchanged content as a duplicate rather than as a
new bundle. `terminationGracePeriodSeconds` is 30: SIGTERM gives posts in
flight 8 seconds and gke-scan exits within 10.

## gke-scan's reads in the enrolled namespaces

In each enrolled namespace, `rail-gke-scan-workload-reader` lets gke-scan
`get`, `list` and `watch` pods, Services, PersistentVolumeClaims and
NetworkPolicies (its cluster reader, RC-550), and `get` the controllers a
pod's owner is checked against. `rail-gke-scan-namespace-reader` lets it
`get`, `list` and `watch` the enrolled namespaces themselves, by name.

## gke-scan's access in kube-system

gke-scan's one Role outside `rail-system` and the enrolled namespaces,
`rail-gke-scan-enforcement-reader` in `kube-system`, allows exactly:

| Rule | For |
|---|---|
| `get` on the `anetd` and `calico-node` DaemonSets, by name | Whether the cluster has a NetworkPolicy enforcer (RC-552) |
| `list` on pods | Which nodes those DaemonSets' pods run on and whether they're Ready, so `egress_containment` is judged on each agent pod's own node (RC-572) |

A Role can't narrow a list by label, so the second rule could read any
kube-system pod's spec. gke-scan asks only for the enforcers' pods (their
DaemonSet's selector, owned by it) and keeps only each one's name, node and
readiness. Without this Role, `egress_containment` is PARTIAL with
enforcement unknown, never "enforced". CI checks the rendered chart
(`tests/chart_rbac_check.py`): gke-scan reads only, never Secrets,
ConfigMaps' contents or a subresource such as `pods/exec` or
`services/proxy`, nothing cluster-wide but objects it names, and in
`kube-system` only these two rules. It also checks gke-scan can list
and watch each kind its cluster reader reads, in each enrolled namespace.

## Telling the webhook about the agent

The webhook fills in what changes from pod to pod. Most pods need nothing
more than the label; these annotations cover the rest:

| Annotation | Default | What for |
|---|---|---|
| `rail.datrail.io/scan-config-path` | `sidecar.configPath` (`/root/.openclaw`; a list for several) | The agent's config home, or several comma-separated paths (`/data/openclaw,/root/.openclaw`, `/root/.claude,/workspace`) for an agent whose files sit on several volumes. Each goes to the sidecar as its own `--config-path`, and the agent's volume mounts that hold any of them are mounted read-only in the sidecar at the same paths, once each. A path that isn't on a volume can't be read, and the webhook warns for that path |
| `rail.datrail.io/scan-agent-container` | The pod's first container | Which container is the agent |
| `rail.datrail.io/scan-run-as-user`, `-run-as-group` | The agent container's, then the pod's `securityContext` | The agent's UID and GID, when the pod spec doesn't say (an image that sets its own `USER`). The sidecar must run as the agent's UID and GID to read its process |
| `rail.datrail.io/owner` (a label) | none | The `owner` the agent is filed under, through the downward API |

When the agent's UID can't be found anywhere, the sidecar runs as the image's
UID 65532 rather than guessing root, and its process fields are `BLIND`.
`sidecar.runAsUser` and `sidecar.runAsGroup` set a cluster-wide fallback (0
for a cluster whose agents' images all run as root).

What the webhook had to guess (a GID taken from the UID, no UID at all, a
config that isn't on a volume) is in its log, in the admission warnings, and
on the pod itself, since a Deployment's warnings only reach the ReplicaSet
controller:

```sh
kubectl get pod <pod> -o jsonpath='{.metadata.annotations.rail\.datrail\.io/scan-sidecar-warnings}'
```

### Capabilities

The sidecar drops every capability, except beside a root agent. Linux lets a
process read another's environment and root filesystem (what the sidecar
reads through the shared process namespace) only if its permitted
capabilities include all of the other's, or it has `SYS_PTRACE`, even at the
same UID. A root agent keeps the runtime's default set, so a sidecar with none
can't read it. For a root agent the webhook gives the sidecar exactly the
agent container's `capabilities` (the runtime default when it sets none):
what reading it needs, and never a capability the agent lacks, which also
keeps the pod within whatever Autopilot already admitted for the agent. A
non-root agent has no permitted capabilities, so its sidecar needs none. CI's
container test checks all three cases (`tests/scan_sidecar_acceptance.py`).
GKE Sandbox (gVisor) implements this check itself; phases 15 and 17 of the
GKE test read a root agent there.

`sidecar.collectSystemPrompt: true` puts the text of the agent's system prompt
files in the bundle (`system_prompt_text`, each file bounded in size). It is
off by default: then only which files exist is reported.

The sidecar goes in as a native sidecar (an init container with
`restartPolicy: Always`, Kubernetes 1.29+), so a Job's or CronJob's pod still
completes, and it stops after the agent. `sidecar.nativeSidecar: false` adds
it as a second regular container instead.

## Without the webhook

The webhook and a hand-written manifest use the same spec, so they can't drift
apart. Copy it from the cluster:

```sh
kubectl get configmap rail-scan-sidecar-spec -n rail-system -o jsonpath='{.data.sidecar\.json}'
```

and add to the pod template: `container` (as an init container with
`restartPolicy: Always`) and `volumes`, then the per-pod parts the webhook
would: `--config-path <the agent's config home>` at the end of `args`, the
agent's config volume mount with `readOnly: true`, `runAsUser`, `runAsGroup`
and `runAsNonRoot` set to the agent's (`runAsNonRoot: true` when it has no
UID), `RAIL_SANDBOX_TYPE` (`gvisor` on GKE Sandbox, else `kubernetes`), and
`shareProcessNamespace: true` on the pod.
The namespace must be in `enrolledNamespaces`, for the CA ConfigMap and
gke-scan's checks.

## NetworkPolicies

**Agent pods** (`networkPolicy.agentEgress`): in each enrolled namespace,
pods labeled `rail.datrail.io/scan=true` may reach gke-scan's pods on its port
and DNS: the kube-dns pods, and NodeLocal DNSCache at `169.254.20.10/32`
(allowing only the kube-dns pods blocks DNS on a cluster that runs it). The
sidecar shares the agent's network, so it never needs Rail Center's address,
and neither does the agent.

A NetworkPolicy that selects a pod for egress denies it every destination no
policy allows. So once this is installed, a labeled agent reaches its MCP
servers, its model endpoint and anything else only through policies of its
own. That's the design (the agent's pod has no path out of the cluster but
what the customer allows), but it is a change for a namespace that had no
egress policy before, and the install's notes say so. Allow the agent's own
destinations in `networkPolicy.agentEgress.extraEgress` (added to this same
policy) or in the namespace's own policies; NetworkPolicies add up.
`networkPolicy.agentEgress.enabled: false` leaves egress to the customer's own
policies, which must then allow gke-scan and DNS.

**rail-system** (`networkPolicy.railSystem`):

- gke-scan accepts only labeled pods in enrolled namespaces, on its port, and
  reaches only Rail Center (`railCenterCidrs`, on 443; through Cloud NAT on
  private nodes), the Kubernetes API (`kubeApiCidrs`), DNS, the metadata
  server for its Google ID token (`169.254.169.254:80`, and
  `169.254.169.252:988` on Dataplane V2), the image registries it reads
  agents' and MCP servers' images from (`registryCidrs`, on 443), and
  `specTargets`: where it asks for API specs, the in-cluster MCP servers'
  Services and upstreams and the MCP servers agents declare outside the
  cluster, or the egress proxy the agents go through (asked by default),
  and, with `gkeScan.probeExternal`, outside upstreams. A namespace selector
  and port per MCP server is enough in the cluster; with `specTargets` empty,
  no spec probe gets out, and an outside server's entry is BLIND with a note
  naming `networkPolicy.specTargets` (the sidecar's own probes, under the
  agent's policy, still read it).
- The webhook is the one other ingress: the API server calls it from
  addresses no selector can name, so its port is open to any source. It has
  no egress.

A NetworkPolicy can't match a hostname, so Rail Center, the API server and the
registries are given as addresses. For Artifact Registry, Private Google
Access's `199.36.153.8/30` (`private.googleapis.com`, with `*.pkg.dev`
resolving there) keeps the list short; without it, Google's published ranges
(`goog.json`). Another registry (ghcr.io, Docker Hub) needs its addresses and
those of the CDN it redirects blobs to. With `registryCidrs` empty, gke-scan
reaches no registry unless another policy allows it, so
`gkeScan.registryAccess: auto` (the default) turns the registry reads off:
the image fields and `tool_capability_envelope` are BLIND with
NO_SOURCE_ACCESS rather than each build waiting out a deadline. Set
`gkeScan.registryAccess: true` when another policy allows them.

## GKE notes

- **Private Standard clusters.** The control plane reaches nodes only on 443
  and 10250 unless a firewall rule allows more. Add one for `webhook.port`
  (9443) from the control plane's range, or set `webhook.port: 10250`.
  Otherwise every pod starts without a sidecar (failurePolicy Ignore).
- **Autopilot** allows everything here: no privilege, host namespaces or
  added capabilities, and `shareProcessNamespace` is allowed. The sidecar's
  resources are explicit, since Autopilot gives a container with none 500m
  CPU and 2Gi.
- **GKE Sandbox**: pods with `runtimeClassName: gvisor` get
  `RAIL_SANDBOX_TYPE=gvisor`.

## The image and the chart

A release tag (`vX.Y.Z`) builds the scan-sidecar image for amd64 and arm64,
pushes it to `ghcr.io/datrail/railmon/scan-sidecar` (the default
`image.repository`) under the same version tags, and then pushes this chart
to `oci://ghcr.io/datrail/charts/railmon-gke` with the tag's version as its
`version` and `appVersion`, so a chart's default image tag is the image its
release published (RC-619):

```bash
helm pull oci://ghcr.io/datrail/charts/railmon-gke --version "$VERSION"
docker pull ghcr.io/datrail/railmon/scan-sidecar:"$VERSION"
```

A new ghcr package starts private to the organization: an anonymous pull, or
an Artifact Registry remote repository without credentials, needs it made
public once in the package's settings.

The release also pushes the image to Artifact Registry under the same version
tags, with no key:
GitHub Actions signs in as a Google service account through Workload Identity
Federation. It needs three repository variables; until `SCAN_SIDECAR_IMAGE` is
set, the push is skipped with a warning and the rest of the release goes on.

| Variable | Example |
|---|---|
| `SCAN_SIDECAR_IMAGE` | `us-docker.pkg.dev/datrail/railmon/scan-sidecar` |
| `GCP_WORKLOAD_IDENTITY_PROVIDER` | `projects/123456789/locations/global/workloadIdentityPools/github/providers/datrail` |
| `GCP_ARTIFACT_PUSHER` | a service account with `roles/artifactregistry.writer` on the repository, and `roles/iam.workloadIdentityUser` for the provider's principal for `datrail/railmon` |

The run's summary gives the digest; pin it as `image.digest`.

## The CA

The chart makes a CA on install and keeps it in the `rail-scan-ca` Secret,
which outlives an uninstall (`helm.sh/resource-policy: keep`). Upgrades read
it back and sign new certificates for gke-scan and the webhook with it, so
sidecars keep trusting gke-scan and the API server keeps trusting the
webhook. gke-scan and the webhook load their certificate again when its
Secret changes, so a renewed one needs no restart.

`helm template`, Argo CD and anything else that renders without reading the
cluster can't read the CA back, so they would make a new one on every render.
For those, give the chart a CA of your own in `tls.ca`, and every render signs
with it:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=railmon-gke-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout ca.key -out ca.crt
helm template railmon-gke deploy/helm/railmon-gke -n rail-system -f my-values.yaml \
  --set-file tls.ca.cert=ca.crt --set-file tls.ca.key=ca.key
```

Keep `ca.key` where your other secrets are (a secrets plugin for Argo CD, say),
not in a values file in git.
