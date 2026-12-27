# gke-scan, the central service

`railmon gke-scan` is the central GKE service: one per cluster, a single
replica in the `rail-system` namespace. It reads what the cluster declares
about each agent pod through the Kubernetes API, takes each scan sidecar's
report on its intake, and merges the two into one evidence bundle per
workload, which it sends to Rail Center. It is the only writer for a
workload's key. The sidecar is in [`../sidecar/`](../sidecar/README.md).

One process runs the sidecar intake (RC-515), the cluster reader (RC-550),
the field collectors (RC-551 to RC-554), the bundle builder and scheduler
(RC-555), and the delivery to Rail Center with its logs, metrics and health
(RC-556).

| File | What it does |
|---|---|
| [`gke_scan.py`](gke_scan.py) | The entry point: configuration, the post to Rail Center, the wiring, SIGTERM |
| [`reports.py`](reports.py) | Each pod's latest checked sidecar report, current for two sidecar intervals |
| [`bundle.py`](bundle.py) | `build_cluster_bundle`: which pod's view, what is sent, and the merge into one verified v1 bundle |
| [`scheduler.py`](scheduler.py) | When each workload is built and sent: 10 seconds after its last change, and every interval |
| [`delivery.py`](delivery.py) | Each bundle to Rail Center: unchanged content resent byte for byte as a duplicate, retries with backoff, what each answer means |
| [`telemetry.py`](telemetry.py) | One JSON log line per event; `/metrics`, `/healthz` and `/readyz` |
| [`registry.py`](registry.py) | An image's manifest, config and layers, read by digest from its registry |
| [`image_fields.py`](image_fields.py) | `user`, `framework_identity`, `credential_provenance` and `in_layer_deleted_secrets`, from the pod spec and the image |
| [`intake.py`](intake.py) | The intake's HTTPS server and its checks |
| [`kube.py`](kube.py) | TokenReview, get, list and watch, with gke-scan's own service account |
| [`cluster_reader.py`](cluster_reader.py) | The watched copy of the enrolled namespaces, and the workloads each change affects |
| [`workload.py`](workload.py) | A pod's `namespace/workload`, with each owner checked through the API |
| [`enforcement.py`](enforcement.py) | Whether NetworkPolicies are enforced on each node: an anetd or calico-node pod there, Ready (RC-572) |
| [`pod_fields.py`](pod_fields.py) | The agent container, revision, sidecar and `agent_type` of a pod, and the fields read from the pod spec and the objects around it |
| [`mcp_servers.py`](mcp_servers.py) | An agent's MCP servers, each one's `tool_capability_envelope`, and the API operations behind them (`http_operations`) |

It shares the scanner's `auth_headers` (`RAIL_AUTH_MODE`), `registration_url`
and register opener, which refuses redirects, through
`app/scan/scan_agent_environment.py`. It shares nothing else with the
sidecar. Like the scanner, it uses only the Python standard library.

## Sidecar intake (RC-515)

The sidecar posts each bundle to `POST /v1/agents/register` on gke-scan's
ClusterIP Service, over HTTPS with the chart's certificate. That's the same
path as Rail Center's, so the sidecar's reporter only needs a different
`--center-url`. It authenticates with its projected service account token
(audience `gke-scan`) as a bearer token.

Before anything is kept, gke-scan checks, in order:

| Check | Refused with |
|---|---|
| A bearer token, which a TokenReview accepts for audience `gke-scan` (signature, audience and expiry) | 401 |
| The token is a service account's, bound to a pod (a projected token carries the pod's name and UID) | 403 |
| A `Content-Length` of at most 4 MB, checked before the body is read | 411, 413 |
| A JSON object with `bundle_version` 1 | 422 |
| `host_id` is this cluster's name (`--cluster-name`) | 403 |
| The namespace in `sandbox_name` (`namespace/workload`) is the token's | 403 |
| The pod UID in `agent_instance` is the token's | 403 |
| The token's pod still exists with that UID and is labeled `rail.datrail.io/scan=true` | 403 |
| The whole `sandbox_name` is the pod's own `namespace/workload`, with each owner it names checked through the API ([below](#the-workload)) | 403 |
| `probe_trust`, if present, is a string of at most 64 KB, and `probe_route` an object | 422 |
| The post names no `?agent_key=` | 422 |
| No other bundle from the same pod is being taken | 409 |

A bundle that fails any check is refused and never kept. If the Kubernetes
API can't answer a check, the answer is 503, which the sidecar retries.

A bundle that passes is kept, in memory, as its pod's latest report
([`reports.py`](reports.py), RC-555), its workload is marked changed, and the
sidecar gets 202. Nothing a sidecar sends reaches Rail Center as it is:
gke-scan takes its in-pod view into the workload's merged bundle
([below](#the-bundle-rc-555)). Until RC-555 the intake relayed each bundle
to Rail Center unchanged; the merge replaced that (the gke-scan design's
"One gke-scan per cluster, merging both views").

The post may carry two keys beside the bundle (RC-619,
[`../sidecar/probe_net.py`](../sidecar/probe_net.py)): `probe_trust`, the PEM
certificates the agent trusts beyond a stock store, and `probe_route`, the
proxy it goes through (`https`, `http`, `no_proxy`). The intake takes both off
the bundle and keeps them on the report, where gke-scan's spec probes for that
agent read them as untrusted input: a certificate OpenSSL doesn't take and a
proxy with credentials are dropped. Neither reaches Rail Center.

No `?agent_key=` is ever taken. A report is kept under its checked
`host_id` and `sandbox_name`, never a key a pod names, and a sidecar run with
`--agent-key` or `RAIL_AGENT_KEY` gets 422, final, rather than having its key
dropped without a word.

### The workload

A pod's name, labels and `ownerReferences` are all written by whoever
creates it, and the API server doesn't check that an owner exists. So
gke-scan takes none of them as given. It reads each owner the pod names from
the API, which must be a kind it checks, exist with the UID the pod names,
and select the pod with its label selector, and so on up the chain. Then the
bundle's `sandbox_name` must be the workload that gives (403 if not):

| The pod's controller | Its workload, as the sidecar keys it |
|---|---|
| A ReplicaSet controlled by a Deployment or Argo Rollout | The Deployment or Rollout |
| A ReplicaSet with no controller | The pod itself |
| A StatefulSet | The pod itself, `<statefulset>-<ordinal>`: each replica is its own agent |
| A DaemonSet | The DaemonSet |
| A Job named `<cronjob>-<run>`, controlled by a CronJob that lists it in `status.active` | The CronJob |
| A Job with no controller | The Job |
| None | The pod itself |
| Anything else (another controller kind, an owner that doesn't exist, has another UID or doesn't select the pod, more than one controller) | Refused |

Whatever the key, no other workload may be keyed the same way: a
Deployment, DaemonSet, Job, CronJob or Rollout of that name, or a StatefulSet
whose pod would have it. A key two workloads share is refused for both,
since it would file one's bundle as the other's. The one exception is Argo's
migration from a Deployment: a Rollout whose `spec.workloadRef` names a
Deployment of the same name is one workload with it, so the pods of both are
filed under that name. If the API can't be read
for any of this, the answer is 503.

This stops a pod claiming a workload by its name, by a label, by an owner
that doesn't exist or doesn't select it, by a Job made up under someone
else's CronJob (only the CronJob's controller writes `status.active`), or by
a workload of its own given someone else's name. The exception is an Argo
Rollout whose `workloadRef` names a Deployment of the same name: it counts as
that Deployment, by design, so someone who may create Rollouts can file as it.

**The trust boundary is pod creation.** Anyone who may create pods in an
enrolled namespace can make one that copies a real replica's owner reference
(its ReplicaSet's UID is on every sibling pod) and its labels. To Kubernetes
that pod is one of the workload's replicas until the ReplicaSet controller
removes it, and its termination grace period (30 seconds by default) is long
enough for its sidecar to post. gke-scan can't tell it from any other
replica, and no check can. Anyone who may create or change workloads
(Kubernetes' `edit` role) can do the same more lastingly. So give pod
creation in enrolled namespaces only to those you'd trust to report as any
workload there.

Pods of controller kinds gke-scan can't check (Argo Workflows, OpenShift's
DeploymentConfig, other operators) are refused. So is a bare Job named like
a CronJob's run (`<name>-<8 digits>`), which the sidecar keys as `<name>`, and
a CronJob's run in the moment before the CronJob lists it as active; the
sidecar's next scan sends again.

A 503 is never the sidecar's to fix. Its reporter retries it with its own
backoff ([RC-513](../sidecar/README.md#reporting-to-gke-scan-rc-513)).

The pod check answers from the cluster reader's watched copy when the copy
has the token's pod with the token's UID, and reads the pod from the
Kubernetes API otherwise: a pod created since the last watch event, a
namespace not listed yet, or one whose pods gke-scan may not list. The owners
up the chain are still read from the API on each post.

Each post is one JSON log line on stderr (an `intake` event,
[below](#delivery-logs-metrics-and-health-rc-556)): the pod, the outcome and
the status. The token is never logged.

## Cluster reader (RC-550)

gke-scan keeps a copy, in memory, of what it reads in each enrolled namespace
(or across every namespace, for `--namespaces '*'`):

| Kind | Kept |
|---|---|
| Pods | Agent pods (those `--label-selector` matches) and MCP server pods (labeled `rail.datrail.io/mcp-server=true` or annotated `rail.datrail.io/source`). Others are dropped. |
| Services, NetworkPolicies, PersistentVolumeClaims | All of them |
| Namespaces | The enrolled ones |

Each kind in each namespace is listed, then watched from the list's
resourceVersion with bookmarks. The API server ends each watch after 5
minutes, and gke-scan watches again from the last resourceVersion it saw. A
410 Gone lists again, and so does every `--interval`: listing again compares
the list with the copy, so a change missed between watches is still
reported. Pods are listed without a label selector, since a selector can't
match an MCP server's annotation; the selector is applied in gke-scan.
`managedFields` aren't kept.

A list or a watch that gets 429 or 5xx is tried again up to 4 times, after
1, 2 and 4 seconds or the answer's `Retry-After`. Any other error is logged
and tried again after 1 second, doubling up to a minute. A 403 is logged once
and tried again each interval; the namespace's other kinds and the other
namespaces carry on. The backoff and the 403's log line start over only once
a watch has run to its end, so a kind that lists but can't be watched still
backs off rather than listing again every second.

Each change is reported with the workloads it affects, keyed `namespace/workload`
as the intake checks it ([below](#the-workload)):

| A change to | Affects |
|---|---|
| An agent pod | Its workload |
| A Service | Every workload in its namespace, and those whose pods name it in a URL env value |
| A NetworkPolicy, or the Namespace | Every workload in its namespace |
| A PersistentVolumeClaim | The workloads whose pods mount it |
| An MCP server pod | The workloads whose pods name, in a URL env value, a Service that selects it |

Only literal env values are read for URLs, never Secrets or ConfigMaps. A
Service's bare name counts only for pods in its own namespace; elsewhere it
must be `<name>.<namespace>`, `.svc` or `.svc.cluster.local`. A pod's workload
is read from the API once per pod UID and owner references; when its owners
can't be read, it's tried again on the pod's next change. Those reads happen
before the copy is locked, and a change's workloads come from what was read,
so a slow API server never holds up the intake's pod check. The scheduler
([below](#the-bundle-rc-555)) builds each workload a change names.

## Pod-spec fields (RC-551)

gke-scan keys a workload as (`--cluster-name`, `sandbox_name`), the
`sandbox_name` [above](#the-workload): the same pair the sidecar reports
under, for every workload kind. For each pod, [`pod_fields.py`](pod_fields.py) works out:

| What | From |
|---|---|
| The agent container | The `rail.datrail.io/scan-agent-container` annotation, the one the webhook reads, so both views read the same container. Else the first container that is neither the scan sidecar nor `rail-proxy`, with a note when there was more than one. An annotation naming a container the pod doesn't have falls back the same way, with a note |
| The revision | `pod-template-hash` (a Deployment's or Argo Rollout's ReplicaSet), else `controller-revision-hash` (a StatefulSet or DaemonSet) |
| Whether it has a sidecar | The webhook's `rail.datrail.io/scan-sidecar` annotation, or a container or native-sidecar init container named `rail-scan` or running `scan --mode pod` |
| `agent_type` | The `rail.datrail.io/agent-type` label, `personal` or `service`, for a workload with no sidecar. Without it there is no `agent_type`, and Rail Center doesn't register the agent |

And over one revision's Ready pods (a pod not yet Ready, or terminating,
contributes nothing; with none, no attributes):

| Field | From |
|---|---|
| `image_digest` | The agent container's status `imageID`. When the pods run different digests (a tag that moved between pod starts), PARTIAL with every digest, and the pods running each in the note |
| `mounts` | The agent container's volumeMounts, each with its volume's kind and the object it names (a ConfigMap's or Secret's name, never its contents); a claim's storage class, access modes and capacity. The service account token is left out. A claim not in the copy makes it PARTIAL |
| `permissions` | `privileged`, `cap_add` and `cap_drop` (docker mode's keys), and the rest of the pod's and container's securityContext (the container's winning), hostNetwork, hostPID, hostIPC, hostUsers, runtimeClassName and the service account |
| `declared_ports` | The agent container's ports |
| `services_exposing_agent` | The Services in its namespace whose selector matches the pod's labels, with their type, ports and any load balancer address |
| `sandbox_network_policy` | The NetworkPolicies that select the pod, with their types and rules as written |
| `egress_containment` | Those policies and whether the cluster enforces them (RC-552): `allow_list_enforced`, `open` or `host_network`, as [the scan README](../../README.md#a-kubernetes-pod-rc-552) sets out. Given only with the enforcement check's answer |

The enforcement check ([`enforcement.py`](enforcement.py)) answers for each
agent pod's own node (RC-572). A DaemonSet runs only where its nodeSelector
and tolerations let it: GKE's calico-node runs only on nodes where network
policy is turned on, so a node pool part way through enabling it has none,
and a cluster-wide answer would call an agent there enforced while nothing
enforces its policies. At most once per interval, gke-scan reads the `anetd`
(GKE Dataplane V2) and `calico-node` DaemonSets in `kube-system` by name and
lists each one's pods (by the DaemonSet's selector, owned by it), keeping
only each pod's name, node and readiness. Then, for an agent pod's node:

| On the node | `enforcement` |
|---|---|
| A Ready anetd or calico-node pod | enforced, by that one (anetd first) |
| An enforcer pod, none Ready | unknown |
| No enforcer pod, while an enforcer DaemonSet exists | not enforced |
| No anetd or calico-node DaemonSet at all | not enforced |
| The pod list or a DaemonSet read refused (403) or failed | unknown, tried again next time |

A node with no enforcer pod in the interval's view may have been added since
the view was read (the autoscaler, Autopilot, a pool upgrade), so it is
listed again on its own (`spec.nodeName`) before it is called not enforced,
once an interval; a refused or failed list is unknown.

Unknown is never "not enforced": `egress_containment` is PARTIAL at `open`
then, and never contained. With replicas on several nodes, each of the
revision's Ready pods is classified on its own node and the least contained
answer is reported (a replica where nothing enforces its policies is a way
out), a known answer over an unknown one at the same level, with the
replicas that differ named in the note. It needs `get` on the two
DaemonSets and `list` on pods in `kube-system`, which the chart grants.

`declared_ports` and `services_exposing_agent` have published value shapes in
the v1 schema (`$defs.declared_ports_value` and
`$defs.services_exposing_agent_value`, RC-552), and v2 checks them in code;
lists past 64 items are cut, with a note saying how many were left out.

A NetworkPolicy's podSelector is evaluated with matchLabels and every
matchExpressions operator (`In`, `NotIn`, `Exists`, `DoesNotExist`). An
empty one selects every pod in its namespace. One that can't be evaluated is
left out, and the field is PARTIAL naming it. Without `policyTypes`, a policy
is Ingress, and Egress too when it has egress rules, as Kubernetes defaults
it. What its peers allow is `egress_containment`'s to say (RC-552).

The attributes are built with the scanner's own helpers, handed in, so they
have its shape; `authored_by` is added where gke-scan's bundle is built
([below](#the-bundle-rc-555)).

## Image fields (RC-553)

gke-scan reads the agent's image by the digest the kubelet pulled (the agent
container's status `imageID`), never by tag, with [`registry.py`](registry.py):

| Registry | Read with |
|---|---|
| Artifact Registry and Container Registry (`*-docker.pkg.dev`, `gcr.io`, `*.gcr.io`) | gke-scan's Google identity: an access token from the metadata server, through Workload Identity. Needs `roles/artifactregistry.reader` on each repository (the setup script, RC-557) |
| Any other | An anonymous pull token from the token endpoint the registry's `WWW-Authenticate` names, as the public reads it. A registry that still refuses holds a private image: PRIVATE_STORE |

gke-scan must be able to reach the registries. The chart's NetworkPolicy for
gke-scan allows only what `networkPolicy.registryCidrs` lists (addresses, since a
NetworkPolicy can't match a hostname). With none, `gkeScan.registryAccess:
auto` sets `RAIL_REGISTRY_ACCESS=false`, as `--no-registry-access` does, so
the image fields and `tool_capability_envelope` say the image isn't read
rather than each build waiting out a deadline on a read the policy drops.

An image index (multi-arch) is followed to the manifest for the pod's OS and
architecture, as its spec pins them (`image_fields.pod_platform`: the
`kubernetes.io/os` and `kubernetes.io/arch` nodeSelector, else the one value
its required node affinity allows). An unpinned pod is read as `linux/amd64`.
On GKE an arm64 pod pins `kubernetes.io/arch`. gke-scan doesn't read Nodes,
so a pod that tolerates the arm64 taint without selecting arm64 is still
read as amd64. The agent's image is read for the agent pod's platform, and
an MCP server's for its own pod's. Manifests and
configs get 10 seconds and 4 MiB each, and each is checked against its
digest. Each layer gets 120 seconds, and an image's layers 10 minutes in all.
These are deadlines, not socket timeouts: when one passes the read's sockets
are shut down, however slowly the server was sending, and decompression
stops. A connection's name lookup and connect attempts get only what is left
of the deadline, and at most 4 of a name's addresses are tried, so a name
with many unreachable addresses (or a resolver that stalls) can't stretch a
read past it. A manifest or config past its deadline is NO_SOURCE_ACCESS
(tried again after 5 minutes); a layer past its deadline makes the field
PARTIAL with SIZE_CAP_EXCEEDED, keeping the layers read before it. A layer is read as
it arrives, gzip, zstd
(where Python has `compression.zstd`, 3.14 on) or uncompressed, through
[`image_layers.py`](../../image_layers.py), which keeps only a layer's
secret-looking file names and its whiteouts, so memory doesn't grow with the
layer. Each name is normalized as an extractor would place it (`//`, `/./`
and `..` resolved), so a file and the whiteout that deletes it match however
the layer spells them. A hostile layer can't make it grow either: zstd is decompressed no
faster than it is read (every frame of it, with a window of at most
32 MiB), a tar header (with its long name
or pax records) gets 1 MiB from where it starts, global pax headers 1 MiB in
all and an image's kept names 8 MiB, past which the field is PARTIAL with
SIZE_CAP_EXCEEDED. A manifest or config with more than 262,144 values isn't
parsed. An image's layers together get `--layer-budget` bytes
(2 GiB): a layer that would pass it isn't downloaded. A blob's redirect to the
registry's storage is followed over https only, without reading the
redirect's body, and the registry's credential is never sent to another
host. The registry comes from the imageID only when it is a host name, and
gke-scan's Google token goes only where the request's own URL is a Google
registry. A token endpoint or redirect that a registry other than Google's
names isn't followed to a loopback, private or link-local address unless it
is that registry's own host: the name is resolved once and only its public
addresses are connected to, so a refused address never sees even a TCP
handshake. Behind an https proxy (`HTTPS_PROXY`) the proxy resolves the
name, so this check is then the proxy's to make. The metadata server is
asked for gke-scan's token directly, never through a proxy, which would see
the token in clear, and never following a redirect. A token endpoint's
answer that isn't a JSON object with a usable token (at most 8 KiB), a
redirect urllib can't follow, or a host name the resolver won't take
(`a..b`), is NO_SOURCE_ACCESS. Anonymous tokens are kept for at most 256
registry and repository pairs. What was read is kept for 256 images and
32 MiB (an image keeps only its config's User, at most 256 characters of it, and the first 1,024 entries
or 128 KiB of its Env, past which `credential_provenance` is PARTIAL with
SIZE_CAP_EXCEEDED, and at most 1,024 deleted files), by registry,
repository, digest and platform, so what one registry answers for a digest
is never what another's image gets. When the cache is full, a registry host
holding more than a quarter of it gives up its oldest images first, so one
registry's images, however large, don't push out another's. A network
failure, including a read the connection resets or ends short of its
`Content-Length` or layer size, is NO_SOURCE_ACCESS. Such a read (and any
other NO_SOURCE_ACCESS: a 404, a token endpoint that failed), and anything
the reader didn't anticipate (PARSE_FAILED, keeping what was read before
it), is kept for 5 minutes and then tried again, no
more often while it stays in the cache however often the image is asked
for, so a registry that always fails a read halfway can't have every scan
download the image again. A refusal (PRIVATE_STORE) is kept for 30 minutes,
so a permission granted later is seen within that. While one thread reads an
image, or an MCP server image's source files, another asking for it waits up
to 60 seconds for that answer rather than reading it alongside, and past that
answers NO_SOURCE_ACCESS (not cached), so a slow registry holds one thread,
not every thread that asks for its image. Builds run 4 at a time and
workloads share MCP server images, so without this each build would
download the same layers.

From the pod spec and that image, [`image_fields.py`](image_fields.py) gives:

| Field | From |
|---|---|
| `user` | The agent container's `runAsUser`, else the pod's, else the image config's `User` (empty is root). With no `runAsUser` and an image that can't be read, BLIND with the registry's reason; an image `User` that isn't a user or `user:group` (letters, digits and `._-`, at most 64 characters each), FAILED with PARSE_FAILED, not given |
| `framework_identity` | The image config's runtime-version variables (`NODE_VERSION`, `PYTHON_VERSION`, `GOLANG_VERSION`, `JAVA_VERSION`, `RUBY_VERSION`, `YARN_VERSION`), named as the sidecar names them (`node: v24.18.1`), each only when it reads as a version (digits, letters and `.+_~-`, at most 64 characters): one that doesn't makes the field PARTIAL with PARSE_FAILED and isn't given. ABSENT when the image sets none |
| `credential_provenance` | Each credential by name: `baked` (the image config's `Env`, still in the image even when the pod overrides it, `overridden`), or `injected` (a `secretKeyRef`'s Secret and key, a `configMapKeyRef`, or a literal value in the pod spec). An `envFrom` of a whole Secret is PARTIAL naming it, since gke-scan doesn't read Secrets. A URL-shaped value that carries a credential is given as `redact_url` leaves it; no other value is given. At most 256 credentials are listed, by name, and a name longer than 256 characters isn't: either makes the field PARTIAL with SIZE_CAP_EXCEEDED, so an image can't hide a credential behind decoys that sort ahead of it |
| `in_layer_deleted_secrets` | Each secret-looking file a layer adds and a later layer deletes: its path, size, and the layers that added and deleted it, never its content. PARTIAL with SIZE_CAP_EXCEEDED past the budget, keeping what the layers read show, and when there are more than the 256 it lists; a layer that can't be read is PARTIAL with its reason, keeping what the layers before it found (so a failing last layer can't hide a secret an earlier one deleted), and FAILED only when no layer was read; an empty layer is an empty tar, as it is to containerd |

With `--no-registry-access`, nothing is read: `framework_identity` and
`in_layer_deleted_secrets` are BLIND with NO_SOURCE_ACCESS, `user` answers
only from a `runAsUser`, and `credential_provenance` is PARTIAL with only
what the pod spec injects. A credential is named the way the scanner's
`credential_inventory` names one (`looks_secret`, `is_benign_secret_name`),
so a token budget like `AGENT_LLM_MAX_TOKENS=4096` isn't one.

## MCP servers (RC-554)

[`mcp_servers.py`](mcp_servers.py) gives `tool_capability_envelope` and
gke-scan's part of `http_operations` for an agent pod:

| Step | How |
|---|---|
| Discovery | An MCP server is a pod labeled `rail.datrail.io/mcp-server=true` or annotated `rail.datrail.io/source` (the cluster reader keeps them), reached through the Services that select it |
| The agent's servers | The Services its pod spec names in a URL-shaped literal env value, such as `AGENT_MCP_URL=http://finretail-mcp-server:23004/mcp`, and the servers its sidecar report declares (`mcp_servers_declared`: its config files and harness profile, RC-619), with no setting: by its bare name from the agent's own namespace, or `<name>.<namespace>`, `.svc` or `.svc.cluster.local`. A declared http or https server that matches no Service is outside the cluster, listed by its origin with `via: "external"`. With neither, both fields are ABSENT with a note |
| Outside the cluster | Nothing in the cluster says what image an outside server runs, so its envelope is BLIND with NO_SOURCE_ACCESS and a note, unless `--external-mcp-servers-file` (the chart's `gkeScan.externalMcpServers`) lists its origin: `url`, `image` by digest, and optionally `source` (as the annotation would hold it) and `upstreams`. A listed server's image is read as a pod's would be, for `linux/amd64` |
| The envelope | For a server whose pods carry `rail.datrail.io/source` (where its code comes from), its image is read by digest (`registry.py`'s `read_sources`: the JavaScript and TypeScript under its WorkingDir, never `node_modules`, as the last layer leaves them, read as text and never run) and given to [`tool_envelope.py`](../../tool_envelope.py): each tool it registers and the HTTP calls its handler makes, its network call sites, and whether it touches the filesystem or child processes. Names, routes and hosts only: no code is copied. The annotation is listed as `source` with any userinfo and query dropped and a fragment kept only when it is a path in the repository (`#mcp-server`, else `#[redacted]`), its `repo@commit` kept whole, cut to 512 characters. A route's path is listed without its query or fragment, and each segment but a `{parameter}` goes through `asp_redaction.redact_path_segment`, the rule `redact_url` applies (a vendor-shaped key or any segment of 20 or more characters as `[redacted]`), since a literal in the code can hold a key. What a tool calls is still matched against the upstream's operations on the route as written, kept only as a SHA-256 digest and never listed, so a long route segment doesn't read as uncalled; no pod names are listed, since they change on every rollout and would read as drift. Without the annotation, BLIND with NO_SOURCE_ACCESS. With no JavaScript or TypeScript, BLIND with NOT_COLLECTED_BY_PACK |
| Upstreams | The URL-shaped literal env values of the server's own pod spec (never one from a Secret), redacted. Each upstream's API spec is asked for, and `not_called_by_any_tool` lists the operations no tool's handler calls |
| The spec probes | The scanner's `probe_openapi` (RC-512): no credentials, no redirect to another origin, http and https only, 5 seconds a path. On each server's Service (the origin the agent uses), each server outside the cluster, and each upstream, each destination once with the servers it serves. Each probe for an agent trusts the CAs its sidecar found the agent trusting and goes through the agent's proxy (the report's `probe_trust` and `probe_route`, [above](#sidecar-intake-rc-515)), plus `--probe-ca-file`. A server behind a context path (`/finretail/mcp`) is asked there too (`/finretail/v3/api-docs`), as the sidecar asks it (`mcp_mount_path`). Cluster-local names (a bare Service, `*.svc`, `*.cluster.local`) and the servers the agent declares outside the cluster are asked; any other upstream only with `--probe-external`, and without it is listed, and named in the note, as not asked. An outside server that doesn't answer is BLIND with NO_SOURCE_ACCESS and a note naming `networkPolicy.specTargets`, the egress gke-scan needs to reach it. gke-scan runs in its own namespace, where a bare name is another Service or none, so a name is asked as it resolves where it was written: a server's Service, bare or `<name>.<namespace>` (also an outside name's shape, as in `github.com`), as the `<name>.<namespace>.svc` it matched, and a bare upstream as `<name>.<namespace>.svc` in the server's namespace. Each is listed as it was written, with `asked_as`; an upstream named `<name>.<namespace>` matched no Service and stays outside |

The image reads and the spec probes share one pool of 4 workers (the
sidecar's `ProbePool`). A server's summarized sources are cached by digest,
for 64 images; source files are read up to 512 KiB each (a larger one makes
the server's entry PARTIAL), 512 files and 4 MiB per image, and the envelope
lists at most 512 tools and 32 hosts a file, 128 in all, each name cut to
128 characters, a route's path to 256 and a host to 253 (past any of these,
PARTIAL with SIZE_CAP_EXCEEDED: one server's envelope stays under 1 MiB). The
envelope's server entries take at most 2 MiB in all (`MAX_ENVELOPE_BYTES`),
since an agent can name 32 servers and a bundle past 4 MB isn't sent: a
server whose entry would pass that, after the servers before it, is listed
by name only, BLIND with SIZE_CAP_EXCEEDED. An image's
whiteouts and opaque directories come under the same 8 MiB names cap as the
deleted-secret walk (past it, or past 512 files or 4 MiB, BLIND with
SIZE_CAP_EXCEEDED). A source read cut short by a layer's deadline is
SIZE_CAP_EXCEEDED too, but is tried again after 5 minutes, like a network
failure, rather than kept until it leaves the cache. When every Service and upstream is outside the cluster
and none is asked, `http_operations` is BLIND with NOT_COLLECTED_BY_PACK.
When one of
several servers can't be read, the envelope is PARTIAL with each server's
own status, reason and note. The bundle merges this `http_operations` with
the sidecar's ([below](#the-bundle-rc-555)).

## The bundle (RC-555)

For each workload, [`bundle.py`](bundle.py) reads its pods from the cluster
reader's copy and its sidecars' current reports, and decides what is sent:

| The workload's pods | Sent |
|---|---|
| A Ready pod with a current report | The merged bundle, `agent_type` from the report |
| The sidecar, and no Ready pod with a current report (a new pod before its first report, or a dead sidecar) | Nothing: the workload waits for a report |
| No sidecar, the `rail.datrail.io/agent-type` label, and a Ready pod | A cluster-only bundle, with `agent_type` from the label and the in-pod attributes BLIND, only with `--register-without-sidecar` (until RC-519 lands); else nothing |
| No sidecar and no label | Nothing |
| None (scaled to zero, deleted) | Nothing, and the workload is forgotten |

**Which pod's view.** The pods are grouped by revision, newest first by
their pods' creation times. The in-pod view comes from a Ready pod on the
newest revision that has a Ready pod with a current report (one that
arrived within two `--sidecar-interval`s): the newest report, ties broken by
pod name. An older revision is used only while every newer one has none,
and then `image_digest`'s note names the newer revision and its pods (a
stuck rollout). Every other current report on that revision is compared
with the chosen one on each in-pod attribute's status, reason and value,
with each pod's own name, UID and node taken out and `agent_instance` left
aside; an attribute that differs gets a note naming the pods.

**The merge.**

| Attribute | From |
|---|---|
| The cluster fields: `image_digest`, `mounts`, `user`, `permissions`, `sandbox_network_policy`, `egress_containment`, `declared_ports`, `services_exposing_agent`, `credential_provenance`, `in_layer_deleted_secrets`, `tool_capability_envelope` | gke-scan, over the chosen revision's Ready pods; image and MCP fields from the chosen pod. The report's copies are never used |
| `agent_instance` | gke-scan: every pod with its name, UID, node, revision, Ready and `has_sidecar`, `pod` and `in_pod_view_from` naming the pod the in-pod view came from (none for a cluster-only bundle), at most 256 pods. The report's is never used |
| `http_operations` | Both, merged by destination: the sidecar's for its MCP servers' origins (RC-512), gke-scan's for Services and MCP servers' upstreams. A destination both list keeps the newer entry that served a spec (the report's arrival against gke-scan's build), else the newer one, so its status is the better of the two; the attribute's status is worked out over the merged list as each side's is |
| `framework_identity`, `owner` | The report's, unless it has no value (not ANSWERED, PARTIAL or TEMPLATED); then gke-scan's: the image config's runtime versions, and the namespace's `rail.datrail.io/owner` label, with a note |
| Everything else, `agent_type` included | The report |

The envelope is gke-scan's: `host_id` is `--cluster-name`, `sandbox_name` the
workload's key, a new `bundle_id`, the build's `collected_at`, gke-scan's
rule pack, its `rule_pack_compatible_from` and its `redaction_version`. `attestations` and `inputs_attempted` are the report's, with
`image` and `manifest` gke-scan's. Each gke-scan attribute that carries a
value has `authored_by` `platform`, but `http_operations` (tier
`interrogated`) and `tool_capability_envelope`, `external`. A bundle that
fails `verify_bundle`, or whose compact JSON passes 4 MB, is never sent, and
is logged and counted.

**When.** [`scheduler.py`](scheduler.py) builds a workload 10 seconds after
the last change that names it (a pod, a Service, a NetworkPolicy, a claim,
the namespace, an MCP server, a sidecar report kept or expired), so a
rollout's burst gives one build, and again every `--interval`. At most 4
builds run at a time, one per workload; a workload changed during its build
is built again after it. A workload isn't built while the reader's copy of
its namespace is older than two intervals, or not listed yet. Each tick drops
reports past two sidecar intervals and those of pods that are gone, and
rebuilds their workloads, so a sidecar silent for two intervals stops its
workload's delivery. A pod is gone once the reader's copy has had it since
its report arrived and no longer does. A report from a pod the copy hasn't
had yet is kept until the pod shows up, or until it is two sidecar
intervals old. The intake reads such a pod from the API, for example when
the watch is running behind.

Each build is one `build` event: the workload, what was decided and why, its
pods and those without the sidecar, and the count of each status. gke-scan
posts the bundle to `/v1/agents/register` with its own credential
(`RAIL_AUTH_MODE=gcp`: its Google identity through Workload Identity), no
`agent_key`, never following a redirect; Rail Center files it under its
`host_id` and `sandbox_name`. What happens to it then is the delivery's
([below](#delivery-logs-metrics-and-health-rc-556)).

## Delivery, logs, metrics and health (RC-556)

[`delivery.py`](delivery.py) posts each bundle the scheduler builds, and
decides what each answer from Rail Center means:

| Rail Center answers | gke-scan |
|---|---|
| 2xx | Keeps the bytes and their content hash (without `bundle_id` and `collected_at`) |
| 429, 5xx, no answer | Retries 5 seconds after the first failure, doubling with ±20% jitter up to 5 minutes, never sooner than a `Retry-After` (read up to an hour): the sidecar reporter's backoff. One bundle per workload waits; a newer build replaces it and goes at its time |
| 401, 403 | gke-scan's credential was refused: tried again once an interval, not on every build. The latest bundle waits for then |
| 409 | The `bundle_id` was used before: drops the kept bytes, so the next post is the fresh bundle with its own `bundle_id`; at once, when the kept bytes were what got the 409 |
| 413, 422, a redirect, another 4xx | Final for that content: the same content isn't posted again for an interval, and a change to it goes at once |

When a build's content hash matches the last one accepted, the bytes
accepted then are posted again, byte for byte, so Rail Center answers
duplicate and the agent's last-seen time moves on: that's what the interval's
resend is for. The bytes and hash are kept in `--state-dir` (the chart's
emptyDir at `/var/lib/gke-scan`), one pair of files per workload, checked
against each other when read back, so a restarted gke-scan still sends a
duplicate. They take at most 768 MiB there, under the chart's 1Gi emptyDir,
which the kubelet would evict gke-scan for passing. Past that, or without a
writable state dir, a workload's bundle is kept in memory only. Retries run
on their own thread, so a backoff never holds up a build. A workload with no
labeled pod left (`gone`) is forgotten by the delivery too: its waiting
retry is dropped, its kept files leave the state dir, and a post in flight
then is neither kept nor retried.

[`telemetry.py`](telemetry.py) writes every line gke-scan logs as one JSON
object on stderr, `{"time", "component": "gke-scan", "event", ...}`, and
serves `/metrics`, `/healthz` and `/readyz` on `--metrics-listen`:

| Event | Fields |
|---|---|
| `list`, `watch`, `stream_error` | the cluster reader's lists, watch restarts and failures: `stream`, `kept`, `changed`, `restarts`, `detail` |
| `build` | `workload`, `action` (send, hold, skip, gone, invalid), `detail`, `pods`, `no_sidecar`, `statuses` (how many ANSWERED, PARTIAL, BLIND, ...) |
| `delivery` | `workload`, `outcome` (accepted, duplicate, retrying, held, dropped, refused, waiting), `status`, `duplicate`, `retry_in` |
| `intake`, `reader`, `scheduler`, `start`, `stop` | `message` |

A line holds names, keys, counts and statuses. Free text goes through the
scanner's `redact_url` for each URL in it and `redact_text` for the rest, and
a bearer token is never written, so the log has no token, env value,
credential-carrying URL or spec content.

| Metric | What |
|---|---|
| `gke_scan_workloads_covered` | workloads whose latest bundle Rail Center accepted, or answered duplicate |
| `gke_scan_pods_without_sidecar` | agent pods with no scan sidecar |
| `gke_scan_workloads_waiting_for_report` | workloads with sidecar pods and no current report, so not sent |
| `gke_scan_builds_total{action}` | builds, by what was decided |
| `gke_scan_deliveries_total{status,outcome}` | Rail Center's answers (`none`: no answer) |
| `gke_scan_deliveries_waiting` | bundles waiting for a retry |
| `gke_scan_last_accepted_timestamp_seconds` | when Rail Center last accepted a bundle |
| `gke_scan_lists_total{kind}`, `gke_scan_watch_restarts_total{kind}`, `gke_scan_stream_errors_total{kind}` | the cluster reader |
| `gke_scan_registry_reads_total{kind,result,cache}` | images and MCP server sources read: `ok` or the reason, from the cache (`hit`) or the registry (`miss`) |

`/healthz` answers 200 while the scheduler's loop has run in the last 2
minutes, and 503 after, so the kubelet restarts a stuck gke-scan. `/readyz`
answers 200 once every kind in every enrolled namespace has been listed, and
stays so: a watch that fails later doesn't take the intake out of its
Service. A namespace gke-scan may not list keeps it unready, which shows a
missing RoleBinding at once.

## Running it

```sh
railmon gke-scan \
  --cluster-name gke-test \
  --center-url https://rail-center.example.com \
  --tls-cert-file /etc/rail/intake/tls.crt \
  --tls-key-file /etc/rail/intake/tls.key
```

With `RAIL_AUTH_MODE=gcp` and `RAIL_AUTH_AUDIENCE` set to Rail Center's URL.

| Flag | Environment variable | Default |
|---|---|---|
| `--cluster-name` | `RAIL_CLUSTER_NAME` | required: the `host_id` the cluster's sidecars report under |
| `--center-url` | `RAIL_CENTER_URL` | required |
| `--tls-cert-file`, `--tls-key-file` | `RAIL_INTAKE_TLS_CERT_FILE`, `RAIL_INTAKE_TLS_KEY_FILE` | required: the intake's certificate from the chart's CA, loaded again when its Secret changes ([`tls_reload.py`](../tls_reload.py)) |
| `--listen` | `RAIL_INTAKE_LISTEN` | `0.0.0.0:8443` |
| `--audience` | `RAIL_INTAKE_AUDIENCE` | `gke-scan` |
| `--kube-api-url`, `--kube-token-file`, `--kube-ca-file` | | the in-cluster API and gke-scan's service account, where Kubernetes mounts them |
| `--namespaces` | `RAIL_NAMESPACES` | required: the enrolled namespaces, comma-separated, or `*` for every namespace |
| `--label-selector` | `RAIL_LABEL_SELECTOR` | `rail.datrail.io/scan=true`: the agent pods |
| `--interval` | `RAIL_INTERVAL_SECONDS` | `3600`: seconds between full lists and between each workload's builds |
| `--registry-access`, `--no-registry-access` | `RAIL_REGISTRY_ACCESS` | yes: read images from their registry (RC-553) |
| `--layer-budget` | `RAIL_LAYER_BUDGET` | `2Gi`: bytes of image layers read per image, plain or with `K`, `M`, `G`, `Ki`, `Mi`, `Gi` (RC-553) |
| `--probe-external`, `--no-probe-external` | `RAIL_PROBE_EXTERNAL` | no: also fetch API specs from upstreams outside the cluster (RC-554); the servers an agent declares are asked either way (RC-619) |
| `--probe-ca-file` | `RAIL_PROBE_CA_FILE` | none: PEM certificates every spec probe trusts beyond each agent's own (RC-619). Set but unreadable, or holding no certificate, exits 2 |
| `--external-mcp-servers-file` | `RAIL_EXTERNAL_MCP_SERVERS_FILE` | none: the image each MCP server outside the cluster runs, as a JSON list (RC-619, above). Set but unreadable or malformed, an image not by digest included, exits 2 |
| `--data-guardrail-url` | `RAIL_DATA_GUARDRAIL_URL` | none: Rail Center's `/data-guardrail` route; nothing is sent there without it |
| `--sidecar-interval` | `RAIL_SIDECAR_INTERVAL_SECONDS` | `3600`: the sidecars' scan interval; a sidecar's report is current for two (RC-555) |
| `--register-without-sidecar`, `--no-register-without-sidecar` | `RAIL_REGISTER_WITHOUT_SIDECAR` | no: send a cluster-only bundle for a labeled workload with no sidecar (RC-555) |
| `--state-dir` | `RAIL_STATE_DIR` | `/var/lib/gke-scan`: where each workload's last accepted bundle is kept across restarts (RC-556) |
| `--metrics-listen` | `RAIL_METRICS_LISTEN` | `0.0.0.0:9090`: `/metrics`, `/healthz` and `/readyz` (RC-556) |

A flag wins over its variable, and a variable over the default. A true or
false variable takes `true`, `false`, `yes`, `no`, `on`, `off`, `1` or `0`. A
missing required value, or one that doesn't parse, exits 2 and names it.
`--data-guardrail-url` is read now for the task that sends there. SIGTERM
stops taking posts, building and retrying, gives posts in flight (sidecars'
to the intake, and gke-scan's builds and posts to Rail Center) up to 8
seconds in all, abandons the rest, and exits 0 within 10 seconds, well
within the chart's 30-second grace period. A bundle waiting for a retry is
dropped: the next gke-scan builds every workload again at start.

gke-scan needs `create` on `tokenreviews` (the `system:auth-delegator`
ClusterRole), and `get` in enrolled namespaces on pods, and on the controllers
it checks a pod's owners against (the chart's `rail-gke-scan-workload-reader`,
which also holds the cluster reader's verbs below):

| API group | Resources |
|---|---|
| `""` (core) | `pods` |
| `apps` | `replicasets`, `deployments`, `statefulsets`, `daemonsets` |
| `batch` | `jobs`, `cronjobs` |
| `argoproj.io` | `rollouts` |

Grant the `rollouts` rule even where Argo isn't installed. The API server
checks permission before it looks for the resource, so without the rule
every read is refused (403) rather than not found (404), and every
sidecar's post is answered 503 until it's granted. The log line names the
read that was refused. The [`railmon-gke` chart](../../../../deploy/helm/railmon-gke/README.md)
grants this and the cluster reader's reads, and runs gke-scan with its
Service and NetworkPolicy (RC-518).

The cluster reader also needs `list` and `watch`, in each enrolled namespace,
on `pods`, `services`, `persistentvolumeclaims` and
`networkpolicies.networking.k8s.io`, and on the enrolled `namespaces` (cluster
scope, by name); for `*`, on all of them cluster-wide. The chart grants these
(RC-557): the same `rail-gke-scan-workload-reader` ClusterRole, bound in each
enrolled namespace, and `rail-gke-scan-namespace-reader`, bound cluster-wide
to the enrolled namespaces by name. The chart doesn't take `*`. Without them,
the reader logs each refused read once, keeps trying each interval, and the
intake's pod check reads the API as before.

## Tests

`tests/unit/test_gke_scan_delivery.py` covers the delivery against a fake
Rail Center for 2xx, duplicate, 401, 403, 409, 413, 422, 429 with
Retry-After, 503 and 500, through gke-scan's real post: unchanged content
resent byte for byte, across a restart too; the backoff and `Retry-After`; a
newer build replacing a waiting one; 401 and 403 once an interval; a redirect
not followed; the state dir unwritable or full. It checks the JSON lines and
their redaction, the metrics, `/healthz` and `/readyz`, and runs the real
`gke_scan.py` against a fake Kubernetes API and a Rail Center that never
answers: its log holds no token or env value, and SIGTERM exits within 10
seconds.

`tests/unit/test_gke_scan_intake.py` runs the intake on loopback with a
mocked TokenReview and pod read, keeping what passes in the real report
store. It covers every check, one bundle per pod at a time, HTTPS with a test
certificate, gke-scan's post against a fake Rail Center (its credential, no
agent key, no redirect, each answer as it was), and `KubeClient` against a
fake Kubernetes API.

`tests/unit/test_gke_scan_bundle.py` covers the bundle and the scheduler,
with reports copied from a real pod-mode scan: a rollout reported only once
the new revision has a Ready pod with a report, a stuck rollout's note, a pod
without the sidecar, each attribute from its source, `http_operations`
merged by destination, two replicas (the newest report, a differing one
named, per-pod values not counted as differences), what is sent for each
kind of workload, the research's recorded pods passing `verify_bundle`, an
invalid or oversized bundle not sent; and, with a fake clock, a burst giving
one build, a report or a Service change rebuilding what it affects, interval
resends, and scaling to zero, a silent sidecar or a stale copy stopping
delivery; and one run through the real cluster reader to a fake Rail Center.

`tests/unit/test_gke_scan_pod_fields.py` covers the resolver and the
pod-spec fields: every workload kind keys as the sidecar's `workload_name`
does, the agent container's choice, the revision, the sidecar and
`agent_type`, and each field on the research's recorded pods
(`tests/unit/fixtures/gke-scan/`, from gke-test, gke-auto and gke-sandbox
on 11/4 and 11/5: the pod fields the collectors read, and env names with
every value left out, so a test can check no env content reaches a field) against what
`central_v3.py` recorded, a moved tag, a pod not yet Ready, and every
podSelector case.

`tests/unit/test_gke_scan_registry.py` covers the registry reader and the
image fields against a local registry with an anonymous-token endpoint, a
private repository, a Google-identity repository and blob redirects to
another host, with images built in the test (the test bed's deleted-secret
layer, its baked test key, a multi-arch index). `tests/unit/test_image_layers.py`
covers the layer walker.

`tests/unit/test_gke_scan_mcp.py` covers the MCP servers: on RC-551's
recorded agent pod and a synthetic MCP server image written to the test bed's
finretail server's shapes, the server is found through `AGENT_MCP_URL` and its
envelope matches the research's recorded output (the same tools, routes,
network call sites and uncalled upstream operations); the missing-annotation,
config-only, other-language, private-image and partial cases; and, against
fake services, parsed operations, 401, external hosts with and without
`--probe-external`, and a redirect to another host not followed. For RC-619:
a declared server matched to its Service, an outside server asked by default
and its upstreams only with the flag, its envelope BLIND unlisted and read
when listed, a refusal naming `networkPolicy.specTargets`, the agent's probe
network carrying the probes, and `parse_external_servers`' refusals.
`tests/unit/test_probe_net.py` covers the trust and route themselves.

`tests/unit/test_gke_scan_reader.py` covers the configuration (a missing or
bad value exits 2 naming it; variables over defaults, flags over variables),
`KubeClient`'s list, watch and backoff, and the cluster reader against a fake
Kubernetes API with list and watch: a watch that ends is watched again from
its last resourceVersion, 410 and the interval list again, a 403 in one
namespace leaves the others readable, each kind's change names the right
workloads, and the intake's pod check answers from the copy.
