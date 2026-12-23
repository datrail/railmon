#!/usr/bin/env bash
# Brings up the e2e cluster for scan_kind_e2e.py: kind, the scan image, WireMock
# as Rail Center, railmon-gke from this checkout, DR-343 E1's workloads in
# both forms (labelled/ and manual/), and the mock agents of modes.py, with
# what RC-611's external MCP server cases need: test certificates (certs.sh),
# the external names in CoreDNS, and gke-scan trusting the mock registry.
# Safe to run again on a running cluster.
#
#   tests/e2e/kind/up.sh                  build the image from this checkout
#   tests/e2e/kind/up.sh scan-sidecar:ci  use an image already built (CI)
#
# KIND_CLUSTER names the cluster, railmon-e2e by default.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
cluster="${KIND_CLUSTER:-railmon-e2e}"
context="kind-$cluster"
k=(kubectl --context "$context")

if [ -n "${1:-}" ]; then
  docker tag "$1" scan-sidecar:e2e
else
  docker build -f "$root/Dockerfile.scan-sidecar" -t scan-sidecar:e2e "$root"
fi

# The sidecar the chart renders must be the one manual/ was written from.
rendered="$(helm template railmon-gke "$root/deploy/helm/railmon-gke" -n rail-system -f "$here/values.yaml" \
  | python3 "$root/tests/extract_sidecar_spec.py" /dev/stdin)"
if ! diff <(printf '%s\n' "$rendered" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin), indent=2, sort_keys=True))') \
          <(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), indent=2, sort_keys=True))' "$here/sidecar-spec.json") >&2; then
  echo "up.sh: the chart's sidecar spec differs from sidecar-spec.json; regenerate it and manual/ (render_manual.py says how)" >&2
  exit 1
fi

# The listed external server's image, by the digest mock_image.py builds.
image_ref="$(python3 "$here/mock_image.py")"
if ! grep -qF "image: $image_ref" "$here/values.yaml"; then
  echo "up.sh: values.yaml's externalMcpServers doesn't name $image_ref (python3 mock_image.py)" >&2
  exit 1
fi

if ! kind get clusters | grep -qx "$cluster"; then
  kind create cluster --name "$cluster" --config "$here/kind-config.yaml" --wait 120s
fi
"${k[@]}" wait --for=condition=Ready node --all --timeout=120s
kind load docker-image scan-sidecar:e2e --name "$cluster"

for ns in rail-system rail-test agents; do
  "${k[@]}" create namespace "$ns" --dry-run=client -o yaml | "${k[@]}" apply -f -
done

# RC-611's external MCP server cases: certificates made fresh for a new
# cluster (certs.sh), kept for a running one. mock_mcp.py serves with them;
# the agents' CA reaches only the external-* agents (NODE_EXTRA_CA_CERTS),
# the registry's only gke-scan.
if ! "${k[@]}" -n rail-test get secret mock-tls >/dev/null 2>&1; then
  tls="$(mktemp -d)"
  trap 'rm -rf "$tls"' EXIT
  "$here/certs.sh" "$tls"
  "${k[@]}" -n rail-test create secret generic mock-tls --from-file="$tls/mcp.crt" --from-file="$tls/mcp.key" \
    --from-file="$tls/registry.crt" --from-file="$tls/registry.key"
  "${k[@]}" -n agents create configmap agent-test-ca --from-file=ca.crt="$tls/agent-ca.crt" \
    --dry-run=client -o yaml | "${k[@]}" apply -f -
  "${k[@]}" -n rail-system create configmap registry-ca --from-file=ca.crt="$tls/registry-ca.crt" \
    --dry-run=client -o yaml | "${k[@]}" apply -f -
fi

"${k[@]}" apply -f "$here/wiremock.yaml"
"${k[@]}" -n rail-test rollout status deploy/wiremock --timeout=180s

# The test token, a fixed value that is no real credential (test-token).
"${k[@]}" -n rail-system create secret generic rail-center-token \
  --from-file=token=<(tr -d '\n' < "$here/test-token") --dry-run=client -o yaml | "${k[@]}" apply -f -

helm upgrade --install railmon-gke "$root/deploy/helm/railmon-gke" --kube-context "$context" \
  -n rail-system -f "$here/values.yaml" --wait --timeout 5m

# gke-scan reads a registry over https under its own trust, and the chart has
# no setting for a registry's CA: the test registry's goes in by SSL_CERT_FILE.
# A strategic merge, so running it again changes nothing. Only the registry's
# CA: what the external servers' CA gke-scan trusts must come from the
# agents' reports.
"${k[@]}" -n rail-system patch deployment gke-scan --type strategic -p '{"spec": {"template": {"spec": {
  "volumes": [{"name": "test-registry-ca", "configMap": {"name": "registry-ca"}}],
  "containers": [{"name": "gke-scan",
    "env": [{"name": "SSL_CERT_FILE", "value": "/etc/rail/test-registry-ca/ca.crt"}],
    "volumeMounts": [{"name": "test-registry-ca", "mountPath": "/etc/rail/test-registry-ca", "readOnly": true}]}]}}}}'
"${k[@]}" -n rail-system rollout status deploy/gke-scan --timeout=180s

# The webhook's failurePolicy is Ignore, so a labelled pod admitted before it
# answers starts without the sidecar. Wait until a server-side dry run of one
# comes back with it.
for _ in $(seq 1 60); do
  added="$(sed 's/^  name: agent-pod-l$/  name: webhook-probe/' "$here/labelled/pod.yaml" \
    | "${k[@]}" create --dry-run=server -f - -o jsonpath='{.spec.initContainers[*].name}' 2>/dev/null || true)"
  case " $added " in *" rail-scan "*) break ;; esac
  sleep 2
done
case " ${added:-} " in
  *" rail-scan "*) ;;
  *) echo "up.sh: the webhook didn't add the sidecar to a dry-run pod within 2 minutes" >&2; exit 1 ;;
esac

"${k[@]}" apply -f "$here/agent-config.yaml" -f "$here/labelled/" -f "$here/manual/"
# The mock MCP server (mock_mcp.py) first, so the mock agents that use it find it up.
python3 "$here/modes.py" --mock | "${k[@]}" apply -f -
"${k[@]}" -n rail-test rollout status deploy/mock-mcp --timeout=180s

# The external names (mock_mcp.EXTERNAL_HOSTS) resolve to mock_mcp.py's https
# Service in every pod, by a hosts block in CoreDNS's Corefile between markers.
external_ip="$("${k[@]}" -n rail-test get service mcp-external -o jsonpath='{.spec.clusterIP}')"
"${k[@]}" -n kube-system get configmap coredns -o json \
  | python3 "$here/coredns_hosts.py" "$external_ip" | "${k[@]}" apply -f -
"${k[@]}" -n kube-system rollout restart deploy/coredns
"${k[@]}" -n kube-system rollout status deploy/coredns --timeout=120s
"${k[@]}" apply -f "$here/external-egress.yaml"
# The mock agents in their modes (modes.py), files and all.
python3 "$here/modes.py" | "${k[@]}" apply -f -
echo "up.sh: ready; run python3 tests/e2e/kind/scan_kind_e2e.py"
