#!/usr/bin/env bash
# Brings up the e2e cluster for scan_kind_e2e.py: kind, the scan image, WireMock
# as Rail Center, railmon-gke from this checkout, DR-343 E1's workloads in
# both forms (labelled/ and manual/), and the mock agents of modes.py. Safe to
# run again on a running cluster.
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

if ! kind get clusters | grep -qx "$cluster"; then
  kind create cluster --name "$cluster" --config "$here/kind-config.yaml" --wait 120s
fi
"${k[@]}" wait --for=condition=Ready node --all --timeout=120s
kind load docker-image scan-sidecar:e2e --name "$cluster"

for ns in rail-system rail-test agents; do
  "${k[@]}" create namespace "$ns" --dry-run=client -o yaml | "${k[@]}" apply -f -
done

"${k[@]}" apply -f "$here/wiremock.yaml"
"${k[@]}" -n rail-test rollout status deploy/wiremock --timeout=180s

# The test token, a fixed value that is no real credential (test-token).
"${k[@]}" -n rail-system create secret generic rail-center-token \
  --from-file=token=<(tr -d '\n' < "$here/test-token") --dry-run=client -o yaml | "${k[@]}" apply -f -

helm upgrade --install railmon-gke "$root/deploy/helm/railmon-gke" --kube-context "$context" \
  -n rail-system -f "$here/values.yaml" --wait --timeout 5m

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
# The mock agents in their modes (modes.py), files and all.
python3 "$here/modes.py" | "${k[@]}" apply -f -
echo "up.sh: ready; run python3 tests/e2e/kind/scan_kind_e2e.py"
