#!/usr/bin/env bash
# gke-scan's Google identity on one cluster (RC-557): its Google service
# account, the Workload Identity binding that lets the chart's gke-scan
# Kubernetes service account act as it, and read access to the Artifact
# Registry repositories its agents' and MCP servers' images are in. It then
# prints what to give Rail Center and the chart.
#
#   deploy/gke/setup-gcp.sh --project PROJECT --cluster-name gke-test \
#     --repository us-docker.pkg.dev/PROJECT/agents \
#     [--repository REGION-docker.pkg.dev/OTHER_PROJECT/REPO ...] \
#     [--cluster-location us-central1] [--namespace rail-system] \
#     [--service-account railmon-gke-scan] [--dry-run]
#
# Each step is skipped when it's already done, so running it again is safe.
# --dry-run prints the gcloud commands that would change something, and runs
# only the reads. Rail Center's side, binding this account to the cluster's
# host_id, is Rail Center's (RC-519): the script prints what it needs.
#
# Needs gcloud, signed in as someone who may create service accounts in the
# project and set IAM policy on the service account and on each repository.

set -euo pipefail

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

project="" cluster="" location="" namespace="rail-system" ksa="gke-scan" gsa_name="railmon-gke-scan" dry_run=0
repositories=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) project="${2:?--project needs a value}"; shift 2 ;;
    --cluster-name) cluster="${2:?--cluster-name needs a value}"; shift 2 ;;
    --cluster-location) location="${2:?--cluster-location needs a value}"; shift 2 ;;
    --namespace) namespace="${2:?--namespace needs a value}"; shift 2 ;;
    --service-account) gsa_name="${2:?--service-account needs a value}"; shift 2 ;;
    --repository) repositories+=("${2:?--repository needs a value}"); shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "setup-gcp.sh: unknown argument $1" >&2; usage ;;
  esac
done
[[ -n "$project" ]] || { echo "setup-gcp.sh: --project is required" >&2; usage; }
[[ -n "$cluster" ]] || { echo "setup-gcp.sh: --cluster-name is required (the chart's clusterName)" >&2; usage; }
[[ "$gsa_name" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ ]] || {
  echo "setup-gcp.sh: --service-account $gsa_name isn't a service account ID (6 to 30 lowercase letters, digits and -)" >&2
  exit 2
}

gsa="${gsa_name}@${project}.iam.gserviceaccount.com"
member="serviceAccount:${project}.svc.id.goog[${namespace}/${ksa}]"

# Runs a command that changes something, or prints it with --dry-run.
change() {
  if [[ $dry_run -eq 1 ]]; then
    printf 'would run:'; printf ' %q' "$@"; printf '\n'
  else
    printf 'running:'; printf ' %q' "$@"; printf '\n'
    "$@"
  fi
}

# Workload Identity must be on for the cluster, or the binding below does nothing.
if [[ -n "$location" ]]; then
  pool=$(gcloud container clusters describe "$cluster" --location "$location" --project "$project" \
    --format 'value(workloadIdentityConfig.workloadPool)')
  if [[ "$pool" != "${project}.svc.id.goog" ]]; then
    echo "setup-gcp.sh: cluster $cluster has Workload Identity pool '${pool}', not ${project}.svc.id.goog;" \
         "turn it on (gcloud container clusters update $cluster --workload-pool=${project}.svc.id.goog)" >&2
    exit 1
  fi
fi

# 1. The Google service account.
if gcloud iam service-accounts describe "$gsa" --project "$project" --format 'value(email)' > /dev/null 2>&1; then
  echo "service account $gsa exists"
else
  change gcloud iam service-accounts create "$gsa_name" --project "$project" \
    --display-name "railmon gke-scan" --description "railmon gke-scan on cluster $cluster: reads agent images and reports to Rail Center"
fi

# 2. Workload Identity: the chart's gke-scan service account acts as it.
if gcloud iam service-accounts get-iam-policy "$gsa" --project "$project" \
    --flatten 'bindings[].members' --filter "bindings.role=roles/iam.workloadIdentityUser AND bindings.members=$member" \
    --format 'value(bindings.members)' 2> /dev/null | grep -qxF "$member"; then
  echo "$member is already a workloadIdentityUser of $gsa"
else
  change gcloud iam service-accounts add-iam-policy-binding "$gsa" --project "$project" \
    --role roles/iam.workloadIdentityUser --member "$member" --condition None
fi

# 3. Read access to each repository, given as HOST/PROJECT/REPOSITORY, the
# form an image name starts with (us-docker.pkg.dev/acme/agents).
# (Written so bash 3.2, macOS's, takes an empty array under set -u.)
for repository in ${repositories[@]+"${repositories[@]}"}; do
  if [[ ! "$repository" =~ ^([a-z0-9-]+)-docker\.pkg\.dev/([^/]+)/([^/]+)$ ]]; then
    echo "setup-gcp.sh: --repository $repository isn't LOCATION-docker.pkg.dev/PROJECT/REPOSITORY" >&2
    exit 2
  fi
  repo_location="${BASH_REMATCH[1]}" repo_project="${BASH_REMATCH[2]}" repo="${BASH_REMATCH[3]}"
  if gcloud artifacts repositories get-iam-policy "$repo" --location "$repo_location" --project "$repo_project" \
      --flatten 'bindings[].members' --filter "bindings.role=roles/artifactregistry.reader AND bindings.members=serviceAccount:$gsa" \
      --format 'value(bindings.members)' 2> /dev/null | grep -qxF "serviceAccount:$gsa"; then
    echo "$gsa can already read $repository"
  else
    change gcloud artifacts repositories add-iam-policy-binding "$repo" --location "$repo_location" \
      --project "$repo_project" --role roles/artifactregistry.reader --member "serviceAccount:$gsa" --condition None
  fi
done
if [[ ${#repositories[@]} -eq 0 ]]; then
  echo "no --repository: gke-scan reads only public images, with an anonymous token"
fi

cat <<EOF

Done$( [[ $dry_run -eq 1 ]] && echo " (dry run: nothing was changed)" ).

For the chart:
  --set clusterName=$cluster
  --set gkeScan.gcpServiceAccount=$gsa

For Rail Center (RC-519): accept bundles signed by $gsa
for host_id $cluster only, with gke-scan's audience (the chart's
gkeScan.authAudience, by default gkeScan.centerUrl).
EOF
