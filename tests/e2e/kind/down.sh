#!/usr/bin/env bash
# Deletes the e2e cluster up.sh made.
set -euo pipefail
kind delete cluster --name "${KIND_CLUSTER:-railmon-e2e}"
