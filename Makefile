.PHONY: build test test-rust test-python fmt clippy docker scan-sidecar demo clean fetch-agentsight build-ebpf

# The AgentSight release the image pins (DR-204), read from the Dockerfile's
# ARGs so a bump there is the only edit. Overriding AGENTSIGHT_URL to fetch
# something else needs AGENTSIGHT_SHA256 to match it, or set empty to skip
# the check.
DOCKERFILE := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))Dockerfile
AGENTSIGHT_VERSION ?= $(shell sed -n 's/^ARG AGENTSIGHT_VERSION=//p' $(DOCKERFILE))
# The host's architecture picks the asset and its hash, as TARGETARCH does in
# the image (DR-208).
ifeq ($(shell uname -m),aarch64)
AGENTSIGHT_ASSET := agentsight-aarch64
AGENTSIGHT_SHA256 ?= $(shell sed -n 's/^ARG AGENTSIGHT_SHA256_ARM64=//p' $(DOCKERFILE))
else
AGENTSIGHT_ASSET := agentsight
AGENTSIGHT_SHA256 ?= $(shell sed -n 's/^ARG AGENTSIGHT_SHA256=//p' $(DOCKERFILE))
endif
AGENTSIGHT_URL ?= https://github.com/eunomia-bpf/agentsight/releases/download/$(AGENTSIGHT_VERSION)/$(AGENTSIGHT_ASSET)
AGENTSIGHT_BIN := bin/agentsight

build:
	cargo build --release

# Both halves. The Python moved here from railscan under DR-84 and keeps its
# own tests; a Rust-only `make test` would let the scanner rot silently.
test: test-rust test-python

# fmt and clippy run here rather than only in CI, so the feedback arrives while
# the change is still in your head. Warnings are denied: a warning nobody has to
# fix is one nobody reads.
test-rust:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

test-python:
	python3 -m py_compile \
		app/scan/scan_agent_environment.py \
		app/scan/evidence_bundle.py \
		app/scan/compose_evidence_bundle_v2.py \
		app/scan/egress_containment.py \
		app/scan/gke/sidecar/reporter.py \
		app/scan/container_ref.py \
		app/scan/sanitize.py \
		app/scan/gke/sidecar/pod_mode.py \
		app/scan/gke/sidecar/agent_process.py \
		app/scan/gke/sidecar/spec_probe.py \
		app/scan/gke/sidecar/probe_pool.py \
		app/scan/gke/sidecar/probe_net.py \
		app/scan/gke/sidecar/harness/harness_sources.py \
		app/scan/gke/sidecar/harness/reader.py \
		app/scan/gke/sidecar/harness/generic.py \
		app/scan/gke/sidecar/harness/profiles/openclaw.py \
		app/scan/gke/sidecar/harness/profiles/claude-code.py \
		app/scan/gke/sidecar/watcher.py \
		app/scan/gke/central_service/gke_scan.py \
		app/scan/gke/central_service/intake.py \
		app/scan/gke/central_service/kube.py \
		app/scan/gke/central_service/workload.py \
		app/scan/gke/webhook/patch.py \
		app/scan/gke/webhook/scan_webhook.py \
		tests/scan_sidecar_acceptance.py \
		tests/extract_sidecar_spec.py \
		app/listen/follow_container.py \
		app/listen/agentsight_adapter.py \
		app/listen/preflight.py \
		app/listen/file_content.py \
		tests/file_content_acceptance.py \
		tests/record_step_acceptance.py \
		app/collect/follow_container_tls.py \
		app/skills/skill_scanner.py \
		app/forward/forward.py \
		app/openshell/collector.py \
		tools/local-demo/demo_server.py \
		tools/local-demo/demo_client.py \
		tools/local-demo/demo_mcp_call.py \
		python/asp_spelling/asp_spelling.py \
		python/asp_spelling/asp_normalize.py \
		python/asp_spelling/asp_redaction.py \
		python/rail_sanitize/__init__.py
	sh -n tools/local-demo/run_local_demo.sh
	sh -n app/scan/gke/sidecar/railmon-sidecar.sh
	RAILMON_ROOT="$(CURDIR)" sh app/scan/gke/sidecar/railmon-sidecar.sh scan --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" sh app/scan/gke/sidecar/railmon-sidecar.sh scan-webhook --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" ./entrypoint.sh scan --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" ./entrypoint.sh gke-scan --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" ./entrypoint.sh skills --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" ./entrypoint.sh forward --help >/dev/null
	RAILMON_ROOT="$(CURDIR)" ./entrypoint.sh openshell --help >/dev/null
	python3 -m unittest discover -s tests-python
	# asp_spelling (with asp_normalize and asp_redaction) is its own package (Rail Center installs it, RailDash vendors it),
	# so its tests run from its own directory.
	python3 -m unittest discover -s python/asp_spelling/tests
	# rail_sanitize is the part of the sanitizer other components share, a package of its own too.
	python3 -m unittest discover -s python/rail_sanitize/tests

fmt:
	cargo fmt

clippy:
	cargo clippy --all-targets -- -D warnings

# Only needed to run the collector outside the container; the image downloads
# AgentSight itself. The same pinned release as the image, verified the same
# way; a mismatch deletes the download rather than leaving it to be run.
fetch-agentsight:
	mkdir -p bin
	curl -fsSL -o $(AGENTSIGHT_BIN) "$(AGENTSIGHT_URL)"
	@if [ -n "$(AGENTSIGHT_SHA256)" ]; then \
	  echo "$(AGENTSIGHT_SHA256)  $(AGENTSIGHT_BIN)" | sha256sum -c - \
	    || { rm -f $(AGENTSIGHT_BIN); exit 1; }; \
	else \
	  echo "warning: no AGENTSIGHT_SHA256; $(AGENTSIGHT_BIN) is unverified" >&2; \
	fi
	chmod +x $(AGENTSIGHT_BIN)
	$(AGENTSIGHT_BIN) --version

# Back-compat alias.
build-ebpf: fetch-agentsight

docker:
	docker build -t railmon .

# The slim scan-sidecar image (RC-518), and its container test.
scan-sidecar:
	docker build -f Dockerfile.scan-sidecar -t scan-sidecar .
	python3 tests/scan_sidecar_acceptance.py --image scan-sidecar

# BDL-F4's local quickstart: one image, one privileged container, both a
# non-empty inventory and a non-empty capture. Needs what `collect` always
# needs — a Linux kernel with BTF/CO-RE — so this does not run in CI; see
# README.md's "Quick start" and "Platforms" sections.
demo: docker
	mkdir -p out
	docker run --rm --privileged --pid=host -v $(CURDIR)/out:/out railmon demo

clean:
	cargo clean
	rm -f $(AGENTSIGHT_BIN)
