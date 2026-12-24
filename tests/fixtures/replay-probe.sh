#!/bin/sh
# A stand-in for AgentSight in src/pipeline.rs's tests: prints the capture.jsonl
# beside the link it is run through, and exits.
exec cat "${0%/*}/capture.jsonl"
