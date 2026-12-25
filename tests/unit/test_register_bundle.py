"""DR-188: `--register` sends rail-center the evidence bundle, not the payload.

Rail Center takes RailMon's evidence bundle on `POST /v1/agents/register`
(RC-387, Daniel 2026-10-09), with the same RAIL_AUTH_MODE credential. These
tests pin RailMon's side of that: the bytes sent are exactly the bytes written
locally and sent to RailDash, every target is attempted on its own, a v2
collection registers once with per-agent state, and no ticket is kept.

The wire-level tests run the real scanner as a subprocess against a loopback
fake of rail-center (and of RailDash), so what is asserted is what left the
process. The collection tests drive `run_one_collection` in process, mocking
only `scan()`, `resolve_targets` and the HTTP call, as test_agent_identity.py's
collection tests do.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCANNER_DIR = ROOT / "app" / "scan"
SCANNER = SCANNER_DIR / "scan_agent_environment.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


scanner = _load("scan_agent_environment", SCANNER)
evidence_bundle = _load("evidence_bundle", SCANNER_DIR / "evidence_bundle.py")
composer = _load("compose_evidence_bundle_v2", SCANNER_DIR / "compose_evidence_bundle_v2.py")
# The rule's own module, loaded on its own, so the tests below anchor on it
# and not on the scanner's re-export.
asp_redaction = _load("asp_redaction_dr366", ROOT / "python" / "asp_spelling" / "asp_redaction.py")

# The scanner's lazy imports must resolve to the objects above, for this
# file's run only (see test_agent_identity.py's note on the same pattern).
_PATCHED_MODULES = {
    "scan_agent_environment": scanner,
    "evidence_bundle": evidence_bundle,
    "compose_evidence_bundle_v2": composer,
}
_saved_modules: dict[str, Any] = {}


def setUpModule() -> None:
    for name, module in _PATCHED_MODULES.items():
        _saved_modules[name] = sys.modules.get(name)
        sys.modules[name] = module


def tearDownModule() -> None:
    for name, original in _saved_modules.items():
        if original is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = original


TOKEN = "x-rail-placeholder-token-do-not-keep"


def v1_answer(agent_id: str = "a-1", duplicate: bool = False) -> dict[str, Any]:
    """RC-387's answer to a v1 bundle: the registration plus the stored bundle."""
    return {
        "agent": {
            "id": agent_id,
            "sandbox_id": "s-1",
            "host_id": "h-1",
            "sandbox_name": "sb",
            "agent_key": "default",
            "environment_fingerprint": "fp-1",
            "provisioning_token": "x-rail-nested",
        },
        "token": TOKEN,
        "expires_at": "2026-10-10T00:00:00Z",
        "evidence_bundle_id": "eb-1",
        "duplicate": duplicate,
    }


def v2_answer(keys: list[str], duplicate: bool = False) -> dict[str, Any]:
    return {
        "agents": [
            {
                "agent": {"id": f"a-{key}", "sandbox_id": "s-1", "host_id": "host-01",
                          "sandbox_name": "shared", "agent_key": key},
                "token": TOKEN,
                "expires_at": "2026-10-10T00:00:00Z",
            }
            for key in keys
        ],
        "evidence_bundle_id": "eb-2",
        "duplicate": duplicate,
    }


class FakeServer:
    """A loopback HTTP server answering each POST from a queue, recording
    path, headers and the exact body bytes. An answer may carry a third
    element, its extra headers (RC-513's Retry-After); `tls` serves HTTPS."""

    def __init__(self, responses: list[tuple], tls: Any = None):
        server = self
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                server.requests.append({
                    "path": self.path,
                    "body": body,
                    "content_type": self.headers.get("Content-Type"),
                    "authorization": self.headers.get("Authorization"),
                })
                status, answer, *extra = server.responses.pop(0) if server.responses else (500, {"error": "exhausted"})
                data = json.dumps(answer).encode()
                self.send_response(status)
                for name, value in (extra[0] if extra else {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls is not None:
            self.httpd.socket = tls.wrap_socket(self.httpd.socket, server_side=True)
        scheme = "https" if tls is not None else "http"
        self.url = f"{scheme}://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RAIL_", "GCE_"))}
    env.update(extra)
    return env


class WireTest(unittest.TestCase):
    """The real scanner, as a subprocess, against loopback fakes."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def server(self, responses):
        server = FakeServer(responses)
        self.addCleanup(server.close)
        return server

    def run_scan(self, extra: list[str], **env: str):
        return subprocess.run(
            [sys.executable, str(SCANNER), "--mode", "self", "--host-id", "h-1",
             "--feature-output", f"{self.tmp}/features.json",
             "--evidence-bundle-output", f"{self.tmp}/bundle.json",
             "--registration-output", f"{self.tmp}/registration.json"] + extra,
            cwd=self.tmp, capture_output=True, text=True, env=clean_env(**env), timeout=120,
        )

    def read(self, name: str) -> dict[str, Any]:
        return json.loads(Path(self.tmp, name).read_text())

    def test_rail_center_gets_the_bundle_bytes_written_locally(self):
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url, "--output", f"{self.tmp}/payload.json"])
        self.assertEqual(proc.returncode, 0, proc.stderr)

        [request] = center.requests
        self.assertEqual(request["path"], "/v1/agents/register")
        self.assertEqual(request["content_type"], "application/json")
        on_disk = Path(self.tmp, "bundle.json").read_bytes()
        self.assertEqual(request["body"], on_disk)
        sent = json.loads(request["body"])
        self.assertEqual(sent["bundle_version"], 1)
        self.assertEqual(sent["attributes"]["agent_type"]["value"], "personal")
        # The payload is still the local artifact, and no longer what is sent.
        payload = self.read("payload.json")
        self.assertIn("environment", payload)
        self.assertNotIn("bundle_version", payload)

        state = self.read("registration.json")
        self.assertEqual(state["agent_id"], "a-1")
        self.assertEqual(state["evidence_bundle_id"], "eb-1")
        self.assertIs(state["duplicate"], False)
        written = Path(self.tmp, "registration.json").read_text()
        self.assertNotIn(TOKEN, written)
        self.assertNotIn("x-rail-nested", written)
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)
        self.assertIn(
            f"registered with rail-center: HTTP 201 agent_id=a-1 bundle=accepted "
            f"state_file={self.tmp}/registration.json",
            proc.stderr,
        )
        self.assertEqual(self.read("features.json")["scan"]["registration_status"], "registered")

    def test_the_bundle_is_sent_with_no_local_bundle_file(self):
        """--no-evidence-bundle skips the file, not the registration."""
        center = self.server([(200, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url, "--no-evidence-bundle"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(center.requests[0]["body"])["bundle_version"], 1)
        self.assertFalse(Path(self.tmp, "bundle.json").exists())

    def test_the_rail_auth_mode_credential_is_presented(self):
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url],
                             RAIL_AUTH_MODE="bearer", RAIL_AUTH_TOKEN="t-123")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(center.requests[0]["authorization"], "Bearer t-123")

    def test_a_rail_center_refusal_does_not_block_raildash_the_feature_file_or_the_bundle(self):
        center = self.server([(422, {"detail": [{"loc": ["body", "attributes", "agent_type"]}]})])
        raildash = self.server([(202, {"asp_id": "asp-1", "duplicate": False})])
        proc = self.run_scan(["--register", "--center-url", center.url, "--raildash-url", raildash.url])

        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("rail-center registration failed: HTTP 422", proc.stderr)
        on_disk = Path(self.tmp, "bundle.json").read_bytes()
        self.assertEqual(center.requests[0]["body"], on_disk)
        self.assertEqual(raildash.requests[0]["body"], on_disk)
        self.assertIn("delivered evidence bundle to raildash: HTTP 202 accepted", proc.stderr)
        self.assertEqual(self.read("features.json")["scan"]["registration_status"], "registration_failed")
        self.assertFalse(Path(self.tmp, "registration.json").exists())

    def test_a_raildash_failure_does_not_block_registration(self):
        center = self.server([(201, v1_answer())])
        raildash = self.server([(500, {"error": "down"})])
        proc = self.run_scan(["--register", "--center-url", center.url, "--raildash-url", raildash.url])

        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("raildash evidence-bundle delivery failed: HTTP 500", proc.stderr)
        self.assertEqual(center.requests[0]["body"], raildash.requests[0]["body"])
        self.assertEqual(self.read("registration.json")["agent_id"], "a-1")
        self.assertEqual(self.read("features.json")["scan"]["registration_status"], "registered")
        self.assertTrue(Path(self.tmp, "bundle.json").exists())

    def test_output_register_response_prints_the_stored_state(self):
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url, "--output-register-response"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        printed = json.loads(proc.stdout)
        self.assertEqual(printed, self.read("registration.json"))
        self.assertNotIn(TOKEN, proc.stdout)

    def test_a_keyed_v1_scan_sends_its_key_as_a_query_parameter(self):
        """A v1 bundle names no agent key, so a keyed scan names it on the URL,
        and rail-center files the registration under it (RC-387)."""
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", f"{center.url}/?tenant=acme", "--agent-key", "planner"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        [request] = center.requests
        self.assertEqual(request["path"], "/v1/agents/register?tenant=acme&agent_key=planner")
        self.assertEqual(request["body"], Path(self.tmp, "bundle.json").read_bytes())
        self.assertNotIn("agent_key", json.loads(request["body"]))
        state = self.read("registration.json")
        self.assertEqual(state["registration_url"], f"{center.url}/v1/agents/register?tenant=acme&agent_key=planner")
        self.assertEqual(self.read("features.json")["scan"]["registration_status"], "registered")

    def test_a_key_outside_the_key_rule_is_refused_not_lowercased(self):
        """Rail Center holds ?agent_key= to the manifest key rule. Lowercasing
        here would file it under a key RailDash does not use, so it is refused,
        nothing sent, and the rest of the scan still runs."""
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url, "--agent-key", "Planner"])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(center.requests, [])
        self.assertIn("--agent-key/RAIL_AGENT_KEY must match", proc.stderr)
        self.assertTrue(Path(self.tmp, "bundle.json").exists())
        self.assertEqual(self.read("features.json")["scan"]["registration_status"], "registration_failed")

    def test_an_unkeyed_v1_scan_sends_no_agent_key(self):
        center = self.server([(201, v1_answer())])
        proc = self.run_scan(["--register", "--center-url", center.url])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(center.requests[0]["path"], "/v1/agents/register")


class InProcessTest(unittest.TestCase):
    """`run_one_scan`/`run_one_collection` in process, the HTTP call mocked."""

    def setUp(self):
        self.saved_env = {k: v for k, v in os.environ.items() if k.startswith(("RAIL_", "GCE_"))}
        for key in self.saved_env:
            os.environ.pop(key)
        self.addCleanup(os.environ.update, self.saved_env)
        evidence_bundle._previous_bundles.clear()
        self.addCleanup(evidence_bundle._previous_bundles.clear)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        stderr = io.StringIO()
        self.stderr = stderr
        redirect = contextlib.redirect_stderr(stderr)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        cwd = contextlib.chdir(self.tmp)
        cwd.__enter__()
        self.addCleanup(cwd.__exit__, None, None, None)

    def args(self, *extra: str) -> argparse.Namespace:
        return scanner.make_parser().parse_args(
            ["--mode", "self", "--host-id", "host-01", "--sandbox-name", "shared",
             "--register", "--center-url", "https://rail-center.internal",
             "--feature-output", f"{self.tmp}/features.json",
             "--evidence-bundle-output", f"{self.tmp}/bundle.json",
             "--registration-output", f"{self.tmp}/registration.json",
             "--compact", *extra]
        )

    def feature(self, suffix: str = "") -> dict[str, Any]:
        return json.loads(Path(self.tmp, "features.json" + suffix).read_text())

    # ── v1 ────────────────────────────────────────────────────────────────

    def test_an_unchanged_interval_scan_resends_the_same_bytes(self):
        """DR-157's reuse is what rail-center sees too: the second pass sends
        the first pass's bytes, and rail-center's `duplicate` is logged."""
        answers = iter([{"status": 201, "body": v1_answer()}, {"status": 200, "body": v1_answer(duplicate=True)}])
        args = self.args()
        with mock.patch.object(scanner, "post_registration", side_effect=lambda *a, **k: next(answers)) as post:
            self.assertEqual(scanner.run_one_scan(args), 0)
            first_file = Path(self.tmp, "bundle.json").read_bytes()
            self.assertEqual(scanner.run_one_scan(args), 0)
        sent = [call.args[1] for call in post.call_args_list]
        self.assertEqual(sent[0], first_file)
        self.assertEqual(sent[1], sent[0])
        self.assertEqual(Path(self.tmp, "bundle.json").read_bytes(), sent[0])
        log = self.stderr.getvalue()
        self.assertIn("bundle=accepted", log)
        self.assertIn("bundle=duplicate", log)
        self.assertIs(json.loads(Path(self.tmp, "registration.json").read_text())["duplicate"], True)

    def test_an_openshell_sandbox_registers_as_default_and_keeps_its_name_for_raildash(self):
        """DR-349 (railxia/docs#210 M3): Rail Center names the agent by
        `(host_id, sandbox_name, agent_key)`, and the sandbox's name is
        already `sandbox_name`, so the agent in it is `default` (no
        `?agent_key=`), the key a proxy that sends none asks for. RailDash
        keys an OpenShell agent by its key alone and keeps the sandbox's
        name, so two sandboxes don't merge there."""
        def args(*extra: str) -> argparse.Namespace:
            return scanner.make_parser().parse_args(
                ["--mode", "docker", "--container", "openshell:my-agent", "--register",
                 "--center-url", "https://rail-center.internal",
                 "--registration-output", f"{self.tmp}/registration.json", "--compact", *extra]
            )

        answer = {"status": 201, "body": v1_answer()}
        payload = {"host_id": "host-01", "sandbox_name": "my-agent"}
        for given, center, raildash in ((args(), None, "my-agent"),
                                        (args("--agent-key", "planner"), "planner", "planner")):
            with self.subTest(center=center):
                self.assertEqual(scanner.center_agent_key(given), center)
                self.assertEqual(scanner.configured_agent_key(given), raildash)
                with mock.patch.object(scanner, "post_registration", return_value=answer) as post:
                    self.assertTrue(scanner.register_bundle(given, b"{}", payload))
                self.assertEqual(post.call_args.kwargs.get("agent_key"), center)
        with mock.patch.dict(os.environ, {"RAIL_AGENT_KEY": "executor"}):
            self.assertEqual(scanner.center_agent_key(args()), "executor")
            self.assertEqual(scanner.configured_agent_key(args()), "executor")

    def test_a_bundle_that_fails_to_build_fails_registration_without_sending(self):
        with mock.patch.object(evidence_bundle, "try_build_verified_bundle", return_value=None), \
                mock.patch.object(scanner, "post_registration") as post:
            code = scanner.run_one_scan(self.args())
        self.assertEqual(code, 2)
        post.assert_not_called()
        self.assertIn("no verified evidence bundle to send", self.stderr.getvalue())
        self.assertEqual(self.feature()["scan"]["registration_status"], "registration_failed")

    def test_the_bundle_does_not_depend_on_the_registration_status(self):
        """Built before the attempt, so it must not read what the attempt sets."""
        args = self.args()
        context, payload, identity = scanner.scan(args)
        fingerprints = set()
        for status in ("registration_failed", "registered", "unregistered"):
            identity["registration_status"] = status
            bundle = evidence_bundle.build_verified_bundle(args, context, payload, identity)
            fingerprints.add(evidence_bundle.content_fingerprint(bundle))
        self.assertEqual(len(fingerprints), 1)

    # ── v2 ────────────────────────────────────────────────────────────────

    def fake_scan(self, args):
        context = scanner.collect_self_context()
        payload = {"type": "personal", "host_id": "host-01", "sandbox_name": "shared"}
        return context, payload, scanner.collect_identity(args, context)

    def collect(self, args, targets, post):
        with mock.patch.object(scanner, "scan", side_effect=self.fake_scan), \
                mock.patch.object(scanner, "resolve_targets", **targets), \
                mock.patch.object(scanner, "post_registration", **post) as posted:
            code = scanner.run_one_collection(args)
        return code, posted

    TARGETS = [
        {"agent_key": "planner", "status": "available", "config_roots": ["/nonexistent/planner"]},
        {"agent_key": "executor", "status": "available", "config_roots": ["/nonexistent/executor"]},
    ]

    def test_a_v2_collection_registers_once_with_state_per_agent(self):
        # The answer lists agents in a different order from the bundle's:
        # state is matched by agent_key, not by position.
        answer = {"status": 201, "body": v2_answer(["planner", "executor"])}
        args = self.args("--target-manifest", "/manifest.yaml")
        code, post = self.collect(args, {"return_value": self.TARGETS}, {"return_value": answer})

        self.assertEqual(code, 0, self.stderr.getvalue())
        post.assert_called_once()
        sent = post.call_args.args[1]
        self.assertEqual(sent, Path(self.tmp, "bundle.json").read_bytes())
        collection = json.loads(sent)
        self.assertEqual(collection["bundle_version"], 2)
        self.assertEqual([a["agent_key"] for a in collection["agents"]], ["executor", "planner"])
        for key in ("planner", "executor"):
            state_path = Path(self.tmp, f"registration.json.{key}")
            state = json.loads(state_path.read_text())
            self.assertEqual(state["agent_id"], f"a-{key}")
            self.assertEqual(state["evidence_bundle_id"], "eb-2")
            self.assertEqual(state["response"]["agent"]["agent_key"], key)
            self.assertNotIn(TOKEN, state_path.read_text())
            self.assertEqual(self.feature(f".{key}")["scan"]["registration_status"], "registered")
            self.assertIn(
                f"bundle=accepted state_file={self.tmp}/registration.json.{key}", self.stderr.getvalue()
            )
        # The sandbox-wide scan has no registration of its own; its feature
        # file says the collection carrying it was registered.
        self.assertFalse(Path(self.tmp, "registration.json").exists())
        self.assertEqual(self.feature()["scan"]["registration_status"], "registered")

    def test_the_bundle_rail_center_gets_names_its_redaction_version(self):
        """DR-366: the v1 bundle and the v2 collection the scan sends both
        carry asp_redaction's version beside rule_pack_version, and each
        still passes its schema."""
        with mock.patch.object(scanner, "post_registration",
                               return_value={"status": 201, "body": v1_answer()}) as post:
            self.assertEqual(scanner.run_one_scan(self.args()), 0, self.stderr.getvalue())
        v1 = json.loads(post.call_args.args[1])
        answer = {"status": 201, "body": v2_answer(["planner", "executor"])}
        code, post = self.collect(self.args("--target-manifest", "/manifest.yaml"),
                                  {"return_value": self.TARGETS}, {"return_value": answer})
        self.assertEqual(code, 0, self.stderr.getvalue())
        v2 = json.loads(post.call_args.args[1])
        self.assertEqual(asp_redaction.REDACTION_VERSION, 1)
        for name, bundle in (("v1", v1), ("v2", v2)):
            with self.subTest(name):
                self.assertEqual(bundle["redaction_version"], asp_redaction.REDACTION_VERSION)
        self.assertEqual(evidence_bundle.contract_problems(v1), [])
        self.assertEqual(evidence_bundle.contract_problems_v2(v2), [])

    def test_the_schemas_take_redaction_version_as_optional(self):
        """An older bundle, with no redaction_version, still validates; one
        below 1 or not an integer does not."""
        bundle = evidence_bundle.build_verified_bundle(*self.fake_v1_inputs())
        older = {key: value for key, value in bundle.items() if key != "redaction_version"}
        self.assertEqual(evidence_bundle.contract_problems(older), [])
        for bad in (0, "1", 1.5):
            with self.subTest(bad=bad):
                self.assertNotEqual(evidence_bundle.contract_problems({**bundle, "redaction_version": bad}), [])
        for version in (1, 2):
            schema = json.loads((ROOT / "schemas" / f"evidence-bundle-v{version}.schema.json").read_text())
            with self.subTest(schema=version):
                self.assertNotIn("redaction_version", schema["required"])
                self.assertEqual(schema["properties"]["redaction_version"]["type"], "integer")
                self.assertEqual(schema["properties"]["redaction_version"]["minimum"], 1)

    def fake_v1_inputs(self):
        args = self.args()
        context, payload, identity = self.fake_scan(args)
        return args, context, payload, identity

    def test_composing_keeps_the_redaction_version_its_sources_name(self):
        """compose_evidence_bundle_v2 carries the sources' redaction_version,
        leaves it out when none names one, and refuses sources that differ."""
        source = evidence_bundle.build_verified_bundle(*self.fake_v1_inputs())
        source = {**source, "host_id": "host-01", "sandbox_name": "shared"}
        older = {key: value for key, value in source.items() if key != "redaction_version"}
        composed = composer.compose("host-01", "shared", {"planner": source, "executor": source})
        self.assertEqual(composed["redaction_version"], asp_redaction.REDACTION_VERSION)
        self.assertNotIn("redaction_version", composer.compose("host-01", "shared", {"planner": older}))
        with self.assertRaisesRegex(ValueError, "one redaction_version"):
            composer.compose("host-01", "shared", {"planner": source, "executor": older})

    def test_both_bundles_say_the_oldest_pack_they_compare_with(self):
        """DR-367: the v1 bundle and the v2 collection Rail Center gets name
        it, and list file_content in every scope with its setting off."""
        with mock.patch.object(scanner, "post_registration",
                               return_value={"status": 201, "body": v1_answer()}) as post:
            self.assertEqual(scanner.run_one_scan(self.args()), 0, self.stderr.getvalue())
        v1 = json.loads(post.call_args.args[1])
        answer = {"status": 201, "body": v2_answer(["planner", "executor"])}
        code, post = self.collect(self.args("--target-manifest", "/manifest.yaml"),
                                  {"return_value": self.TARGETS}, {"return_value": answer})
        self.assertEqual(code, 0, self.stderr.getvalue())
        v2 = json.loads(post.call_args.args[1])
        for name, bundle in (("v1", v1), ("v2", v2)):
            with self.subTest(name):
                self.assertEqual(bundle["rule_pack_compatible_from"], evidence_bundle.RULE_PACK_COMPATIBLE_FROM)
        for scope in (v1, v2["sandbox"], *v2["agents"]):
            self.assertIs(scope["inputs_attempted"]["file_content"]["attempted"], False)

    def test_composing_keeps_the_oldest_pack_its_sources_name(self):
        source = evidence_bundle.build_verified_bundle(*self.fake_v1_inputs())
        source = {**source, "host_id": "host-01", "sandbox_name": "shared"}
        older = {key: value for key, value in source.items() if key != "rule_pack_compatible_from"}
        composed = composer.compose("host-01", "shared", {"planner": source, "executor": source})
        self.assertEqual(composed["rule_pack_compatible_from"], source["rule_pack_compatible_from"])
        self.assertNotIn("rule_pack_compatible_from", composer.compose("host-01", "shared", {"planner": older}))
        with self.assertRaisesRegex(ValueError, "one rule_pack_compatible_from"):
            composer.compose("host-01", "shared", {"planner": source, "executor": older})

    def test_a_failed_scope_says_file_content_was_tried_only_with_its_setting_on(self):
        self.assertIs(evidence_bundle.failed_inputs("PARSE_FAILED", file_content_on=False)
                      ["file_content"]["attempted"], False)
        self.assertEqual(evidence_bundle.failed_inputs("PARSE_FAILED", file_content_on=True)["file_content"],
                         {"attempted": True, "reached": False, "reason": "PARSE_FAILED"})

    def test_an_agent_the_answer_does_not_name_fails_on_its_own(self):
        answer = {"status": 201, "body": v2_answer(["planner"])}
        args = self.args("--target-manifest", "/manifest.yaml")
        code, _ = self.collect(args, {"return_value": self.TARGETS}, {"return_value": answer})
        self.assertEqual(code, 2)
        self.assertIn("named no registration for agent 'executor'", self.stderr.getvalue())
        self.assertEqual(self.feature(".planner")["scan"]["registration_status"], "registered")
        self.assertEqual(self.feature(".executor")["scan"]["registration_status"], "registration_failed")
        self.assertFalse(Path(self.tmp, "registration.json.executor").exists())

    def test_a_skipped_placeholder_does_not_fail_its_siblings(self):
        """An agent discovery did not find is a placeholder in the collection;
        rail-center skips it, the scan reports it, and that is not a failure —
        as a not_found target never fails the collection."""
        targets = self.TARGETS[:1] + [{"agent_key": "critic", "status": "not_found", "reason": "no pid"}]
        body = v2_answer(["planner"])
        body["skipped"] = [{"agent_key": "critic", "reason": "agent_type is not ANSWERED"}]
        args = self.args("--target-manifest", "/manifest.yaml")
        code, post = self.collect(args, {"return_value": targets}, {"return_value": {"status": 201, "body": body}})

        self.assertEqual(code, 0, self.stderr.getvalue())
        post.assert_called_once()
        self.assertEqual(post.call_args.kwargs.get("agent_key"), None)
        sent = json.loads(post.call_args.args[1])
        self.assertEqual([a["agent_key"] for a in sent["agents"]], ["critic", "planner"])
        self.assertIn("rail-center skipped agent 'critic': agent_type is not ANSWERED", self.stderr.getvalue())
        self.assertTrue(Path(self.tmp, "registration.json.planner").exists())
        self.assertFalse(Path(self.tmp, "registration.json.critic").exists())
        self.assertFalse(Path(self.tmp, "features.json.critic").exists())
        self.assertEqual(self.feature(".planner")["scan"]["registration_status"], "registered")

    def test_a_collection_of_only_placeholders_is_not_sent_and_not_a_failure(self):
        """Rail Center refuses a collection with nothing to register; with every
        declared agent not found there is nothing to register, as before."""
        targets = [{"agent_key": "critic", "status": "not_found", "reason": "no pid"}]
        args = self.args("--target-manifest", "/manifest.yaml")
        code, post = self.collect(args, {"return_value": targets}, {"return_value": None})
        self.assertEqual(code, 0, self.stderr.getvalue())
        post.assert_not_called()
        self.assertIn("not registering with rail-center: no agent in the collection", self.stderr.getvalue())
        self.assertEqual(self.feature()["scan"]["registration_status"], "unregistered")
        self.assertEqual(json.loads(Path(self.tmp, "bundle.json").read_text())["agents"][0]["agent_key"], "critic")

    def test_a_skipped_scanned_agent_is_a_registration_failure(self):
        """An agent this collection did scan should have registered; rail-center
        skipping it fails it (and the run), without failing its sibling."""
        body = v2_answer(["planner"])
        body["skipped"] = [{"agent_key": "executor", "reason": "agent_type is not ANSWERED"}]
        args = self.args("--target-manifest", "/manifest.yaml")
        code, _ = self.collect(args, {"return_value": self.TARGETS}, {"return_value": {"status": 201, "body": body}})
        self.assertEqual(code, 2)
        self.assertIn(
            "rail-center registration failed for agent 'executor': skipped: agent_type is not ANSWERED",
            self.stderr.getvalue(),
        )
        self.assertEqual(self.feature(".planner")["scan"]["registration_status"], "registered")
        self.assertEqual(self.feature(".executor")["scan"]["registration_status"], "registration_failed")
        self.assertFalse(Path(self.tmp, "registration.json.executor").exists())

    def test_a_v2_registration_failure_still_writes_and_delivers_everything_else(self):
        failure = scanner.ScannerError("rail-center registration failed: HTTP 503: down")
        args = self.args("--target-manifest", "/manifest.yaml")
        code, post = self.collect(args, {"return_value": self.TARGETS}, {"side_effect": failure})
        self.assertEqual(code, 2)
        post.assert_called_once()
        self.assertEqual(json.loads(Path(self.tmp, "bundle.json").read_text())["bundle_version"], 2)
        for suffix in ("", ".planner", ".executor"):
            self.assertEqual(self.feature(suffix)["scan"]["registration_status"], "registration_failed")
        self.assertFalse(list(Path(self.tmp).glob("registration.json*")))

    # ── DR-234: a configured manifest fails closed ────────────────────────

    RAILDASH = "http://raildash.internal:8080"

    def collect_everywhere(self, args, targets, sandbox_scope=None):
        """`collect`, with a RailDash URL too, recording every rail-center
        and RailDash send. `sandbox_scope`, when given, replaces the sandbox
        scope's (first) `_v1_scope_from_scan_result` answer."""
        real_scope = scanner._v1_scope_from_scan_result
        calls = {"n": 0}

        def scope(target_args):
            calls["n"] += 1
            if sandbox_scope is not None and calls["n"] == 1:
                return sandbox_scope
            return real_scope(target_args)

        answer = {"status": 201, "body": v2_answer(["planner", "executor"])}
        dash = {"status": 201, "body": {"asp_id": "asp-1", "bundle": "accepted"}}
        with mock.patch.object(scanner, "scan", side_effect=self.fake_scan), \
                mock.patch.object(scanner, "resolve_targets", **targets), \
                mock.patch.object(scanner, "_v1_scope_from_scan_result", side_effect=scope), \
                mock.patch.object(scanner, "post_registration", return_value=answer) as center, \
                mock.patch.object(scanner, "post_evidence_bundle", return_value=dash) as raildash:
            code = scanner.run_one_collection(args)
        return code, center, raildash

    def assert_nothing_unkeyed_sent(self, center, raildash):
        for call in center.call_args_list + raildash.call_args_list:
            bundle = json.loads(call.args[1])
            self.assertTrue(
                bundle["bundle_version"] == 2 or call.kwargs.get("agent_key"),
                f"an unkeyed v1 bundle was sent to {call.args[0]}",
            )
        self.assertFalse(Path(self.tmp, "bundle.json").exists(), "an unkeyed v1 bundle was written")

    def test_a_manifest_that_fails_to_resolve_sends_no_unkeyed_v1_bundle(self):
        """Design §5: a configured manifest disables the single-agent
        fallback. The sandbox scan already ran; its v1 bundle goes nowhere,
        and the run says why."""
        args = self.args("--target-manifest", "/manifest.yaml", "--raildash-url", self.RAILDASH)
        code, center, raildash = self.collect_everywhere(
            args, {"side_effect": scanner.ScannerError("manifest unreadable")}
        )
        self.assertEqual(code, 2)
        center.assert_not_called()
        raildash.assert_not_called()
        self.assert_nothing_unkeyed_sent(center, raildash)
        self.assertFalse(Path(self.tmp, "registration.json").exists())
        self.assertIn("MULTI_AGENT_KEY_REQUIRED", self.stderr.getvalue())
        self.assertIn("manifest unreadable", self.stderr.getvalue())
        self.assertEqual(self.feature()["scan"]["registration_status"], "registration_failed")

    def test_a_shared_scan_that_cannot_name_its_sandbox_sends_no_unkeyed_v1_bundle(self):
        """The early shared-scan failure: no host_id/sandbox_name, so no v2
        collection is possible. The sandbox scope's v1 bundle is refused;
        each scanned agent still delivers under its own key."""
        args = self.args("--target-manifest", "/manifest.yaml", "--raildash-url", self.RAILDASH)
        code, center, raildash = self.collect_everywhere(
            args, {"return_value": self.TARGETS}, sandbox_scope=(None, None)
        )
        self.assertEqual(code, 2)
        self.assert_nothing_unkeyed_sent(center, raildash)
        self.assertEqual(
            sorted(call.kwargs.get("agent_key") for call in raildash.call_args_list), ["executor", "planner"]
        )
        self.assertIn("MULTI_AGENT_KEY_REQUIRED", self.stderr.getvalue())
        self.assertFalse(Path(self.tmp, "registration.json").exists())
        self.assertEqual(self.feature()["scan"]["registration_status"], "registration_failed")

    def test_a_well_formed_manifest_scan_is_unchanged(self):
        """The fail-closed path never touches a well-formed collection: one
        v2 collection, the same bytes on disk, at rail-center and at RailDash,
        no refusal logged."""
        args = self.args("--target-manifest", "/manifest.yaml", "--raildash-url", self.RAILDASH)
        code, center, raildash = self.collect_everywhere(args, {"return_value": self.TARGETS})
        self.assertEqual(code, 0, self.stderr.getvalue())
        written = Path(self.tmp, "bundle.json").read_bytes()
        center.assert_called_once()
        raildash.assert_called_once()
        self.assertEqual(center.call_args.args[1], written)
        self.assertEqual(raildash.call_args.args[1], written)
        self.assertEqual(json.loads(written)["bundle_version"], 2)
        self.assertNotIn("MULTI_AGENT_KEY_REQUIRED", self.stderr.getvalue())


class RegistrationStateTest(unittest.TestCase):
    def test_a_v2_answer_is_split_by_agent_key(self):
        split = scanner.registrations_by_agent_key({"status": 200, "body": v2_answer(["b", "a"], duplicate=True)})
        self.assertEqual(set(split), {"a", "b"})
        state = scanner.build_registration_state("https://c", {}, split["a"])
        self.assertEqual(state["agent_id"], "a-a")
        self.assertIs(state["duplicate"], True)
        self.assertNotIn(TOKEN, repr(state))

    def test_skipped_agents_are_read_with_their_reasons(self):
        body = v2_answer([])
        body["skipped"] = [
            {"agent_key": "x", "reason": "agent_type_blind", "attribute_reason": "MULTI_AGENT_SCOPE_UNRESOLVED"},
            {"agent_key": "y"},
            {"agent_key": "z", "reason": "discovery_not_found", "attribute_reason": None},
            "junk",
        ]
        self.assertEqual(
            scanner.skipped_agent_keys({"body": body}),
            {"x": "agent_type_blind (MULTI_AGENT_SCOPE_UNRESOLVED)", "y": "no reason given", "z": "discovery_not_found"},
        )
        self.assertEqual(scanner.skipped_agent_keys({"body": v2_answer([])}), {})
        forged = v2_answer([])
        forged["skipped"] = [{"agent_key": "x", "reason": "r\n[railmon scan] registered", "attribute_reason": "\x1b[2J"}]
        self.assertEqual(
            scanner.skipped_agent_keys({"body": forged}), {"x": "r?[railmon scan] registered (?[2J)"}
        )

    def test_the_registration_url_carries_a_key_query_safely(self):
        self.assertEqual(scanner.registration_url("https://c", "k1"), "https://c/v1/agents/register?agent_key=k1")
        self.assertEqual(
            scanner.registration_url("https://c/api?tenant=a&agent_key=old", "new"),
            "https://c/api/v1/agents/register?tenant=a&agent_key=new",
        )
        self.assertEqual(scanner.registration_url("https://c?tenant=a"), "https://c/v1/agents/register?tenant=a")

    def test_a_v1_shaped_answer_to_a_collection_is_refused(self):
        with self.assertRaises(scanner.ScannerError):
            scanner.registrations_by_agent_key({"status": 201, "body": v1_answer()})


if __name__ == "__main__":
    unittest.main()


# --- RC-513: the reporter retries safely and trusts gke-scan's certificate ---

reporter_mod = scanner._gke("reporter")


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def wait_for(predicate, timeout: float = 5.0) -> bool:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class ReporterTest(unittest.TestCase):
    """gke/sidecar/reporter.py against a local fake gke-scan, for every answer it can give."""

    def setUp(self):
        self.clock = FakeClock()
        self.logs: list[str] = []
        self.reporter = reporter_mod.Reporter(
            scanner.ScannerError, clock=self.clock, rand=lambda: 0.5, log=self.logs.append
        )
        self.addCleanup(self.reporter.close)
        self.stored: list[dict[str, Any]] = []
        env = mock.patch.dict(os.environ, clean_env(), clear=True)
        env.start()
        self.addCleanup(env.stop)

    def server(self, responses):
        server = FakeServer(responses)
        self.addCleanup(server.close)
        return server

    def sender(self, server: FakeServer, data: bytes):
        def send():
            return scanner.post_registration(server.url, data, timeout=reporter_mod.POST_TIMEOUT_SECONDS)
        return send

    def report(self, server: FakeServer, data: bytes = b'{"bundle":"a"}'):
        return self.reporter.report(self.sender(server, data), self.stored.append)

    def advance(self, seconds: float) -> None:
        self.clock.now += seconds
        self.reporter.wake()

    def test_2xx_is_accepted_once(self):
        server = self.server([(201, v1_answer())])
        response = self.report(server)
        self.assertEqual(response["status"], 201)
        self.assertFalse(response["body"]["duplicate"])
        self.assertFalse(self.reporter.waiting)
        self.assertEqual(len(server.requests), 1)

    def test_a_duplicate_is_accepted_and_not_resent(self):
        server = self.server([(200, v1_answer(duplicate=True))])
        response = self.report(server)
        self.assertTrue(response["body"]["duplicate"])
        self.assertFalse(self.reporter.waiting)
        self.advance(600)
        self.assertEqual(len(server.requests), 1)

    def test_a_refused_token_or_bundle_is_final(self):
        for status in (401, 403, 409, 413, 422):
            with self.subTest(status=status):
                server = self.server([(status, {"error": "no"}), (201, v1_answer())])
                with self.assertRaises(scanner.ScannerError) as raised:
                    self.report(server)
                self.assertIn(f"HTTP {status}", str(raised.exception))
                self.assertIn("not resent", str(raised.exception))
                self.assertFalse(self.reporter.waiting)
                self.advance(600)
                self.assertFalse(wait_for(lambda: len(server.requests) > 1, timeout=0.3))

    def test_429_honors_retry_after(self):
        server = self.server([(429, {"error": "slow down"}, {"Retry-After": "120"}), (201, v1_answer())])
        data = b'{"bundle":"a"}'
        with self.assertRaises(scanner.ScannerError) as raised:
            self.report(server, data)
        self.assertIn("retrying in 120s", str(raised.exception))
        self.assertAlmostEqual(self.reporter.next_retry_in(), 120.0)
        self.advance(119)
        self.assertFalse(wait_for(lambda: len(server.requests) > 1, timeout=0.3))
        self.advance(1)
        self.assertTrue(wait_for(lambda: len(server.requests) == 2))
        self.assertEqual(server.requests[1]["body"], data)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertEqual(self.stored[0]["status"], 201)
        self.assertFalse(self.reporter.waiting)

    def test_a_short_retry_after_never_shortens_the_backoff(self):
        server = self.server([(429, {}, {"Retry-After": "1"})])
        with self.assertRaises(scanner.ScannerError):
            self.report(server)
        self.assertAlmostEqual(self.reporter.next_retry_in(), 5.0)

    def test_503_is_retried_after_5_seconds(self):
        server = self.server([(503, {"error": "rail center unreachable"}), (201, v1_answer())])
        with self.assertRaises(scanner.ScannerError) as raised:
            self.report(server)
        self.assertIn("HTTP 503, retrying in 5s", str(raised.exception))
        self.advance(4.9)
        self.assertFalse(wait_for(lambda: len(server.requests) > 1, timeout=0.3))
        self.advance(0.1)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertEqual(len(server.requests), 2)

    def test_500_backs_off_doubling(self):
        server = self.server([(500, {}), (500, {}), (502, {}), (201, v1_answer())])
        with self.assertRaises(scanner.ScannerError):
            self.report(server)
        for attempt, delay in ((2, 5.0), (3, 10.0), (4, 20.0)):
            self.assertAlmostEqual(self.reporter.next_retry_in(), delay)
            self.advance(delay)
            self.assertTrue(wait_for(lambda: len(server.requests) == attempt))
            wait_for(lambda: self.reporter.next_retry_in() != 0.0, timeout=0.5)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertFalse(self.reporter.waiting)

    def test_no_answer_is_retried(self):
        import socket

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        dead = mock.Mock(url=f"http://127.0.0.1:{port}")
        with self.assertRaises(scanner.ScannerError) as raised:
            self.reporter.report(self.sender(dead, b"{}"), self.stored.append)
        self.assertIn("no answer, retrying in 5s", str(raised.exception))
        self.assertTrue(self.reporter.waiting)

    def test_only_the_latest_bundle_is_kept(self):
        server = self.server([(503, {}), (201, v1_answer())])
        with self.assertRaises(scanner.ScannerError):
            self.report(server, b'{"bundle":"old"}')
        with self.assertRaises(scanner.ScannerError) as raised:
            self.report(server, b'{"bundle":"new"}')
        self.assertIn("queued", str(raised.exception))
        # Queued behind the backoff, not sent early.
        self.assertEqual(len(server.requests), 1)
        self.advance(5)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertEqual([r["body"] for r in server.requests], [b'{"bundle":"old"}', b'{"bundle":"new"}'])
        self.advance(600)
        self.assertFalse(wait_for(lambda: len(server.requests) > 2, timeout=0.3))

    def test_a_non_ascii_digit_retry_after_falls_back_to_the_backoff(self):
        server = self.server([(503, {}, {"Retry-After": "²"}), (503, {}, {"Retry-After": "²"}), (201, v1_answer())])
        with self.assertRaises(scanner.ScannerError) as raised:
            self.report(server)
        self.assertIn("HTTP 503, retrying in 5s", str(raised.exception))
        self.advance(5)
        self.assertTrue(wait_for(lambda: len(server.requests) == 2))
        wait_for(lambda: self.reporter.next_retry_in() != 0.0, timeout=0.5)
        self.assertAlmostEqual(self.reporter.next_retry_in(), 10.0)
        self.advance(10)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertFalse(self.reporter.waiting)

    def test_an_unexpected_error_in_the_retry_thread_does_not_stop_it(self):
        server = self.server([(503, {}), (503, {}), (201, v1_answer())])
        failed_once: list[str] = []

        def log(message: str) -> None:
            if "retry failed" in message and not failed_once:
                failed_once.append(message)
                raise RuntimeError("log broke")
            self.logs.append(message)

        self.reporter._log = log
        with self.assertRaises(scanner.ScannerError):
            self.report(server)
        self.advance(5)
        self.assertTrue(wait_for(lambda: any("unexpected error" in m for m in self.logs)))
        self.assertTrue(self.reporter.waiting)
        # The failed retry counted once, the error once more: 5 s doubled twice.
        self.assertAlmostEqual(self.reporter.next_retry_in(), 20.0)
        self.advance(20)
        self.assertTrue(wait_for(lambda: len(self.stored) == 1))
        self.assertEqual(len(server.requests), 3)
        self.assertFalse(self.reporter.waiting)

    def test_a_single_scan_does_not_retry(self):
        single = reporter_mod.Reporter(scanner.ScannerError, background=False, clock=self.clock)
        self.addCleanup(single.close)
        server = self.server([(503, {})])
        with self.assertRaises(scanner.ScannerError) as raised:
            single.report(self.sender(server, b"{}"))
        self.assertIn("not retried by a single scan", str(raised.exception))
        self.assertFalse(single.waiting)

    def test_a_missing_token_is_not_sent_or_retried(self):
        server = self.server([(201, v1_answer())])
        os.environ.update(RAIL_AUTH_MODE="bearer", RAIL_AUTH_TOKEN_FILE="/nonexistent/rail/token")

        def send():
            return scanner.post_registration(server.url, b"{}")

        with self.assertRaises(scanner.ScannerError) as raised:
            self.reporter.report(send)
        self.assertIn("not sent, not retried", str(raised.exception))
        self.assertFalse(self.reporter.waiting)
        self.assertEqual(server.requests, [])


class BackoffTest(unittest.TestCase):
    def test_the_delay_doubles_from_5_seconds_to_5_minutes(self):
        delays = [reporter_mod.backoff_delay(n, lambda: 0.5) for n in range(1, 10)]
        self.assertEqual(delays, [5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0, 300.0])

    def test_jitter_stays_within_20_percent_and_the_cap(self):
        self.assertAlmostEqual(reporter_mod.backoff_delay(1, lambda: 0.0), 4.0)
        self.assertAlmostEqual(reporter_mod.backoff_delay(1, lambda: 1.0), 6.0)
        self.assertEqual(reporter_mod.backoff_delay(20, lambda: 1.0), 300.0)

    def test_retry_after_is_read_as_seconds_or_a_date(self):
        self.assertEqual(reporter_mod.parse_retry_after("120"), 120.0)
        import calendar

        midnight = float(calendar.timegm((2026, 11, 18, 0, 0, 0)))
        self.assertEqual(reporter_mod.parse_retry_after("Wed, 18 Nov 2026 00:02:00 GMT", now=midnight), 120.0)
        self.assertEqual(reporter_mod.parse_retry_after("Wed, 18 Nov 2026 00:02:00 GMT", now=midnight + 600), 0.0)
        self.assertEqual(reporter_mod.parse_retry_after("999999"), reporter_mod.RETRY_AFTER_MAX_SECONDS)
        self.assertIsNone(reporter_mod.parse_retry_after("soon"))
        self.assertIsNone(reporter_mod.parse_retry_after(None))
        # isdigit() is true for these; float() refuses them.
        for value in ("²", "١٢٠", "12³"):
            with self.subTest(value=value):
                self.assertIsNone(reporter_mod.parse_retry_after(value))

    def test_which_answers_are_retried(self):
        for status in (429, 500, 502, 503, 504, None):
            self.assertTrue(reporter_mod.is_retryable(status), status)
        for status in (200, 301, 400, 401, 403, 404, 409, 413, 422):
            self.assertFalse(reporter_mod.is_retryable(status), status)


class PodModePostTest(unittest.TestCase):
    """register_bundle in pod mode goes through the reporter, with a 30 s timeout."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        env = mock.patch.dict(os.environ, clean_env(), clear=True)
        env.start()
        self.addCleanup(env.stop)
        reset = mock.patch.object(reporter_mod, "_REPORTER", None)
        reset.start()
        self.addCleanup(reset.stop)

    def args(self, mode: str, url: str, *extra: str) -> argparse.Namespace:
        return scanner.make_parser().parse_args(
            ["--mode", mode, "--register", "--center-url", url,
             "--registration-output", f"{self.tmp}/registration.json", *extra])

    def test_pod_mode_posts_with_a_30_second_timeout(self):
        self.assertEqual(reporter_mod.POST_TIMEOUT_SECONDS, 30.0)
        with mock.patch.object(scanner, "post_registration", return_value={"status": 201, "body": v1_answer()}) as post:
            scanner._post_bundle(self.args("pod", "http://gke-scan"), "http://gke-scan", b"{}", {}, None)
        self.assertEqual(post.call_args.kwargs["timeout"], 30.0)

    def test_self_mode_keeps_its_one_attempt(self):
        with mock.patch.object(scanner, "post_registration", return_value={"status": 201, "body": v1_answer()}) as post:
            scanner._post_bundle(self.args("self", "http://rc"), "http://rc", b"{}", {}, None)
        self.assertNotIn("timeout", post.call_args.kwargs)
        self.assertIsNone(reporter_mod._REPORTER)

    def test_an_interval_sidecar_retries_and_stores_the_state(self):
        server = FakeServer([(503, {}), (201, v1_answer(agent_id="a-retried"))])
        self.addCleanup(server.close)
        args = self.args("pod", server.url, "--interval", "3600")
        clock = FakeClock()
        reporter = reporter_mod.Reporter(scanner.ScannerError, clock=clock, rand=lambda: 0.5, log=lambda m: None)
        self.addCleanup(reporter.close)
        reporter_mod._REPORTER = reporter
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(scanner.register_bundle(args, b'{"bundle":"x"}', {}))
            clock.now += 5
            reporter.wake()
            self.assertTrue(wait_for(lambda: Path(self.tmp, "registration.json").exists()))
        state = json.loads(Path(self.tmp, "registration.json").read_text())
        self.assertEqual(state["agent_id"], "a-retried")
        self.assertNotIn(TOKEN, json.dumps(state))

    # RC-555: gke-scan keeps the bundle as the pod's latest report and answers
    # 202 with no agent, which is the whole of the sidecar's part.
    @staticmethod
    def _gke_scan_accepted() -> dict[str, Any]:
        """intake.py's own 202 body. Its dataclasses need it in sys.modules while it loads."""
        name = "gke_scan_intake_answer"
        spec = importlib.util.spec_from_file_location(name, SCANNER_DIR / "gke" / "central_service" / "intake.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(name, None)
        return json.loads(module.ACCEPTED)

    GKE_SCAN_ACCEPTED = _gke_scan_accepted.__func__()

    def test_gke_scans_202_is_a_successful_report(self):
        server = FakeServer([(202, self.GKE_SCAN_ACCEPTED)])
        self.addCleanup(server.close)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertTrue(scanner.register_bundle(
                self.args("pod", server.url), b'{"bundle":"x"}', {"host_id": "h-1", "sandbox_name": "ns/agent"}))
        self.assertEqual(len(server.requests), 1)
        state = json.loads(Path(self.tmp, "registration.json").read_text())
        self.assertEqual(state["status"], 202)
        self.assertEqual(state["outcome"], "accepted")
        self.assertEqual(state["gke_scan_url"], server.url)
        self.assertEqual(state["request_summary"]["sandbox_name"], "ns/agent")
        self.assertNotIn("agent_id", state)
        self.assertIn("reported to gke-scan: HTTP 202 accepted", stderr.getvalue())

    def test_an_interval_sidecars_retry_stores_gke_scans_202(self):
        server = FakeServer([(503, {}), (202, self.GKE_SCAN_ACCEPTED)])
        self.addCleanup(server.close)
        args = self.args("pod", server.url, "--interval", "3600")
        clock = FakeClock()
        reporter = reporter_mod.Reporter(scanner.ScannerError, clock=clock, rand=lambda: 0.5, log=lambda m: None)
        self.addCleanup(reporter.close)
        reporter_mod._REPORTER = reporter
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(scanner.register_bundle(args, b'{"bundle":"x"}', {}))
            clock.now += 5
            reporter.wake()
            self.assertTrue(wait_for(lambda: Path(self.tmp, "registration.json").exists()))
        state = json.loads(Path(self.tmp, "registration.json").read_text())
        self.assertEqual((state["status"], state["outcome"]), (202, "accepted"))

    def test_only_pod_mode_takes_an_answer_with_no_agent(self):
        with mock.patch.object(scanner, "post_registration",
                               return_value={"status": 202, "body": self.GKE_SCAN_ACCEPTED}), \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertFalse(scanner.register_bundle(self.args("self", "http://rc"), b"{}", {}))
        self.assertIn("did not contain agent object", stderr.getvalue())
        self.assertFalse(Path(self.tmp, "registration.json").exists())

    def test_pod_mode_refuses_an_answer_that_is_not_an_object(self):
        with mock.patch.object(scanner, "post_registration", return_value={"status": 202, "body": ["accepted"]}), \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertFalse(scanner.register_bundle(self.args("pod", "http://gke-scan"), b"{}", {}))
        self.assertIn("gke-scan's answer did not contain an object body", stderr.getvalue())


class CenterCaTest(unittest.TestCase):
    """--center-ca-file: a self-signed CA is trusted for --center-url only."""

    @classmethod
    def setUpClass(cls):
        import shutil
        import ssl

        if shutil.which("openssl") is None:
            raise unittest.SkipTest("openssl is needed to make a test CA")
        cls.dir = tempfile.mkdtemp()
        d = Path(cls.dir)
        # Key identifiers too: Python 3.13's default context checks X.509 strictly.
        (d / "server.ext").write_text(
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        (d / "ca.ext").write_text(
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n")
        for cmd in (
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.csr",
             "-subj", "/CN=railmon-test-ca"],
            ["openssl", "x509", "-req", "-in", "ca.csr", "-signkey", "ca.key", "-out", "ca.crt", "-days", "2",
             "-extfile", "ca.ext"],
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
             "-subj", "/CN=127.0.0.1"],
            ["openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", "server.crt", "-days", "2", "-extfile", "server.ext"],
        ):
            subprocess.run(cmd, cwd=d, check=True, capture_output=True)
        cls.ca = str(d / "ca.crt")
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(d / "server.crt", d / "server.key")

    @classmethod
    def tearDownClass(cls):
        __import__("shutil").rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        env = mock.patch.dict(os.environ, clean_env(), clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.server = FakeServer([(201, v1_answer())], tls=self.tls)
        self.addCleanup(self.server.close)

    def test_the_post_succeeds_with_the_ca(self):
        response = scanner.post_registration(self.server.url, b"{}", ca_file=self.ca)
        self.assertEqual(response["status"], 201)

    def test_the_variable_sets_it_too(self):
        os.environ["RAIL_CENTER_CA_FILE"] = self.ca
        args = scanner.make_parser().parse_args(["--register", "--center-url", self.server.url])
        self.assertEqual(scanner.configured_center_ca_file(args), self.ca)

    def test_the_post_fails_without_it_and_is_retryable(self):
        with self.assertRaises(scanner.RegistrationError) as raised:
            scanner.post_registration(self.server.url, b"{}")
        self.assertIsNone(raised.exception.status)
        self.assertIn("CERTIFICATE_VERIFY_FAILED", str(raised.exception))
        self.assertEqual(self.server.requests, [])

    def test_other_connections_keep_the_system_store(self):
        scanner.post_registration(self.server.url, b"{}", ca_file=self.ca)
        with self.assertRaises(scanner.URLError):
            scanner.urlopen(self.server.url, timeout=5)

    def test_an_unreadable_ca_is_refused_before_sending(self):
        with self.assertRaises(scanner.ScannerError) as raised:
            scanner.post_registration(self.server.url, b"{}", ca_file="/nonexistent/ca.crt")
        self.assertNotIsInstance(raised.exception, scanner.RegistrationError)
        self.assertEqual(self.server.requests, [])
