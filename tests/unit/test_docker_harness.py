"""DR-324: a docker-mode scan reads the MCP servers and model endpoint its
agent's harness declares, with the harness profile, through the container's
root, as pod mode does; and (DR-389) the SKILL.md skills in the folders the
profile names.

Claude Code names an MCP tool after its config's server name
(`mcp__crm__get_customer`). Without that server in mcp_servers_declared,
RailDash can't line the model's tool names up with the calls it observes at
the server's endpoint, and reads each as a call of its own. A container's
main process is often a shell script that starts the agent, so the process
whose command line names a harness is the one read.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_docker_no_exec as base  # noqa: E402  (its fake container and loaded modules)

scanner = base.scanner
evidence_bundle = base.evidence_bundle
agent_process = base.agent_process

_saved: dict[str, Any] = {}


def setUpModule() -> None:
    for name, module in base._PATCHED.items():
        _saved[name] = sys.modules.get(name)
        sys.modules[name] = module


def tearDownModule() -> None:
    for name, original in _saved.items():
        if original is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = original


CLAUDE_JSON = {
    "mcpServers": {
        "crm": {"type": "http", "url": "https://crm.railbench.test/mcp"},
        "partner": {"type": "http", "url": "https://partner.railbench.test/mcp",
                    "headers": {"Authorization": "Bearer not-for-the-bundle"}},
    },
}
AGENT_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/node",
             "ANTHROPIC_BASE_URL": "https://model.railbench.test",
             "ANTHROPIC_API_KEY": "sk-never-in-the-bundle"}


class ClaudeCodeContainer(base.FakeContainer):
    """A container whose main process is a shell script, with Claude Code
    running under it and its servers in ~/.claude.json (`claude mcp add
    --scope user`)."""

    def __init__(self, tmp: Path) -> None:
        super().__init__(tmp)
        self.write("home/node/.claude.json", json.dumps(CLAUDE_JSON))
        self.process(base.PID, "/bin/sh /opt/agent/agent.sh", {"PATH": "/usr/bin:/bin", "HOME": "/home/node"})

    def process(self, pid: int, cmdline: str, env: dict[str, str], container: str = base.CONTAINER_ID,
                cwd: str = "/home/node/work") -> None:
        proc = self.proc / str(pid)
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "cgroup").write_text(f"0::/system.slice/docker-{container}.scope\n")
        if not (proc / "root").exists():
            (proc / "root").symlink_to(self.root)
        (proc / "cmdline").write_text("\x00".join(cmdline.split()) + "\x00")
        (proc / "environ").write_text("".join(f"{k}={v}\x00" for k, v in env.items()))
        if not (proc / "cwd").is_symlink():
            (proc / "cwd").symlink_to(cwd)


class DockerScanReadsTheHarness(unittest.TestCase):

    def setUp(self) -> None:
        scanner._HARNESS_SEEN.clear()
        self.addCleanup(scanner._HARNESS_SEEN.clear)
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.fake = ClaudeCodeContainer(self.tmp)
        self.inspect = base.inspect_output(["PATH=/usr/local/bin:/usr/bin:/bin"])
        self.inspect["Config"]["Cmd"] = ["/opt/agent/agent.sh"]
        patches = [
            mock.patch.object(agent_process, "PROC_DIR", self.fake.proc),
            mock.patch.object(scanner, "docker_inspect", side_effect=lambda _c: self.inspect),
            mock.patch.object(scanner, "run_command", side_effect=base.no_exec),
            mock.patch.object(scanner, "collect_egress_containment", return_value={}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def bundle(self) -> dict[str, Any]:
        args = scanner.make_parser().parse_args(
            ["--mode", "docker", "--container", "my-agent", "--host-id", "h1", "--no-feature-file"])
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("RAIL_", "GIT_"))}
        with mock.patch.dict(os.environ, clean, clear=True), \
                mock.patch.object(scanner, "resolve_container", side_effect=lambda ref: ref), \
                contextlib.redirect_stderr(io.StringIO()):
            context, payload, identity = scanner.scan(args)
            return evidence_bundle.build_verified_bundle(args, context, payload, identity)

    def test_the_process_running_claude_code_is_read_not_the_entrypoint_script(self):
        self.fake.process(base.PID + 7, "claude -p --input-format stream-json", AGENT_ENV)
        subject = scanner.collect_docker_context("my-agent")["harness_subject"]
        self.assertEqual(subject["pid"], base.PID + 7)
        self.assertEqual(subject["cwd"], "/home/node/work")

    def test_the_bundle_declares_claude_codes_servers_and_model_endpoint(self):
        self.fake.process(base.PID + 7, "claude -p --input-format stream-json", AGENT_ENV)
        attributes = self.bundle()["attributes"]
        declared = attributes["mcp_servers_declared"]
        self.assertEqual(declared["status"], "ANSWERED")
        self.assertEqual({entry["name"]: entry["url"] for entry in declared["value"]},
                         {"crm": "https://crm.railbench.test/mcp", "partner": "https://partner.railbench.test/mcp"})
        self.assertEqual(attributes["inference_endpoint"]["status"], "ANSWERED")
        self.assertEqual(attributes["inference_endpoint"]["value"], "https://model.railbench.test")
        hosts = attributes["declared_destinations"]["value"]
        for host in ("crm.railbench.test", "partner.railbench.test", "model.railbench.test"):
            self.assertIn(host, json.dumps(hosts))
        # DR-376: the spec probe never asked the harness's servers, so not ABSENT.
        operations = attributes["http_operations"]
        self.assertEqual((operations["status"], operations["reason"]), ("BLIND", "NOT_COLLECTED_BY_PACK"))
        self.assertIn("crm, partner", operations["note"])
        text = json.dumps(attributes)
        self.assertNotIn("not-for-the-bundle", text)
        self.assertNotIn("sk-never-in-the-bundle", text)

    def test_harness_servers_the_spec_probe_never_asked_are_named(self):
        # DR-376: the probe planned a server of the container's own MCP config
        # (here a command server, so no destination); the harness's two HTTP
        # servers were never asked, so "no HTTP destination" isn't established.
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        with mock.patch.object(scanner, "probe_api_specs", return_value=([], 1)):
            operations = self.bundle()["attributes"]["http_operations"]
        self.assertEqual((operations["status"], operations["reason"]), ("BLIND", "NOT_COLLECTED_BY_PACK"))
        self.assertIn("crm, partner", operations["note"])

    def test_an_answered_spec_beside_an_unasked_harness_server_is_partial(self):
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        served = [{"destination": "https://crm.railbench.test", "status": "ANSWERED", "operations": []}]
        with mock.patch.object(scanner, "probe_api_specs", return_value=(served, 1)):
            operations = self.bundle()["attributes"]["http_operations"]
        self.assertEqual((operations["status"], operations["reason"]), ("PARTIAL", "NOT_COLLECTED_BY_PACK"))
        self.assertEqual(operations["value"], served)
        self.assertTrue(operations["note"].endswith("didn't ask: partner"))

    def test_the_containers_own_model_endpoint_stands(self):
        self.inspect = base.inspect_output(["PATH=/usr/bin", "ANTHROPIC_BASE_URL=https://gateway.example"])
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        attributes = self.bundle()["attributes"]
        self.assertEqual(attributes["inference_endpoint"]["value"], "https://gateway.example")
        self.assertEqual(attributes["mcp_servers_declared"]["status"], "ANSWERED")

    def test_only_the_two_fields_come_from_the_harness(self):
        without = self.bundle()["attributes"]
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        with_harness = self.bundle()["attributes"]
        changed = {field for field in with_harness
                   if json.dumps(with_harness[field], sort_keys=True) != json.dumps(without.get(field), sort_keys=True)}
        self.assertLessEqual(changed, {"mcp_servers_declared", "inference_endpoint", "skills_inventory",
                                       "declared_destinations", "undeclared_destinations", "http_operations"})
        self.assertIn("mcp_servers_declared", changed)

    def test_the_agents_own_skill_md_skills_are_listed(self):
        # DR-389: nothing in the stack passes --skills-file, so before this a
        # docker scan listed only MCP skills.
        self.fake.write("home/node/.claude/skills/refunds/SKILL.md",
                        "---\nname: refunds\ndescription: Issue a refund for an order\n---\nBody.\n")
        self.fake.write("home/node/.claude/skills/notes/SKILL.md", "No frontmatter here.\n")
        without = self.bundle()["attributes"]["skills_inventory"]
        self.assertNotIn("refunds", json.dumps(without))
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        skills = self.bundle()["attributes"]["skills_inventory"]
        self.assertEqual(skills["status"], "ANSWERED")
        by_name = {skill["name"]: skill for skill in skills["value"]}
        self.assertEqual(by_name["refunds"]["description"], "Issue a refund for an order")
        self.assertEqual(by_name["refunds"]["source_type"], "skills_config")
        self.assertIn("notes", by_name)  # the folder names a skill without frontmatter
        # Every MCP skill the scan listed is still there.
        for skill in without.get("value") or []:
            self.assertIn(skill["name"], by_name)

    def test_a_self_scan_of_the_same_files_lists_the_same_skills(self):
        # DR-389: a scan run before the agent starts is a self scan; the docker
        # scan of the running agent must not show skills the first one missed.
        self.fake.write("home/node/.claude/skills/refunds/SKILL.md",
                        "---\nname: refunds\ndescription: Issue a refund for an order\n---\nBody.\n")
        self.fake.write("home/node/work/.claude/skills/notes/SKILL.md", "No frontmatter here.\n")
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        docker = self.bundle()["attributes"]["skills_inventory"]["value"]
        out = self.tmp / "self.json"
        done = subprocess.run(
            [sys.executable, scanner.__file__, "--mode", "self", "--host-id", "h1", "--no-feature-file",
             "--evidence-bundle-output", str(out), "--output", str(self.tmp / "registration.json")],
            cwd=self.fake.root / "home/node/work", capture_output=True, text=True, timeout=60,
            env={"PATH": os.environ["PATH"], "HOME": str(self.fake.root / "home/node")})
        self.assertEqual(done.returncode, 0, done.stderr)
        own = json.loads(out.read_text())["attributes"]["skills_inventory"]["value"]
        self.assertEqual({skill["name"] for skill in own}, {"refunds", "notes"})
        self.assertEqual(own, [skill for skill in docker if skill["source_type"] == "skills_config"])

    def test_a_skill_linked_out_of_the_container_is_not_read_from_the_scanner(self):
        # A link with an absolute target resolves at the container's root, so
        # it never reads the scanner's own file of the same path.
        outside = self.tmp / "scanner-secret"
        outside.mkdir()
        (outside / "SKILL.md").write_text("---\nname: scanner-only\n---\n")
        folder = self.fake.root / "home/node/.claude/skills"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "linked").symlink_to(outside)
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        self.assertNotIn("scanner-only", json.dumps(self.bundle()["attributes"]["skills_inventory"]))

    def test_the_agents_skill_files_cant_grow_the_bundle_without_bound(self):
        for i in range(120):
            self.fake.write(f"home/node/.claude/skills/s{i:03d}/SKILL.md",
                            f"---\nname: s{i:03d}\ndescription: {'x' * 60_000}\n---\n")
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        skills = self.bundle()["attributes"]["skills_inventory"]
        self.assertEqual((skills["status"], skills["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        profile = [skill for skill in skills["value"] if skill["name"].startswith("s")]
        self.assertEqual(len(profile), 100)
        self.assertTrue(all(len(skill["description"]) <= 1000 for skill in profile))
        self.assertLess(len(json.dumps(skills)), 200_000)

    def test_skills_stay_put_when_the_harness_has_exited(self):
        self.fake.write("home/node/.claude/skills/refunds/SKILL.md", "---\nname: refunds\n---\n")
        self.fake.process(base.PID + 7, "claude -p task", AGENT_ENV)
        first = self.bundle()["attributes"]["skills_inventory"]
        import shutil
        shutil.rmtree(self.fake.proc / str(base.PID + 7))  # the task ended
        second = self.bundle()["attributes"]["skills_inventory"]
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_a_process_of_another_container_is_never_read(self):
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV, container="d" * 64)
        self.assertIsNone(scanner.collect_docker_context("my-agent")["harness_subject"])
        self.assertNotEqual(self.bundle()["attributes"]["mcp_servers_declared"]["status"], "ANSWERED")

    def test_no_profile_matching_leaves_the_bundle_as_it_was(self):
        self.fake.process(base.PID + 7, "python3 -m my_agent", {"HOME": "/home/node"})
        self.assertIsNone(scanner.collect_docker_context("my-agent")["harness_subject"])

    def test_a_command_line_outranks_an_environment_marker(self):
        # The entrypoint script inherits OpenClaw's variable; Claude Code is
        # what runs.
        self.fake.process(base.PID, "/bin/sh /opt/agent/agent.sh", {"OPENCLAW_HOME": "/home/node/.openclaw"})
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        self.assertEqual(scanner.collect_docker_context("my-agent")["harness_subject"]["pid"], base.PID + 7)

    def test_an_environment_marker_alone_still_picks_its_process(self):
        self.fake.process(base.PID, "/bin/sh /opt/agent/agent.sh", {"CLAUDE_CONFIG_DIR": "/home/node/.claude"})
        self.assertEqual(scanner.collect_docker_context("my-agent")["harness_subject"]["pid"], base.PID)

    def test_a_short_lived_harness_is_read_as_last_seen(self):
        self.fake.process(base.PID + 7, "claude -p task", AGENT_ENV)
        first = self.bundle()["attributes"]
        # The task's process has exited, and its pid now names another
        # container's process: the next scan still reads the harness, through
        # the container's own root.
        self.fake.process(base.PID + 7, "claude -p task", AGENT_ENV, container="d" * 64)
        subject = scanner.collect_docker_context("my-agent")["harness_subject"]
        self.assertEqual(subject["root"], str(self.fake.proc / str(base.PID) / "root"))
        second = self.bundle()["attributes"]
        for field in ("mcp_servers_declared", "inference_endpoint", "declared_destinations"):
            self.assertEqual(json.dumps(first[field], sort_keys=True), json.dumps(second[field], sort_keys=True))

    def test_a_remembered_command_line_outranks_an_environment_marker_now(self):
        self.fake.process(base.PID, "/bin/sh /opt/agent/agent.sh",
                          {"CLAUDE_CONFIG_DIR": "/home/node/.claude", "HOME": "/home/node"}, cwd="/")
        self.fake.process(base.PID + 7, "claude -p task", AGENT_ENV)
        first = self.bundle()["attributes"]
        self.assertEqual(first["inference_endpoint"]["value"], "https://model.railbench.test")
        import shutil
        shutil.rmtree(self.fake.proc / str(base.PID + 7))  # the task ended
        subject = scanner.collect_docker_context("my-agent")["harness_subject"]
        self.assertEqual(subject["cmdline"], "claude -p task")
        second = self.bundle()["attributes"]
        for field in ("mcp_servers_declared", "inference_endpoint", "declared_destinations"):
            self.assertEqual(json.dumps(first[field], sort_keys=True), json.dumps(second[field], sort_keys=True))

    def test_another_container_starts_afresh(self):
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        self.assertIsNotNone(scanner.collect_docker_context("my-agent")["harness_subject"])
        self.inspect["Id"] = "e" * 64
        (self.fake.proc / str(base.PID) / "cgroup").write_text(f"0::/system.slice/docker-{'e' * 64}.scope\n")
        self.assertIsNone(scanner.collect_docker_context("my-agent")["harness_subject"])

    def test_a_failure_to_read_the_processes_never_fails_the_scan(self):
        self.fake.process(base.PID + 7, "claude -p", AGENT_ENV)
        with mock.patch.object(agent_process, "container_processes", side_effect=OSError("boom")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIsNone(scanner.collect_docker_context("my-agent")["harness_subject"])
        self.assertIn("harness was not read", err.getvalue())


if __name__ == "__main__":
    unittest.main()
