"""DR-389: a self scan lists the SKILL.md skills in its own environment.

A scan run in the agent's environment before the agent starts is a self scan,
with no agent process to match a harness profile by. It used to list SKILL.md
skills only from --skills-file, so the docker or pod scan that followed showed
skills the first one didn't have.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCAN = Path(__file__).resolve().parents[2] / "app/scan/scan_agent_environment.py"


class SelfScanSkills(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home, self.project = self.tmp / "home", self.tmp / "project"
        self.home.mkdir()
        self.project.mkdir()

    def skill(self, folder: Path, name: str, text: str | None = None) -> None:
        path = folder / name / "SKILL.md"
        path.parent.mkdir(parents=True)
        path.write_text(text or f"---\nname: {name}\ndescription: About {name}\n---\n", encoding="utf-8")

    def scan(self, *arguments: str) -> dict[str, Any]:
        """skills_inventory from the real command, with nothing of this machine's environment."""
        bundle = self.tmp / "bundle.json"
        done = subprocess.run(
            [sys.executable, str(SCAN), "--mode", "self", "--host-id", "test-host", "--no-feature-file",
             "--evidence-bundle-output", str(bundle), "--output", str(self.tmp / "registration.json"), *arguments],
            cwd=self.project, env={"PATH": os.environ["PATH"], "HOME": str(self.home)},
            capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(bundle.read_text(encoding="utf-8"))["attributes"]["skills_inventory"]

    def test_every_profiles_folders_are_read(self) -> None:
        self.skill(self.home / ".claude/skills", "refunds")
        self.skill(self.project / ".claude/skills", "invoices")
        self.skill(self.home / ".openclaw/skills", "tides")
        self.skill(self.home / ".openclaw/workspace/skills", "berths", "No frontmatter here.\n")
        skills = self.scan()
        self.assertEqual(skills["status"], "ANSWERED")
        by_name = {skill["name"]: skill for skill in skills["value"]}
        self.assertEqual(set(by_name), {"refunds", "invoices", "tides", "berths"})
        self.assertEqual(by_name["refunds"]["description"], "About refunds")
        self.assertEqual(by_name["refunds"]["source_type"], "skills_config")
        self.assertNotIn(str(self.tmp), json.dumps(skills))  # a path is shown as the profile names it

    def test_no_skill_folder_reads_as_before(self) -> None:
        self.assertEqual(self.scan()["status"], "ABSENT")

    def test_an_unreached_mcp_server_still_makes_the_list_partial(self) -> None:
        (self.project / ".mcp.json").write_text(
            json.dumps({"mcpServers": {"crm": {"type": "http", "url": "http://127.0.0.1:9/mcp"}}}), encoding="utf-8")
        self.skill(self.home / ".claude/skills", "refunds")
        skills = self.scan()
        self.assertEqual((skills["status"], skills["reason"]), ("PARTIAL", "NO_SOURCE_ACCESS"))
        self.assertIn("crm", skills["note"])
        self.assertIn("refunds", [skill["name"] for skill in skills["value"]])

    def test_a_skill_the_skills_file_names_too_is_listed_once(self) -> None:
        self.skill(self.home / ".claude/skills", "refunds")
        given = self.tmp / "skills.json"
        given.write_text(json.dumps([{"name": "refunds", "description": "About refunds",
                                      "source_type": "skills_config", "destination_endpoints": []}]), encoding="utf-8")
        skills = self.scan("--skills-file", str(given))
        self.assertEqual([skill["name"] for skill in skills["value"]], ["refunds"])

    def test_the_profiles_share_one_cap(self) -> None:
        for i in range(70):
            self.skill(self.home / ".claude/skills", f"c{i:02d}")
            self.skill(self.home / ".openclaw/skills", f"o{i:02d}")
        skills = self.scan()
        self.assertEqual((skills["status"], skills["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertEqual(len(skills["value"]), 100)


if __name__ == "__main__":
    unittest.main()
