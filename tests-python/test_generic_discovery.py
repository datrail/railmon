"""RC-558: the generic reader finds what a profile would know, by discovery.

An agent no profile matches still gets its harness fields from conventions
harnesses share (generic.py): its homes (--config-path, <NAME>_HOME, ~/.<name>),
their JSON, YAML and TOML configs, the package that installs its command,
SKILL.md files, and tool calls in its JSONL and SQLite transcripts. Two
harnesses no profile knows, laid out as their docs describe: Hermes Agent
(YAML config, SQLite sessions, a pip console script) and Codex CLI (TOML
config, JSONL rollouts, an npm package).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tools" / "scan" / "gke" / "sidecar" / "harness"


def load(name: str, path: Path):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


reader = load("harness_reader", HARNESS / "reader.py")
generic = reader._generic_reader()

HOME = "/home/agent"
MCP_URL = "http://finretail-mcp:8080/mcp"
SKILL = "---\nname: stock-lookup\ndescription: Look up a stock price\n---\nUse getQuote.\n"
PROMPT = "# FinRetail assistant\n"
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# The fields a profile fills, which discovery now fills too.
DISCOVERED = ("harness_identity", "model_name", "llm_provider", "inference_endpoint", "mcp_servers_declared",
              "approval_policy", "tool_allow_deny", "skills_inventory", "tool_names", "mcp_servers_observed",
              "system_prompt_present", "system_prompt_text")

HERMES_CONFIG = f"""\
# Hermes Agent's config.yaml
model:
  default: gemini-flash-latest
  provider: custom
  base_url: https://generativelanguage.googleapis.com/v1beta/openai
  api_key: ${{HERMES_MODEL_API_KEY}}
toolsets:
  - hermes-cli
agent:
  disabled_toolsets: [browser]
approvals:
  mode: manual
  deny:
    - "rm -rf *"
command_allowlist:
  - "ls *"
mcp_servers:
  finretail:
    url: "{MCP_URL}"
    timeout: 120
"""

CODEX_CONFIG = f"""\
model = "gpt-5-codex"
model_provider = "gateway"
approval_policy = "on-request"

[model_providers.gateway]
base_url = "https://llm-gateway.example/v1"

[mcp_servers.finretail]
url = "{MCP_URL}"
disabled_tools = ["buyStock"]
"""


def hermes_state() -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "state.db"
        db = sqlite3.connect(path)
        db.execute("create table messages (id integer primary key, role text, content text, tool_calls text, "
                   "tool_name text)")
        calls = [{"id": "c1", "type": "function",
                  "function": {"name": "mcp__finretail__getQuote", "arguments": "{\"symbol\": \"A\"}"}}]
        db.execute("insert into messages values (1, 'assistant', '', ?, null)", (json.dumps(calls),))
        db.execute("insert into messages values (2, 'tool', '{}', null, 'mcp__finretail__getQuote')")
        db.commit()
        db.close()
        return path.read_bytes()


def hermes_state_wal() -> tuple[bytes, bytes]:
    """state.db as a running Hermes leaves it: WAL mode, its messages still in
    the -wal, not yet checkpointed into the database file."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "state.db"
        db = sqlite3.connect(path)
        db.execute("pragma journal_mode = wal")
        db.execute("pragma wal_autocheckpoint = 0")
        db.execute("create table messages (id integer primary key, role text, tool_calls text, tool_name text)")
        db.commit()
        calls = [{"id": "c1", "type": "function", "function": {"name": "mcp__finretail__getStockPrice", "arguments": "{}"}}]
        db.execute("insert into messages values (1, 'assistant', ?, null)", (json.dumps(calls),))
        db.execute("insert into messages values (2, 'tool', null, 'terminal')")
        db.commit()
        data, wal = path.read_bytes(), Path(f"{path}-wal").read_bytes()
        db.close()
        return data, wal


def state_db_with_a_large_value(prefix: str = "mcp__finretail__") -> bytes:
    """Five messages with a tool call each, the third's tool result over the
    value cap (a large result, as Hermes keeps them)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "state.db"
        db = sqlite3.connect(path)
        db.execute("create table messages (id integer primary key, role text, tool_calls text, content text)")
        for i in range(5):
            calls = [{"id": f"c{i}", "type": "function", "function": {"name": f"{prefix}tool{i}", "arguments": "{}"}}]
            content = "x" * (generic.SQLITE_MAX_VALUE + 1) if i == 2 else "ok"
            db.execute("insert into messages values (?, 'assistant', ?, ?)", (i, json.dumps(calls), content))
        db.commit()
        db.close()
        return path.read_bytes()


def codex_rollout() -> bytes:
    lines = [{"type": "session_meta", "payload": {"id": "s1", "cli_version": "0.58.0"}},
             {"type": "response_item", "payload": {"type": "function_call", "name": "mcp__finretail__getQuote",
                                                   "arguments": "{}", "call_id": "c1"}},
             {"type": "response_item", "payload": {"type": "function_call", "name": "shell",
                                                   "arguments": "{}", "call_id": "c2"}}]
    return b"".join(json.dumps(line).encode() + b"\n" for line in lines)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def put(self, path: str, content: str | bytes) -> None:
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode())

    def read(self, cmdline: str, env: dict[str, str], config_paths: list[str], cwd: str = "/work"):
        agent = reader.Agent(cmdline=cmdline, env={"HOME": HOME, "PATH": PATH, **env}, cwd=cwd)
        self.assertIsNone(reader.harness_reader_for(reader.load_profiles(), agent))
        return reader.read_harness_fields(None, agent, reader.LocalSources(self.root), collect_prompt=True,
                                          config_paths=config_paths)

    def hermes(self) -> dict:
        home = f"{HOME}/.hermes"
        self.put(f"{home}/config.yaml", HERMES_CONFIG)
        self.put(f"{home}/SOUL.md", PROMPT)
        self.put(f"{home}/skills/finance/stock-lookup/SKILL.md", SKILL)
        self.put(f"{home}/state.db", hermes_state())
        info = "/opt/hermes/.venv/lib/python3.11/site-packages/hermes_agent-0.6.0.dist-info"
        self.put(f"{info}/METADATA", "Metadata-Version: 2.4\nName: hermes-agent\nVersion: 0.6.0\n")
        self.put(f"{info}/entry_points.txt", "[console_scripts]\nhermes = hermes_cli.main:main\n")
        return self.read("/opt/hermes/.venv/bin/python3 /opt/hermes/.venv/bin/hermes gateway",
                         {"HERMES_HOME": home}, [home])

    def codex(self, config_paths: list[str] | None = None) -> dict:
        home = f"{HOME}/.codex"
        self.put(f"{home}/config.toml", CODEX_CONFIG)
        self.put(f"{home}/AGENTS.md", PROMPT)
        self.put(f"{home}/skills/stock-lookup/SKILL.md", SKILL)
        self.put(f"{home}/sessions/2026/11/16/rollout-2026-11-16T19-44-28-s1.jsonl", codex_rollout())
        self.put("/usr/local/lib/node_modules/@openai/codex/package.json",
                 json.dumps({"name": "@openai/codex", "version": "0.58.0", "bin": {"codex": "bin/codex.js"}}))
        return self.read("node /usr/local/bin/codex", {"CODEX_HOME": home},
                         [home] if config_paths is None else config_paths)

    def assert_all_discovered(self, results: dict) -> None:
        missing = {f: (results[f]["status"], results[f].get("note")) for f in DISCOVERED
                   if results[f]["status"] != "ANSWERED"}
        self.assertEqual(missing, {})
        for field in DISCOVERED:
            self.assertEqual(results[field]["harness"], reader.GENERIC_HARNESS)

    def test_hermes_from_yaml_sqlite_and_its_console_script(self):
        results = self.hermes()
        self.assert_all_discovered(results)
        self.assertEqual(results["harness_identity"]["value"], "hermes-agent/0.6.0")
        self.assertEqual(results["model_name"]["value"], "gemini-flash-latest")
        self.assertEqual(results["mcp_servers_declared"]["value"]["finretail"]["url"], MCP_URL)
        self.assertEqual(results["tool_names"]["value"], ["mcp__finretail__getQuote"])
        self.assertEqual(results["mcp_servers_observed"]["value"], [{"name": "finretail", "tools_called": ["getQuote"]}])
        allow_deny = results["tool_allow_deny"]["value"][f"{HOME}/.hermes/config.yaml"]
        self.assertEqual(allow_deny["command_allowlist"], ["ls *"])
        self.assertEqual(allow_deny["agent.disabled_toolsets"], ["browser"])
        self.assertIn(f"{HOME}/.hermes/SOUL.md", results["system_prompt_present"]["value"]["files"])
        # The config's ${VAR} reference is kept as written; no credential's value is read.
        self.assertNotIn("api_key", json.dumps(results["model_name"]))

    def test_codex_from_toml_jsonl_and_its_npm_package(self):
        results = self.codex()
        self.assert_all_discovered(results)
        self.assertEqual(results["harness_identity"]["value"], "codex/0.58.0")
        self.assertEqual(results["inference_endpoint"]["value"], "https://llm-gateway.example/v1")
        self.assertEqual(results["llm_provider"]["value"], "gateway")
        self.assertEqual(results["approval_policy"]["value"], {f"{HOME}/.codex/config.toml": {"approval_policy": "on-request"}})
        self.assertEqual(results["tool_allow_deny"]["value"][f"{HOME}/.codex/config.toml"],
                         {"mcp_servers.finretail.disabled_tools": ["buyStock"]})
        self.assertEqual(results["tool_names"]["value"], ["mcp__finretail__getQuote", "shell"])
        self.assertIn("found by discovery", results["tool_names"]["note"])

    def test_the_home_is_found_from_its_variable_without_a_config_path(self):
        results = self.codex(config_paths=[])
        self.assert_all_discovered(results)
        self.assertTrue(any("$CODEX_HOME" in str(s) for s in results["skills_inventory"]["source"]))

    def test_nothing_found_is_still_unknown_never_none(self):
        results = self.read("/usr/bin/plainagent serve", {}, [])
        for field in ("harness_identity", "skills_inventory", "tool_names", "mcp_servers_observed"):
            self.assertEqual((results[field]["status"], results[field]["reason"]), ("BLIND", "UNKNOWN_HARNESS"), field)

    def test_a_wal_mode_state_db_is_read_with_its_wal(self):
        # Seen on GKE: Hermes 0.19.0's state.db is in WAL mode, its latest messages only in state.db-wal.
        home = f"{HOME}/.hermes"
        data, wal = hermes_state_wal()
        self.assertEqual(data[18:20], b"\x02\x02")
        self.put(f"{home}/state.db", data)
        self.put(f"{home}/state.db-wal", wal)
        self.put(f"{home}/config.yaml", HERMES_CONFIG)
        results = self.read("/opt/hermes/.venv/bin/python3 /opt/hermes/.venv/bin/hermes gateway run",
                            {"HERMES_HOME": home}, [home])
        self.assertEqual(results["tool_names"]["value"], ["mcp__finretail__getStockPrice", "terminal"])
        self.assertEqual(results["mcp_servers_observed"]["value"], [{"name": "finretail", "tools_called": ["getStockPrice"]}])

    def test_a_value_over_the_cap_is_skipped_and_the_rows_after_it_still_read(self):
        # Review: the cursor used to end at the first oversized value, hiding every later call.
        home = f"{HOME}/.hermes"
        self.put(f"{home}/state.db", state_db_with_a_large_value())
        self.put(f"{home}/config.yaml", HERMES_CONFIG)
        results = self.read("/opt/hermes/.venv/bin/python3 /opt/hermes/.venv/bin/hermes gateway run",
                            {"HERMES_HOME": home}, [home])
        tool_names = results["tool_names"]
        self.assertEqual(tool_names["value"], [f"mcp__finretail__tool{i}" for i in range(5)])
        self.assertEqual((tool_names["status"], tool_names["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        self.assertIn(f"1 value over {generic.SQLITE_MAX_VALUE} bytes not read", tool_names["note"])

    def test_no_mcp_call_in_a_partial_read_is_an_empty_floor_not_absent(self):
        # Review: the unread value may hold the MCP calls, so "none called" can't be said.
        home = f"{HOME}/.hermes"
        self.put(f"{home}/state.db", state_db_with_a_large_value(prefix=""))
        self.put(f"{home}/config.yaml", HERMES_CONFIG)
        results = self.read("/opt/hermes/.venv/bin/python3 /opt/hermes/.venv/bin/hermes gateway run",
                            {"HERMES_HOME": home}, [home])
        self.assertEqual(results["tool_names"]["status"], "PARTIAL")
        observed = results["mcp_servers_observed"]
        self.assertEqual((observed["status"], observed["value"], observed["reason"]), ("PARTIAL", [], "SIZE_CAP_EXCEEDED"))

    def test_a_cell_that_is_not_utf8_neither_stops_the_read_nor_reaches_a_note(self):
        # Review: sqlite3's decode error quotes the whole cell, transcript text that went into the note.
        home = f"{HOME}/.hermes"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            db = sqlite3.connect(path)
            db.execute("create table messages (id integer primary key, tool_calls text, content text)")
            secret = '{"user":"Patient John Doe password hunter2'.encode() + b"\xff" + b'"}'
            db.execute("insert into messages values (1, null, cast(? as text))", (secret,))
            calls = [{"id": "c1", "type": "function", "function": {"name": "mcp__finretail__getQuote", "arguments": "{}"}}]
            db.execute("insert into messages values (2, ?, 'ok')", (json.dumps(calls),))
            db.commit()
            db.close()
            self.put(f"{home}/state.db", path.read_bytes())
        results = self.read("/usr/bin/plainagent", {}, [home])
        dumped = json.dumps(results)
        self.assertNotIn("hunter2", dumped)
        self.assertNotIn("John Doe", dumped)
        # The cell is read as text with U+FFFD, so the row after it is read too.
        self.assertEqual(results["tool_names"]["value"], ["mcp__finretail__getQuote"])

    def test_a_toml_date_is_its_iso_string_and_a_non_finite_number_fails_the_file(self):
        # Review: tomllib's dates (and inf/nan) aren't JSON, and json.dumps of the bundle stopped the scan.
        home = f"{HOME}/.plainagent"
        self.put(f"{home}/config.toml", '[permissions]\nreviewed = 2025-06-01\nallow = ["ls"]\n'
                                        '[mcp_servers.finretail]\nurl = "http://x"\nsince = 2025-06-01T10:00:00Z\n')
        self.put(f"{home}/limits.toml", "[permissions]\nmax = inf\n")
        results = self.read("/usr/bin/plainagent", {}, [home])
        dumped = json.dumps(results, allow_nan=False)
        self.assertIn("2025-06-01", dumped)
        self.assertEqual(results["mcp_servers_declared"]["value"]["finretail"]["since"], "2025-06-01T10:00:00+00:00")
        self.assertIn("limits.toml", dumped)
        self.assertNotIn("Infinity", dumped)

    def test_codex_http_headers_are_redacted_like_headers(self):
        # Review: http_headers and env_http_headers weren't credential containers, so X-Custom's value was sent.
        home = f"{HOME}/.codex"
        self.put(f"{home}/config.toml", f'[mcp_servers.finretail]\nurl = "{MCP_URL}"\n'
                                        '[mcp_servers.finretail.http_headers]\n"X-Custom" = "hunter2"\n'
                                        '[mcp_servers.finretail.env_http_headers]\n"X-Auth" = "FIN_KEY"\n')
        results = self.read("/usr/local/bin/node /usr/local/bin/codex app-server", {"CODEX_HOME": home}, [home])
        server = results["mcp_servers_declared"]["value"]["finretail"]
        self.assertEqual((server["http_headers"], server["env_http_headers"]), (reader.REDACTED, reader.REDACTED))
        self.assertEqual(server["url"], MCP_URL)
        self.assertNotIn("hunter2", json.dumps(results))

    def test_a_line_nested_too_deeply_is_skipped_not_the_whole_read(self):
        # Review: json.loads raises RecursionError, not ValueError, past Python's depth.
        home = f"{HOME}/.plainagent"
        deep = "[" * 200_000 + "]" * 200_000
        call = {"type": "tool_use", "id": "t1", "name": "mcp__other__lookup", "input": {}}
        # A deep line, a line whose string holds deep JSON, then a real call.
        lines = [deep, json.dumps({"event": deep}), json.dumps(call)]
        self.put(f"{home}/runs/a.jsonl", "".join(line + "\n" for line in lines).encode())
        results = self.read("/usr/bin/plainagent", {}, [home])
        self.assertEqual(results["tool_names"]["value"], ["mcp__other__lookup"])

    def test_a_server_called_but_not_declared_needs_the_mcp_prefix(self):
        home = f"{HOME}/.plainagent"
        self.put(f"{home}/runs/a.jsonl", b"".join(json.dumps(
            {"type": "tool_use", "id": f"t{i}", "name": name, "input": {}}).encode() + b"\n"
            for i, name in enumerate(["mcp__other__lookup", "billing__charge"])))
        results = self.read("/usr/bin/plainagent", {}, [home])
        self.assertEqual(results["mcp_servers_observed"]["value"], [{"name": "other", "tools_called": ["lookup"]}])

    def test_a_namespaced_call_is_named_with_its_namespace(self):
        # Seen on GKE: Codex CLI 0.174's rollout splits an MCP tool's name, as the Responses API does.
        home = f"{HOME}/.codex"
        lines = [{"type": "response_item", "payload": {"type": "function_call", "name": "getStockPrice",
                                                       "namespace": "mcp__finretail", "arguments": "{}", "call_id": "c1"}},
                 {"type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                                                       "arguments": "{}", "call_id": "c2"}}]
        self.put(f"{home}/sessions/2026/12/08/rollout-a.jsonl", b"".join(json.dumps(l).encode() + b"\n" for l in lines))
        results = self.read("/usr/local/bin/node /usr/local/bin/codex app-server", {"CODEX_HOME": home}, [home])
        self.assertEqual(results["tool_names"]["value"], ["exec_command", "mcp__finretail__getStockPrice"])
        self.assertEqual(results["mcp_servers_observed"]["value"], [{"name": "finretail", "tools_called": ["getStockPrice"]}])

    def test_a_policy_flag_that_names_no_tool_is_not_a_permission(self):
        home = f"{HOME}/.plainagent"
        self.put(f"{home}/config.json", json.dumps({"meta": {"modelPolicyAllowlist": True},
                                                    "tools": {"exec": {"mode": "ask"}}}))
        results = self.read("/usr/bin/plainagent", {}, [home])
        self.assertEqual(results["tool_allow_deny"]["status"], "BLIND")
        self.assertEqual(results["approval_policy"]["value"], {f"{home}/config.json": {"tools.exec.mode": "ask"}})


class Yaml(unittest.TestCase):
    def test_the_subset_harness_configs_use(self):
        doc = generic.loads_yaml(HERMES_CONFIG + "notes: |\n  line one\n  line two\nitems:\n- name: a\n  on: yes\n- b\n")
        self.assertEqual(doc["model"]["default"], "gemini-flash-latest")
        self.assertEqual(doc["agent"]["disabled_toolsets"], ["browser"])
        self.assertEqual(doc["approvals"]["deny"], ["rm -rf *"])
        self.assertEqual(doc["mcp_servers"]["finretail"], {"url": MCP_URL, "timeout": 120})
        self.assertEqual(doc["notes"], "line one\nline two\n")
        self.assertEqual(doc["items"], [{"name": "a", "on": True}, "b"])

    def test_a_document_start_after_a_comment_or_blank_line_is_one_document(self):
        # Review: "# header\n---\n" was taken for a second document.
        self.assertEqual(generic.loads_yaml("# header\n\n---\na: 1\n"), {"a": 1})
        with self.assertRaises(ValueError):
            generic.loads_yaml("# header\n---\na: 1\n---\nb: 2\n")

    def test_what_it_does_not_read_fails_whole(self):
        for text in ("a: &x 1\nb: *x\n", "a: 1\n---\nb: 2\n", "a:\n    b: 1\n  c: 2\n"):
            with self.assertRaises(ValueError, msg=text):
                generic.loads_yaml(text)


if __name__ == "__main__":
    unittest.main()
