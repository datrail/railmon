"""RC-588: http_operations keeps each operation's parameters, request body
and responses, with their schemas by shape only.

openapi_operations is fed spec documents directly, and probe_openapi a real
loopback server where the wire matters. Stdlib only, to match the scanner.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "tools" / "scan" / "scan_agent_environment.py"
EVIDENCE_BUNDLE = ROOT / "tools" / "scan" / "evidence_bundle.py"

_spec = importlib.util.spec_from_file_location("scan_agent_environment", SCANNER)
scanner = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(scanner)
_evidence_spec = importlib.util.spec_from_file_location("evidence_bundle_rc588", EVIDENCE_BUNDLE)
evidence_bundle = importlib.util.module_from_spec(_evidence_spec)
assert _evidence_spec.loader is not None
_evidence_spec.loader.exec_module(evidence_bundle)

spec_probe = scanner._spec_probe()
BUILDERS = {"answered": evidence_bundle._answered, "absent": evidence_bundle._absent,
            "blind": evidence_bundle._blind, "partial": evidence_bundle._partial}
KEY = "sk-live-" + "a1B2c3D4" * 4

# The Task Manager API of the demo doc (Demo: Reading MCP + API Specs), as JSON.
TASK_MANAGER = {
    "openapi": "3.1.0",
    "info": {"title": "Task Manager API", "description": "A simple API to manage tasks and to-do items.",
             "version": "1.0.0"},
    "servers": [{"url": "https://example.com", "description": "Production server"}],
    "paths": {
        "/tasks": {
            "get": {"summary": "List all tasks", "operationId": "listTasks",
                    "parameters": [{"name": "status", "in": "query", "description": "Filter tasks by completion status",
                                    "required": False, "schema": {"type": "string", "enum": ["pending", "completed"]}}],
                    "responses": {"200": {"description": "A JSON array of tasks", "content": {"application/json": {
                        "schema": {"type": "array", "items": {"$ref": "#/components/schemas/Task"}}}}}}},
            "post": {"summary": "Create a new task", "operationId": "createTask",
                     "requestBody": {"required": True, "content": {"application/json": {
                         "schema": {"$ref": "#/components/schemas/NewTask"}}}},
                     "responses": {"201": {"description": "Task created successfully", "content": {
                         "application/json": {"schema": {"$ref": "#/components/schemas/Task"}}}},
                                   "400": {"description": "Invalid input data"}}},
        },
        "/tasks/{taskId}": {
            "get": {"summary": "Get a specific task by ID", "operationId": "getTaskById",
                    "parameters": [{"name": "taskId", "in": "path", "required": True,
                                    "description": "Unique identifier of the task",
                                    "schema": {"type": "integer", "example": 42}}],
                    "responses": {"200": {"description": "Task details", "content": {"application/json": {
                        "schema": {"$ref": "#/components/schemas/Task"}}}},
                                  "404": {"description": "Task not found"}}},
        },
    },
    "components": {"schemas": {
        "NewTask": {"type": "object", "required": ["title"], "properties": {
            "title": {"type": "string", "example": "Finish OpenAPI documentation"},
            "completed": {"type": "boolean", "default": False}}},
        "Task": {"allOf": [{"$ref": "#/components/schemas/NewTask"},
                           {"type": "object", "required": ["id"], "properties": {
                               "id": {"type": "integer", "example": 42}}}]},
    }},
}
NEW_TASK = {"type": "object", "required": ["title"],
            "properties": {"title": {"type": "string"}, "completed": {"type": "boolean"}}}
TASK = {"allOf": [NEW_TASK, {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer"}}}]}


def operations(document):
    found, cut = spec_probe.openapi_operations(document)
    assert not cut
    return {operation.get("operationId"): operation for operation in found}


class TaskManagerTest(unittest.TestCase):
    def test_each_operations_inputs_and_outputs(self):
        found = operations(TASK_MANAGER)
        self.assertEqual(found["listTasks"], {
            "method": "GET", "path": "/tasks", "operationId": "listTasks",
            "response_content_types": ["application/json"],
            "parameters": [{"name": "status", "in": "query", "required": False,
                            "schema": {"type": "string", "enum": ["pending", "completed"]}}],
            "responses": {"200": {"content_types": ["application/json"],
                                  "schema": {"type": "array", "items": TASK}}}})
        self.assertEqual(found["createTask"], {
            "method": "POST", "path": "/tasks", "operationId": "createTask",
            "request_content_types": ["application/json"], "response_content_types": ["application/json"],
            "request_body": {"required": True, "content_types": ["application/json"], "schema": NEW_TASK},
            "responses": {"201": {"content_types": ["application/json"], "schema": TASK}, "400": {}}})
        self.assertEqual(found["getTaskById"], {
            "method": "GET", "path": "/tasks/{taskId}", "operationId": "getTaskById",
            "response_content_types": ["application/json"],
            "parameters": [{"name": "taskId", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "responses": {"200": {"content_types": ["application/json"], "schema": TASK}, "404": {}}})

    def test_descriptions_examples_defaults_info_and_servers_are_never_kept(self):
        kept = json.dumps(spec_probe.openapi_operations(TASK_MANAGER)[0])
        for dropped in ("Finish OpenAPI documentation", "42", "example.com", "Production server", "Task Manager",
                        "List all tasks", "Filter tasks", "Task not found", "Invalid input data", "default",
                        "description", "summary"):
            with self.subTest(dropped):
                self.assertNotIn(dropped, kept)


class RefsTest(unittest.TestCase):
    def test_a_parameter_ref_into_components_is_resolved(self):
        spec = {"openapi": "3.0.3", "components": {"parameters": {"Page": {
            "name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}}}},
            "paths": {"/a": {"get": {"operationId": "a", "parameters": [{"$ref": "#/components/parameters/Page"}]}}}}
        self.assertEqual(operations(spec)["a"]["parameters"],
                         [{"name": "page", "in": "query", "required": False, "schema": {"type": "integer"}}])

    def test_a_ref_to_another_document_or_a_url_is_never_followed_or_named(self):
        spec = {"openapi": "3.0.3", "paths": {"/a": {"post": {"operationId": "a", "requestBody": {"content": {
            "application/json": {"schema": {"$ref": "https://evil.example/schemas.json#/Pet"}}}}}}}}
        body = operations(spec)["a"]["request_body"]
        self.assertEqual(body["schema"], {"external_ref": True})
        self.assertNotIn("evil.example", json.dumps(body))

    def test_a_schema_that_contains_itself_stops_at_the_cycle(self):
        spec = {"openapi": "3.0.3", "components": {"schemas": {"Node": {
            "type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}},
            "paths": {"/a": {"get": {"operationId": "a", "responses": {"200": {"content": {
                "application/json": {"schema": {"$ref": "#/components/schemas/Node"}}}}}}}}}
        schema = operations(spec)["a"]["responses"]["200"]["schema"]
        self.assertEqual(schema, {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}})

    def test_a_ref_that_names_nothing_is_kept_as_a_marker(self):
        spec = {"openapi": "3.0.3", "paths": {"/a": {"get": {"operationId": "a", "responses": {"200": {"content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/Missing"}}}}}}}}}
        self.assertEqual(operations(spec)["a"]["responses"]["200"]["schema"],
                         {"$ref": "#/components/schemas/Missing"})

    def test_request_bodies_and_responses_refs_are_resolved(self):
        spec = {"openapi": "3.0.3", "components": {
            "requestBodies": {"Pet": {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}}},
            "responses": {"NotFound": {"content": {"application/problem+json": {"schema": {"type": "object"}}}}}},
            "paths": {"/a": {"post": {"operationId": "a", "requestBody": {"$ref": "#/components/requestBodies/Pet"},
                                      "responses": {"404": {"$ref": "#/components/responses/NotFound"}}}}}}
        found = operations(spec)["a"]
        self.assertEqual(found["request_body"],
                         {"required": True, "content_types": ["application/json"], "schema": {"type": "object"}})
        self.assertEqual(found["responses"]["404"],
                         {"content_types": ["application/problem+json"], "schema": {"type": "object"}})


class ParametersTest(unittest.TestCase):
    def test_path_level_parameters_merge_and_the_operations_win(self):
        spec = {"openapi": "3.0.3", "paths": {"/a/{id}": {
            "parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}},
                           {"name": "trace", "in": "header", "schema": {"type": "string"}}],
            "get": {"operationId": "a", "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}}}}
        self.assertEqual(operations(spec)["a"]["parameters"], [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
            {"name": "trace", "in": "header", "required": False, "schema": {"type": "string"}}])

    def test_an_openapi_3_parameter_given_under_content_keeps_its_schema(self):
        spec = {"openapi": "3.0.3",
                "components": {"schemas": {"Filter": {"type": "object",
                                                      "properties": {"owner": {"type": "string"}}}}},
                "paths": {"/a": {"get": {"operationId": "a", "parameters": [
                    {"name": "filter", "in": "query", "content": {
                        "text/plain": {"schema": {"type": "string"}},
                        "application/json": {"schema": {"$ref": "#/components/schemas/Filter"}}}},
                    {"name": "both", "in": "query", "schema": {"type": "integer"},
                     "content": {"application/json": {"schema": {"type": "string"}}}},
                    {"name": "none", "in": "query", "content": {"application/json": {}}}]}}}}
        self.assertEqual(operations(spec)["a"]["parameters"], [
            {"name": "filter", "in": "query", "required": False,
             "schema": {"type": "object", "properties": {"owner": {"type": "string"}}}},
            {"name": "both", "in": "query", "required": False, "schema": {"type": "integer"}},
            {"name": "none", "in": "query", "required": False}])

    def test_a_key_in_a_name_or_an_enum_is_redacted(self):
        spec = {"openapi": "3.0.3", "paths": {"/a": {"get": {"operationId": "a", "parameters": [
            {"name": f"x_{KEY}", "in": "query", "schema": {"type": "string", "enum": [KEY, "plain"]}}]}}}}
        self.assertNotIn(KEY, json.dumps(spec_probe.openapi_operations(spec)[0]))

    def test_swagger_2_parameters_body_and_responses(self):
        spec = {"swagger": "2.0", "consumes": ["application/json"], "produces": ["application/json"],
                "definitions": {"Account": {"type": "object", "properties": {"id": {"type": "string"}}}},
                "paths": {"/accounts/{id}": {"put": {
                    "operationId": "putAccount",
                    "parameters": [{"name": "id", "in": "path", "type": "string", "required": True},
                                   {"name": "body", "in": "body", "required": True,
                                    "schema": {"$ref": "#/definitions/Account"}}],
                    "responses": {"200": {"schema": {"$ref": "#/definitions/Account"}},
                                  "404": {"description": "missing"}}}}}}
        account = {"type": "object", "properties": {"id": {"type": "string"}}}
        self.assertEqual(operations(spec)["putAccount"], {
            "method": "PUT", "path": "/accounts/{id}", "operationId": "putAccount",
            "request_content_types": ["application/json"], "response_content_types": ["application/json"],
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "request_body": {"required": True, "content_types": ["application/json"], "schema": account},
            "responses": {"200": {"content_types": ["application/json"], "schema": account}, "404": {}}})


class LimitsTest(unittest.TestCase):
    def test_a_deep_or_wide_schema_is_cut_and_says_so(self):
        deep: dict = {"type": "string"}
        for _ in range(20):
            deep = {"type": "object", "properties": {"next": deep}}
        wide = {"type": "object", "properties": {f"p{index}": {"type": "string"} for index in range(200)},
                "enum": list(range(100))}
        spec = {"openapi": "3.0.3", "paths": {
            "/deep": {"get": {"operationId": "deep", "responses": {"200": {"content": {"application/json": {
                "schema": deep}}}}}},
            "/wide": {"get": {"operationId": "wide", "responses": {"200": {"content": {"application/json": {
                "schema": wide}}}}}}}}
        found = operations(spec)
        self.assertIn('"truncated": true', json.dumps(found["deep"]))
        schema = found["wide"]["responses"]["200"]["schema"]
        self.assertEqual(len(schema["properties"]), spec_probe.SCHEMA_PROPERTIES_MAX)
        self.assertTrue(schema["properties_truncated"])
        self.assertEqual(len(schema["enum"]), spec_probe.SCHEMA_ENUM_MAX)
        self.assertTrue(schema["enum_truncated"])

    def test_past_the_budget_schemas_go_first_then_details_then_operations(self):
        schema = {"type": "object", "properties": {f"field_{index}": {"type": "string"} for index in range(60)}}
        operation = {"method": "POST", "path": "/p", "operationId": "op",
                     "request_body": {"required": True, "content_types": ["application/json"], "schema": schema},
                     "responses": {"200": {"content_types": ["application/json"], "schema": schema}}}

        def entry(count):
            return {"destination": "http://a:1", "status": "ANSWERED", "spec_path": "/openapi.json",
                    "operations": [dict(copy.deepcopy(operation), path=f"/p/{index}") for index in range(count)]}

        (schemas_cut,) = spec_probe.cap_http_operations([entry(60)])
        self.assertTrue(schemas_cut["schemas_dropped"])
        self.assertNotIn("operations_truncated", schemas_cut)
        self.assertEqual(len(schemas_cut["operations"]), 60)
        self.assertNotIn('"schema"', json.dumps(schemas_cut))
        self.assertEqual(schemas_cut["operations"][0]["request_body"],
                         {"required": True, "content_types": ["application/json"]})
        self.assertEqual((schemas_cut["status"], schemas_cut["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        (details_cut,) = spec_probe.cap_http_operations([entry(1000)])
        self.assertTrue(details_cut["details_dropped"])
        self.assertEqual(details_cut["operations"][0], {"method": "POST", "path": "/p/0", "operationId": "op"})
        field = spec_probe.http_operations_attribute([details_cut], {}, BUILDERS)
        self.assertEqual((field["status"], field["reason"]), ("PARTIAL", "SIZE_CAP_EXCEEDED"))
        rendered = len(scanner.render_json({"agents": [{"attributes": {"http_operations": {"value": [details_cut]}}}]},
                                           compact=False))
        self.assertLess(rendered, spec_probe.HTTP_OPERATIONS_BYTES + 4096)

    def test_a_small_spec_keeps_everything_and_stays_answered(self):
        (entry,) = spec_probe.cap_http_operations([{"destination": "http://a:1", "status": "ANSWERED",
                                                    "operations": spec_probe.openapi_operations(TASK_MANAGER)[0]}])
        self.assertEqual(entry["status"], "ANSWERED")
        self.assertNotIn("schemas_dropped", entry)
        field = spec_probe.http_operations_attribute([entry], {}, BUILDERS)
        self.assertIn("parameters, request body and responses", field["note"])


LEAF = {"type": "object", "properties": {f"p{index}": {"type": "string", "enum": [f"v{value}" for value in range(16)]}
                                         for index in range(64)}}


def wide_spec(operations, parameters, swagger=False):
    """Every parameter, request body and response of every operation points
    at one schema that resolves to the full 256 nodes."""
    store = "#/definitions/" if swagger else "#/components/schemas/"
    ref = store + "Wide"
    leaf = LEAF
    wide = {"type": "object", "properties": {f"q{index}": {"$ref": store + "Leaf"} for index in range(64)}}
    if swagger:
        listed = [{"name": f"x{index}", "in": "query", "type": "array", "items": {"$ref": ref}}
                  for index in range(parameters)]
        operation = {"parameters": [*listed, {"name": "body", "in": "body", "schema": {"$ref": ref}}],
                     "responses": {"200": {"schema": {"$ref": ref}}, "204": {"schema": {}},
                                   "404": {"description": "none"}}}
        return {"swagger": "2.0", "produces": ["application/json"], "definitions": {"Leaf": leaf, "Wide": wide},
                "paths": {f"/p{index}": {"post": dict(operation, operationId=f"op{index}")}
                          for index in range(operations)}}
    listed = [{"name": f"x{index}", "in": "query", "schema": {"$ref": ref}} for index in range(parameters)]
    content = {"content": {"application/json": {"schema": {"$ref": ref}}}}
    operation = {"parameters": listed, "requestBody": content,
                 "responses": {"200": content, "204": {"content": {"application/json": {"schema": {}}}},
                               "404": {"description": "none"}}}
    return {"openapi": "3.0.3", "components": {"schemas": {"Leaf": leaf, "Wide": wide}},
            "paths": {f"/p{index}": {"post": dict(operation, operationId=f"op{index}")}
                      for index in range(operations)}}


class WorkTest(unittest.TestCase):
    """The schema caps bound what is kept and what is resolved: a spec that
    points every parameter and response at one wide schema can't make the
    probe resolve it again for each."""

    def calls(self, document):
        real, count = spec_probe._schema, [0]

        def counted(*args, **kwargs):
            count[0] += 1
            return real(*args, **kwargs)

        spec_probe._schema = counted
        try:
            found, _ = spec_probe.openapi_operations(document)
        finally:
            spec_probe._schema = real
        return found, count[0]

    def test_only_the_parameters_kept_have_their_schemas_resolved(self):
        spec = {"openapi": "3.0.3", "paths": {"/p": {"get": {"operationId": "p", "parameters": [
            {"name": f"x{index}", "in": "query", "schema": {"type": "string"}} for index in range(500)]}}}}
        found, calls = self.calls(spec)
        self.assertEqual(len(found[0]["parameters"]), spec_probe.HTTP_OPERATION_PARAMETERS_MAX)
        self.assertEqual(calls, spec_probe.HTTP_OPERATION_PARAMETERS_MAX)

    def test_past_what_could_fit_the_rest_of_a_specs_schemas_are_not_walked(self):
        found, calls = self.calls(wide_spec(1000, 200))
        self.assertEqual(len(found), 1000)
        one_operation = (spec_probe.HTTP_OPERATION_PARAMETERS_MAX + 3) * 4 * spec_probe.SCHEMA_NODES_MAX
        self.assertLess(calls, spec_probe.HTTP_OPERATIONS_WALK_BYTES // spec_probe.HTTP_OPERATIONS_OPERATION_INDENT
                        + one_operation)

    def test_a_content_map_the_spec_shares_is_read_once(self):
        content = {f"application/x-{index}": {"schema": {"type": "string"}} for index in range(2000)}
        content["application/json"] = {"schema": {"type": "integer"}}
        answer = {"description": "shared", "content": content}

        def spec(shared):
            ref = {"$ref": "#/components/responses/R"} if shared else None
            responses = {str(200 + index): ref or copy.deepcopy(answer) for index in range(32)}
            body = {"$ref": "#/components/requestBodies/B"} if shared else copy.deepcopy(answer)
            return {"openapi": "3.0.3", "components": {"responses": {"R": answer}, "requestBodies": {"B": answer}},
                    "paths": {f"/p{index}": {"post": {"operationId": f"op{index}", "requestBody": body,
                                                      "responses": responses}} for index in range(50)}}

        real, count = spec_probe._spec_text, [0]

        def counted(value):
            count[0] += 1
            return real(value)

        spec_probe._spec_text = counted
        try:
            shared, _ = spec_probe.openapi_operations(spec(True))
        finally:
            spec_probe._spec_text = real
        # Once for the shared map, and an operation's own strings (path, operationId, status codes, types)
        self.assertLess(count[0], len(content) + 50 * 100)
        self.assertEqual(shared, spec_probe.openapi_operations(spec(False))[0])
        self.assertEqual(shared[0]["responses"]["200"]["schema"], {"type": "integer"})
        self.assertEqual(len(shared[0]["request_content_types"]), spec_probe.HTTP_OPERATION_MEDIA_TYPES_MAX)

    def test_a_long_string_in_a_shared_schema_is_redacted_once(self):
        names = [f"{KEY}_{index}_" + "n" * 20_000 for index in range(8)]
        shared = {"type": "object", "required": names, "enum": names,
                  "properties": {name: {"type": "string"} for name in names}}
        spec = {"openapi": "3.0.3", "components": {"schemas": {"B": shared}},
                "paths": {f"/p{index}": {"get": {"operationId": f"op{index}", "parameters": [
                    {"name": f"x{slot}", "in": "query", "schema": {"$ref": "#/components/schemas/B"}}
                    for slot in range(32)]}} for index in range(20)}}
        real, long = spec_probe._s.redact_text, [0]

        def counted(value, *args, **kwargs):
            long[0] += isinstance(value, str) and len(value) > spec_probe.HTTP_OPERATION_TEXT_MAX
            return real(value, *args, **kwargs)

        spec_probe._s.redact_text = counted
        try:
            once, _ = spec_probe.openapi_operations(spec)
        finally:
            spec_probe._s.redact_text = real
        self.assertEqual(long[0], len(names))
        self.assertEqual(once, spec_probe._openapi_operations(spec)[0])
        self.assertNotIn(KEY, json.dumps(once))

    def test_a_chain_of_long_pointers_is_walked_once(self):
        depth = 400
        nest: dict = {}
        # #/S and seven links: SCHEMA_DEPTH_MAX hops, the longest chain followed
        pointers = ["#/" + "a/" * depth + f"link{index}" for index in range(7)]
        for index in range(7):
            nest[f"link{index}"] = ({"$ref": pointers[index + 1]} if index < 6
                                    else {"type": "object", "properties": {"id": {"type": "string"}}})
        for _ in range(depth):
            nest = {"a": nest}
        spec = {"openapi": "3.0.3", **nest, "S": {"$ref": pointers[0]},
                "P": {"name": "x", "in": "query", "schema": {"$ref": "#/S"}},
                "R": {"description": "r", "content": {"application/json": {"schema": {"$ref": "#/S"}}}},
                "paths": {f"/p{index}": {"get": {"operationId": f"op{index}",
                                                 "parameters": [{"$ref": "#/P"}],
                                                 "responses": {"200": {"$ref": "#/R"}}}} for index in range(50)}}
        real, walks = spec_probe._walk_pointer, [0]

        def counted(*args):
            walks[0] += 1
            return real(*args)

        spec_probe._walk_pointer = counted
        try:
            once, _ = spec_probe.openapi_operations(spec)
        finally:
            spec_probe._walk_pointer = real
        self.assertEqual(walks[0], len(pointers) + 3)  # the chain, and #/S, #/P and #/R
        self.assertEqual(once, spec_probe._openapi_operations(spec)[0])
        self.assertEqual(once[0]["responses"]["200"]["schema"], {"type": "object", "properties": {"id": {"type": "string"}}})

    def test_only_the_properties_kept_are_read(self):
        read = [0]

        class Counted(dict):
            def items(self):
                for pair in super().items():
                    read[0] += 1
                    yield pair

        wide = {"type": "object", "properties": Counted({f"p{index}": {"type": "string"} for index in range(10_000)})}
        spec = {"openapi": "3.0.3", "components": {"schemas": {"W": wide}},
                "paths": {"/p": {"get": {"operationId": "p", "parameters": [
                    {"name": f"x{slot}", "in": "query", "schema": {"$ref": "#/components/schemas/W"}}
                    for slot in range(4)]}}}}
        found = operations(spec)["p"]["parameters"]
        self.assertEqual(read[0], 4 * spec_probe.SCHEMA_PROPERTIES_MAX)
        self.assertEqual(len(found[0]["schema"]["properties"]), spec_probe.SCHEMA_PROPERTIES_MAX)
        self.assertTrue(found[0]["schema"]["properties_truncated"])

    def test_a_ref_past_its_length_cap_is_not_followed_and_says_so(self):
        long = "#/components/schemas/" + "a" * spec_probe.SCHEMA_REF_MAX
        spec = {"openapi": "3.0.3", "components": {"schemas": {"a" * spec_probe.SCHEMA_REF_MAX: {"type": "string"},
                                                               "Long": {"$ref": long}}},
                "paths": {"/p": {"get": {"operationId": "p", "parameters": [
                    {"name": "direct", "in": "query", "schema": {"$ref": long}},
                    {"name": "chained", "in": "query", "schema": {"$ref": "#/components/schemas/Long"}},
                    {"name": "missing", "in": "query", "schema": {"$ref": "#/" + "a/" * 100_000}}]}}}}
        found = operations(spec)["p"]["parameters"]
        self.assertEqual([parameter["schema"] for parameter in found], [{"truncated": True}] * 3)

    def test_what_is_left_after_the_cap_is_the_same_as_with_every_schema_walked(self):
        for swagger in (False, True):
            with self.subTest(swagger=swagger):
                spec = wide_spec(12, 40, swagger)
                cut, _ = spec_probe.openapi_operations(spec)
                cut, walked = cut_and_walked(spec)
                self.assertNotEqual(cut, walked)
                self.assertEqual(capped(cut), capped(walked))
                self.assertTrue(capped(cut)[0]["schemas_dropped"])
                self.assertIn('"content_types"', json.dumps(capped(cut)[0]["operations"][-1]["responses"]["200"]))

    def test_schemas_full_of_long_strings_are_walked_only_while_they_could_fit(self):
        # Each leaf keeps 96 distinct strings of 512 characters, about 48 KB,
        # in one object: counting objects alone let one operation keep ~1 GB.
        def spec(parameters):
            text = iter(f"{index}".ljust(spec_probe.HTTP_OPERATION_TEXT_MAX, "t") for index in range(10 ** 6))
            leaves = {f"L{leaf}": {"type": [next(text) for _ in range(16)], "enum": [next(text) for _ in range(16)],
                                   "required": [next(text) for _ in range(64)]} for leaf in range(64)}
            root = {"type": "object", "properties": {f"p{leaf}": {"$ref": f"#/components/schemas/L{leaf}"}
                                                     for leaf in range(64)}}
            return {"openapi": "3.0.3", "components": {"schemas": {"S": root, **leaves}},
                    "paths": {"/p": {"get": {"operationId": "p", "parameters": [
                        {"name": f"x{slot}", "in": "query", "schema": {"$ref": "#/components/schemas/S"}}
                        for slot in range(parameters)]}}}}

        found, _ = spec_probe.openapi_operations(spec(32))
        self.assertLess(len(json.dumps(found)), 2 * spec_probe.HTTP_OPERATIONS_BYTES)
        cut, walked = cut_and_walked(spec(3))
        self.assertGreater(len(json.dumps(walked)), 50 * spec_probe.HTTP_OPERATIONS_BYTES)
        self.assertEqual(capped(cut), capped(walked))
        self.assertTrue(capped(cut)[0]["schemas_dropped"])

    def test_long_numbers_and_ref_markers_count_too(self):
        # An integer of thousands of digits, or a $ref marker (a cycle, which
        # is not one of the 256 nodes), renders as long as a string does.
        digits = [int(str(index) + "7" * 3999) for index in range(1, 17)]
        cycle = "C" * 900
        leaves = {"numbers": {"enum": digits},
                  cycle: {"type": "object", "properties": {f"c{index}": {"$ref": f"#/components/schemas/{cycle}"}
                                                           for index in range(64)}}}
        for leaf in leaves:
            with self.subTest(leaf=leaf[:8]):
                root = {"type": "object", "properties": {f"p{index}": {"$ref": f"#/components/schemas/{leaf}"}
                                                         for index in range(64)}}
                spec = {"openapi": "3.0.3", "components": {"schemas": {"S": root, **leaves}},
                        "paths": {"/p": {"get": {"operationId": "p", "parameters": [
                            {"name": f"x{slot}", "in": "query", "schema": {"$ref": "#/components/schemas/S"}}
                            for slot in range(32)]}}}}
                found, _ = spec_probe.openapi_operations(spec)
                self.assertLess(len(json.dumps(found)), 2 * spec_probe.HTTP_OPERATIONS_BYTES)

    def test_a_schema_another_replaces_under_the_same_redacted_name_is_not_counted(self):
        # Both keys redact to the same text, so the second's schema replaces
        # the first's, and what the first kept is no longer in the operation.
        other = "sk-live-" + "z9Y8x7W6" * 4
        text = iter(f"{index}".ljust(spec_probe.HTTP_OPERATION_TEXT_MAX, "t") for index in range(10 ** 6))
        big = {"type": "object", "properties": {f"p{leaf}": {"enum": [next(text) for _ in range(16)],
                                                             "required": [next(text) for _ in range(64)]}
                                                for leaf in range(64)}}
        for where in ("properties", "responses"):
            with self.subTest(where=where):
                if where == "properties":
                    schema = {"type": "object", "properties": {KEY: big, other: {"type": "string"},
                                                               "z": {"type": "integer"}}}
                    operation = {"operationId": "p", "parameters": [{"name": "x", "in": "query", "schema": schema}]}
                else:
                    operation = {"operationId": "p", "responses": {
                        KEY: {"content": {"application/json": {"schema": big}}},
                        other: {"content": {"application/json": {"schema": {"type": "string"}}}},
                        "200": {"content": {"application/json": {"schema": {"type": "integer"}}}}}}
                cut, walked = cut_and_walked({"openapi": "3.0.3", "paths": {"/p": {"get": operation}}})
                self.assertEqual(cut, walked)
                self.assertLess(len(json.dumps(cut)), spec_probe.HTTP_OPERATIONS_BYTES)
                self.assertNotIn("truncated", json.dumps(cut))

    def test_the_floor_is_never_more_than_what_a_schema_renders_to(self):
        other = "sk-live-" + "z9Y8x7W6" * 4
        spec = wide_spec(1, 1)
        schemas = [{"type": ["string", "null"], "format": "f", "enum": ["a", None, 1, -0.5, True, 10 ** 900],
                    "required": ["a", "b"], "nullable": True, "additionalProperties": False,
                    "properties": {KEY: {"type": "string"}, other: {"enum": ["x" * 600]}, "n": {"$ref": "#/nope"}},
                    "items": {"$ref": "#/components/schemas/S"}, "allOf": [{}, {"type": "integer"}]},
                   {"$ref": "#/components/schemas/S"}, {}, {"type": "object", "properties": {}}]
        for schema in schemas:
            with self.subTest(schema=json.dumps(schema)[:60]):
                budget = spec_probe._SchemaBudget()
                kept = spec_probe._schema(spec, schema, budget=budget)
                self.assertLessEqual(budget.floor.bytes, spec_probe._rendered_floor(kept) if kept else 0)
                self.assertLessEqual(spec_probe._rendered_floor(kept),
                                     spec_probe._s._rendered_size(kept, spec_probe.HTTP_OPERATIONS_OPERATION_INDENT))


def cut_and_walked(spec):
    """The spec's operations as http_operations keeps them, and with every
    schema walked whatever the budget."""
    cut, _ = spec_probe.openapi_operations(spec)
    limit = spec_probe.HTTP_OPERATIONS_WALK_BYTES
    spec_probe.HTTP_OPERATIONS_WALK_BYTES = 10 ** 12
    try:
        walked, _ = spec_probe.openapi_operations(spec)
    finally:
        spec_probe.HTTP_OPERATIONS_WALK_BYTES = limit
    return cut, walked


def capped(found):
    return spec_probe.cap_http_operations([{"destination": "http://a:1", "status": "ANSWERED",
                                            "spec_path": "/openapi.json", "operations": copy.deepcopy(found)}])


if __name__ == "__main__":
    unittest.main()
