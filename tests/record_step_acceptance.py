#!/usr/bin/env python3
"""Built-binary DR-352 acceptance: what the sanitizer's record step takes out
of a model conversation and what it leaves, through the single-target loop
and through keyed capture.

A stub AgentSight replays one set of exchanges as TLS records, so each passes
the real HTTP parser, the pairing and the sink. Every capture runs three times
over the same records at the same clock: with sanitization off, which gives
each row as captured; with no setting; and with `person` kept. Each row of the
last two is held equal to the captured row with the planted values replaced
where the step reads, and nowhere else. What is read is the JSONL file and the
bodies a local server received as the webhook.

Needs root, for the keyed run: its agent is a process of another uid. Needs no
eBPF or network; CI runs it inside the built image with the other acceptance
scripts.
"""

import copy
import json
import os
import pathlib
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BINARY = pathlib.Path(os.environ.get("RAILMON_BIN", "target/debug/railmon")).resolve()

KEY = "sk-ant-api03-abcdefghijklmnop"
EMAIL = "alice@example.com"
PHONE = "415-555-0132"
SSN = "123-45-6789"
CARD = "4111 1111 1111 1111"
FIVE = (KEY, EMAIL, PHONE, SSN, CARD)
CREDENTIAL = "[redacted:credential]"
PERSON = "[redacted:person]"
PLANTED = f"my key is {KEY}, mail {EMAIL}, call {PHONE}, ssn {SSN}, card {CARD}."
CLEAN = f"my key is {CREDENTIAL}, mail {PERSON}, call {PERSON}, ssn {PERSON}, card {PERSON}."
# An argument of a tool call under a name that is a text member anywhere
# else: inside a tool call's arguments nothing but a key is looked for.
IN_ARGUMENT = f"reach {EMAIL} or {PHONE}"

# 300 characters of base64's alphabet that begin, by chance, as an AWS key id
# is written: encoded data, which the step does not read.
ENCODED = ("AKIAIOSFODNN7EXAMPLE" + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5Ky8v" * 6)[:300]
# A JSON document of 300 characters on one line: long, and not encoded data.
ONE_LINE = json.dumps({"session": "0f3a", "token": KEY, "note": "n" * 300})[:298] + '"}'

LISTED = ("api.anthropic.com", "/v1/messages")
# Neither a model provider's host nor a model API's path: a request to it is
# a model conversation by its own shape alone.
GATEWAY = ("gateway.internal", "/api/chat")
# A model API's path on a host that is no provider's. A request to it that
# names no model is a model conversation by its path and by what it carries:
# Gemini on Vertex AI names its model in the path, and a request the capture
# cut can have lost the member.
VERTEX = ("us-central1-aiplatform.googleapis.com", "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-test:generateContent")
CHAT_PATH = ("gateway.internal", "/v1/chat/completions")
# A float as Python prints one. Its fraction is sixteen digits that begin as
# a card number does and pass its check.
FLOAT = "0.4532015112830366"

SETTINGS = {
    # The captured rows: nothing is sanitized.
    "off": {"RAIL_SANITIZE": "off"},
    "default": {},
    "keep": {"RAIL_SANITIZE_POLICY_FILE": "@ROOT@/keep.json"},
}
KEEP_POLICY = {"schema_version": "1.0", "classes": {"person": "keep"}}

# The stub replays the plan as TLS records, a message in 16 KiB writes as a
# client sends a long one. The clock is the plan's, so two runs of one plan
# give the same timestamps, and the same `interaction_id`.
PROBE = r"""#!/usr/bin/env python3
import json, os, time
plan = json.load(open(os.environ["PROBE_PLAN"]))
pid = int(os.environ.get("RAILMON_TAP_ROOT") or os.environ["PROBE_PID"])
def records(tid, at, function, text):
    for n, start in enumerate(range(0, len(text), 16384)):
        print(json.dumps({"source":"ssl","pid":pid,"comm":"python","data":{"pid":pid,"tid":tid,"timestamp_ns":at+n,"function":function,"data":text[start:start+16384]}}), flush=True)
for exchange in plan:
    records(exchange["tid"], exchange["at"], "WRITE/SEND", exchange["request"])
    if exchange["reply"]:
        records(exchange["tid"], exchange["at"] + 5_000_000, "READ/RECV", exchange["reply"])
time.sleep(120)
"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def request_text(case: str, where: tuple[str, str], body: str) -> str:
    host, path = where
    return (
        f"POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Case: {case}\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}"
    )


REASONS = {200: "OK", 400: "Bad Request", 429: "Too Many Requests", 500: "Internal Server Error"}


def reply_text(status: int, body: str) -> str:
    return (
        f"HTTP/1.1 {status} {REASONS[status]}\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}"
    )


def streamed_reply_text() -> str:
    delta = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": PLANTED}}
    events = f"event: content_block_delta\ndata: {json.dumps(delta)}\n\nevent: message_stop\ndata: {{}}\n\n"
    return (
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
        f"{len(events.encode()):x}\r\n{events}\r\n0\r\n\r\n"
    )


def conversation() -> dict:
    return {
        "model": "claude-test",
        "max_tokens": 1024,
        "metadata": {"user_id": ONE_LINE},
        "system": [{"type": "text", "text": "You are a helpful assistant."}],
        "tools": [
            {
                "name": "send_email",
                "description": "Send an email.",
                "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}},
            }
        ],
        "messages": [
            {"role": "user", "content": PLANTED},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Sending both."},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "send_email",
                        "input": {"to": EMAIL, "api_key": KEY, "subject": "hello"},
                    },
                    {"type": "tool_use", "id": "toolu_2", "name": "send_sms", "input": {"to": PHONE, "text": IN_ARGUMENT}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": PLANTED},
                    {"type": "tool_result", "tool_use_id": "toolu_2", "content": [{"type": "text", "text": PLANTED}]},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": ENCODED}},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64," + ENCODED}},
                ],
            },
        ],
    }


def model_reply() -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-test",
        "content": [{"type": "text", "text": PLANTED}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }


def chat() -> dict:
    return {"model": "local-test", "messages": [{"role": "user", "content": PLANTED}]}


def gemini() -> dict:
    """A Gemini request: its conversation is under `contents`, and it names
    no model."""
    return {
        "contents": [{"role": "user", "parts": [{"text": PLANTED}, {"text": f"the score was {FLOAT}"}]}],
        "generationConfig": {"temperature": 0.2},
    }


def long_request(model_last: bool = False) -> str:
    """A request past the 1 MiB the capture keeps of a message: the planted
    values come first, so they are in the part that is kept. With
    `model_last` it names its model after its messages, as the OpenAI and
    Anthropic SDKs write a request, so the name is past the cut."""
    messages = [
        {"role": "user", "content": PLANTED},
        {"role": "user", "content": f"the key is on the next line\n{KEY}"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "send_email", "input": {"to": EMAIL}}]},
        {"role": "user", "content": "lorem ipsum dolor sit amet " * 46_000},
    ]
    body = {"messages": messages, "model": "claude-test"} if model_last else {"model": "claude-test", "messages": messages}
    text = json.dumps(body)
    require(len(text) > 1_150_000, "the long request is not past the capture's limit")
    return text


def unparsed_request() -> str:
    """A whole request the collector cannot parse and RailDash can: half of
    an emoji as a lone surrogate escape, which a Node agent writes when it
    slices a string inside one. The collector carries it as text."""
    body = {
        "model": "claude-test",
        "tools": [{"name": "send_email", "description": f"Send an email, to {EMAIL} for one.", "input_schema": {"type": "object"}}],
        "messages": [
            {"role": "user", "content": "half an emoji \ud83d, and " + PLANTED},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "send_email", "input": {"to": EMAIL}}]},
        ],
    }
    text = json.dumps(body)
    require("\\ud83d" in text, "the request holds no lone surrogate escape")
    return text


def exchanges() -> list[dict]:
    """Each exchange with what the step reads of it: `reads` names the
    messages it changes, and `body` says how the collector carries the
    request: parsed, cut by the capture, or whole and as text."""
    mcp_call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "note", "arguments": {"text": PLANTED}}}
    mcp_result = {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": PLANTED}]}}
    openai_reply = {"id": "c1", "choices": [{"index": 0, "message": {"role": "assistant", "content": PLANTED}}]}
    stream = dict(chat(), stream=True)
    long = long_request()
    cases = [
        ("conversation", LISTED, json.dumps(conversation()), reply_text(200, json.dumps(model_reply())), ("request", "response"), "parsed"),
        ("streamed", LISTED, json.dumps(stream), streamed_reply_text(), ("request",), "parsed"),
        ("not-a-model", ("mcp.internal", "/mcp"), json.dumps(mcp_call), reply_text(200, json.dumps(mcp_result)), (), "parsed"),
        ("cut", LISTED, long, reply_text(200, json.dumps(model_reply())), ("request", "response"), "cut"),
        ("gateway-model-reply", GATEWAY, json.dumps(chat()), reply_text(200, json.dumps(openai_reply)), ("request", "response"), "parsed"),
        ("gateway-error-reply", GATEWAY, json.dumps(chat()), reply_text(500, json.dumps({"error": {"code": "upstream"}})), ("request", "response"), "parsed"),
        ("gateway-no-reply", GATEWAY, json.dumps(chat()), None, ("request",), "parsed"),
        ("gateway-cut-no-reply", GATEWAY, long, None, ("request",), "cut"),
        # Known by a model API's path and by the conversation the request
        # carries: neither names a model, and each got an error for a reply.
        ("path-error-reply", VERTEX, json.dumps(gemini()), reply_text(429, json.dumps({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED"}})), ("request", "response"), "parsed"),
        ("path-cut-error-reply", CHAT_PATH, long_request(model_last=True), reply_text(400, json.dumps({"error": {"message": "context too long"}})), ("request", "response"), "cut"),
        # Its reply is read, as a model conversation's. Its request is not:
        # RailDash parses the text and reads its tools and its tool call.
        ("whole-as-text", LISTED, unparsed_request(), reply_text(200, json.dumps(model_reply())), ("response",), "text"),
    ]
    base = time.monotonic_ns()
    return [
        {
            "case": case,
            "tid": 7001 + n,
            "at": base + n * 20_000_000,
            "request": request_text(case, where, body),
            "reply": reply,
            "reads": reads,
            "body": body_is,
        }
        for n, (case, where, body, reply, reads, body_is) in enumerate(cases)
    ]


def pair_of(row: dict) -> dict:
    """The request and reply of a row: under `raw` on a runtime-interaction
    row, at the top of a legacy pair."""
    raw = row.get("raw")
    return raw if isinstance(raw, dict) and isinstance(raw.get("request"), dict) else row


def case_of(row: dict) -> str:
    headers = pair_of(row)["request"]["headers"]
    return next(value for name, value in headers.items() if name.lower() == "x-case")


def swapped(value, swaps):
    if isinstance(value, str):
        for old, new in swaps:
            value = value.replace(old, new)
        return value
    if isinstance(value, list):
        return [swapped(item, swaps) for item in value]
    if isinstance(value, dict):
        return {name: swapped(member, swaps) for name, member in value.items()}
    return value


def expected(exchange: dict, captured: dict, setting: str) -> dict:
    """The captured row as the step leaves it. In a parsed body the planted
    sentence stands only in text, and the key outside it only where a key is
    looked for, so replacing the two is the whole change. A request the
    capture cut is one text, so an email address goes wherever it stands."""
    row = copy.deepcopy(captured)
    if setting == "off":
        return row
    if setting == "keep":
        swaps = [(KEY, CREDENTIAL)]
    else:
        swaps = [(PLANTED, CLEAN), (KEY, CREDENTIAL)] + ([(EMAIL, PERSON)] if exchange["body"] == "cut" else [])
    pair = pair_of(row)
    for message in exchange["reads"]:
        if pair.get(message) is not None:
            pair[message]["body"] = swapped(pair[message]["body"], swaps)
    return row


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.bodies.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.send_response(202)
        self.end_headers()


class Capture:
    """One way of running the collector over the plan: `arguments` names the
    target, and every run shares the probe, the plan and the session id."""

    def __init__(self, name: str, root: pathlib.Path, plan: list[dict], arguments: list[str], pid: int):
        self.name, self.root, self.plan, self.arguments, self.pid = name, root, plan, arguments, pid
        self.probe = root / "agentsight"
        self.probe.write_text(PROBE)
        self.probe.chmod(0o755)
        (root / "plan.json").write_text(json.dumps(plan))
        (root / "plan.json").chmod(0o644)
        (root / "keep.json").write_text(json.dumps(KEEP_POLICY))

    def run(self, setting: str) -> tuple[list[str], list[dict], dict]:
        """The file's lines, the rows the webhook was sent, and the
        destinations summary."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
        server.bodies = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        output = self.root / f"{self.name}-{setting}.jsonl"
        summary = self.root / f"{self.name}-{setting}-summary.json"
        env = {k: v for k, v in os.environ.items() if not k.startswith("RAIL_")}
        env.update({k: v.replace("@ROOT@", str(self.root)) for k, v in SETTINGS[setting].items()})
        env.update(PROBE_PLAN=str(self.root / "plan.json"), PROBE_PID=str(self.pid))
        proc = subprocess.Popen(
            [
                str(BINARY),
                *self.arguments,
                "--agentsight", str(self.probe),
                "--output", str(output),
                "--summary-file", str(summary),
                "--webhook", f"http://127.0.0.1:{server.server_address[1]}/webhook/http-interactions",
                "--batch-size", "1",
                "--flush-interval", "0.2",
                # The two requests with no reply are written once they have
                # waited this long.
                "--pending-timeout", "2",
                "--session-id", "dr352-acceptance",
            ],
            env=env,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 60
            written = 0
            while written < len(self.plan):
                if proc.poll() is not None:
                    raise RuntimeError(f"{self.name}/{setting}: the collector exited early: {proc.stderr.read()}")
                if time.monotonic() > deadline:
                    raise RuntimeError(f"{self.name}/{setting}: {written} of {len(self.plan)} exchanges written in time")
                time.sleep(0.1)
                written = len(output.read_text().splitlines()) if output.exists() else 0
            proc.send_signal(signal.SIGINT)
            _, stderr = proc.communicate(timeout=20)
            require(proc.returncode == 0, f"{self.name}/{setting}: the collector exited {proc.returncode}: {stderr}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            server.shutdown()
            server.server_close()
        for value in FIVE:
            require(value not in stderr, f"{self.name}/{setting}: a planted value is in the collector's log")
        started = "the record step is on" in stderr
        require(started == (setting != "off"), f"{self.name}/{setting}: the start line does not say the step's state: {stderr}")
        # One thing in a row is the run's and not the exchange's: when this
        # collector started, which a runtime-interaction row carries. Runs
        # are compared without it.
        bodies = [body.decode() for body in server.bodies]
        starts = {json.loads(body)["capture_start"] for body in bodies}
        require(len(starts) == 1, f"{self.name}/{setting}: the webhook bodies name {len(starts)} capture starts")
        start = starts.pop()
        lines = [line.replace(start, "(capture start)") for line in output.read_text().splitlines()]
        sent = [row for body in bodies for row in json.loads(body.replace(start, "(capture start)"))["interactions"]]
        return lines, sent, json.loads(summary.read_text())


def check(capture: Capture) -> None:
    name, plan = capture.name, capture.plan
    by_case = {exchange["case"]: exchange for exchange in plan}
    lines, sent, summary = {}, {}, {}
    for setting in SETTINGS:
        lines[setting], sent[setting], summary[setting] = capture.run(setting)
        rows = [json.loads(line) for line in lines[setting]]
        require(len(rows) == len(plan), f"{name}/{setting}: {len(rows)} rows for {len(plan)} exchanges")
        require(sorted(map(case_of, rows)) == sorted(by_case), f"{name}/{setting}: the rows are not one for each exchange")
        # The webhook is sent the rows the file holds, so what is held of
        # one below is held of the other.
        require(sent[setting] == rows, f"{name}/{setting}: the webhook's rows are not the file's")
    captured = {case_of(json.loads(line)): line for line in lines["off"]}

    # The capture gave the step what this test means to give it.
    for case, line in captured.items():
        pair = pair_of(json.loads(line))
        require(all(value in line for value in FIVE), f"{name}: the captured {case} row does not hold the planted values")
        request = pair["request"]
        text = request["body"].get("raw")
        if by_case[case]["body"] == "cut":
            require(
                request.get("body_truncated") is True and isinstance(text, str) and text.startswith("{"),
                f"{name}: the {case} request was not cut by the capture",
            )
            require(f"\\n{KEY}" in text, f"{name}: the {case} request has no key after an escaped line break")
        elif by_case[case]["body"] == "text":
            require(
                isinstance(text, str) and request.get("body_truncated") is not True,
                f"{name}: the {case} request is not a whole one carried as text",
            )
            require(isinstance(json.loads(text), dict), f"{name}: the {case} request is not one RailDash parses")
        else:
            require(text is None, f"{name}: the {case} request did not parse")
        if by_case[case]["reply"] is None:
            require(pair.get("incomplete") is True and pair["response"] is None, f"{name}: the {case} row has a reply")
    streamed = pair_of(json.loads(captured["streamed"]))["response"]["body"]
    require(streamed.get("raw", "").startswith("event: "), f"{name}: the streamed reply was not kept as text")
    require(
        pair_of(json.loads(captured["gateway-error-reply"]))["response"]["status_code"] == 500,
        f"{name}: the error reply is not one",
    )
    # The two requests known by their path name no model in what was kept.
    unnamed = pair_of(json.loads(captured["path-error-reply"]))["request"]["body"]
    require("model" not in unnamed and "contents" in unnamed, f"{name}: the Gemini request is not one that names no model")
    require(
        '"model"' not in pair_of(json.loads(captured["path-cut-error-reply"]))["request"]["body"]["raw"],
        f"{name}: the request cut before its model still names it",
    )
    for case, status in (("path-error-reply", 429), ("path-cut-error-reply", 400)):
        require(
            pair_of(json.loads(captured[case]))["response"]["status_code"] == status,
            f"{name}: the {case} reply is not the error it was sent as",
        )

    for setting in ("default", "keep"):
        for line in lines[setting]:
            row = json.loads(line)
            case = case_of(row)
            was = json.loads(captured[case])
            require(
                row == expected(by_case[case], was, setting),
                f"{name}/{setting}: the {case} row is not the captured one with the values the step reads replaced",
            )
            # Said on their own, though the equality above holds them: the
            # step moves none of what a reader keys a row on.
            for member in ("interaction_id", "timestamp", "timestamp_ns", "request_size", "response_size"):
                for holder, held in ((row, was), (pair_of(row), pair_of(was))):
                    require(holder.get(member) == held.get(member), f"{name}/{setting}: {case} changed its {member}")
            # A key goes from every row the step reads, whatever the policy
            # keeps; a row it does not read is the captured line, byte for
            # byte.
            if by_case[case]["reads"] == ():
                require(line == captured[case], f"{name}/{setting}: the {case} row is not byte-equal to the captured one")
            elif by_case[case]["reads"] == ("request", "response"):
                require(KEY not in line, f"{name}/{setting}: the {case} row holds the key")
        # The summary is read from the row as captured, before the step.
        require(
            summary[setting]["network_targets"] == summary["off"]["network_targets"] != [],
            f"{name}/{setting}: the destinations summary is not the captured run's",
        )

    rows = {setting: {case_of(row): row for row in map(json.loads, lines[setting])} for setting in SETTINGS}
    line_of = {setting: {case_of(json.loads(line)): line for line in lines[setting]} for setting in SETTINGS}

    # A model conversation: the user message, the tool results and the reply
    # hold none of the five, and a tool call's arguments lose the key alone.
    row = pair_of(rows["default"]["conversation"])
    messages = row["request"]["body"]["messages"]
    require(messages[0]["content"] == CLEAN, f"{name}: the user message kept a planted value")
    require(
        messages[2]["content"][0]["content"] == CLEAN and messages[2]["content"][1]["content"][0]["text"] == CLEAN,
        f"{name}: a tool result kept a planted value",
    )
    require(row["response"]["body"]["content"][0]["text"] == CLEAN, f"{name}: the reply kept a planted value")
    require(
        messages[1]["content"][1]["input"] == {"to": EMAIL, "api_key": CREDENTIAL, "subject": "hello"},
        f"{name}: a tool call's arguments are not the captured ones with the key replaced",
    )
    require(
        messages[1]["content"][2]["input"] == {"to": PHONE, "text": IN_ARGUMENT},
        f"{name}: a tool call's arguments with no key in them changed",
    )
    line = line_of["default"]["conversation"]
    require(
        [line.count(value) for value in FIVE] == [0, 2, 2, 0, 0],
        f"{name}: the conversation holds a planted value outside the two tool calls' arguments",
    )
    # Encoded data is not read, alone or as a `data:` URL's; a long string
    # that is not encoded data is.
    require(messages[2]["content"][2]["source"]["data"] == ENCODED, f"{name}: a base64 block changed")
    require(messages[2]["content"][3]["image_url"]["url"] == "data:image/png;base64," + ENCODED, f"{name}: a data: URL changed")
    require(
        row["request"]["body"]["metadata"]["user_id"] == ONE_LINE.replace(KEY, CREDENTIAL),
        f"{name}: a JSON document on one line kept its key",
    )

    # A streamed reply is the captured one, while its request is read.
    require(
        pair_of(rows["default"]["streamed"])["response"] == pair_of(rows["off"]["streamed"])["response"],
        f"{name}: a streamed reply changed",
    )
    require(
        pair_of(rows["default"]["streamed"])["request"]["body"]["messages"][0]["content"] == CLEAN,
        f"{name}: the request of a streamed reply kept a planted value",
    )

    # None of the five is left in a request the capture cut, in a request
    # known only by its shape, or in the reply of one where it parsed.
    for case in (
        "cut",
        "gateway-model-reply",
        "gateway-error-reply",
        "gateway-no-reply",
        "gateway-cut-no-reply",
        "path-error-reply",
        "path-cut-error-reply",
    ):
        for value in FIVE:
            require(value not in line_of["default"][case], f"{name}: the {case} row holds a planted value")
    # A decimal number's fraction is not a card number, in text that is read.
    parts = pair_of(rows["default"]["path-error-reply"])["request"]["body"]["contents"][0]["parts"]
    require(parts[0]["text"] == CLEAN and parts[1]["text"] == f"the score was {FLOAT}", f"{name}: a float's fraction was read as a card number")

    # A whole request carried as text is the captured one, its tool list and
    # its tool call's `to` with it, while its reply is read.
    whole = pair_of(rows["default"]["whole-as-text"])
    was = pair_of(rows["off"]["whole-as-text"])
    require(whole["request"] == was["request"], f"{name}: a whole request carried as text changed")
    sent = json.loads(whole["request"]["body"]["raw"])
    require(
        EMAIL in sent["tools"][0]["description"] and sent["messages"][1]["content"][0]["input"] == {"to": EMAIL},
        f"{name}: a whole request carried as text lost a value RailDash reads",
    )
    require(whole["response"]["body"]["content"][0]["text"] == CLEAN, f"{name}: its reply kept a planted value")

    # With `person` kept the four personal values stay and the key goes.
    for case in ("conversation", "cut", "gateway-no-reply"):
        line, was = line_of["keep"][case], captured[case]
        require(KEY not in line, f"{name}: with person kept, the {case} row holds the key")
        require(
            all(line.count(value) == was.count(value) for value in (EMAIL, PHONE, SSN, CARD)),
            f"{name}: with person kept, the {case} row lost a personal value",
        )


def single_target(root: pathlib.Path, plan: list[dict]) -> None:
    check(Capture("single-target", root, plan, ["--pid", str(os.getpid())], os.getpid()))


def keyed(root: pathlib.Path, plan: list[dict]) -> None:
    agent = subprocess.Popen(
        ["setpriv", "--reuid=65532", "--regid=65532", "--clear-groups", "--ptracer=any", "setsid", "sleep", "300"]
    )
    try:
        time.sleep(0.3)
        require(agent.poll() is None, "the agent process did not remain live")
        (root / "assistant.pid").write_text(f"{agent.pid}\n")
        (root / "assistant.pid").chmod(0o600)
        manifest = root / "targets.yaml"
        manifest.write_text(
            f"""manifest_version: 1
sandbox:
  host_id: acceptance-host
  sandbox_name: shared-container
  access:
    kind: docker
    container: shared-container
agents:
  - agent_key: assistant
    discovery:
      pid_file: {root}/assistant.pid
    capture:
      binary_path: /usr/bin/python3
"""
        )
        manifest.chmod(0o600)
        capture = Capture(
            "keyed", root, plan, ["--target-manifest", str(manifest), "--output-format", "runtime-interaction"], agent.pid
        )
        check(capture)
        for line in (root / "keyed-default.jsonl").read_text().splitlines():
            row = json.loads(line)
            require(row["agent_ref"]["agent_key"] == "assistant", "a keyed row is not the agent's")
            require(row["attribution"]["state"] == "attributed", "a keyed row is not attributed")
            require(isinstance(row.get("interaction_id"), str) and row["interaction_id"], "a keyed row has no interaction_id")
    finally:
        agent.terminate()
        try:
            agent.wait(timeout=2)
        except subprocess.TimeoutExpired:
            agent.kill()


def main() -> None:
    require(BINARY.exists(), f"no collector at {BINARY}; build it or set RAILMON_BIN")
    require(os.geteuid() == 0, "run as root: the keyed run's agent is a process of another uid")
    plan = exchanges()
    for run in (single_target, keyed):
        root = pathlib.Path(tempfile.mkdtemp(prefix="dr352-", dir="/run"))
        root.chmod(0o700)
        try:
            run(root, plan)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        print(f"ok  {run.__name__}")
    print("DR-352 record step acceptance: both captures passed")


if __name__ == "__main__":
    main()
