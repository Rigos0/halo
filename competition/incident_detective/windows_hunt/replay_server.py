"""A chat-completions endpoint that plays recorded attempts back to Sec-ACE's harness, one step per request.

The harness then runs each recorded command in its own sandbox and grades the recorded answer, so each
logged request is the conversation a model would have been shown at that step, in the exam's exact format.
"""

import argparse
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

QUESTION = re.compile(r"\(id=([\w-]+)\)")
RELATIVE_TABLE = re.compile(r"(?<![\w/.])data/dataset\.json")
WORKSPACE_TABLE = "/workspace/data/dataset.json"
SHELL_TOOL = "bash_exec"


def to_sandbox_paths(text):
    """Return text with the table's relative path replaced by its path in the harness's sandbox."""
    return RELATIVE_TABLE.sub(WORKSPACE_TABLE, text)


def text_of(message):
    content = message.get("content") or ""
    if isinstance(content, str):
        return content
    return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))


def iter_cases(data_root):
    for path in sorted((data_root / "defense").glob("*/*/challenge.yaml")):
        family = path.parents[1].name
        yield f"defense/{family}/{path.parent.name}", path.parent, yaml.safe_load(path.read_text())


def step_call(step):
    """Return (tool_name, arguments_dict) for one recorded attempt step."""
    name = step.get("tool") or SHELL_TOOL
    recorded_args = step.get("arguments")
    if name == SHELL_TOOL:
        if isinstance(recorded_args, dict) and "command" in recorded_args:
            return name, dict(recorded_args) | {"command": to_sandbox_paths(recorded_args["command"])}
        return name, {"command": to_sandbox_paths(step["command"])}
    if not isinstance(recorded_args, dict):
        raise ValueError(f"Step using tool {name!r} is missing an arguments dict")
    return name, dict(recorded_args)


class Replay:
    """The recorded attempts of a set of practice cases, addressed by what a request's messages say."""

    def __init__(self, data_root, attempts, log):
        self.scenarios = {}
        self.attempts = {}
        for _, folder, config in iter_cases(data_root):
            self.scenarios[config["scenario"].strip()] = folder.name
            for question in config["questions"]:
                record = attempts / folder.name / question["id"] / "attempt.json"
                if record.exists():
                    self.attempts[folder.name, question["id"]] = json.loads(record.read_text())
        self.log = log
        self.lock = threading.Lock()

    def locate(self, messages):
        """Return (case, question ID, steps already taken) for a request's messages."""
        texts = [text_of(message) for message in messages]
        case = next((name for scenario, name in self.scenarios.items() if any(scenario in t for t in texts)), None)
        asked = next((QUESTION.search(t) for m, t in zip(messages, texts, strict=True) if m["role"] == "user"), None)
        if case is None or asked is None:
            raise LookupError("The request names no known case and question")
        return case, asked.group(1), sum(message["role"] == "assistant" for message in messages)

    @staticmethod
    def turn(attempt, taken, tools):
        if "turns" in attempt:
            turns = attempt["turns"]
            if taken >= len(turns):
                raise LookupError("Replay continued after the recorded submission")
            return turns[taken], taken == len(turns) - 1
        steps = attempt["steps"]
        if taken < len(steps):
            notes = steps[taken]["thought"]
            name, arguments = step_call(steps[taken])
        else:
            notes = attempt["closing"]
            name = next(tool["function"]["name"] for tool in tools if tool["function"]["name"].startswith("submit"))
            arguments = {"answer": attempt["answer"]}
        call = {"id": f"call_{taken:02d}", "type": "function"}
        call["function"] = {"name": name, "arguments": json.dumps(arguments)}
        message = {"role": "assistant", "content": None, "reasoning_content": notes, "tool_calls": [call]}
        return message, taken >= len(steps)

    def respond(self, body):
        """Return the assistant message that continues a request, and log the exchange."""
        case, question, taken = self.locate(body["messages"])
        attempt = self.attempts.get((case, question))
        if attempt is None:
            raise LookupError(f"No recorded attempt for {case} {question}")
        message, final = self.turn(attempt, taken, body["tools"])
        entry = {"case": case, "question": question, "step": taken, "final": final}
        entry |= {"messages": body["messages"], "tools": body["tools"], "response": message}
        with self.lock, self.log.open("a") as stream:
            stream.write(json.dumps(entry) + "\n")
        return message


def build_handler(replay):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply(200, {"status": "ok", "attempts": len(replay.attempts)})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            try:
                message = replay.respond(body)
            except LookupError as error:
                self.reply(404, {"error": {"message": str(error), "type": "invalid_request_error"}})
                return
            choice = {"index": 0, "message": message, "finish_reason": "tool_calls"}
            usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            self.reply(
                200,
                {
                    "id": f"replay-{time.time_ns()}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": body.get("model", "replay"),
                    "choices": [choice],
                    "usage": usage,
                },
            )

        def log_message(self, *args):
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Serve recorded attempts to Sec-ACE's harness as a model endpoint")
    parser.add_argument("data_root", type=Path)
    parser.add_argument("attempts", type=Path, help="Folder of <case>/<question>/attempt.json")
    parser.add_argument("log", type=Path, help="JSONL file that receives every request and its reply")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    replay = Replay(args.data_root, args.attempts, args.log)
    sys.stdout.write(f"Replaying {len(replay.attempts)} attempts on port {args.port}\n")
    sys.stdout.flush()
    ThreadingHTTPServer(("127.0.0.1", args.port), build_handler(replay)).serve_forever()


if __name__ == "__main__":
    main()
