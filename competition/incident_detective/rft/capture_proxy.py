"""An OpenAI-compatible proxy in front of vLLM that records every chat completion with the model's reasoning.

Each harness authenticates with its own token, so every record carries the tag of the run that made it.
When SAMPLE_TEMPERATURE is set, it replaces the harness's temperature so repeated runs differ.
"""

import json
import os
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UPSTREAM = os.environ.get("UPSTREAM", "http://127.0.0.1:8001")
UPSTREAM_KEY = os.environ["VLLM_API_KEY"]
TAGS = json.loads(os.environ["PROXY_TAGS"])
LOG = Path(os.environ.get("CAPTURE_LOG", "/tmp/capture.jsonl"))
TEMPERATURE = os.environ.get("SAMPLE_TEMPERATURE")
TIMEOUT = 1800
lock = threading.Lock()


def forward(method, path, body=None):
    request = urllib.request.Request(UPSTREAM + path, data=body, method=method)
    request.add_header("Authorization", f"Bearer {UPSTREAM_KEY}")
    if body is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def record(tag, body, payload):
    choice = (payload.get("choices") or [{}])[0]
    message = dict(choice.get("message") or {})
    reasoning = message.pop("reasoning_content", None) or message.pop("reasoning", None)
    response = {
        "role": "assistant",
        "content": message.get("content") or "",
        "reasoning_content": reasoning or "",
        "tool_calls": message.get("tool_calls") or [],
    }
    entry = {
        "tag": tag,
        "messages": body.get("messages", []),
        "tools": body.get("tools", []),
        "response": response,
        "finish_reason": choice.get("finish_reason"),
        "usage": payload.get("usage"),
    }
    with lock, LOG.open("a") as stream:
        stream.write(json.dumps(entry) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def tag(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return TAGS.get(token)

    def do_GET(self):
        if self.path.rstrip("/") == "/health":
            status, data = forward("GET", "/health")
            self.reply(status, data or b"{}")
            return
        if self.tag() is None:
            self.reply(401, b'{"error": "unknown token"}')
            return
        self.reply(*forward("GET", self.path))

    def do_POST(self):
        tag = self.tag()
        if tag is None:
            self.reply(401, b'{"error": "unknown token"}')
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if body.get("stream"):
            self.reply(400, b'{"error": "streaming is not supported by the capture proxy"}')
            return
        if TEMPERATURE is not None and self.path.endswith("/chat/completions"):
            body["temperature"] = float(TEMPERATURE)
        status, data = forward("POST", self.path, json.dumps(body).encode())
        if status == 200 and self.path.endswith("/chat/completions"):
            record(tag, body, json.loads(data))
        self.reply(status, data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
