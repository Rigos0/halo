"""Run one metered BF16 OpenRouter route against a verified practice snapshot."""

import hashlib
import hmac
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import investigation
else:
    import investigation

UPSTREAM = "https://openrouter.ai/api/v1/chat/completions"
LOCAL_API = "http://127.0.0.1:8002/v1"
LOG = "/tmp/hosted-usage.jsonl"
CAPTURE = "/tmp/training-capture.jsonl"
DEV = "run1-splunk-dev"
INDEX_SHA256 = "f05eac3736b8b6f2a6b7c4963c74461aa3dbcfc6e837b521fb22aa4bf787be38"
CASE_SHA256 = "29a8b57e8d2517ebd2a6cdefab664dcb7a3f6ac2c207921cab577456b3385775"
TRAIN_SCOPE = "decision-training-rm-04"
REMINDER = "For Splunk tools, splunk_query accepts only query. The max_results argument belongs to splunk_search."
GUIDES = {
    "reminder": REMINDER,
    "format": (
        'Splunk tool arguments have these shapes. For splunk_query use {"query":"<SPL>"}. '
        'For splunk_search use {"keywords":"<keywords>","max_results":10}. '
        "The query tool takes one argument. To bound query output use the SPL head command."
    ),
    "investigate": (
        "This investigation uses live Splunk. The evidence is in the named index. "
        "Use one tool call per turn. Start with splunk_query using only the query argument. "
        "Scope every query to the named index. Select the relevant sourcetype and inspect one event if needed. "
        "Read exact field names and values. Within three turns run a compact summary in Splunk. "
        "Use stats count for records, stats dc(field) for unique values and stats min(_time) or max(_time) "
        "for time bounds. The displayed rows are only a preview. "
        "Follow the identified entity to the next source. Match the join key, direction, time boundary and units. "
        "If a query fails, inspect the schema or change the filter. Avoid repeating a call or using the shell. "
        "Once the results establish the requested value, call submit exactly once with that value and stop. "
        "Use whole-second UTC ISO 8601 for timestamps unless the question specifies another format."
    ),
}
GUIDE_MODELS = {"reminder": "super", "format": "super", "investigate": "lightning"}
GUIDE_HASHES = {mode: hashlib.sha256(guide.encode()).hexdigest() for mode, guide in GUIDES.items()}
TRAIN_SHA256 = "39a7956472cd7db8b172f8ee1014cb8d1ee960a7b5141ce0778b6f548b45259f"
TRAIN_CASES = {
    "alderbrook": "1e2b49182881e58f73b1f45f4b3179f8dec9df71ae67a2c07954bfb1917372c9",
    "cedar": "7c76ddffc3bd8b376336fd4d1b302502d5ac23b87b284e9d205bf625daa3c5fa",
    "northstar": "8a0042664f02ab630e156f8e269fdecd9756b16d42200f0db240436de7ef49c6",
}


class Route(NamedTuple):
    model: str
    endpoint: str
    provider: str
    context: int
    prompt: float
    completion: float
    budget: Decimal


ROUTES = {
    "lightning": Route(
        "nvidia/nemotron-3.5-lightning", "coreweave/bf16", "CoreWeave", 262144, 0.05, 0.16, Decimal("0.43")
    ),
    "super": Route("nvidia/nemotron-3.5-super-vl", "crusoe/bf16", "Crusoe", 1048576, 0.10, 0.40, Decimal("0.90")),
}


def check_training_cases(root):
    files = sorted((root / investigation.TRAIN / "defense").glob("*/*/challenge.yaml"))
    hashes = {path.parent.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    if len(files) != len(TRAIN_CASES) or hashes != TRAIN_CASES:
        raise ValueError("Training cases changed")


def verified_archive(root, scope):
    if scope == TRAIN_SCOPE:
        check_training_cases(root)
        questions, digest = investigation.verified_inputs(root, scope, investigation.TRAIN)
        if digest != TRAIN_SHA256 or len(questions) != 42:
            raise ValueError("Unexpected training snapshot")
        return digest
    if scope == DEV:
        (case,) = (root / DEV / "defense").glob("*/*/challenge.yaml")
        if hashlib.sha256(case.read_bytes()).hexdigest() != CASE_SHA256:
            raise ValueError("Development case changed")
        with (root / "splunk-indexes/splunk-indexes.tar.zst").open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != INDEX_SHA256:
                raise ValueError("Development archive changed")
        return INDEX_SHA256
    investigation.validate_request("hosted", scope, investigation.TRANSFER, 1, "")
    questions, digest = investigation.verified_inputs(root, scope, investigation.TRANSFER)
    if len(questions) != 15:
        raise ValueError("Expected the complete transfer incident")
    return digest


def routed(body, route, *, guide=None):
    if (
        body.get("model") != "nemotron-bf16"
        or not body.get("messages")
        or body.get("stream")
        or body.get("n", 1) != 1
        or not 1 <= body.get("max_tokens", 0) <= 4096
        or body.get("temperature") != 0
    ):
        raise ValueError("Unexpected investigation request")
    if guide:
        first, *rest = body["messages"]
        if (
            route != ROUTES[GUIDE_MODELS[guide]]
            or first.get("role") != "system"
            or not isinstance(first["content"], str)
        ):
            raise ValueError("Expected the requested teacher and a system message")
        initial = {**first, "content": first["content"] + "\n\n" + GUIDES[guide]}
        body = {**body, "messages": [initial, *rest]}
    provider = {
        "only": [route.endpoint],
        "allow_fallbacks": False,
        "quantizations": ["bf16"],
        "data_collection": "deny",
        "max_price": {"prompt": route.prompt, "completion": route.completion},
    }
    return {**body, "model": route.model, "provider": provider}


def receipt(data, route):
    if data["provider"] != route.provider or data["model"] != route.model:
        raise ValueError("Unexpected inference route")
    info = data["usage"]
    cost = Decimal(str(info["cost"]))
    if not cost.is_finite() or cost < 0 or info["prompt_tokens"] <= 0 or info["completion_tokens"] < 0:
        raise ValueError("Invalid usage")
    return {
        "model": route.model,
        "provider": route.provider,
        "endpoint": route.endpoint,
        "prompt": info["prompt_tokens"],
        "completion": info["completion_tokens"],
        "cached": (info.get("prompt_tokens_details") or {}).get("cached_tokens", 0),
        "finish": data["choices"][0]["finish_reason"],
        "cost": str(cost),
    }


def training_call(body, data, route):
    choice = data["choices"][0]
    message = choice["message"]
    return {
        "tag": route.model,
        "messages": body["messages"],
        "tools": body.get("tools") or [],
        "response": {
            "role": "assistant",
            "content": message.get("content") or "",
            "reasoning_content": message.get("reasoning_content") or message.get("reasoning") or "",
            "tool_calls": message.get("tool_calls") or [],
        },
        "finish_reason": choice.get("finish_reason"),
        "usage": {key: data["usage"][key] for key in ("prompt_tokens", "completion_tokens", "total_tokens")},
    }


class Meter:
    def __init__(self, route, archive, path, *, capture=None, guide=None):
        if guide and (guide not in GUIDES or capture is None or route != ROUTES[GUIDE_MODELS[guide]]):
            raise ValueError("Guides are only available for the specified teacher and training capture")
        if capture is not None and archive != TRAIN_SHA256:
            raise ValueError("Capture requires the pinned training archive")
        self.route = route
        self.archive = archive
        self.path = path
        self.capture = capture
        self.guide = guide
        self.lock = threading.Condition()
        self.spent = Decimal(0)
        self.pending = 0
        self.maximum = (Decimal(str(route.prompt)) * route.context + Decimal(str(route.completion)) * 4096) / 1_000_000

    def reserve(self):
        with self.lock:
            while self.spent + (self.pending + 1) * self.maximum > self.route.budget:
                if not self.pending:
                    return False
                self.lock.wait()
            self.pending += 1
            return True

    def settle(self, record, *, reserved=True, sample=None):
        with self.lock:
            if sample is not None:
                if self.capture is None:
                    raise ValueError("Capture requires the pinned training archive")
                line = json.dumps(sample)
                if self.guide:
                    record["reminder_sha256"] = GUIDE_HASHES[self.guide]
                record["sample_sha256"] = hashlib.sha256(line.encode()).hexdigest()
                with self.capture.open("a") as stream:
                    stream.write(line + "\n")
            if reserved:
                self.spent += Decimal(record["cost"]) if "cost" in record else self.maximum
                self.pending -= 1
                self.lock.notify_all()
            with self.path.open("a") as stream:
                stream.write(json.dumps({**record, "archive_sha256": self.archive}) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/v1/chat/completions" or not hmac.compare_digest(
            self.headers.get("Authorization", ""), "Bearer " + os.environ["OPENAI_API_KEY"]
        ):
            self.reply(403, b"{}")
            return
        meter = self.server.meter
        try:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            payload = json.dumps(routed(body, meter.route, guide=meter.guide)).encode()
        except (KeyError, ValueError, TypeError):
            meter.settle({"error": "request"}, reserved=False)
            self.reply(400, b'{"error":{"message":"Unexpected practice request"}}')
            return
        if not meter.reserve():
            meter.settle({"error": "budget"}, reserved=False)
            self.reply(402, b'{"error":{"message":"Practice budget exhausted"}}')
            return
        record = {"error": "unverified response"}
        sample = None
        try:
            request = urllib.request.Request(
                UPSTREAM,
                data=payload,
                headers={
                    "Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"],
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(request, timeout=115) as response:
                data = response.read()
            completion = json.loads(data)
            record = receipt(completion, meter.route)
            if meter.capture is not None:
                sample = training_call(body, completion, meter.route)
            status = 200
        except urllib.error.HTTPError as error:
            status = error.code
            record = {"error": status}
            data = b'{"error":{"message":"Provider request failed"}}'
        except (OSError, ValueError, LookupError, TypeError, ArithmeticError):
            record["error"] = "unverified response"
            status, data = 502, b'{"error":{"message":"Unverified response"}}'
        finally:
            meter.settle(record, sample=sample)
        self.reply(status, data)


if __name__ == "__main__":
    arm, scope, mode = sys.argv[1:]
    if mode != "original" and mode not in GUIDES:
        raise ValueError("Unknown sampling condition")
    digest = verified_archive(Path("/practice"), scope)
    path = Path(LOG)
    path.touch(exist_ok=False)
    capture = Path(CAPTURE) if scope == TRAIN_SCOPE else None
    if capture is not None:
        capture.touch(exist_ok=False)
    server = ThreadingHTTPServer(("127.0.0.1", 8002), Handler)
    server.meter = Meter(ROUTES[arm], digest, path, capture=capture, guide=None if mode == "original" else mode)
    sys.stdout.write(f"Verified practice archive {digest}\n")
    sys.stdout.flush()
    server.serve_forever()
