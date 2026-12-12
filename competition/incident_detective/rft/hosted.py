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
DEV = "run1-splunk-dev"
INDEX_SHA256 = "f05eac3736b8b6f2a6b7c4963c74461aa3dbcfc6e837b521fb22aa4bf787be38"
CASE_SHA256 = "29a8b57e8d2517ebd2a6cdefab664dcb7a3f6ac2c207921cab577456b3385775"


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


def verified_archive(root, scope):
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


def routed(body, route):
    if (
        body.get("model") != "nemotron-bf16"
        or not body.get("messages")
        or body.get("stream")
        or body.get("n", 1) != 1
        or not 1 <= body.get("max_tokens", 0) <= 4096
        or body.get("temperature") != 0
    ):
        raise ValueError("Unexpected investigation request")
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


class Meter:
    def __init__(self, route, archive, path):
        self.route = route
        self.archive = archive
        self.path = path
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

    def settle(self, record, *, reserved=True):
        with self.lock:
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
            payload = json.dumps(routed(body, meter.route)).encode()
        except (KeyError, ValueError, TypeError):
            meter.settle({"error": "request"}, reserved=False)
            self.reply(400, b'{"error":{"message":"Unexpected practice request"}}')
            return
        if not meter.reserve():
            meter.settle({"error": "budget"}, reserved=False)
            self.reply(402, b'{"error":{"message":"Practice budget exhausted"}}')
            return
        record = {"error": "unverified response"}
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
            record = receipt(json.loads(data), meter.route)
            status = 200
        except urllib.error.HTTPError as error:
            status = error.code
            record = {"error": status}
            data = b'{"error":{"message":"Provider request failed"}}'
        except (OSError, ValueError, LookupError, TypeError, ArithmeticError):
            status, data = 502, b'{"error":{"message":"Unverified response"}}'
        finally:
            meter.settle(record)
        self.reply(status, data)


if __name__ == "__main__":
    arm, scope = sys.argv[1:]
    digest = verified_archive(Path("/practice"), scope)
    path = Path(LOG)
    path.touch(exist_ok=False)
    server = ThreadingHTTPServer(("127.0.0.1", 8002), Handler)
    server.meter = Meter(ROUTES[arm], digest, path)
    sys.stdout.write(f"Verified practice archive {digest}\n")
    sys.stdout.flush()
    server.serve_forever()
