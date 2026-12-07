import argparse
import base64
import json
import os
import ssl
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


class SplunkCapture:
    def __init__(self, password):
        self.headers = {"Authorization": "Basic " + base64.b64encode(("admin:" + password).encode()).decode()}
        self.context = ssl._create_unverified_context()

    def post(self, path, body):
        req = urllib.request.Request("https://localhost:8089/services/" + path, data=body, headers=self.headers)
        with urllib.request.urlopen(req, context=self.context, timeout=60) as response:
            return response.read()

    def search(self, query):
        body = urllib.parse.urlencode({"search": "search " + query, "output_mode": "json"}).encode()
        response = [json.loads(line) for line in self.post("search/jobs/export", body).splitlines() if line.strip()]
        errors = [
            m["text"] for item in response for m in item.get("messages", []) if m.get("type") in {"ERROR", "FATAL"}
        ]
        if errors:
            raise ValueError(errors[0])
        return [item["result"] for item in response if "result" in item and not item.get("preview")]

    def observe(self, case):
        source = "rows_" + case["key"]
        query = f'index=main source="{source}" earliest=0 latest=now | stats count'
        if self.search(query) != [{"count": "0"}]:
            raise ValueError(f"Source {source} already exists. Use a fresh Splunk instance.")
        path = "receivers/simple?" + urllib.parse.urlencode({"source": source, "sourcetype": "_json", "index": "main"})

        def send(event):
            self.post(path, json.dumps(event).encode())

        with ThreadPoolExecutor(4) as pool:
            list(pool.map(send, case["events"]))
        for _ in range(35):
            if self.search(query) == [{"count": str(len(case["events"]))}]:
                break
            time.sleep(2)
        else:
            raise RuntimeError(f"Indexing incomplete for {source}")
        queries = dict.fromkeys(q for task in case["tasks"] for q in task["queries"])
        return {"key": case["key"], "observations": {q: self.search(q) for q in queries}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Record reference searches on an empty local Splunk Enterprise instance."
    )
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    args = parser.parse_args()
    client = SplunkCapture(os.environ["PW"])
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(client.observe, json.loads(args.cases.read_text())))
    args.observations.write_text(json.dumps(results))
