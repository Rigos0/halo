"""Exact-parity Splunk search and query tools with CLI and command parser."""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import random
import shlex
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_URL = "https://localhost:8089"
DEFAULT_USER = "admin"
DEFAULT_PASS = "socbench123"
DEFAULT_INDEX = "paws"

MAX_RETRIES = 10
RETRY_BASE_DELAY = 0.5
RETRY_MAX_DELAY = 8.0
REQUEST_TIMEOUT_SEC = 60

TRANSIENT_ERRORS = (
    urllib.error.URLError,
    TimeoutError,
    OSError,
    ssl.SSLError,
    http.client.HTTPException,
)


@dataclass
class SplunkConfig:
    """Connection settings for Splunk REST search export."""

    url: str = DEFAULT_URL
    username: str = DEFAULT_USER
    password: str = DEFAULT_PASS
    index: str = DEFAULT_INDEX
    verify_ssl: bool = False

    def __post_init__(self) -> None:
        self.url = self.url.rstrip("/")

    @classmethod
    def from_env(cls, *, index: str | None = None, url: str | None = None) -> SplunkConfig:
        return cls(
            url=(url or os.environ.get("SPLUNK_URL") or DEFAULT_URL).rstrip("/"),
            username=os.environ.get("SPLUNK_USER") or DEFAULT_USER,
            password=os.environ.get("SPLUNK_PASS") or DEFAULT_PASS,
            index=index or os.environ.get("SPLUNK_INDEX") or DEFAULT_INDEX,
            verify_ssl=os.environ.get("SPLUNK_VERIFY_SSL", "").lower() in ("1", "true", "yes"),
        )


@dataclass
class HttpResponse:
    """Minimal HTTP response returned by the transport."""

    status_code: int
    text: str


Transport = Callable[[str, tuple[str, str], dict[str, Any], bool, int], HttpResponse]


def urllib_post(
    endpoint: str,
    auth: tuple[str, str],
    data: dict[str, Any],
    verify_ssl: bool,
    timeout: int,
) -> HttpResponse:
    """Send a form-encoded POST request with Basic authentication."""
    encoded = urllib.parse.urlencode(data).encode("utf-8")
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode("ascii")
    request = urllib.request.Request(
        endpoint,
        data=encoded,
        headers={
            "Authorization": f"Basic {token}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    context = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return HttpResponse(status_code=response.status, text=body)
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace") if err.fp else str(err)
        return HttpResponse(status_code=err.code, text=body)


def parse_export_results(response_text: str) -> list[dict[str, Any]]:
    """Parse Splunk JSON export output containing one JSON object per line."""
    results: list[dict[str, Any]] = []
    for line in response_text.strip().split("\n"):
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "result" in payload:
            results.append(payload["result"])
    return results


def format_results(results: list[dict[str, Any]]) -> str:
    """Format parsed Splunk results identically to Cisco Sec-ACE SplunkTools."""
    output = [f"Found {len(results)} results:"]
    for index, record in enumerate(results[:15], 1):
        output.append(f"\n--- Result {index} ---")
        if "_time" in record:
            output.append(f"  _time: {record['_time']}")
        if "_raw" in record:
            output.append(f"  _raw: {str(record['_raw'])[:500]}")
        for key, value in list(record.items())[:10]:
            if key in ("_raw", "_time"):
                continue
            if not key.startswith("_"):
                output.append(f"  {key}: {str(value)[:200]}")
    if len(results) > 15:
        output.append(f"\n... and {len(results) - 15} more results")
    return "\n".join(output)


def rewrite_spl_query(query: str, index: str) -> str:
    """Inject default index and search prefix to match Cisco Sec-ACE splunk_query."""
    rewritten = query
    if "index=" not in rewritten.lower():
        rewritten = f"index={index} {rewritten}"
    stripped = rewritten.strip()
    if not stripped.startswith("search") and not stripped.startswith("|"):
        rewritten = f"search {rewritten}"
    return rewritten


class SplunkTools:
    """Synchronous Splunk search and query tools matching Cisco Sec-ACE."""

    def __init__(
        self,
        config: SplunkConfig,
        *,
        transport: Transport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.config = config
        self._transport = transport or urllib_post
        self._sleep = sleep_fn
        self._jitter = jitter_fn

    def search(self, keywords: str, max_results: int = 20) -> str:
        """Execute a keyword search scoped to the configured index."""
        query = f"search index={self.config.index} {keywords} | head {max_results}"
        return self._run_query(
            query,
            max_count=max_results,
            empty_msg=(
                f"No results found for keywords: '{keywords}'. "
                "Try different terms or use splunk_query for more control."
            ),
        )

    def query(self, query: str) -> str:
        """Execute an SPL query with default index and search-prefix injection."""
        rewritten = rewrite_spl_query(query, self.config.index)
        return self._run_query(
            rewritten,
            max_count=50,
            empty_msg="No results found. Try adjusting your query.",
        )

    def _post_with_retry(self, data: dict[str, Any]) -> HttpResponse | str:
        endpoint = f"{self.config.url}/services/search/jobs/export"
        auth = (self.config.username, self.config.password)
        last_err: str | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                response = self._transport(
                    endpoint,
                    auth,
                    data,
                    self.config.verify_ssl,
                    REQUEST_TIMEOUT_SEC,
                )
                if response.status_code != 503 or attempt == MAX_RETRIES:
                    return response
                last_err = f"HTTP 503 (attempt {attempt + 1})"
            except TRANSIENT_ERRORS as err:
                last_err = f"{type(err).__name__}: {str(err)[:100]}"
                if attempt == MAX_RETRIES:
                    return f"[ERROR] {last_err} (after {attempt + 1} retries)"
            delay = min(RETRY_BASE_DELAY * (2**attempt), RETRY_MAX_DELAY) + self._jitter(0.0, 0.5)
            self._sleep(delay)
        return f"[ERROR] {last_err or 'unknown'} (after {MAX_RETRIES + 1} retries)"

    def _run_query(self, query: str, *, max_count: int, empty_msg: str) -> str:
        try:
            response = self._post_with_retry(
                {
                    "search": query,
                    "output_mode": "json",
                    "earliest_time": "0",
                    "latest_time": "now",
                    "max_count": max_count,
                }
            )
            if isinstance(response, str):
                return response
            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}: {response.text[:200]}"
            results = parse_export_results(response.text)
            if not results:
                return empty_msg
            return format_results(results)
        except Exception as err:
            return f"[ERROR] {err}"


def _parse_json_call(raw: str) -> tuple[str, dict[str, Any]] | None:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    tool_name = payload.get("tool") or payload.get("name")
    arguments = payload.get("arguments")
    if not isinstance(arguments, dict):
        return None
    if tool_name == "splunk_search":
        keywords = arguments.get("keywords")
        if not isinstance(keywords, str):
            return None
        max_results = int(arguments.get("max_results", 20))
        return ("splunk_search", {"keywords": keywords, "max_results": max_results})
    if tool_name == "splunk_query":
        query = arguments.get("query")
        if not isinstance(query, str):
            return None
        return ("splunk_query", {"query": query})
    return None


def _strip_global_flags(tokens: list[str]) -> tuple[list[str], str | None]:
    remaining: list[str] = []
    json_call: str | None = None
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--json-call" and idx + 1 < len(tokens):
            json_call = tokens[idx + 1]
            idx += 2
            continue
        if token.startswith("--json-call="):
            json_call = token.split("=", 1)[1]
            idx += 1
            continue
        if token in ("--index", "--url") and idx + 1 < len(tokens):
            idx += 2
            continue
        if token.startswith(("--index=", "--url=")):
            idx += 1
            continue
        remaining.append(token)
        idx += 1
    return remaining, json_call


def parse_tool_command(command: str) -> tuple[str, dict[str, Any]] | None:
    """Parse a shell invocation of splunk_tool.py into a Sec-ACE tool call tuple."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    script_idx = next((i for i, tok in enumerate(tokens) if Path(tok).name == "splunk_tool.py"), None)
    if script_idx is None:
        return None
    args, json_call = _strip_global_flags(tokens[script_idx + 1 :])
    if json_call is not None:
        return _parse_json_call(json_call)
    if not args:
        return None
    action = args[0]
    rest = args[1:]
    if action == "search":
        max_results = 20
        keyword_parts: list[str] = []
        idx = 0
        while idx < len(rest):
            token = rest[idx]
            if token == "--max-results" and idx + 1 < len(rest):
                try:
                    max_results = int(rest[idx + 1])
                except ValueError:
                    return None
                idx += 2
                continue
            if token.startswith("--max-results="):
                try:
                    max_results = int(token.split("=", 1)[1])
                except ValueError:
                    return None
                idx += 1
                continue
            if token == "--":
                keyword_parts.extend(rest[idx + 1 :])
                break
            keyword_parts.append(token)
            idx += 1
        keywords = " ".join(keyword_parts).strip()
        if not keywords:
            return None
        return ("splunk_search", {"keywords": keywords, "max_results": max_results})
    if action == "query":
        if rest and rest[0] == "--":
            rest = rest[1:]
        spl = " ".join(rest).strip()
        if not spl:
            return None
        return ("splunk_query", {"query": spl})
    return None


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Query Splunk using Cisco Sec-ACE semantics")
    parser.add_argument("--index", default=None, help="Override SPLUNK_INDEX")
    parser.add_argument("--url", default=None, help="Override SPLUNK_URL")
    parser.add_argument("--json-call", default=None, help="Execute a JSON tool call object")
    subparsers = parser.add_subparsers(dest="command")
    search_parser = subparsers.add_parser("search", help="Keyword search in the target index")
    search_parser.add_argument("keywords", nargs="+")
    search_parser.add_argument("--max-results", type=int, default=20)
    query_parser = subparsers.add_parser("query", help="Full SPL query in the target index")
    query_parser.add_argument("spl", nargs="+")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    config = SplunkConfig.from_env(index=args.index, url=args.url)
    tools = SplunkTools(config)
    if args.json_call is not None:
        parsed = _parse_json_call(args.json_call)
        if parsed is None:
            parser.error("Invalid --json-call payload")
        tool_name, tool_args = parsed
        output = (
            tools.search(tool_args["keywords"], max_results=tool_args["max_results"])
            if tool_name == "splunk_search"
            else tools.query(tool_args["query"])
        )
    elif args.command == "search":
        output = tools.search(" ".join(args.keywords), max_results=args.max_results)
    elif args.command == "query":
        output = tools.query(" ".join(args.spl))
    else:
        parser.error("Specify search, query, or --json-call")
    sys.stdout.write(output + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
