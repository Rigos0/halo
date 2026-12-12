import hashlib
import json
from decimal import Decimal
from types import SimpleNamespace

import hosted
import pytest


def test_development_requires_the_exact_case_and_archive(tmp_path, monkeypatch):
    case = tmp_path / hosted.DEV / "defense/suite/example/challenge.yaml"
    archive = tmp_path / "splunk-indexes/splunk-indexes.tar.zst"
    for path, key in ((case, "CASE_SHA256"), (archive, "INDEX_SHA256")):
        path.parent.mkdir(parents=True)
        path.write_bytes(key.encode())
        monkeypatch.setattr(hosted, key, hashlib.sha256(path.read_bytes()).hexdigest())
    assert hosted.verified_archive(tmp_path, hosted.DEV) == hosted.INDEX_SHA256
    with pytest.raises(ValueError, match="practice scope"):
        hosted.verified_archive(tmp_path, "run1-win-dev")
    archive.write_bytes(b"changed")
    with pytest.raises(ValueError, match="archive"):
        hosted.verified_archive(tmp_path, hosted.DEV)
    case.write_bytes(b"changed")
    with pytest.raises(ValueError, match="case"):
        hosted.verified_archive(tmp_path, hosted.DEV)


@pytest.mark.parametrize("arm", ["lightning", "super"])
def test_only_the_requested_bf16_route_is_eligible(arm):
    route = hosted.ROUTES[arm]
    body = {"messages": ["fixture"], "model": "nemotron-bf16", "max_tokens": 4096, "temperature": 0.0}
    request = hosted.routed(body, route)
    assert request["model"] == route.model
    assert request["messages"] == body["messages"]
    assert request["provider"]["only"] == [route.endpoint]
    assert request["provider"]["quantizations"] == ["bf16"]
    assert request["provider"]["allow_fallbacks"] is False
    assert request["provider"]["data_collection"] == "deny"
    for override in ({"temperature": 0.7}, {"n": 2}, {"max_tokens": 8192}, {"stream": True}, {"model": "elsewhere"}):
        with pytest.raises(ValueError):
            hosted.routed({**body, **override}, route)


def test_receipt_rejects_another_route_and_discards_model_output():
    route = hosted.ROUTES["super"]
    response = {
        "provider": route.provider,
        "model": route.model,
        "choices": [{"message": {"content": "private text"}, "finish_reason": "stop"}],
        "usage": {"cost": 0.0001, "prompt_tokens": 30, "completion_tokens": 5},
    }
    receipt = hosted.receipt(response, route)
    assert "private text" not in json.dumps(receipt)
    assert Decimal(receipt["cost"]) == Decimal("0.0001")
    for override in ({"provider": "unrequested"}, {"model": "other"}):
        with pytest.raises(ValueError, match="route"):
            hosted.receipt({**response, **override}, route)
    for cost in (-0.1, "NaN"):
        with pytest.raises(ValueError, match="usage"):
            hosted.receipt({**response, "usage": {**response["usage"], "cost": cost}}, route)


def test_meter_reserves_inflight_charges_and_keeps_failed_requests(tmp_path):
    log = tmp_path / "usage.jsonl"
    meter = hosted.Meter(hosted.ROUTES["lightning"], "digest", log)
    assert meter.reserve()
    assert meter.reserve()
    assert meter.pending == 2
    meter.settle({"cost": "0.001"})
    meter.settle({"error": 502})
    assert meter.pending == 0
    assert meter.spent == meter.maximum + Decimal("0.001")
    meter.spent = meter.route.budget - meter.maximum
    assert meter.reserve()
    meter.settle({"cost": "0.001"})
    assert not meter.reserve()
    meter.settle({"error": "budget"}, reserved=False)
    assert meter.pending == 0
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(rows) == 4 and rows[1]["error"] == 502 and rows[-1]["error"] == "budget"
    assert all(r["archive_sha256"] == "digest" for r in rows)


def test_meter_rejects_an_invalid_request_without_forwarding(tmp_path, monkeypatch):
    log = tmp_path / "usage.jsonl"
    responses = []
    meter = hosted.Meter(hosted.ROUTES["super"], "digest", log)
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    fake = SimpleNamespace(
        path="/v1/chat/completions",
        headers={"Authorization": "Bearer fixture", "Content-Length": "2"},
        rfile=SimpleNamespace(read=lambda n: b"{}"),
        server=SimpleNamespace(meter=meter),
        reply=lambda status, data: responses.append(status),
    )
    hosted.Handler.do_POST(fake)
    fake.headers["Authorization"] = "unrecognized"
    hosted.Handler.do_POST(fake)
    assert responses == [400, 403]
    assert meter.pending == 0 and meter.spent == 0
