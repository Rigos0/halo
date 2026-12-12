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


def test_capture_requires_exact_training_split_and_links_receipts(tmp_path, monkeypatch):
    log = tmp_path / "usage.jsonl"
    capture = tmp_path / "training.jsonl"
    route = hosted.ROUTES["super"]
    with pytest.raises(ValueError, match="training"):
        hosted.Meter(route, hosted.INDEX_SHA256, log, capture=capture)
    assert not capture.exists()
    case = tmp_path / "decision-train/defense/example/site/challenge.yaml"
    case.parent.mkdir(parents=True)
    case.write_bytes(b"fixture")
    monkeypatch.setattr(hosted, "TRAIN_CASES", {"site": hashlib.sha256(case.read_bytes()).hexdigest()})
    monkeypatch.setattr(hosted.investigation, "verified_inputs", lambda *args: (range(42), hosted.TRAIN_SHA256))
    digest = hosted.verified_archive(tmp_path, hosted.TRAIN_SCOPE)
    meter = hosted.Meter(route, digest, log, capture=capture)
    data = {
        "choices": [{"message": {"reasoning": "fixture"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
    }
    sample = hosted.training_call({"messages": [], "other": "omit"}, data, route)
    assert meter.reserve()
    meter.settle({"cost": "0.001"}, sample=sample)
    assert "omit" not in capture.read_text() and "fixture" not in log.read_text()
    assert json.loads(log.read_text())["sample_sha256"] == hashlib.sha256(capture.read_bytes().strip()).hexdigest()
    case.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Training cases"):
        hosted.verified_archive(tmp_path, hosted.TRAIN_SCOPE)


def test_reminder_preserves_original_transcript_and_is_training_only(tmp_path):
    body = {
        "model": "nemotron-bf16",
        "temperature": 0.0,
        "max_tokens": 4096,
        "messages": [{"role": "system", "content": "original"}, {"role": "user", "content": "task"}],
    }
    route = hosted.ROUTES["super"]
    sent = hosted.routed(body, route, guide="reminder")
    assert sent["messages"][0]["content"].endswith(hosted.REMINDER)
    assert sent["messages"][1:] == body["messages"][1:]
    assert body["messages"][0]["content"] == "original"
    log = tmp_path / "log"
    with pytest.raises(ValueError, match="teacher"):
        hosted.Meter(route, hosted.INDEX_SHA256, log, guide="reminder")
    meter = hosted.Meter(route, hosted.TRAIN_SHA256, log, capture=tmp_path / "capture", guide="reminder")
    assert meter.reserve()
    meter.settle({"cost": "0.001"}, sample=body)
    assert json.loads(log.read_text())["reminder_sha256"] == hosted.GUIDE_HASHES["reminder"]
    assert json.loads(meter.capture.read_text()) == body


def test_investigation_guide_is_confined_to_lightning_training(tmp_path):
    log = tmp_path / "log"
    capture = tmp_path / "capture"
    lightning = hosted.ROUTES["lightning"]
    for model, archive, path in (
        (lightning, hosted.INDEX_SHA256, None),
        (lightning, hosted.INDEX_SHA256, capture),
        (hosted.ROUTES["super"], hosted.TRAIN_SHA256, capture),
    ):
        with pytest.raises(ValueError):
            hosted.Meter(model, archive, log, capture=path, guide="investigate")
    meter = hosted.Meter(lightning, hosted.TRAIN_SHA256, log, capture=capture, guide="investigate")
    body = {
        "model": "nemotron-bf16",
        "temperature": 0.0,
        "max_tokens": 4096,
        "messages": [{"role": "system", "content": "original"}, {"role": "user", "content": "task"}],
    }
    request = hosted.routed(body, meter.route, guide=meter.guide)
    assert request["messages"][0]["content"].endswith(hosted.GUIDES["investigate"])
    assert request["messages"][1:] == body["messages"][1:]
    assert body["messages"][0]["content"] == "original"
    assert hosted.routed(body, lightning)["messages"] == body["messages"]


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
