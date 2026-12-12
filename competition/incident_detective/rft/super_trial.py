"""Pin the inputs, training recipe and decision rule for the Super text experiment."""

import hashlib
import json
import math
from pathlib import Path

import yaml

MODEL = "nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-BF16"
REVISION = "fb0ee0bc6b3f70342afd8d84cb80dbadbaa8a1fe"
TRAIN_SHA = "93392e000c903a05e1feffbeb47f33ad52f632fc2fc3ce72f89ee20f86a57c85"
VOLUME = "incident-detective-super-bf16"
ROOT = Path("/super")
BASE = ROOT / "base"
IMAGE = "public.ecr.aws/whitecircle/halo:blackwell-1.3.0"
SERVER = "vllm/vllm-openai@sha256:befccf0e7e4089aa23926bb6f887a85c0d46c2a99e6de5c5ffdf5cb7957c5b34"
PROVIDER = "Modal B200 TP2"
SCOPE = "decision-transfer-rm-04"
SUITES = {"run1-win-dev": 48, "run1-splunk-dev": 45, "decision-transfer": 15}
SEED = 42
RANKS = 8


def recipe(control, run, train):
    if hashlib.sha256(train.read_bytes()).hexdigest() != TRAIN_SHA:
        raise ValueError("The training rows changed")
    config = yaml.safe_load(control.read_text())
    if not (
        config["seed"] == SEED
        and config["train_on_last_assistant_only"]
        and config["per_device_train_batch_size"] == config["num_train_epochs"] == 1
        and config["gradient_accumulation_steps"] == RANKS
        and config["save_strategy"] == "epoch"
        and config["merge_expert_lora_on_save"]
        and not config["push_to_hub"]
        and config["report_to"] == "none"
    ):
        raise ValueError("Unexpected control recipe")
    config.pop("save_total_limit")
    config.update(
        model_name_or_path=str(BASE),
        model_revision=REVISION,
        text_only_model=True,
        dataset=str(run / "train.jsonl"),
        output_dir=str(run / "adapter"),
        expert_parallel_size=RANKS,
        fp32_grad_reduce=True,
        gradient_accumulation_steps=1,
    )
    return config


def verify_audit(report):
    if (
        report["dataset_sha256"] != TRAIN_SHA
        or report["rows"] != 137
        or report["calls"] != report["rows"]
        or sum(report["submissions_by_source"].values()) != 37
        or report["longest"] > 16384
        or report["tokens"] != 1_072_546
        or report["assistant_tokens"] != 32_867
    ):
        raise ValueError("Incomplete decision supervision")


def verify_state(state, rows):
    losses = [item["loss"] for item in state["log_history"] if "loss" in item]
    if state["global_step"] != math.ceil(rows / RANKS) or not losses or not all(map(math.isfinite, losses)):
        raise ValueError("Super did not finish one epoch with finite losses")
    return {"steps": state["global_step"], "logged_losses": losses}


def tensor_map(folder):
    mapping = json.loads((folder / "model.safetensors.index.json").read_text())["weight_map"]
    if not mapping or any(
        name != Path(name).name or not name.endswith(".safetensors") or not (folder / name).is_file()
        for name in set(mapping.values())
    ):
        raise ValueError(f"Missing or invalid checkpoint shards in {folder}")
    return mapping


def passes(report):
    windows, splunk, transfer = (report[name] for name in SUITES)
    facts = splunk["changes"]["by_kind"]["entity_count"]
    return (
        splunk["candidate"]["correct"] >= splunk["base"]["correct"] + 2
        and facts["gained"] >= facts["lost"]
        and all(windows["candidate"][key] >= windows["base"][key] - 1 for key in ("correct", "precise"))
        and transfer["candidate"]["correct"] >= transfer["base"]["correct"] - 1
    )
