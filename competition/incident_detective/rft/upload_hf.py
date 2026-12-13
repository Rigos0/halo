import os
import tempfile
from pathlib import Path

import modal

app = modal.App("incident-detective-hf-upload")
artifacts = modal.Volume.from_name("incident-detective-pilot-results")

image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install("huggingface-hub>=0.30.0", "hf-xet")
    .env({"HF_HUB_ENABLE_HF_TRANSFER": "0"})
)

MODEL_CARD = """---
base_model: nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16
license: other
tags:
  - white-circle-halo-competition
  - cybersecurity
  - sec-ace
  - grpo
  - sft
  - nemotron
---

# Nemotron-3.5-Lightning-CyberDef

This checkpoint was trained for the **White Circle Halo Competition** (`ft-nemotron` track) using Halo 1.3.0.

## Summary

- **Base model:** `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16` (revision `a9904d24bcc1d289a1950fa9d2b978c47cf903b9`)
- **Stage 1 (SFT):** Expert LoRA on 137 complete, execution-verified synthetic Windows and Splunk investigation turns (`rm-rft-complete-01`), all with native `<think>` traces.
- **Stage 2 (Offline GRPO):** Balanced expert LoRA offline GRPO (`rg-grpo-mix-lr3e5-02`) on 39 execution-verified preference groups (18 Windows DuckDB SQL detection queries, 2 Windows ATT&CK tactic format pairs, and 19 Splunk opening pairs), `learning_rate=3e-5`, 2 epochs, `loss_type=grpo`, `advantage_method=minmax`, `min_log_prob=-3.0`, `kl_beta=0.0`.
- **Zero leakage:** No Sec-ACE benchmark logs, questions, or development holdout cases were used in training.

## Preliminary Evaluation (Cisco Sec-ACE Defense, 37 environments, 325 questions)

Single-seed (`seed=42`) results on pinned H100 BF16 vLLM with DuckDB query rescoring (3-seed matched verification across seeds 42, 43, and 44 in progress):

| Split | Base Lightning (local BF16) | Nemotron-3.5-Lightning-CyberDef | Delta |
|---|---:|---:|---:|
| Full Sec-ACE Defense (325 Qs) | 120 | 127 | +7 |
| Offline Defense (34 envs, 189 Qs) | 104 | 112 | +8 |
| Executable SQL queries (25 Qs) | 5 | 10 | +5 (2x) |
| OTRF Threat Hunter (98 Qs) | 35 | 40 | +5 |
| OTRF Compound Chains (31 Qs) | 19 | 21 | +2 |
| Phishing Investigation (30 Qs) | 20 | 22 | +2 |
| Network IDS (30 Qs) | 30 | 29 | -1 |
| Splunk BOTS (3 envs, 136 Qs) | 16 | 15 | -1 |
"""

DATASET_CARD = """---
license: other
tags:
  - white-circle-halo-competition
  - cybersecurity
  - sec-ace
  - grpo
  - sft
---

# CyberDef SFT + Offline GRPO Dataset

This dataset was created for the **White Circle Halo Competition** (`ft-nemotron` track) to post-train `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16` with Halo 1.3.0.

## Contents

- `sft/rft_train.jsonl` (137 assistant turns across 26 complete, execution-verified synthetic investigations with native `<think>` reasoning; Stage 1 SFT).
- `sft/selection.json` (selection counts and SHA-256 provenance metadata).
- `grpo/mix-v1-groups.jsonl` (39 balanced offline GRPO preference groups with native `<think>` reasoning on both positive and negative completions: 18 Windows DuckDB SQL detection queries, 2 Windows ATT&CK tactic pairs, and 19 Splunk opening pairs; Stage 2 Offline GRPO).

## Data Hygiene and Zero-Leakage Controls

- Zero Sec-ACE benchmark environments (`OTRF`, `BOTS`, `phishing-investigation`, `network-ids`) appear in any training prompt or completion.
- Zero held-out development cases (`run1-win-dev`, `run1-splunk-dev` / `currentis`, `juniper`) appear in any training prompt or completion.
- All Windows SQL detection queries were executed and verified against synthetic log tables using Cisco's DuckDB query grader.
"""


@app.function(
    image=image,
    volumes={"/artifacts": artifacts},
    secrets=[modal.Secret.from_name("huggingface-upload")],
    timeout=7200,
    cpu=8,
    memory=32768,
)
def upload_model_and_dataset(
    checkpoint_dir: str,
    model_repo_name: str,
    dataset_repo_name: str,
    rft_train_bytes: bytes,
    selection_bytes: bytes,
    grpo_groups_bytes: bytes,
    private: bool = True,
):
    from huggingface_hub import HfApi

    token = os.environ["HF_TOKEN"]
    api = HfApi(token=token)
    user = api.whoami()["name"]
    model_repo_id = f"{user}/{model_repo_name}" if "/" not in model_repo_name else model_repo_name
    dataset_repo_id = f"{user}/{dataset_repo_name}" if "/" not in dataset_repo_name else dataset_repo_name

    api.create_repo(repo_id=model_repo_id, repo_type="model", private=private, exist_ok=True)
    api.create_repo(repo_id=dataset_repo_id, repo_type="dataset", private=private, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        ds_dir = Path(tmp) / "dataset"
        (ds_dir / "sft").mkdir(parents=True)
        (ds_dir / "grpo").mkdir(parents=True)
        (ds_dir / "sft" / "rft_train.jsonl").write_bytes(rft_train_bytes)
        (ds_dir / "sft" / "selection.json").write_bytes(selection_bytes)
        (ds_dir / "grpo" / "mix-v1-groups.jsonl").write_bytes(grpo_groups_bytes)
        (ds_dir / "README.md").write_text(DATASET_CARD)
        api.upload_folder(
            folder_path=str(ds_dir),
            repo_id=dataset_repo_id,
            repo_type="dataset",
            commit_message="Upload CyberDef SFT and Offline GRPO datasets (private staging)",
        )

        readme_path = Path(tmp) / "MODEL_README.md"
        readme_path.write_text(MODEL_CARD)
        api.upload_file(
            path_or_fileobj=str(readme_path),
            path_in_repo="README.md",
            repo_id=model_repo_id,
            repo_type="model",
            commit_message="Add model card",
        )

    artifacts.reload()
    ckpt_path = Path(checkpoint_dir)
    if not (ckpt_path / "model.safetensors.index.json").is_file():
        raise FileNotFoundError(f"Missing model.safetensors.index.json in {checkpoint_dir}")

    api.upload_folder(
        folder_path=str(ckpt_path),
        repo_id=model_repo_id,
        repo_type="model",
        ignore_patterns=["README.md", "*.tmp", "optimizer*", "scheduler*", "rng_state*", "trainer_state*"],
        commit_message="Upload merged BF16 checkpoint (private staging)",
    )
    return {
        "user": user,
        "model_repo": f"https://huggingface.co/{model_repo_id}",
        "dataset_repo": f"https://huggingface.co/datasets/{dataset_repo_id}",
        "private": private,
    }


@app.local_entrypoint()
def main(
    checkpoint_dir: str = "/artifacts/rg-grpo-mix-lr3e5-02/merged",
    model_repo_name: str = "nemotron-3.5-lightning-cyberdef",
    dataset_repo_name: str = "cyberdef-sft-grpo",
    rft_train: str = "../incident-detective-data/rft/complete-rm-01/rft_train.jsonl",
    selection: str = "../incident-detective-data/rft/complete-rm-01/selection.json",
    grpo_groups: str = "../incident-detective-data/rft/grpo-rg-01/mix-v1-groups.jsonl",
    private: bool = True,
):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != "halo-competition"
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    result = upload_model_and_dataset.remote(
        checkpoint_dir,
        model_repo_name,
        dataset_repo_name,
        Path(rft_train).read_bytes(),
        Path(selection).read_bytes(),
        Path(grpo_groups).read_bytes(),
        private,
    )
    print(result)
