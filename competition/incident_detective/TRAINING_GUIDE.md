# Incident Detective — Step-by-Step Training & Evaluation Guide

This guide walks through taking over **Run #1 (Hypothesis Test)** from scratch: cloning the private repo, pulling the audited dataset from Modal, running LoRA SFT + streaming merge on 1× H200, and running a paired **Base vs. Fine-tuned** evaluation on the held-out Windows and Splunk dev suites.

For background on the dataset design and rejected sources, read [HANDOFF.md](HANDOFF.md) first.

---

## Prerequisites

- Python 3.12+ and `uv` (`curl -LsSf https://astral.sh/uv/install.sh | sh`)
- Accepted GitHub collaborator invite to `Rigos0/whitecircle_comp_private`
- Accepted Modal invite to workspace **`era-compute`** (environment **`halo-competition`**)

All heavy compute (Halo 1.3.0 training, checkpoint merging, vLLM H100 serving, Cisco Sec-ACE harness, Splunk 9.1) runs inside Modal — **you do not need a local GPU or local Docker**.

---

## Step 0 — Clone the Repo & Configure Modal

> Do **not** run `competition/setup.sh` (only the team lead runs it). Clone the active branch directly and add Halo's upstream remote.

```bash
git clone -b ft-nemotron-incident-detective https://github.com/Rigos0/whitecircle_comp_private.git
cd whitecircle_comp_private
git remote add halo https://github.com/whitecircle/halo.git
```

Authenticate Modal to the `era-compute` profile:

```bash
uv run --no-project --python 3.12 --with modal==1.7.0 modal setup --profile era-compute
```

Verify you can see the shared Modal volumes in `era-compute` / `halo-competition`:

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal volume ls incident-detective-practice
```

You should see `run1`, `run1-win-dev`, `run1-splunk-dev`, `run1-win-train`, `run1-splunk-train`, and `splunk-indexes`.

---

## Step 1 — Pull the Audited Dataset, Review Pack & Dev Suites

Keep all data in a sibling folder `../incident-detective-data/` **outside** the git repo (never commit `.jsonl` data or logs >10 MB).

```bash
mkdir -p ../incident-detective-data/practice

# 1. Pull Run #1 audited training bundle (train.jsonl, audit.json, review_pack.html, base dev grades)
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal volume get incident-detective-practice run1 ../incident-detective-data/practice/ --force

# 2. Pull the two held-out dev case folders (needed locally by modal_eval.py --cases)
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal volume get incident-detective-practice run1-win-dev/defense ../incident-detective-data/practice/run1-win-dev/ --force

MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal volume get incident-detective-practice run1-splunk-dev/defense ../incident-detective-data/practice/run1-splunk-dev/ --force
```

Verify the training file SHA-256 matches `audit.json` (`65971c647d0b7c681f7d2447f5ba9efa381a1a942508aeace6cc1ce4faa5b4d3`):

```bash
shasum -a 256 ../incident-detective-data/practice/run1/train.jsonl
cat ../incident-detective-data/practice/run1/audit.json
```

Open `../incident-detective-data/practice/run1/review_pack.html` in your browser to inspect the 15 sample conversations, token stats, and Codex vs. Base Nemotron comparison.

---

## Step 2 — Launch Run #1 Training + Streaming Merge on Modal (1× H200)

`competition/incident_detective/splunk_sft/modal_job.py` runs three stages automatically inside the official `public.ecr.aws/whitecircle/halo:hopper-1.3.0` image:
1. **`prepare`** (CPU, ~2 min): verifies base BF16 weights on `sec-ace-nemotron-weights`, runs `audit.py` mask/tokenizer checks.
2. **`train`** (1× H200, ~46 min for 1 epoch / 164 steps): runs `scripts/training/sft.py` using [windows_hunt/train.yaml](windows_hunt/train.yaml) (`lora_r: 16`, `lora_alpha: 32`, `lr: 1e-4`, cosine schedule, `max_length: 16384`, `train_on_last_assistant_only: true`, `seed: 42`).
3. **`merge`** (CPU, ~15–20 min): verifies nonzero LoRA updates, runs `merge_peft_adapters.py --streaming`, writes merged BF16 checkpoint to `/artifacts/<run-id>/merged`.

Launch detached (so closing your laptop does not interrupt training):

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal run --detach competition/incident_detective/splunk_sft/modal_job.py \
  --run-id run1-hypothesis-01 \
  --data ../incident-detective-data/practice/run1/train.jsonl \
  --recipe competition/incident_detective/windows_hunt/train.yaml
```

### Monitoring the run
- **Modal Dashboard:** `https://modal.com/apps/era-compute/halo-competition` → app `incident-detective-splunk-sft`.
- **Check status & loss curve from CLI:**
  ```bash
  MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
    uv run --no-project --python 3.12 --with modal==1.7.0 \
    modal volume ls incident-detective-pilot-results run1-hypothesis-01

  # Pull live or final logs / status
  MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
    uv run --no-project --python 3.12 --with modal==1.7.0 \
    modal volume get incident-detective-pilot-results run1-hypothesis-01/status.json /tmp/status.json --force && cat /tmp/status.json
  ```
- Training + merge is complete when `status.json` says `{"stage": "complete"}` and `ready.json` exists with `"checkpoint": "/artifacts/run1-hypothesis-01/merged"`.
- **Expected cost:** roughly **$5–$10** for 1 epoch + merge.

---

## Step 3 — Paired Dev Evaluation (Base vs. Fine-Tuned on Modal H100 vLLM)

We already have a quick OpenRouter base sanity check (`15/48` Windows dev, `15/45` Splunk dev), but for a **strictly apples-to-apples comparison** run **both** the base checkpoint and your merged checkpoint through the exact same pinned Modal H100 vLLM 0.27.1 server (`modal_eval.py practice --checkpoint ...`).

> Each command takes ~10–15 min on 1× H100 (~$2–$4 each) and prints the full per-question grades and Modal volume path (`Run files: /practice/<dev-set>/results/<timestamp>/`) at the end. Keep your terminal open or run inside `tmux`.

### 3A. Evaluate Base Nemotron on Modal H100 vLLM
```bash
MODAL_PROFILE=era-compute uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with python-dotenv==1.2.1 --with pyyaml \
  python competition/incident_detective/modal_eval.py practice \
  --cases ../incident-detective-data/practice/run1-win-dev \
  --checkpoint nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16

MODAL_PROFILE=era-compute uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with python-dotenv==1.2.1 --with pyyaml \
  python competition/incident_detective/modal_eval.py practice \
  --cases ../incident-detective-data/practice/run1-splunk-dev \
  --splunk-practice \
  --checkpoint nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16
```

### 3B. Evaluate Your Fine-Tuned Merged Checkpoint on Modal H100 vLLM
```bash
MODAL_PROFILE=era-compute uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with python-dotenv==1.2.1 --with pyyaml \
  python competition/incident_detective/modal_eval.py practice \
  --cases ../incident-detective-data/practice/run1-win-dev \
  --checkpoint /artifacts/run1-hypothesis-01/merged

MODAL_PROFILE=era-compute uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with python-dotenv==1.2.1 --with pyyaml \
  python competition/incident_detective/modal_eval.py practice \
  --cases ../incident-detective-data/practice/run1-splunk-dev \
  --splunk-practice \
  --checkpoint /artifacts/run1-hypothesis-01/merged
```

### 3C. Download & Compare Grades Side-by-Side
Replace `<BASE_RUN>` and `<FT_RUN>` with the folder names printed at the end of each command:

```bash
mkdir -p ../incident-detective-data/practice/run1-eval-compare
for pair in \
  "run1-win-dev/results/<BASE_WIN_RUN>/grades.jsonl:win_base.jsonl" \
  "run1-win-dev/results/<FT_WIN_RUN>/grades.jsonl:win_ft.jsonl" \
  "run1-splunk-dev/results/<BASE_SPLUNK_RUN>/grades.jsonl:splunk_base.jsonl" \
  "run1-splunk-dev/results/<FT_SPLUNK_RUN>/grades.jsonl:splunk_ft.jsonl"; do
  src="${pair%%:*}"; dst="${pair##*:}"
  MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
    uv run --no-project --python 3.12 --with modal==1.7.0 \
    modal volume get incident-detective-practice "$src" \
    "../incident-detective-data/practice/run1-eval-compare/$dst" --force
done

python3 - << 'EOF'
import json
from pathlib import Path

root = Path("../incident-detective-data/practice/run1-eval-compare")
for name in ("win_base.jsonl", "win_ft.jsonl", "splunk_base.jsonl", "splunk_ft.jsonl"):
    recs = [json.loads(l) for l in (root / name).read_text().splitlines() if l.strip().startswith("{")]
    tot = len(recs)
    cor = sum(bool(r["correct"]) for r in recs)
    prec = sum(bool(r["correct"] and r["precise"]) for r in recs)
    blk = sum(r.get("submitted") in (None, "") for r in recs)
    print(f"\n=== {name}: {cor}/{tot} ({100*cor/tot:.1f}%), precise={prec}, blank={blk} ===")
    by_k = {}
    for r in recs:
        k = r["kind"]
        by_k.setdefault(k, [0, 0, 0, 0])
        by_k[k][0] += 1; by_k[k][1] += bool(r["correct"]); by_k[k][2] += bool(r["correct"] and r["precise"]); by_k[k][3] += r.get("submitted") in (None, "")
    for k, (t, c, p, b) in sorted(by_k.items()):
        print(f"  {k:18s} {c:2d}/{t:2d} ({100*c/t:5.1f}%)  precise={p:2d}  blank={b:2d}")
EOF
```

---

## Step 4 — Interpreting Results & Next Knobs to Try

### What counts as a clear **GO** signal to scale up to Run #2?
1. **Windows dev (`run1-win-dev`, 48 q):**
   - `detection_query` jumps sharply from base (~`1/12`, `0` precise) to **≥ 6–8 / 12 executable & precise**
   - Blank answers drop sharply from `11/48` toward `0–3/48`
   - Overall Windows dev moves from ~`15/48` to **≥ 22–28 / 48**
2. **Splunk dev (`run1-splunk-dev` / `currentis`, 45 q):**
   - Blank answers drop and overall accuracy improves cleanly over base (~`15/45` → **≥ 20–25 / 45**)
3. **Healthy tool-calling:** No `agent_error` / broken JSON tool calls in `results.jsonl`.

### High-leverage tuning experiments (before or alongside scaling data)
Keep every experiment under a new `--run-id` (e.g. `run1-ep2`, `run1-lr5e5`, `run1-lowguard`) and never overwrite an earlier run:

1. **Try 2 epochs (`num_train_epochs: 2`):** With `137,926` supervised tokens (`164` steps/epoch), 1 epoch can slightly underfit. Edit a copy of `windows_hunt/train.yaml` (e.g. `num_train_epochs: 2`, ~90 min on H200 — already fits inside `TRAIN_SECONDS = 7200`).
2. **Re-weight the mix (trim Cloud-OpsBench from 501 → ~200 rows):** Currently Cloud-OpsBench is 38% of rows while Splunk is 24%. If Splunk improvement is modest, re-merge with ~40 Cloud-OpsBench demos so Windows + Splunk get ~80% of gradient updates.
3. **LR / LoRA rank sweep:** If loss plateaus high or tool-call syntax degrades, test `learning_rate: 5e-5` or `lora_r: 32, lora_alpha: 64`.
4. **Once Run #1 confirms strong transfer:** Scale up to ~600–800 Windows attempts (~150–200 ATT&CK techniques from EchoLake ART) + ~400–600 Splunk attempts (adding multi-seed EvidenceForge incidents + stricter timestamp/basename prompts), then run the official **3× paired Sec-ACE Defense** evaluation (`modal_eval.py defense`).

---

## Troubleshooting

- **"`run_id` already exists" (`FileExistsError` in `prepare`):** Pick a fresh `--run-id` (e.g. `run1-hypothesis-02`). Never reuse a run ID on `incident-detective-pilot-results`.
- **"`Select the era-compute Modal profile`":** Always pass `MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition`.
- **vLLM startup slow in `modal_eval.py`:** Loading 30B BF16 weights from Modal volume + compiling CUDA graphs takes ~3–5 minutes before `/health` turns 200. That is normal.
- **Inspecting why a fine-tuned model missed a dev question:** Pull the trajectories folder from `incident-detective-practice`:
  ```bash
  MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
    uv run --no-project --python 3.12 --with modal==1.7.0 \
    modal volume get incident-detective-practice run1-win-dev/results/<FT_WIN_RUN>/trajectories /tmp/ft-traj --force
  ```
- **Need to verify unit tests after any code edit:**
  ```bash
  uvx ruff check competition/incident_detective/
  PYTHONPATH=competition/incident_detective/windows_hunt:competition/incident_detective \
    uv run --no-project --python 3.12 --with pyyaml --with pytest \
    pytest -q competition/incident_detective/windows_hunt/test_windows_hunt.py \
              competition/incident_detective/splunk_hunt/test_splunk_hunt.py \
              competition/incident_detective/test_pipeline.py \
              competition/incident_detective/test_compare_splunk.py
  ```
