# Run #2 Rejection-Sampling Handoff

This page is for teammates and for the coding assistant you hand it to. It says what Run #2 is, how far it got, why it stopped, and how to start training runs in parallel with different settings from the data it already produced. Read [HANDOFF.md](HANDOFF.md) and [TRAINING_GUIDE.md](TRAINING_GUIDE.md) first for the model, the benchmark and the Modal setup.

## Status in one paragraph

Run #2 trained and was scored on Dec 11 as `rft-tok15k-01`: Splunk 15/45 and Windows 13/48, against base's 18 and 11. The model learns, but only by a few questions. Its first attempt, `rft-run2-02`, sampled 1,650 rows and then failed the data check: `rft/rows.py` limits rows by characters, and some rows exceeded the 16,384-token limit. Filtering the saved rows to at most 15,000 tokens fixed that. Nothing is running on Modal.

## The bar to beat

Scores on the held-out dev suites, all on the same Modal H100 vLLM server:

| Dev set | Base | Run #1 | Run #1b (expert LoRA) | Run #2 (`rft-tok15k-01`) |
|---|---:|---:|---:|---:|
| Splunk (45 questions) | **18** | 5 | 5 | 15 |
| Windows (48 questions) | **11** | 11 | 15 | 13 |

Run-to-run noise is about 3 questions, so smaller gaps are not clear wins or losses. Run #1 and #1b trained on rows with short written reasoning. Expert LoRA helped Windows, but both collapsed on Splunk. Run #2 tests a fix, training on the model's own full reasoning from attempts the grader passed.

## What Run #2 does

`rft/rft_job.py` runs end to end inside Modal:

1. **Sampling.** One H100 serves base Nemotron through vLLM behind `rft/capture_proxy.py`, which records every request and response, reasoning included. Harness VMs run Cisco's harness on `run1-win-train` (109 questions) and `run1-splunk-train` (120 questions), `--samples` times each, at `--temperature`.
2. **Rows.** `rft/rows.py` keeps only conversations the grader passed and that end in `submit`, at most `--per-question` conversations per question. Each assistant step becomes one row: the conversation so far plus that step's response.
3. **Training and merge.** `splunk_sft/modal_job.py` `prepare`, `train`, `merge` with the recipe `windows_hunt/train-rft.yaml`. That recipe is `train-experts.yaml` (expert LoRA, folded on save) with 2 epochs instead of 1.
4. **Dev evaluation.** Both dev suites on the merged checkpoint.

Progress and results go to `rft_summary.json` on the `incident-detective-pilot-results` volume. Its `stage` field moves through `sampling`, `rows`, `training`, `evaluating`, `complete`.

## What Run #2 produced (`rft-run2-02`)

Settings: 3 samples, temperature 0.7, 2 conversations per question.

| Sample | Splunk train (120) | Windows train (109) |
|---|---|---|
| s0 | 30 correct, 81 blank | 39 correct, 17 blank |
| s1 | 27 correct, 77 blank | harness exited 1, no grades |
| s2 | 27 correct, 81 blank | 31 correct, 37 blank |

Rows: 12,883 captured requests, 687 conversations, 136 kept, 89 questions solved, **1,650 rows**. 691 rows were dropped as too long, and 2 more for an empty final turn. By family: Windows (`hunt-tra-101`, `chain-tra-101`) 1,229 rows, Splunk (`cloud-data`, `paws-yarn`) 421 rows.

Files on the volume `incident-detective-pilot-results` (environment `halo-competition`, workspace `era-compute`):

| Path | What it is |
|---|---|
| `rft-run2-02/rft_train.jsonl` | The 1,650 training rows. Start here. |
| `rft-run2-02/capture.jsonl` | Every captured request. Rebuild rows from this with different rules without sampling again. |
| `rft-run2-02/rft_summary.json` | The numbers above. |
| `rft-run2-02-sft/` | The failed `prepare`. Leave it, and use a new run id. |

## Run training in parallel from the saved rows

Every command runs from the repo root. Set these once per shell:

```bash
export MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition
M="uv run -q --no-project --python 3.12 --with modal==1.7.0"
D=../incident-detective-data/rft
mkdir -p $D
```

### 1. Download the rows

```bash
$M modal volume get incident-detective-pilot-results rft-run2-02/rft_train.jsonl $D/rft_train.jsonl
```

### 2. Make your variant of the data

Filter by tokens, not characters: rows capped at 40,000 characters still fail the data check. This snippet counts each row's tokens with the model's tokenizer (downloaded once, a few MB) and keeps rows at or under a cap. It can also keep one family only. A 15,000-token cap keeps 1,384 rows, and they pass the check: 11.25 million tokens, longest row 14,037. 14,000 keeps 1,289 and 13,000 keeps 1,190.

```bash
uv run -q --no-project --python 3.12 --with tokenizers --with huggingface_hub \
  python - $D/rft_train.jsonl $D/<your-run-id>.jsonl 15000 all <<'EOF'
import json, sys
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer
source, target, cap, family = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
tokenizer = Tokenizer.from_file(hf_hub_download(
    "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16", "tokenizer.json",
    revision="a9904d24bcc1d289a1950fa9d2b978c47cf903b9"))
windows = ("hunt-tra", "chain-tra")
kept = 0
with open(target, "w") as out:
    for line in open(source):
        row = json.loads(line)
        text = "".join(json.dumps(m) for m in row["messages"]) + row["tools_json"]
        is_windows = row["case"].startswith(windows)
        if (family == "windows" and not is_windows) or (family == "splunk" and is_windows):
            continue
        if len(tokenizer.encode(text).ids) <= cap:
            out.write(line)
            kept += 1
print(kept, "rows")
EOF
```

### 3. Check the data before paying for a GPU

`--audit-only` runs `prepare` alone on a CPU, in about 2 minutes. It passes when `<your-run-id>-audit/audit.json` exists on the volume. `longest` in that file is the longest row in tokens and must be at most `max_length`.

```bash
$M modal run competition/incident_detective/splunk_sft/modal_job.py \
  --run-id <your-run-id>-audit --data $D/<your-run-id>.jsonl \
  --recipe competition/incident_detective/windows_hunt/train-rft.yaml --audit-only
```

### 4. Train and merge

Launch it detached, so a dropped connection doesn't stop it. Make a copy of `train-rft.yaml` for any recipe change.

```bash
$M modal run --detach competition/incident_detective/splunk_sft/modal_job.py \
  --run-id <your-run-id> --data $D/<your-run-id>.jsonl \
  --recipe competition/incident_detective/windows_hunt/train-rft.yaml
```

It's done when `<your-run-id>/status.json` says `complete` and `ready.json` names `/artifacts/<your-run-id>/merged`. On one H200 the 1,309-row Run #1 took about 46 minutes per epoch, plus about 20 minutes to merge.

### 5. Evaluate on both dev suites

Use the commands in [TRAINING_GUIDE.md](TRAINING_GUIDE.md) Step 3B, using `--checkpoint /artifacts/<your-run-id>/merged`. A practice evaluation now stops after 1 hour by default (`--max-hours` changes it), so a hung harness costs at most an hour of an H100. Compare against the table at the top. Base scores don't need rerunning.

## Experiments worth running side by side

Change one thing per run, so each result has one cause.

| Run id | Change from `train-rft.yaml` and the saved rows | Question it answers |
|---|---|---|
| `rft-tok15k-01` | Rows up to 15,000 tokens, recipe unchanged. Done Dec 11: Splunk 15/45, Windows 13/48, final loss about 0.09. | Does training on the model's own reasoning fix the Splunk collapse? Run this first: it is the baseline for the others. |
| `rft-epoch1-01` | Same rows, `num_train_epochs: 1` | Is 2 epochs overfitting about 90 solved questions? |
| `rft-splunk-01` | Splunk rows only | Does Splunk improve when Windows rows don't dominate (1,229 of 1,650)? |
| `rft-windows-01` | Windows rows only | Same question for Windows. |
| `rft-lr5e5-01` | Same rows, `learning_rate: 0.00005` | Is the learning rate too high for this small a set? |
| `rft-attn-01` | Same rows, recipe `train.yaml` (no expert LoRA) with 2 epochs | Does expert LoRA still help when the reasoning is the model's own? |

Raising `max_length` instead of dropping rows keeps the longest investigations, but it needs more H200 memory and is a second change. Try it after `rft-tok15k-01` has a result.

Rules for working in parallel:

- Use a new run id every time. Run folders on the volume are created with `exist_ok=False`, so a reused id fails at the start. Put your initials in it (`rft-tok15k-sk-01`) if two people might pick the same name.
- Always launch with `--detach`. Without it, a dropped connection cancels the job.
- Sandboxes stop themselves, so nothing bills for long while unused. Every sandbox shuts down after sitting idle: 30 minutes for a vLLM server, 10 minutes for a harness VM. That applies in `rft_job.py` and in `modal_eval.py`. When an RFT run fails or is cancelled, it stops every sandbox tagged with its run id and writes `"stage": "failed"` and the error to `rft_summary.json`. To stop a run's sandboxes by hand: `$M modal run competition/incident_detective/rft/rft_job.py::stop --run-id <run-id>`. Don't stop the whole `incident-detective-rft-sandboxes` app: teammates' sandboxes run under it too.
- Training and merging run as Modal functions, which stop when they finish or fail and cost nothing while idle.
- Keep data out of git. Rows and captures stay on the volume and in `../incident-detective-data/`.
- Post your result (run id, change, Splunk and Windows dev scores, final loss) where the team tracks runs, so nobody repeats it.

## Sampling again

Only needed for new sampling settings (more samples, another temperature, more questions per case). Sampling costs most of the run: 3 samples took about 1 hour 50 minutes on 6 harness VMs plus an H100.

```bash
$M modal run --detach competition/incident_detective/rft/rft_job.py::main \
  --run-id rft-<name>-01 --samples 3 --temperature 0.7 --per-question 2
```

`--max-cases N` samples only N cases per family, for a cheap smoke test. `--stop-after rows` stops before training, and `--stop-after train` before evaluation. Fix the length limit in `rft/rows.py` before the next sampling run, or `prepare` fails the same way: drop rows by token count with the tokenizer the audit uses, instead of `MAX_ROW_CHARS`.

## Open questions

- Why `s1-run1-win-train` exited 1 even though its harness log shows all 28 environments done. Its other two samples worked, so the run went on without it.
- Splunk sampling leaves about 80 of 120 answers blank in every sample, so Splunk has fewer passing conversations to learn from.
- Only 89 questions were solved, and each contributes many rows, one per step. The adapter can overfit to them. The 1-epoch run tests this.
