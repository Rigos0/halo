# Complete-attempt experiments

The [next experiment](rft/README.md) keeps the training budget fixed and selects Splunk decisions from five incidents. It adds timing questions and guided recoveries from searches that came back empty.

Run 2 finished on the token-filtered rows as `rft-tok15k-01`. It scored 13/48 on Windows and 15/45 on Splunk against the same H100 base at 11/48 and 18/45. Individual length checks had removed most Windows submissions. Only four of 48 solved Windows questions still had a supervised final answer.

The new selector checks the whole conversation. It requires a passing, precise grade for the same sample, case and question, continuous tool history and a single closing submission that matches the grader. It rejects truncated turns, missing reasoning, non-Splunk actions in Splunk cases, out-of-scope search evidence and any turn over 16,384 tokens after Halo renders it with the tools. It takes the shortest eligible attempt by turn count, breaking ties by sample tag. Each turn trains only its final assistant message.

| Training run | Rows | Submissions | Supervised tokens |
| --- | ---: | ---: | ---: |
| `rm-rft-complete-01` | 137 | 26 | 32,870 |
| `rm-hybrid-complete-01` | 945 | 201 | 142,030 |

Both start from the pinned BF16 base with rank 16 expert LoRA for one epoch at 0.00003, seed 42. The RFT data covers four Windows and 22 Splunk questions. Filtering whole attempts removed the orphaned steps. Windows submission coverage stayed at four questions. The hybrid adds all 493 Windows and 315 Splunk teacher rows from the verified Run 1 file. It excludes Cloud OpsBench. The two sources cover 175 distinct training questions together. The RFT arm has no Windows detection query examples. Two of its passing investigations recover from intermediate tool errors. The model learns those actions along with the recovery. The hybrid includes 22 teacher detection queries.

The capture contains 12,883 requests in 687 conversations. Of these, 534 lacked a precise passing grade, 43 had a break in the history, 27 failed the Splunk tool or evidence scope checks, 12 exceeded the token limit, eight had incomplete tool calls and 37 were additional attempts for a selected question. This leaves 26 whole attempts. Halo masked every turn except the final assistant message in each row. The longest row in either file was 15,643 tokens.

## What the filter kept

The counts below refer to distinct training questions across all graded samples. The last column counts questions with a complete attempt in the RFT file.

| Splunk question type | Available | Solved precisely | Kept |
| --- | ---: | ---: | ---: |
| Attack entity | 44 | 16 | 6 |
| Attack count | 23 | 9 | 5 |
| Attack timing | 22 | 2 | 0 |
| Background | 31 | 14 | 11 |

The practice archive includes the held-out Currentis index. To limit cross-case evidence, we kept only Splunk tool calls before submission and checked their scope. The 19 solved questions omitted from this file had 28 passing attempts. The first disqualifying step was a shell call in 24, an unscoped search in three and an incomplete turn in one. A shell call alone does not demonstrate leakage. The filter dropped every attempt containing one, including directory listings.

This left 11 of 27 solved attack questions and 11 of 14 solved background questions. For a follow-up, first separate the training indexes from Currentis, then check whether the omitted attack questions can yield complete, verifiable examples. Keep the two development suites fixed.

## December 12 development results

Each checkpoint used the same two development sets on an H100. These are single runs. We required gains over base on both suites and at least 14 Windows and 19 Splunk answers correct before repeating a checkpoint. Neither qualified. We kept both checkpoints private and ran no new Sec-ACE Defense inference.

| Checkpoint | Windows /48 | Splunk /45 | Total /93 | Blanks | Questions with loops |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base | 11 | 18 | 29 | 11 | 7 |
| Run 1 | 11 | 5 | 16 | 31 | 30 |
| Run 1b | 15 | 5 | 20 | 31 | 30 |
| Run 2 | 13 | 15 | 28 | 9 | 7 |
| [Complete RFT](rft/results/complete-rm-01/rft-dev.json) | 20 | 18 | 38 | 7 | 0 |
| [Hybrid](rft/results/complete-rm-01/hybrid-dev.json) | 8 | 9 | 17 | 34 | 32 |

The stricter Windows precision check counted 19 RFT and seven hybrid passes. Each lost one detection query under that check.

* Complete RFT gained 11 Windows answers and lost two relative to base. It improved on six of the 12 cases, tied on five and declined on one. Of the 20 correct answers, 15 came on questions where the harness offered a final turn. On Splunk it gained three background questions and lost two entity questions and one count question.
* The hybrid gained five answers and lost 17. On 12 questions the base answered correctly, the hybrid left a blank after a loop. All 32 loop detections followed two identical tool calls. The 175 teacher investigations contained no consecutive duplicate calls. The traces establish the regression, but they do not isolate its cause. Both the training mix and the number of optimizer steps changed.
* Splunk logged 22 explicit tool errors in the base run, 15 in complete RFT and eight in the hybrid. The count includes errors prefixed with the tool name. None of these error replies reported a timeout.

[Selection counts and hashes](rft/results/complete-rm-01/selection.json) · [RFT training](rft/results/complete-rm-01/rft-train.json) · [Hybrid training](rft/results/complete-rm-01/hybrid-train.json). Each training record includes the logged losses, token audit, checkpoint path and path to the training log on the private volume.

A CPU rebuild from a clean export of `bc085223` produced byte-identical `selection.json`, `rft_train.jsonl` and `hybrid.jsonl` under `rm-repro-bc085223`. The comparison command reproduced both dev reports from fresh downloads of the saved traces. This checks data preparation and scoring. Each model was trained and evaluated once.

## Reproduce from the private captures

Use the shared Modal volumes in the [training guide](TRAINING_GUIDE.md). The original source is `rft-run2-02` and the rebuilt files are in `complete-rm-01`. Each new build and training job needs an unused output name. The failed Windows sample produced no grades and contributes nothing.

```bash
export MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition
I=competition/incident_detective
D=../incident-detective-data/rft
run_incident() {
  uv run --no-project --python 3.12 --with modal==1.7.0 --with pyyaml --with python-dotenv==1.2.1 "$@"
}
build=complete-replay-01
mkdir -p "$D/$build"
run_incident modal run "$I/rft/rft_job.py::rebuild" --source-id rft-run2-02 --run-id "$build"
for file in selection.json rft_train.jsonl hybrid.jsonl; do
  run_incident modal volume get incident-detective-pilot-results "$build/$file" "$D/$build/$file"
done
```

Check the sample identities, counts and file hashes in `selection.json`. To train each arm, set `arm` to `rft_train` or `hybrid`. The workflow audits every supervised token span on CPU before requesting an H200.

```bash
arm=rft_train
run="$build-$arm"
run=${run%_train}
run_incident modal run --detach "$I/splunk_sft/modal_job.py" --run-id "$run" \
  --data "$D/$build/$arm.jsonl" --recipe "$I/windows_hunt/train-complete.yaml"
```

Wait for `status.json` to say `complete` and `ready.json` to name the merged checkpoint. Run each dev suite on its existing cases. Use the base Hub ID for a baseline.

```bash
for suite in run1-win-dev run1-splunk-dev; do
  run_incident python "$I/modal_eval.py" practice --dev-set "$suite" --checkpoint "/artifacts/$run/merged"
done
```

## Compare complete runs

The example below uses the new complete RFT checkpoint. For the hybrid, use `20261212T113153Z.LbzUXr` and `20261212T113148Z.fSCNMt`. Set `win` and `splunk` to the final directory names printed by the two practice runs for another checkpoint. Save the private results outside the checkout.

```bash
win=20261212T112534Z.3GF6cQ
splunk=20261212T112535Z.SxXp1R
win_base=20261210T144208Z.GpmlOt
splunk_base=20261210T144008Z.5fANbv
out=$(mktemp -d "$D/compare.XXXXXX")
for result_path in "run1-win-dev/results/$win_base" "run1-win-dev/results/$win" \
            "run1-splunk-dev/results/$splunk_base" "run1-splunk-dev/results/$splunk"; do
  run_incident modal volume get incident-detective-practice "$result_path" "$out/"
done
run_incident python "$I/rft/compare_dev.py" "$out/$win_base" "$out/$win" "$out/$splunk_base" "$out/$splunk"
```

The comparator checks the model revision, protocols, system prompts, question IDs, submitted answers and trace coverage. It counts explicit Splunk error replies. A timeout parameter in a tool request is ordinary configuration. The repeat decision uses grader-correct answers. Report precision-filtered passes separately. Require at least 14/48 Windows and 19/45 Splunk with gains over base on both suites for one checkpoint. Repeat both suites before considering [Sec-ACE](README.md#run-or-rescore-defense).

Keep final exam data outside training and checkpoint selection. Among 175 training questions, 80 reuse a dev question template. Their scenarios and target Windows technique families differ. The Windows splits share routine background events. Comparing sets of five consecutive lowercase alphanumeric words in each scenario plus question yielded no pair with Jaccard similarity at least 0.80 against 93 dev or 326 raw Defense questions. This text check cannot rule out semantic overlap.

## Original Run 2 sampling record

Scores on the held-out dev suites, all on the same Modal H100 vLLM server:

| Dev set | Base | Run #1 | Run #1b (expert LoRA) | Run #2 (`rft-tok15k-01`) |
|---|---:|---:|---:|---:|
| Splunk (45 questions) | **18** | 5 | 5 | 15 |
| Windows (48 questions) | **11** | 11 | 15 | 13 |

Runs 1 and 1b used short written explanations. Run 2 used the model's own reasoning on successful attempts. Treat changes of a few answers cautiously. These are single runs.

We took three samples at temperature 0.7 and kept at most two conversations per question.

| Sample | Splunk train (120) | Windows train (109) |
|---|---|---|
| s0 | 30 correct, 81 blank | 39 correct, 17 blank |
| s1 | 27 correct, 77 blank | harness exited 1, no grades |
| s2 | 27 correct, 81 blank | 31 correct, 37 blank |

Rows: 12,883 captured requests, 687 conversations, 136 kept, 89 questions solved, **1,650 rows**. 691 rows were dropped as too long, and 2 more for an empty final turn. By family: Windows (`hunt-tra-101`, `chain-tra-101`) 1,229 rows, Splunk (`cloud-data`, `paws-yarn`) 421 rows.

Files on the volume `incident-detective-pilot-results` (environment `halo-competition`, workspace `era-compute`):

| Path | What it is |
|---|---|
| `rft-run2-02/rft_train.jsonl` | Historical rows before the whole-attempt filter. |
| `rft-run2-02/capture.jsonl` | Every captured request. Rebuild rows from this with different rules without sampling again. |
| `rft-run2-02/rft_summary.json` | The numbers above. |
| `rft-run2-02-sft/` | The original character filter let through rows beyond the 16,384-token limit. The input check stopped this attempt. |
| `rft-tok15k-01/` | Run 2 used rows up to 15,000 tokens. It finished on December 11 with 346 steps and a last logged loss of 0.089523. |

## Running alongside teammates

- Use a new run id every time. Run folders on the volume are created with `exist_ok=False`, so a reused id fails at the start. Put your initials in it (`rft-tok15k-sk-01`) if two people might pick the same name.
- Always launch with `--detach`. Without it, a dropped connection cancels the job.
- Sandboxes stop themselves, so nothing bills for long while unused. Every sandbox shuts down after sitting idle: 30 minutes for a vLLM server, 10 minutes for a harness VM. That applies in `rft_job.py` and in `modal_eval.py`. When an RFT run fails or is cancelled, it stops every sandbox tagged with its run id and writes `"stage": "failed"` and the error to `rft_summary.json`. To stop a run's sandboxes by hand: `run_incident modal run competition/incident_detective/rft/rft_job.py::stop --run-id <run-id>`. Don't stop the whole `incident-detective-rft-sandboxes` app: teammates' sandboxes run under it too.
- Training and merging run as Modal functions, which stop when they finish or fail and cost nothing while idle.
- Keep data out of git. Rows and captures stay on the volume and in `../incident-detective-data/`.
- Post your result (run id, change, Splunk and Windows dev scores, final loss) where the team tracks runs, so nobody repeats it.

## Sampling again

Only needed for new sampling settings (more samples, another temperature, more questions per case). Sampling costs most of the run: 3 samples took about 1 hour 50 minutes on 6 harness VMs plus an H100.

```bash
run_incident modal run --detach competition/incident_detective/rft/rft_job.py::main \
  --run-id rft-new-sample-01 --samples 3 --temperature 0.7 --per-question 1 --stop-after rows
```

`--max-cases N` samples only N cases per family, for a cheap smoke test. `--stop-after rows` stops before training, and `--stop-after train` before evaluation.
