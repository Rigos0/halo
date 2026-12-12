# Can Lightning recover from an unproductive Splunk search?

**The new labels helped on Juniper but hurt on Currentis.** On Currentis the new fit lost four answers the base got right and gained none. All seven blank answers followed a loop. The fit missed our threshold for another run. We kept both controls and [compared the untrained model sizes](HOSTED.md).

| Lightning BF16 | Windows / 48 | Currentis / 45 | Entities and counts / 26 | Juniper / 15 |
| --- | ---: | ---: | ---: | ---: |
| Base | 11 | 18 | 17 | 7 |
| Complete attempts | 20 | 18 | 14 | 8 |
| Selected decisions | 18 | 14 | 13 | 9 |

The [paired results](results/decision-rm-01/comparison.json) include every gain and loss by question type. Each arm ran once per suite. The first Juniper run of the complete-attempt control stopped before scoring. We reran that arm in full. None of the three runs earned credit on the eight Currentis timestamps. Three base answers and four answers from each fit matched the reference to the second after conversion to UTC. We kept the original grades.

The model size comparison led to a [Super fine-tune](SUPER.md) and a [Lightning student trained on Super demonstrations](TEACHERS.md). Both motivated a [closer look at individual Splunk decisions](DIRECT.md). Older evaluations requested an H100 without recording physical placement for every run. New Lightning evaluations request a strict H100.

## What we trained

We changed which Splunk actions receive a training label. The [complete-attempt control](../RFT_HANDOFF.md) supervised every assistant turn in each selected investigation. That gave long investigations more weight. Only 11 Splunk questions concerned the incident itself. None asked when an event happened.

The new rows keep the investigation up to a decision, including errors and empty results. We train on the search that produced supporting evidence, the final submission and up to three other useful actions. A failed search can appear in the history. Its tokens carry no loss. Every turn, including the final submission with its full history, has to fit in 16,384 tokens.

| What changed | Complete attempts | Selected decisions |
| --- | ---: | ---: |
| Splunk questions | 22 | 33 |
| Entity / count / timing / background | 6 / 5 / 0 / 11 | 14 / 8 / 9 / 2 |
| Splunk rows | 92 | 92 |
| Splunk tokens with loss | 17,229 | 17,226 |
| Total tokens with loss | 32,870 | 32,867 |
| Total tokens including context | 1,060,740 | 1,072,546 |

All 45 Windows rows stayed byte-identical in the same positions. Both fits started from Lightning BF16 revision `a9904d24bcc1d289a1950fa9d2b978c47cf903b9` on one H200. Both used the [same recipe](../windows_hunt/train-complete.yaml), expert LoRA at rank 16, seed 42, one epoch and 18 updates. The experiment changes the mix of incidents, sources and supervised turns together. It cannot separate their individual effects.

## How we checked the data

We used [Cisco Talos EvidenceForge 3.0.0](https://github.com/Cisco-Talos/EvidenceForge/tree/89b3157a758a4f34de062f2b55e446bc44eb8b1d) to simulate four organizations. Claude Code (claude-sonnet-5-5), Antigravity CLI (gemini-4-neon-high) and Codex (GPT-6) helped write the [question sets](../splunk_hunt/decisions/). The author field records the origin of each idea. Codex wrote the reference checks and guided actions. There was no independent human labeling pass.

We computed answers in SQLite, loaded the events into Splunk, checked raw events and timestamps against the source streams, then ran separate SPL queries. All 42 training answers and 15 transfer answers agreed. Training used 77,827 events across three organizations. Juniper had 102,007 events, separate question rules and a separate index archive. We never used Juniper attempts for training.

Two Lightning samples per training question produced 63 correct answers in 84 tries. Only 13 complete attempts on eight questions passed the scope and length checks. For the other source of new examples, we started with real Lightning actions and observations, then replayed short Codex continuations through the same tools. We checked the intermediate results and final grade. We excluded two continuations where the earlier search had already found the entity. These replay checks measure data quality.

The selector took 12 historical Lightning attempts, five new Lightning attempts and 16 guided attempts. In 18 of the 33 questions it supervised a recovery. Only five supervised actions opened an investigation. The [selection report](results/decision-rm-01/selection.json) gives the token counts. The [quality report](results/decision-rm-01/quality.json) includes the filters, archive hashes and overlap audit.

Across development, transfer and release metadata, the audit found no matching IDs or identical cases and no full-context match at a five-word shingle Jaccard threshold of 0.8. Three historical training prompts reused development wording with a different scenario. The new questions had no exact wording matches. Shared log formats and this lexical check leave room for subtler overlap.

## Rebuild from the private experiment inputs

Use the Modal profile, environment and `run_incident` function in the [control instructions](../RFT_HANDOFF.md). The commands below run from the project root. They require the original captures, reviewed action indices, guided continuations, cached Halo token counts and replay files. These inputs live outside Git. A new sample from a model can differ, so it needs a new review.

```bash
I=competition/incident_detective
D=../incident-detective-data/rft
W="$D/decisions-rm-01"
R=$(mktemp -d)
export PYTHONPATH="$I/windows_hunt:$I/rft:$I/splunk_sft"
run_incident python "$I/rft/legacy.py" "$D" "$D/../practice" "$W/legacy/approved.jsonl" "$R/legacy"
run_incident python "$I/rft/fresh.py" "$W/sample-decisions-rm-01" "$W/train-03" \
  "$W/decision-training-rm-04.json" "$R/fresh.jsonl"
run_incident python "$I/rft/repairs.py" prepare "$W/sample-decisions-rm-01/capture.jsonl" \
  "$W/train-03" "$W/grounded" "$R/replay"
run_incident python "$I/rft/repairs.py" verify "$R/replay" "$W/guide-results-02" "$R/guided.jsonl"
uv run --no-project --python 3.12 --with pyyaml --with scipy==1.17.1 \
  python "$I/rft/select_decisions.py" "$D/complete-rm-01/rft_train.jsonl" "$W/tokens-02.json" \
  "$R/legacy/legacy_candidates.jsonl" "$W/legacy/replay-out/20261212T122549Z.iEHpD4" \
  "$R/fresh.jsonl" "$R/guided.jsonl" "$R/choice" --approved "$W/approved-student.jsonl"
shasum -a 256 "$R/choice/train.jsonl"
```

The expected SHA-256 is `93392e000c903a05e1feffbeb47f33ad52f632fc2fc3ce72f89ee20f86a57c85`. To recalculate token counts in the Halo image, run `decision_tokens.py` with the recipe, control JSONL, a fresh output path and the three candidate JSONL files. It uses the training collator and last-assistant mask. The training job independently checked the selected labels.

## Regenerate the practice environment

Use the scenario names and seeds in [decision_cases.py](../splunk_hunt/decision_cases.py). For each organization run `eforge generate "$E/examples/$scenario/1.1.0/source/scenario.yaml" --output "$root/evidence/$org" --target splunk --seed "$seed"` from the pinned EvidenceForge environment. Add `--formats zeek,ecar` for Northstar. Set `root` to an external output folder and `tag` to a fresh lowercase run name.

```bash
for split in train transfer; do
  scope="decision-training-$tag"
  if [ "$split" = transfer ]; then scope="decision-transfer-$tag"; fi
  run_incident python "$I/splunk_hunt/decision_cases.py" "$root/evidence" "$root/$split" "$split"
  run_incident python "$I/splunk_hunt/decision_index.py" --source "$root/$split/source" \
    --scope "$scope" --split "$split" --references "$root/$split/answers.json" \
    --cases "$root/$split/decision-$split" --report "$root/$scope.json"
done
run_incident modal run --detach "$I/rft/rft_job.py::investigate" --run-id "sample-$tag" \
  --scope "decision-training-$tag" --suite decision-train --samples 2
```

For new guided continuations, use `repairs.py prepare` with a fresh destination named `decision-replay-$tag`. Run `modal_eval.py replay --cases "$dest" --attempts "$dest/attempts" --replay-scope "decision-training-$tag" --splunk-practice`. Give the downloaded result folder to `repairs.py verify`. Review each new candidate against its own tool outputs before selecting rows.

## Train and compare

Set `run` to a fresh name. The recorded fit used `rm-decision-01`.

```bash
run_incident modal run --detach "$I/splunk_sft/modal_job.py" --run-id "$run" \
  --data "$R/choice/train.jsonl" --recipe "$I/windows_hunt/train-complete.yaml"
```

After the [training checks](results/decision-rm-01/training.json) and export, run the two development suites and transfer. Use a fresh output name for every transfer. For the base, omit `--checkpoint` on transfer and specify the pinned Hub ID and revision on development. The control is `rm-rft-complete-01`.

```bash
for suite in run1-win-dev run1-splunk-dev; do
  run_incident python "$I/modal_eval.py" practice --dev-set "$suite" \
    --checkpoint "/artifacts/$run/merged" --max-hours 1.5
done
run_incident modal run --detach "$I/rft/rft_job.py::investigate" --run-id "transfer-$run" \
  --scope decision-transfer-rm-04 --suite decision-transfer --samples 1 \
  --checkpoint "/artifacts/$run/merged"
```

Use `compare_dev.py` with the four base and candidate directories in Windows then Splunk order, `--control-win`, `--control-splunk`, `--transfer-base`, `--transfer-control`, `--transfer-candidate` and `--transfer-size 15`. It checks case and prompt identity, checkpoint pairing and protocol settings. The whole-second diagnostic leaves the original scores unchanged.

We fixed the decision rule before sampling. Repeat the candidate if it gets at least 19/45 on Splunk and 14/48 on Windows. To recommend it, require at least 18/26 on Splunk entities and counts, 19/48 Windows with at least 18 precise answers, and a higher transfer score than both controls. One training seed and one transfer incident give limited evidence of generalization.
