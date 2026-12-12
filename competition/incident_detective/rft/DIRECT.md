# Can Lightning find the right evidence and stop when it has enough?

The new fit did better on Juniper and worse on Currentis. It lost four Currentis entities and one count that the base got right. It gained no answers in either category there. We kept both controls.

We then [compared the untrained model and six fits on the training incidents](DIAGNOSIS.md). The base solved the most questions when it chose its own searches.

| Lightning BF16 | Currentis / 45 | Entities and counts / 26 | Juniper / 15 | Windows / 48 |
| --- | ---: | ---: | ---: | ---: |
| Base | 18 | 17 | 7 | 11 |
| [Complete attempts](../RFT_HANDOFF.md) | 18 | 14 | 8 | 20 |
| [Super demonstrations](TEACHERS.md) | 13 | 11 | 6 | 16 |
| Direct queries, one epoch | 16 | 12 | 11 | 13 |

[Paired scores](results/direct-rm-01/comparison.json) include every question, with the original grader. Before fitting we required more than 18 Currentis answers, at least 18 entities and counts there, more than eight Juniper answers and at least 14 Windows answers. Only Juniper passed. The new model ran once per suite on an H100. These development sets have informed several experiments.

A [second base run](results/direct-rm-01/stability.json) on an H100 scored 17 on Currentis. It gained three answers and lost four against the original base. The fit missed three of the seven entity answers both base runs got right. We kept the original comparison and decision rule.

## What went wrong

On a training case, the investigator used a session ID to find the client. Then it kept filtering on the session ID while counting destinations. It returned one. The client had contacted 67 addresses. On a second question, 2,825 events came from only two processes. More searches for the same text could not resolve either question. The investigator needed to change which records it counted.

[Reviewing the training runs](results/direct-rm-01/diagnostics.json) exposed three differences.

* On 42 questions hosted Lightning used the shell 242 times. Hosted Super used it 35 times. Super issued `stats` or `eventstats` within the first three turns on 33 questions. Lightning did that twice. Super sometimes made several calls in a turn.
* The complete attempts, selected decisions and teacher fits taught zero first-turn `splunk_query` calls. The Windows control taught 41 shell calls. Many Splunk demonstrations began from a history where the model had already found the right source.
* Even with decisive results in the history, Lightning often continued searching. On 20 [training histories with timestamps](results/direct-rm-01/timing.json), the base submitted an accepted time three times. An explicit format instruction brought that to eight. We left the evaluation instructions alone.

A [procedure added only to hosted training requests](results/direct-rm-01/guide.json) moved Lightning from zero to 29 direct query openings and cut requests from 810 to 543. It gained seven answers and lost five. All three net timing gains came with a net loss of one across entities and counts. We left these conversations out of the fit.

## What the fit changed

Codex (GPT-6) wrote two searches and a submission for each of the 42 [simulated investigations](README.md#how-we-checked-the-data). We checked the intermediate results and final grade in Splunk. We also kept the first correction after 23 unsuccessful searches and seven empty directory listings. Only the response to each selected history contributes loss.

Of 42 historical entity and count questions missed by all three base samples, 25 had a training demonstration that passed AI review and tool replay. Seven lacked a usable attempt. We excluded four involving credential-like answers and six with insufficient support. We kept 11 reviewed Cloud submissions with UTC times truncated to the second, 39 background turns and all 45 Windows rows from the complete-attempt control. The time examples from PAWS stayed out of this fit.

The [341 rows](results/direct-rm-01/selection.json) cover 90 Splunk and four Windows questions. The [training audit](results/direct-rm-01/training.json) counted 44,796 supervised tokens. We trained Lightning from its pinned BF16 base on one H200 for 43 updates. The previous fit used 18. Data, token count and updates changed together.

The [overlap audit](results/direct-rm-01/overlap.json) compared scenario and question text using sets of five-word sequences. It found no full-context match at a Jaccard threshold of 0.8. Three historical training prompts reuse development wording in different scenarios. This check can miss semantic overlap. The new 42 questions have no exact wording matches. Only aggregate comparisons left the isolated audit.

## Which decisions changed?

We supplied the same prompts from 25 hard cases and 30 teacher demonstrations to each model. We asked for one action without executing it. For the last turn we counted a single submission that matched the verified string after trimming and case folding. For an opening we required a single query with only the `query` argument that named the correct index. These [161 decisions](results/direct-rm-01/actions.json) measure behavior on training histories. They do not measure transfer.

| Action | Base | Teacher fit | Direct fit |
| --- | ---: | ---: | ---: |
| Shell first / 55 | 35 | 20 | 9 |
| Keyword search first / 55 | 20 | 35 | 43 |
| Scoped SPL first / 55 | 0 | 0 | 2 |
| Aggregate at a later retrieval / 51 | 15 | 20 | 20 |
| Exact submission after decisive evidence / 55 | 19 | 23 | 39 |

The fit cleared our closing target of 36 and missed our opening target of 28. It gained 23 exact submissions and lost three. Given its own earlier actions, it solved only 29 of the 42 training investigations. We read all 13 misses. Five involved matching records across sources, three followed or identified the wrong entity, three took the wrong event in time order and two got stuck on fields or syntax. This classification is a manual AI judgment. Hosted and local runs use different serving stacks.

Of the 55 opening probes, [49 had the same messages and tools](results/direct-rm-01/prompt-overlap.json) as a training example. All 49 taught a scoped query. Only one elicited one. The 30 teacher closing prompts had different histories from the training rows, even though we had used the same questions. Exact responses there rose from eight to 21.

The [training conversations](results/direct-rm-01/conversations.json) show where the histories diverge. In 40 of 42 the first search was a keyword lookup. Its median output across all 42 first searches was 2,757 characters. The guides returned a median of 109. Of 428 model requests, 87 exceeded the 16,384-token training limit. Two of the 29 correct answers came from forced turns that emitted repeated submissions up to the output cap. The pinned harness grades the first valid submission and then stops. Only 27 correct answers ended in a single submission. We excluded all diagnostic turns from this fit.

On [Currentis](results/direct-rm-01/behavior.json) the shell call count fell from 215 to 73. Splunk errors fell from 22 to 11 and loops from four to zero. The four lost entity answers took 69 requests against 79 in the base run. These counts alone do not tell us why those answers changed. On Juniper the fit gained six answers and lost two. It needed a forced final turn three times against nine for base.

## Reproduce from private inputs

Use the paths, Modal profile and training archives in [the earlier run](README.md#rebuild-from-the-private-experiment-inputs). Keep the captures, review files and generated data outside the checkout. The commands below rebuild from the reviewed private inputs. A new review or a new training snapshot requires its own integrity checks.

```bash
I=competition/incident_detective
D=../incident-detective-data/rft
W="$D/decisions-rm-01"
R=$(mktemp -d)
export PYTHONPATH="$I/windows_hunt:$I/rft:$I/splunk_sft:$I"
run_incident python "$I/rft/repairs.py" opening "$W/train-03" "$W/guides" "$R/decision-replay-open"
run_incident python "$I/rft/repairs.py" verify "$R/decision-replay-open" \
  "$W/results/20261212T155057Z.m4fzLv" "$R/opening.jsonl"
run_incident python "$I/rft/hard_cases.py" "$D" "$W/hard-reviewed" "$D/../practice" \
  "$R/hard" decision-legacy-hard-rm-01
run_incident python "$I/rft/time_fit.py" prepare "$D/../practice" "$W/time-approved-01.jsonl" \
  "$R/time" decision-legacy-time-rm-01
run_incident python "$I/rft/direct.py" "$D/complete-rm-01/rft_train.jsonl" "$R/opening.jsonl" \
  "$W/guided-02.jsonl" "$R/fit" \
  --hard "$R/hard/legacy_candidates.jsonl" "$W/results/20261212T155306Z.IPSo7Y" \
  --time "$R/time/legacy_candidates.jsonl" "$W/results/20261212T152654Z.nXpji5" \
  --background "$W/legacy/replay-rm-01/legacy_candidates.jsonl" "$W/legacy/replay-out/20261212T122549Z.iEHpD4"
shasum -a 256 "$R/fit/train.jsonl"
```

The expected SHA-256 is `7f2816852c04397f6e8be0f713d85b690ae68ed13bf8d61072d5950c8a4c1bc1`. Follow [Train and compare](README.md#train-and-compare) with a fresh name and the new JSONL. The recorded checkpoint is `rm-direct-01`. To measure that checkpoint on the training data, use the same verified training snapshot.

```bash
run=rm-direct-01
run_incident python "$I/rft/probe_actions.py" "$R/hard/legacy_candidates.jsonl" \
  "$W/decision-replay-teacher-rm-01/selected.jsonl" "$R/probe" --run-id "$run"
run_incident modal run --detach "$I/rft/rft_job.py::investigate" --run-id "diag-$tag" \
  --scope decision-training-rm-04 --suite decision-train --samples 1 --diagnose \
  --checkpoint "/artifacts/$run/merged"
```

Set `tag` to a fresh lowercase identifier. The diagnostic captures one greedy run on the training split only. The sampling selector refuses these captures. For the timing contrast use `probe_time.py` with the practice root, `time-approved-01.jsonl` and a fresh output directory. For the hosted guide use `--investigation-guide` with `--hosted-base lightning` and the training scope in [the teacher instructions](TEACHERS.md#repeat-from-private-inputs).
