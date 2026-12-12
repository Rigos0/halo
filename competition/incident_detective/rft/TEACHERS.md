# Can Super teach Lightning how to investigate a Splunk incident?

Super answered 40 of 42 training questions correctly, but only 12 complete investigations passed our first filters. On 25 correct attempts it sent `max_results` to `splunk_query`, which accepts only `query`. Splunk returned an argument error. We excluded those attempts even when the model recovered. Counting errors with the tool name in the prefix uncovered 26 such calls in the original Super training run.

| Teacher on the same 42 training questions | Correct | Blank | Correct with the extra argument | Eligible | Eligible using one call per turn | API requests |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lightning | 28 | 7 | 0 | 11 | 11 | 810 |
| Super | 40 | 1 | 25 | 12 | 6 | 249 |
| Super with a short reminder | 41 | 0 | 7 | 27 | 12 | 209 |
| Super with argument examples | 40 | 0 | 9 | 26 | 10 | 223 |

We first asked whether Super would produce at least eight more eligible attempts than Lightning. It produced one more. The two follow-ups asked for at least 36 correct answers, 26 eligible attempts, five per organization and at most three correct attempts with the extra argument. Both missed the last condition. The [sampling report](results/teacher-rm-01/sampling.json) records the paired results and $0.7287267438 of OpenRouter usage. Each row represents one pass on the same training set. They tell us how much supervision we can collect.

## From 65 candidates to 30 demonstrations

We used the [same BF16 routes](HOSTED.md) and [three training organizations](README.md#how-we-checked-the-data). The proxy appended a reminder or argument examples only to requests to the teacher. The stored student prompts keep the original investigator instructions. Each request has a receipt with the archive hash, model, route, capture hash and, where applicable, the instruction hash.

We checked the tool names, arguments, call IDs and result order across the full conversation. The provider numbers the tool calls in a response. We verified that the numbers match the original positions before dropping the numbers, which the investigator omits in the next request. We required a productive search, a correct and precise submission, an intact history and a maximum length of 16,384 tokens. Multiple calls can occur in the history. Every target has one call.

Three Codex agents reviewed all 65 eligible Super attempts across 33 questions against tool outputs and independent training references. They rejected 14, including examples that used the wrong event boundary or counted different record types together. The reviews are AI judgments. A correct final answer and a replay can still miss a reasoning error.

For each remaining question we preferred more approved turns up to four, then fewer misses, shorter attempts and the source name in alphabetical order. We replayed the actual calls and checked every observation. We allowed date changes in an empty workspace listing. The harness required the complete set of 42 questions, so the 12 without a reviewed attempt received an explicit placeholder and contributed no examples. All 30 reviewed attempts passed. See the [review counts](results/teacher-rm-01/review.json).

## A controlled student experiment

The [selector](distill.py) keeps all decisive queries, recoveries and submissions. It fills the remaining slots by matching the [control](../RFT_HANDOFF.md) on supervised tokens, then on total tokens. We kept the 45 Windows rows in the same positions, byte for byte. Both datasets have 92 Splunk targets and 17,229 supervised Splunk tokens. The teacher data cover 12 entity, 12 count and six timing questions. The earlier control also had background questions. The experiment changes both the source and the mix of examples, so it cannot isolate the contribution of the teacher alone.

The first CPU audit stopped on trailing line breaks in teacher responses. The template trims these before rendering the tool call. We remove trailing whitespace only from the last assistant content in each training row after checking the replay. The audit still requires the whole target in the supervised span. See the [selection report](results/teacher-rm-01/selection.json).

The [audit](results/teacher-rm-01/audit.json) compared tokens and labels on all 137 original and normalized rows. Six rows changed in text and all 137 matched after rendering. The [training run](results/teacher-rm-01/training.json) finished all 18 updates on one H200.

## What Lightning learned

| Model | Currentis / 45 | Entities and counts / 26 | Juniper / 15 | Windows / 48 |
| --- | ---: | ---: | ---: | ---: |
| Lightning base | 18 | 17 | 7 | 11 |
| Complete attempts | 18 | 14 | 8 | 20 |
| Super demonstrations | 13 | 11 | 6 | 16 |

In the [paired comparison](results/teacher-rm-01/comparison.json), the student gained two Currentis answers and lost seven against base. Six losses were entities, with no new correct entities. Juniper had two gains and three losses. Windows had eight gains and three losses. The fit missed the repeat threshold. The harness requested H100s. Modal placed this student's Currentis and Windows runs on H200s and Juniper on an H100. We did not record the physical devices for every older control.

## Repeat from private inputs

Use `run_incident` and the private Modal environment from [the control instructions](../RFT_HANDOFF.md#reproduce-from-the-private-captures). The captures, indexes and individual reviews live outside Git. Only the pinned training snapshot allows a teacher capture. A fresh generation needs fresh evidence review.

```bash
I=competition/incident_detective
T=decision-training-rm-04
for arm in lightning super; do
  run_incident python "$I/modal_eval.py" practice --training-scope "$T" --hosted-base "$arm"
done
for guide in reminder format; do
  run_incident python "$I/modal_eval.py" practice --training-scope "$T" --hosted-base super --schema-reminder "$guide"
done
```

Run the filters and token measurements in the Halo 1.3.0 image with the pinned tokenizer. Add the `rft`, `windows_hunt` and `splunk_sft` directories to `PYTHONPATH`. Set `practice` to the training snapshot root, `recipe` to the resolved model recipe and `R` to a fresh output directory. Set the four arm variables to downloaded result directories. Each contains captures, receipts, run settings, traces and grades.

```bash
python "$I/rft/compare_training.py" "$practice" "$lightning" "$super" "$recipe" "$R/pair"
python "$I/rft/compare_training.py" "$practice" "$super" "$reminder" "$recipe" "$R/short" --reminder reminder
python "$I/rft/compare_training.py" "$practice" "$super" "$format" "$recipe" "$R/examples" --reminder format
```

Prepare one JSONL review file with the fields checked by `fresh.reviewed`. Use the source tag `super`, `reminder` or `format` and the original capture hash. Set `dest` to a fresh directory named `decision-replay-<tag>`. Set `replay` to the downloaded replay directory and `control` to the original complete-attempt JSONL.

```bash
python "$I/rft/teacher_replay.py" prepare "$practice" "$reviews" "$dest" \
  "$R/pair/super.jsonl" "$R/short/reminder.jsonl" "$R/examples/format.jsonl"
run_incident python "$I/modal_eval.py" replay --cases "$dest" --attempts "$dest/attempts" \
  --replay-scope "$T" --splunk-practice
python "$I/rft/teacher_replay.py" verify "$dest" "$replay" "$R/verified.jsonl"
python "$I/rft/decision_tokens.py" "$I/windows_hunt/train-complete.yaml" "$control" \
  "$R/tokens.json" "$R/verified.jsonl"
python "$I/rft/distill.py" "$control" "$R/tokens.json" "$R/verified.jsonl" "$R/choice"
```

Use Lightning for the token measurement, with its pinned base cached in the image. Selection used SciPy 1.17.1 in the local environment. Follow [Train and compare](README.md#train-and-compare) with a fresh run name and the same decision rule.
