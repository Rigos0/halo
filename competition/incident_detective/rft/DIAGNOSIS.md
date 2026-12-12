# Can Lightning solve the investigations it trained on?

Base Lightning solved 34 of 42 investigations. The [first fit](DIRECT.md) solved 29. Five follow-ups each solved fewer. We stopped before running any of the five on development.

The [next experiment](CONTRAST.md) separates choosing a search from writing one and checks whether paired demonstrations help on fresh practice cases.

These are [training results](results/retrieval-rm-01/investigations.json). The same H100 inference setup ran each model once with greedy decoding. Each model saw the same starting messages and tools. The three groups have 14 questions each. The single submission column counts correct answers that ended with exactly one submit call and a normal tool finish. The total keeps the original grade even on a capped turn.

| Lightning BF16 | Entity | Count | Time | Total | Single submission | Blank | Wrong answer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 13 | 10 | 11 | 34 | 29 | 6 | 2 |
| One epoch | 9 | 11 | 9 | 29 | 27 | 3 | 10 |
| Two epochs | 5 | 8 | 4 | 17 | 17 | 9 | 16 |
| Three epochs | 7 | 7 | 7 | 21 | 18 | 2 | 19 |
| Two with 18 corrections | 8 | 10 | 7 | 25 | 23 | 4 | 13 |
| Two at a higher rate | 7 | 10 | 9 | 26 | 26 | 3 | 13 |
| Higher rate, Splunk only | 6 | 10 | 9 | 25 | 25 | 4 | 13 |

## What the examples taught

In the [Super data](results/retrieval-rm-01/coverage.json) all 92 Splunk targets contained written notes. The [training audit](../splunk_sft/audit.py) checks that the notes and tool call appear in the supervised span. On 24 of the 30 questions, supervision started after a tool result. The six opening actions all used keyword search. We often showed how to continue from a useful observation without showing how to get it.

The direct fits taught the opening explicitly. A higher rate helped Lightning choose a scoped search, but it still grouped the wrong records. In a training example it counted destinations with a single session ID as a filter. The query returned one. The ID identified a client whose full history covered 67 destinations. In another investigation it ranked sessions by frequency when it needed to compare response bytes from a second source.

We tested individual decisions on [fixed histories](results/retrieval-rm-01/actions.json). The first two columns use 55 training prompts and 55 closing histories from the earlier diagnostic. For the last two we used the 42 direct demonstrations. After the first verified result we counted only a next search that returned the answer as the sole field in one row. We replayed scoped, read-only calls on the training snapshot. Other actions and excluded calls contribute zero. A valid intermediate search can miss this narrow test. After both verified results we counted exact submissions.

| Model | Scoped open / 55 | Exact close / 55 | Next search isolates answer / 42 | Submits after both results / 42 |
| --- | ---: | ---: | ---: | ---: |
| Base | 0 | 19 | 1 | 30 |
| One epoch | 2 | 39 | 3 | 42 |
| Two epochs | 29 | 44 | 6 | 42 |
| Three epochs | 38 | 36 | 10 | 41 |
| Two with 18 corrections | 22 | 38 | 5 | 42 |
| Two at a higher rate | 54 | 38 | 23 | 42 |
| Higher rate, Splunk only | 55 | 44 | 20 | 40 |

## Does an explicit plan help?

We compared the vLLM prompt tokens to Halo's input through the generation header. All 341 matched. We then [varied the beginning of the response](results/retrieval-rm-01/prefill.json) on the three-epoch model. In one condition we supplied just the tool call opening. In the other we also supplied the short plan from the practice demonstration. Neither supplied a function name or query arguments. These probes used greedy completions with a 512-token limit. They did not change evaluation.

With a plan, 14 first searches returned all the intermediate values the guide checked, up from six. Ten gained those values and two lost them. On the second search, given the verified first result, 19 returned the expected answer among the results, up from ten. Only two of 84 queries with plans matched the demonstration exactly. Different queries can retrieve the same evidence.

On five questions that combined TLS sessions with connection records and ranked bytes, none of the first searches with plans returned all the checked values. With the verified first result and a plan, four second searches returned the expected value. This small, retrospective comparison suggests testing how to find and link records before ranking them. It cannot tell us whether the model would produce the plan on an unfamiliar incident.

## What we changed between runs

We [trained](results/retrieval-rm-01/training.json) from the pinned BF16 base on one H200 at rank 16, seed 42. The first three fits used the same 341 rows and peak rate of 0.00003 over 43, 86 and 129 updates. The cosine schedule spanned each run. The two higher-rate fits used 0.0001. Dropping 45 Windows rows changed the batch grouping and reduced the update count to 74.

For the [correction experiment](results/retrieval-rm-01/selection.json) we reviewed the first fit's 13 failures. Codex (GPT-6) wrote corrections after the observed failed actions and five additional corrections later in those investigations. The replay checked the observations. We replaced 18 query targets in the two-epoch data, matching task type and position. Ten slots kept the same question. The supervised token count rose from 44,796 to 45,196. The fit gained ten answers and lost two against two epochs. On the 13 targeted failures it improved from five to six correct single submissions. We required a gain of two.

We required at least 37 correct, 11 entities and 39 fixed closing decisions to run development. For the two-epoch experiments we also required 36 correct single submissions and no correct guesses before using a tool. No fit met the criteria. The held-out reserve remains unused.

## Reproduce the comparison from private captures

Use the [private inputs](DIRECT.md#reproduce-from-private-inputs) and the original review positions. This rebuilds the matched data and scores the saved autonomous runs. Keep the one-epoch fit first among the candidates so that the comparison measures recovery on its misses. The single-action probes above use separate private captures.

```bash
I=competition/incident_detective
W=../incident-detective-data/rft/decisions-rm-01
R=$(mktemp -d)
export PYTHONPATH="$I/windows_hunt:$I/rft:$I/splunk_sft:$I"
for phase in early late; do
  run_incident python "$I/rft/repairs.py" prepare "$W/diag-rm-direct-01-01/capture.jsonl" \
    "$W/train-03" "$W/recovery-$phase-book-01" "$R/$phase" --positions "$W/review-$phase-positions.json"
done
run_incident python "$I/rft/repairs.py" verify "$R/early" "$W/results/20261212T164726Z.LsCqE7" "$R/early.jsonl"
run_incident python "$I/rft/repairs.py" verify "$R/late" "$W/results/20261212T164740Z.7RLwS5" "$R/late.jsonl"
run_incident python "$I/rft/matched.py" "$W/direct-01/train.jsonl" "$R/early.jsonl" "$R/late.jsonl" "$R/fit"
run_incident python "$I/rft/diagnose.py" "$W/opening-01.jsonl" "$W/diag-base-01" \
  "$W/diag-rm-direct-01-01" "$W/diag-rm-direct-02-01" "$W/diag-rm-direct-03-01" \
  "$W/diag-rm-bridge-01-01" "$W/diag-rm-rate-01-01" "$W/diag-rm-pure-01-01"
```
