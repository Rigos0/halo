# Can Lightning tell which records to count?

On 32 unfamiliar practice questions, Lightning solved three without examples, one with ordinary examples and two with paired examples. No condition solved both questions in any pair. We had set a minimum improvement of two complete pairs, more correct questions and fewer answers to the wrong member of a pair against each control. We stopped before fitting. The [measurements](results/contrast-rm-01/overview.json) cover private practice data.

## Why these examples

In a [previous investigation](DIAGNOSIS.md), two clients connected to the same service. Both hosted models first counted DNS requests for the later client. Super compared the first connection times, changed clients and got the correct count. Lightning grouped and summed the original client's rows and submitted the wrong count. Recounting the same rows cannot establish that the client connected first.

We built pairs that change one decision on the same records, such as counting failed logins for a worker across consoles or for a console across workers. The other member has a distinct answer. The student sees one question at a time. Every step has a short action note, one tool call and the prior observations. We supervise the last assistant turn, including the opening search and the final submit in their own rows.

Three Codex agents using GPT-6 wrote generators for six fictional organizations. We indexed 34,364 records from 22 streams. All 126 questions passed replay with 375 searches. For each query, expected fields must occur together on a displayed row. A truncated observation, changed history, repeated row used twice or final result with an extra field fails verification. The final submission must pass the original grader.

Claude Opus 5.5 and Gemini 4 Neon XHigh each solved the shuffled questions using read-only SQLite on the source events without reference answers. We checked their results against the generated answers and ran separate reviews of the actions and evidence. Both reviewers classified three good and three defective calibration examples correctly. We removed seven Westmere pairs over field availability and one Redwood pair for a reserved name collision. We kept both members or neither. Agreement between AI reviewers can still miss a shared assumption.

The 55 accepted pairs join 93 reviewed EchoLake exercises. Of 96 older questions, one had an ambiguous final observation and two still failed review after changes. The resulting 203 questions contain 594 searches and 203 submits. They have 79,246 supervised tokens, including 4,782 assistant header tokens. The longest input has 5,688 tokens. All 797 rows match the hashes of rows checked in the Halo 1.3.0 collator audit. The 219-question candidate pool had no shared IDs, identical prompts or five-token Jaccard matches at 0.8 against the listed comparison sets. These metadata checks cannot rule out semantic overlap.

## Choosing a search and producing one

We used OpenRouter with `nvidia/nemotron-3.5-lightning`, CoreWeave BF16, no fallback and temperature zero. The 32 fresh questions used the same tools, order and grading in each condition. A fourth agent built the separate practice streams. Reference searches solved all 32. The two example sets had eight questions, 22 searches and 3,521 versus 3,481 tokens. We ran each condition once.

| Examples | Solved | Both right / 16 | Answer from other question | Blank | Reached turn 31 |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 3 | 0 | 0 | 4 | 30 |
| Ordinary | 1 | 0 | 1 | 11 | 24 |
| Paired | 2 | 0 | 1 | 3 | 27 |

For a narrower check we used 30 training pairs from the first five sites with identical prior searches and displayed outputs. We supplied the successful history up to the last search. In a separate selection test with two candidate searches in both orders, a structured answer at 2,048 tokens got 101 of 120 choices right, with 19 capped. It got both orders right for 44 of 60 questions. The earlier plain text trial got 26 of 120 with 94 capped. Format and output budget changed together.

For generation, the next call had to return one row with the answer as its only displayed value. Other actions and excluded searches count as misses. A useful intermediate search or a timestamp in seconds can miss this test. Each replay confirmed all 60 references. We reused that result for 55 exact copies of a supplied correct search.

| Prior evidence and request | Exact / 60 | Both right / 30 |
| --- | ---: | ---: |
| Ordinary conversation | 1 | 0 |
| Plus a suggested next step | 0 | 0 |
| Request one calculation | 1 | 0 |
| Same request with only the query tool | 0 | 0 |
| Compact conversation, six tools | 7 | 1 |
| Compact conversation, query tool only | 10 | 3 |
| Plus a worked example from another site | 10 | 3 |
| Plus the other question's search on the same records instead | 22 | 6 |
| Original calculation request with both candidate searches | 32 | 11 |
| Same candidates in reverse order | 31 | 9 |

The two candidate orders agreed on a correct result for 21 questions. Compact conversations changed the instructions, message structure and previous notes together. A related example helped with a local edit, but uses information unavailable on a fresh investigation. A useful next test would ask for a correction after a plausible wrong turn, hold out whole sites and count completed investigations. The two studies used $0.9482856768 of metered OpenRouter calls. This excludes CPU replay and reviewer services.

The [follow-up checks](LINKING.md) cover the effect of multiline queries, mistakes on real intermediate steps and which source contains a requested field.

## Replay one private training site

Set `site_dir` to a generated training site containing `scenario.txt`, `cases.jsonl` and `events/*.jsonl`. Use the private Modal environment and `run_incident` from the [handoff](../RFT_HANDOFF.md#reproduce-from-the-private-captures). Use a new tag and output directory for each run. After replay, set `downloaded` to the directory holding that run's `grades.jsonl` and `replay.jsonl`.

```bash
I=competition/incident_detective
export PYTHONPATH="$I/windows_hunt:$I/rft:$I/splunk_hunt:$I"
tag="$(basename "$site_dir")-trial-01"
dest="$output/decision-replay-$tag"
run_incident python "$I/rft/contrast.py" index "$site_dir" "$dest"
run_incident python "$I/modal_eval.py" replay --cases "$dest" --attempts "$dest/attempts" \
  --replay-scope "decision-training-$tag" --splunk-practice
run_incident python "$I/rft/contrast.py" verify "$site_dir" "$downloaded" "$output/verified"
```

The verifier writes checked candidates. Independent reviews, pair selection and collation checks are additional steps. Generators, data, review receipts, hosted captures and experiment drivers remain outside Git during development.
