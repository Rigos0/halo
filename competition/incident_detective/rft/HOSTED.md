# Does the larger base help on Splunk?

Super answered 46 of 60 development questions correctly across two incidents. Lightning answered 27. The larger model also needed fewer requests and left no blanks. Both models used the same Sec-ACE investigator and original grading rules. The two providers can differ in model revision, chat template and serving stack. This comparison motivated a separate test of post-training on a pinned copy of Super.

| Incident and model | Correct | Entities and counts | Blanks | Forced final turns offered | API requests | Model cost in USD |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Juniper](results/hosted-rm-01/transfer.json), Lightning | 9/15 | 5/10 | 2 | 7 | 347 | 0.1055500479 |
| Juniper, Super | 15/15 | 10/10 | 0 | 0 | 86 | 0.0585312948 |
| [Currentis](results/hosted-rm-01/currentis.json), Lightning | 18/45 | 16/26 | 5 | 20 | 902 | 0.2805869484 |
| Currentis, Super | 31/45 | 22/26 | 0 | 1 | 401 | 0.3192414786 |

Before running Juniper we required a gain of two answers, at least one more entity or count and at most one extra blank. Super gained six answers and lost none. We then required five more correct answers on Currentis, three more entities or counts and no extra blanks. Super gained 14 and lost one. Both scored zero on the eight Currentis timestamps. Six Super answers matched the reference to the second. The diagnostic only parses timestamps with an explicit time zone.

We used OpenRouter with fallback disabled. Lightning ran on `coreweave/bf16` and Super on `crusoe/bf16`. The proxy requested temperature zero and allowed up to 4,096 tokens per call. Costs cover all 1,736 model requests, including 20 retries for empty completions. They exclude route checks and Modal CPU charges. The harness handles questions from the same incident, so the 60 grades are correlated. Neither incident supplied training examples.

## Repeat the comparison

Use `run_incident` and the private Modal environment from [the training guide](../RFT_HANDOFF.md#reproduce-from-the-private-captures). The gateway reads `OPENROUTER_API_KEY` from the local environment file. A rerun needs an active key and both BF16 routes. The current caps are $0.43 and $0.90 per incident. The first Juniper run allowed $0.50 and $1.00.

```bash
for arm in lightning super; do
  run_incident python "$I/modal_eval.py" practice --transfer-scope decision-transfer-rm-04 \
    --hosted-base "$arm" --max-hours 1
  run_incident python "$I/modal_eval.py" practice --dev-set run1-splunk-dev \
    --hosted-base "$arm" --max-hours 1
done
```

Download each printed run directory from `incident-detective-practice`, omitting the `/practice` mount prefix. Set the four directory variables to those local paths. The comparison checks the checkpoint, prompts, protocol, grades and per-request receipts against the trace, including retries.

```bash
run_incident python "$I/rft/compare_hosted.py" "$juniper_lightning" "$juniper_super" \
  e33c0eedc17f2a073f968546881d9c4b00b0509e2c5869c749df56f6f64c51eb
run_incident python "$I/rft/compare_hosted.py" "$currentis_lightning" "$currentis_super" \
  f05eac3736b8b6f2a6b7c4963c74461aa3dbcfc6e837b521fb22aa4bf787be38 --suite run1-splunk-dev
```
