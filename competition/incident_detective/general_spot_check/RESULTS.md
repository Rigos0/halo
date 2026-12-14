# CyberDef general capability check

**Untuned Lightning scored 76/100 and CyberDef scored 74/100.** On the same 100 prompts, 73 passed for both models and 23 failed for both. CyberDef gained one instruction-following item and lost three items, including two that required multiple tool calls in a single response.

| Sample | Lightning | CyberDef | Gained | Lost |
| --- | ---: | ---: | ---: | ---: |
| [IFEval](https://github.com/google-research/google-research/tree/e6890f85757dd84e27ca6df2dd30651dafad28e0/instruction_following_eval) · instruction following | 22/25 | 22/25 | 1 | 1 |
| [MMLU](https://huggingface.co/datasets/cais/mmlu) · general knowledge | 15/25 | 15/25 | 0 | 0 |
| [GSM8K](https://huggingface.co/datasets/openai/gsm8k) · math | 24/25 | 24/25 | 0 | 0 |
| [BFCL v4](https://github.com/ShishirPatil/gorilla/tree/6ea57973c7a6097fd7c5915698c54c17c5b1b6c8/berkeley-function-call-leaderboard/bfcl_eval/data) · tool calling | 15/25 | 13/25 | 0 | 2 |
| **Total** | **76/100** | **74/100** | **1** | **3** |

## What changed

On BFCL parallel_multiple_28, Lightning returned both requested tool calls and CyberDef returned one. On parallel_multiple_40, Lightning returned all four and CyberDef returned one. Both models scored 0/5 on the separate parallel category. On IFEval, CyberDef gained an item with a bullet-count constraint and lost an item with a keyword-frequency constraint.

## How to interpret it

This single-seed sample is too small to establish equivalence or a reliable overall decline. It flags a potential weakness in returning several tool calls at once. All four figures describe subsets. BFCL uses a local deterministic grader with the reference arguments. The template and tokenizer files matched. Exported tokenizer metadata differed in the padding token and backend, but all 100 paired prompt lengths matched.

We compared the untuned NVIDIA Nemotron 3.5 Lightning 30B-A3B BF16 model and the merged CyberDef GRPO checkpoint at learning rate 0.00003. Each ran on one H100 with the same vLLM image, greedy decoding, thinking disabled and seed 42. All 200 requests completed on the first attempt without truncation. An independent local replay reproduced the scores and every paired outcome.

[Paired item results](paired.csv) · [Scoring rules](protocol.txt) · [Reproduction guide](README.md) · [Source revisions](sources.json)
