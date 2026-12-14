# CyberDef general capability spot check

Private evaluation, December 13, 2026. Replays use the 200 saved model responses. No evaluation example was used to update the models in this exercise.

## Re-score without a GPU

Run `bash replay.sh` from this folder. This requires uv, curl, internet access for the pinned public datasets, and Python 3.12. It uses a local virtual environment, checks source hashes, recreates the 100 requests, verifies the frozen dataset hash, runs the scoring tests, and writes scores.json and paired.csv. This path does not start Modal.

## Understand the comparison

Both models ran in BF16 on separate H100s with the same vLLM image, template options, request order and decoding settings. Seed 42, greedy decoding, thinking disabled, up to 16 concurrent requests. Generated text can differ on rerun despite the fixed seed. The two model identities and server flags appear in the response metadata. Only the request field of a frozen row was sent to inference.

Measurements are local spot checks. The subset results cannot be compared directly to full public leaderboard scores. Each changed answer moves its category by four percentage points. The run can expose obvious problems, but small changes and general equivalence require more data. General skills with thinking enabled and multi-turn tool use are outside this screen.

- IFEval uses 25 randomly selected prompts with Google's strict prompt-level checker. Each response has to satisfy all instructions.
- MMLU uses one test question from each of 25 randomly sampled subjects. The answer must be a single letter, ignoring case, whitespace and an optional final period.
- GSM8K uses 25 randomly sampled main test problems. The primary metric requires a correct final number on a separate line marked with four hash signs. The last-number field in paired.csv is a separate format diagnostic.
- BFCL v4 uses five cases each from simple Python, multiple, parallel, parallel multiple and irrelevance. We use a local deterministic matcher with the supplied reference arguments, allowing any order for parallel calls. An irrelevant request must receive a nonempty answer and no tool calls. No tools are executed. This is a subset with a local grader.

All four sets are drawn once using a Python Random instance seeded with 42. See prepare.py for the sampling order, protocol.txt for the criteria, and sources.json for revisions and SHA-256 digests. The same 100 questions were used in both arms. Empty, invalid and truncated completions count as misses.

## Repeat inference only when intended

Use an empty copy of this folder without the responses directory. Set HALO_CHECKOUT to the participant checkout at 7535c25c9fbbc002106313b2770236058bf8e380, and select the team's Modal profile and competition environment. The cached weights and merged private checkpoint must be present in their original volumes. Run `bash replay.sh --inference` to allocate two H100s for up to ten minutes each. This incurs charges. A complete existing response set is reused. Keep the saved snapshot for comparison.

The public base is nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16 at a9904d24bcc1d289a1950fa9d2b978c47cf903b9. CyberDef uses the merged rg-grpo-mix-lr3e5-02 checkpoint. The serving configuration comes from competition/incident_detective/modal_eval.py. This evaluation did not modify training or the competition submission.
