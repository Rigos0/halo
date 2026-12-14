# Nemotron-3.5-Lightning-CyberDef

Track `ft-nemotron` · Partner track `modal` · Model `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16` · Team: `@Rigos0` and `@xenagarage` (Team lead: `@Rigos0`) · Public fork branch: `ft-nemotron-complete-rft`.

## What changed and why

Cyberattacks are discovered in raw logs, and reaction latency matters when a network is under attack. Large frontier models fit deep evaluation, while static SIEM rules struggle against AI-assisted attackers. We post-trained the 30B NVIDIA Nemotron 3.5 Lightning model with White Circle Halo 1.3.0 on a single H200 to stop infinite tool loops, finish investigations in fewer turns, and write executable DuckDB SQL detections.

We built separate practice environments from EchoLake Atomic Red Team telemetry (50 unseen technique IDs held out), EchoLake Splunk captures, Cisco Talos EvidenceForge, and background firewall logs (`panw-fw-samples`), verified deterministically via DuckDB, SQLite, and live Splunk execution (no LLM judge, no closed-model distillation, screened against Sec-ACE). Stage 1 SFT trained rank-16 expert LoRA on 137 supervised assistant turns across 26 complete passing self-play investigations (filtered from 687 hunts) to eliminate tool loops (`3 -> 0` on Windows dev). Stage 2 balanced offline GRPO trained on 39 verified preference pairs (18 Windows SQL, 2 ATT&CK tactic format, 19 Splunk openings; binary 1/0 rewards, `lr=3e-5`, 2 epochs, 40 steps, ~12 min on one H200) while preserving full native reasoning traces on both winners and losers.

## Headline results (Cisco Sec-ACE Defense, matched seeds 42, 43, 44)

Evaluated on Modal H100 BF16 vLLM with identical `protocol_sha256` per seed and rescored deterministically with Cisco's `query_match.py` via [defense_score.py](incident_detective/defense_score.py):

- **Executable SQL detections (/25):** `2.67` -> `7.33` (**`2.75x`**; CyberDef beat Base on every seed: `10 vs 2`, `6 vs 2`, `6 vs 4`).
- **Investigation efficiency:** **`-15.7%` fewer agent turns** (`10,635` -> `8,965` total across 3 seeds, fewer turns in 30 of 34 environments) and **`-12.7%` fewer context tokens processed** (`163.5M` -> `142.7M`).
- **Full Sec-ACE Defense (/325):** `117.33` -> `121.67` (**`+4.33`**, **`+1.33 pp`** across all 12 matched 3-seed runs: Seed 42 `122 -> 127`, Seed 43 `108 -> 122`, Seed 44 `122 -> 116`).
- **Offline Defense (/189):** `101.33` -> `106.33` (**`+2.65 pp`**; Threat Hunting `34.00 -> 38.67 / 98`, Compound Chains `16.67 -> 18.67 / 31`, Phishing `21.00 -> 19.33 / 30`, Network IDS `29.67 -> 29.67 / 30`).
- **Splunk BOTS (/136):** `16.00` -> `15.33` (`-0.67`; Seed 42 `17 -> 15`, Seed 43 `14 -> 18`, Seed 44 `17 -> 13`).
- **General capability spot check (/100):** `76 -> 74` (matched Base on IFEval `22/25`, MMLU `15/25`, GSM8K `24/25`; `-2` on parallel tool calling `15 -> 13/25`; see [general_spot_check/RESULTS.md](incident_detective/general_spot_check/RESULTS.md)).

## Reproduce

```bash
python competition/incident_detective/reproduce_cyberdef.py --work-dir /tmp/cyberdef-repro
python competition/incident_detective/modal_eval.py offline --checkpoint Rigos/nemotron-3.5-lightning-cyberdef@cf86c4d5edbe28fed27d318facbb3a8b6f639da6 --seed 42
```

- **Writeup & Interactive Demo:** https://huggingface.co/spaces/Rigos/nemotron-cyberdef
- **Model Weights:** https://huggingface.co/Rigos/nemotron-3.5-lightning-cyberdef
- **Training Dataset:** https://huggingface.co/datasets/Rigos/cyberdef-sft-grpo

## Reused work and limitations

Built on Halo 1.3.0, NVIDIA Nemotron 3.5 Lightning 30B (NVIDIA Open Model License), Cisco Foundation AI Sec-ACE, Cisco Talos EvidenceForge, EchoLake captures (CC0), and `panw-fw-samples`. Evaluated in containerized incident investigations (production deployment untested); Splunk BOTS leaves ~55/136 questions unanswered; trained with one seed and `kl_beta=0.0`; 100-question general spot check is too small for statistical equivalence and flagged a 2-item drop in parallel tool calling.

## Acknowledgment

- Rules read and accepted by: @Rigos0, 2026-12-02
