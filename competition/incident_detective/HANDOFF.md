# Incident Detective — Teammate Handoff

Welcome to **Incident Detective** (`ft-nemotron` track, Halo Competition).

- **Model:** `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16` (pinned revision `a9904d24bcc1d289a1950fa9d2b978c47cf903b9`)
- **Final benchmark:** Cisco **Sec-ACE Defense** (325 questions across 37 defensive security investigations)
- **Branch:** `ft-nemotron-incident-detective` on private repo `Rigos0/whitecircle_comp_private`
- **Competition cutoff:** **Dec 13, 11:59 PM PT** (Dec 14, 8:59 AM CET)

Your first mission is **Run #1 (Hypothesis Test)**: train a rank-16 LoRA adapter on our audited 1,309-row dataset on Modal (1× H200, ~46 min + ~20 min merge), then evaluate **Base Nemotron vs. Fine-tuned Nemotron** on our two held-out dev suites (`run1-win-dev` and `run1-splunk-dev`) to confirm the model learns and transfers before we scale the dataset up ~4–6×.

For exact commands from clone to evaluation, follow [TRAINING_GUIDE.md](TRAINING_GUIDE.md).

Run #2, rejection-sampling fine-tuning on the model's own passing attempts, has its state and parallel-training steps in [RFT_HANDOFF.md](RFT_HANDOFF.md).

---

## 1. Where Base Nemotron Fails on Sec-ACE Defense

In our baseline run on Cisco Sec-ACE Defense, base Nemotron 3.5 Lightning scored **120 / 325 (36.9%)**, losing **205** points:

| Exam Area | Baseline | Lost | Dominant Failure Mode |
|---|---:|---:|---|
| **Splunk (BOTS v1–v3)** | 16 / 136 | **120** | **41 search timeouts / 60 blanks** (unscoped SPL) + 43 wrong entity/count pivots |
| **Windows: detection queries** | 5 / 25 | **20** | **18 / 20 failed to parse/execute** (sent shell/`jq`/prose instead of DuckDB SQL or pandas) |
| **Windows: T-code & TA-code** | 16 / 52 | **36** | Wrong MITRE ATT&CK technique/tactic mapping + running out of turn budget |
| **Windows: Event ID & chains** | 33 / 52 | **19** | Mixed reasoning / entity errors |
| **Phishing** | 20 / 30 | **10** | Mostly wrong counts |
| **Network IDS** | 30 / 30 | **0** | Already saturated |

**95% of our headroom (195 / 205 lost points)** sits in **Splunk** and **Windows threat hunting**.

---

## 2. Why We Built the Dataset This Way

### Why not train on a premade dataset?
No clean, public dataset of multi-turn agent investigations exists in Cisco's tool format (`splunk_search`/`splunk_query`, `bash_exec`, `submit`) that is also free of Sec-ACE exam contamination. Premade security corpora give **raw logs + labels**, not multi-turn tool trajectories with Cisco's prompt, tool schemas, and output truncation.

### How Run #1 training rows are built
1. **Real public logs (never synthetic logs):** We take clean, permissively licensed public telemetry that is completely disjoint from Sec-ACE's exam sources.
2. **Exam-faithful practice cases:**
   - **Windows (`windows_hunt/`):** Relocates EchoLake Atomic Red Team attack runs onto benign PAWS workstations and asks Sec-ACE's exact 4 question kinds (ATT&CK T-code, TA-code, defining Sysmon/Security Event ID, and DuckDB SQL detection query with a ≥50% precision floor) plus 3 multi-tactic attack-chain cases.
   - **Splunk (`splunk_hunt/`):** Pre-indexes PAWS (`1.57M` events), Cloud Data Exfiltration (`619k` events), and held-out Currentis (`442k` events) into real **Splunk 9.1** on Modal — each mixed with **270,000 Palo Alto firewall background events** (`panw-fw-samples`) so unscoped queries are genuinely slow and noisy, forcing the model to learn `sourcetype` scoping and `| stats`/`| table`.
3. **Teacher trajectories + Cisco harness replay:** Codex (`gpt-6.2-sol`) solves each question, then `replay_server.py` replays every recorded step **through Cisco's unmodified harness** on Modal. This records the exact system prompt, OpenAI tool schemas, and tool outputs Nemotron sees at exam time, grades every answer with Cisco's grader, and drops any attempt where Cisco's sandbox output differed from what Codex saw (**verbatim observation parity**).
4. **Step-level rows:** Each passing trajectory is expanded into one row per assistant turn so `train_on_last_assistant_only: true` supervises every `<think>...</think><tool_call>...</tool_call>` step and masks out 100% of user/tool tokens.

---

## 3. Sources Included vs. Sources Rejected

### Included in Run #1 (`run1/train.jsonl`)

| Source | License | Role in Run #1 | Amount in Run #1 |
|---|---|---|---|
| **EchoLake Atomic Red Team (`art`)** + benign PAWS workstation background | CC0-1.0 | Windows hunts (25 train techniques + 3 chains; 12 disjoint parent techniques held out for dev) | **90 trajectories → 493 rows** |
| **EchoLake PAWS Yarn Ball** & **Cloud Data Exfiltration** | CC0-1.0 | Splunk training incidents (`index=paws`, `index=cloud`) | **85 trajectories → 315 rows** |
| **panw-fw-samples** | MIT | Background firewall noise (270k events/index) so scoping is learned | Background only (0 questions) |
| **Cloud-OpsBench** (`telemetry-train`) | MIT | General tool-use regression guard (only complete traces ending in a real final answer) | **100 trajectories → 501 rows** |
| **EchoLake Currentis** *(dev only)* | CC0-1.0 | Held-out Splunk dev incident (`index=currentis`, 45 questions) — **never trained on** | Dev only |

### Audited and Rejected (and Why)

| Candidate | Why We Rejected It |
|---|---|
| **BOTS v1–v3 & walkthroughs** | **Exam leakage** — BOTS v1–v3 are Cisco's 3 Splunk exam cases. |
| **OTRF Security-Datasets / ThreatHunter-Playbook / Cyber Defense Benchmark** | **Exam leakage** — OTRF is the upstream source of 32 of Cisco's 37 Defense cases. |
| **`fdtn-ai/Sec-ACE-release-dataset`, CIC-IDS-2018, `ealvaradob` phishing, our baseline transcripts** | **Exam leakage** — exam data itself. |
| **Earlier 181 scripted Splunk rows (incl. 32-row pilot)** | Every query began with `index=main source="rows_..."`, a prefix no Sec-ACE index has; the 32-row LoRA tied base 4/10 vs 4/10 on held-out captures. |
| **Earlier 576 Windows Codex attempts (`hunt-train-2`)** | Built before inspecting Sec-ACE's question kinds — asked for PIDs, filenames, and counts instead of T-code, TA-code, Event ID, and detection queries. |
| **DataMind-12K (539 replayed SQL traces)** | Our Dec 7 audit found **0 final answers** across all 539 rows (every trace ends on a tool result). Training on answerless traces risks worsening Nemotron's blank-answer rate. |
| **ExCyTIn-Bench / SecRL (~8,200 Azure SQL traces)** | Uses MySQL (not SPL or bash/DuckDB), all released traces are on ExCyTIn's test split, and its authors reported SFT on those traces lowered held-out scores. Deferred to an optional Run #2 ablation. |
| **SigmaHQ rules & `regression_data`** | GitHub search turned up dozens of ThreatHunter-Playbook / OTRF / APT29 references (leakage risk) plus unclear sample licensing. |
| **Atomic-EVTX (`arniki/atomic-evtx`)** | No license in repo (competition requires publishing derived training data); EchoLake ART covers the same tests under CC0-1.0. |
| **NL2KQL / COMISET / IoT-23** | NL2KQL is single-turn KQL with no execution environment; COMISET (~250M events) is too large to index quickly; Network IDS is already 30/30. |

*(Every EchoLake run in `run1-win-train` and `run1-win-dev` was also checked against `flagged_runs.json` for command-line overlap with Sec-ACE OTRF captures: **0 matches**.)*

---

## 4. Run #1 Numbers at a Glance

- **Dataset size:** **275 trajectories → 1,309 rows** (`18.7 MiB`, `sha256: 65971c647d...`)
- **Tokens (verified by Halo's real tokenizer/collator audit on Modal):**
  - `5,912,673` context tokens | **`137,926` supervised assistant tokens** (`1,209` tool calls + `100` final answers)
  - Longest row: `11,722` tokens (well under `max_length: 16384`, zero truncation)
  - 1 epoch at effective batch size 8 = **164 optimizer steps** (~46 min on 1× H200)
- **Teacher (Codex on Train) vs. Base Nemotron 3.5 Lightning (OpenRouter on Held-Out Dev):**

| Suite | Codex Teacher (Train) | Base Nemotron (Held-Out Dev) | Headroom |
|---|---:|---:|---:|
| **Windows Hunt** | **92 / 109 (84.4%)**, 0 blank | **15 / 48 (31.2%)**, 11 blank (`detection_query`: **1/12**, `technique`: **1/12**) | **+53.2 pts** |
| **Splunk** | **91 / 120 (75.8%)**, 0 blank *(~96% incl. ms/path variants)* | **15 / 45 (33.3%)**, 6 blank | **+42.5 pts** |

Open `review_pack.html` (pulled in Step 1 of [TRAINING_GUIDE.md](TRAINING_GUIDE.md)) in any browser to inspect full sample conversations and breakdowns.

---

## 5. Competition Ground Rules to Remember

1. **Work only in this private copy (`Rigos0/whitecircle_comp_private`)** on branch `ft-nemotron-incident-detective` and push commits as you go. Do **not** run `competition/setup.sh` (only the team lead runs it), and never push to `public` or `whitecircle/halo` without coordinating first.
2. **Never commit files >10 MB** (keep `train.jsonl`, checkpoints, and logs in `../incident-detective-data/` or on Modal volumes) and **never commit secrets** (`.env`, tokens, passwords).
3. **Never train on held-out dev sets** (`run1-win-dev`, `run1-splunk-dev` / `currentis`) or any Sec-ACE / BOTS / OTRF data.
4. **No online RL on Nemotron:** Halo refuses online/async GRPO for `nemotron_h` (no weight sync); stick to SFT (and offline GRPO later if we want a second stage).
5. **Code style:** Keep competition Python files comment-free (no `#` comments; clear names and small functions).
