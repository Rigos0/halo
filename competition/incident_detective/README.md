# Sec-ACE Defense evaluation

Cisco scores 325 questions across 37 investigations. The benchmark runner uses CPU sandboxes in the `era-compute` Modal workspace and `halo-competition` environment. The full baseline serves NVIDIA’s Nemotron 3.5 Lightning 30B-A3B BF16 checkpoint on one H100. The smaller pilot uses hosted Lightning through OpenRouter. The explorer replays an earlier gpt-oss-120b pilot.

Open `explorer/index.html` in a browser. Open **Browse challenges** to jump to either case or any of the six APT29 questions. Each shell command types itself. Enter submits the completed command and reveals the recorded output. Enter again shows the explanation. Pressing Enter during typing finishes the line, and the left arrow goes back. Every question opens on its brief. APT29 questions run from Q1 through Q6, followed by Splunk Q206. The last step of each question names the next one. Green terminal commands came from gpt-oss-120b, light text came from the shell, and the walkthrough notes are our explanations. The Splunk view reconstructs a human analyst’s search. Both examples work offline.

The Splunk search, time range and field counts come from a published analyst walkthrough. The page reconstructs its two field summaries. We checked the IPv4 answer against Cisco’s question file. Only the APT29 section comes from our model run. [Destination IP screenshot](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/docs/official_questions/botsv1/Screenshots/s2_smbip.png) · [Hostname screenshot](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/docs/official_questions/botsv1/Screenshots/s2_smbsvr.png) · [Cisco question and answer](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/botsv1/challenge.yaml#L323)

## Run or rescore Defense

Use a Modal profile with the `halo-competition` environment. To run in a separate workspace, pass its name with `--workspace` and select the matching profile. The public benchmark stages can populate fresh volumes. The private development sets are described in [the RFT guide](RFT_HANDOFF.md).

The following command runs the pinned base on one H100 and scores all cases. Set `SEC_ACE_ACCEPT_SPLUNK_LICENSE=1` only after reviewing and accepting Cisco’s Splunk license acknowledgement. Each new inference run incurs charges. Change `--checkpoint` to an immutable Hub model revision or an existing merged checkpoint on the private volume. Use the same vLLM seeds for both models and retain every run. The harness sample seed controls task sampling separately.

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 --with pyyaml --with python-dotenv==1.2.1 \
  python competition/incident_detective/modal_eval.py defense \
  --checkpoint nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16@a9904d24bcc1d289a1950fa9d2b978c47cf903b9 --seed 42
```

The worker checks all 326 raw question records across 37 cases. At the pinned revision the harness omits the table path for Windows detection queries. After the inference server stops, a network-disabled CPU sandbox grades all 26 of these submissions with Cisco’s `grade_one` and the read-only case tables. One reference matches no rows in its own table, leaving 325 graded questions. Missing data, incomplete coverage and unresolved grades abort scoring. The output is a JSON summary. `offline` covers 189 graded questions across 34 cases, and `splunk` covers 136 across three cases.

Replay the archived base results with no inference or Splunk server using the following command. The original run did not record an explicit vLLM seed. Its single score of 120/325 is a check on the scoring code. A final comparison needs three seeds per model. Compare only pairs with the same `protocol_sha256`, which covers the seed, harness, data, image digests and run settings while ignoring the checkpoint name and per-run directory.

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 --with pyyaml --with python-dotenv==1.2.1 \
  python competition/incident_detective/modal_eval.py defense --score-run 20261206T191747Z.OnkTMe
```

## Setup and pilot

From the competition checkout, prepare the verified dataset and investigator image with this command.

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with pyyaml --with python-dotenv==1.2.1 \
  python competition/incident_detective/modal_eval.py prepare
```

Set `OPENROUTER_API_KEY` in the checkout’s ignored `.env`. Replace `prepare` with `pilot` to run the one-case evaluation. Each invocation of `pilot` starts a new paid attempt. The launcher passes the key to the harness as an ephemeral secret. Only Cisco’s staged evidence goes into the investigator containers.

The baseline pins the model and tokenizer to Hub revision `a9904d24bcc1d289a1950fa9d2b978c47cf903b9` and vLLM 0.27.1 to its image digest. The launcher shuts down inference and evaluation sandboxes after the stage. To inspect a live run in Modal, select `era-compute → halo-competition → sec-ace-defense`. The launcher prints the sandbox IDs. The `sec-ace-defense-data` volume holds the transcripts, per-question grades and protocol under `results/<stage>/<run>/`.

Cisco’s detection and scoping questions, their answers, and these traces are held out of training. `training-data.md` lists the data the model trains on. Report the pilot separately from the 37-case runs. The archived results may contain answer keys.

The harness revision is pinned in `modal_eval.py`. The dataset hash in `worker.sh` is checked before extracting the Defense directory. [Cisco’s evaluation harness](https://github.com/cisco-foundation-ai/Sec-ACE/tree/42492585352c91c528fed11d6b99a0b3e963ed29) · [Cisco’s release data and terms](https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/tree/2760e51fab39e7d29df5f0bc6278ccaaec72f7b2)
