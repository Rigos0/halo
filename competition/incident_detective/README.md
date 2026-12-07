# Sec-ACE Defense evaluation

Cisco scores 325 questions across 37 investigations. The benchmark runner uses CPU sandboxes in the `era-compute` Modal workspace and `halo-competition` environment. The full baseline serves NVIDIA’s Nemotron 3.5 Lightning 30B-A3B BF16 checkpoint on one H100. The smaller pilot uses hosted Lightning through OpenRouter. The explorer replays an earlier gpt-oss-120b pilot.

Open `explorer/index.html` in a browser. Open **Browse challenges** to jump to either case or any of the six APT29 questions. Each shell command types itself. Enter submits the completed command and reveals the recorded output. Enter again shows the explanation. Pressing Enter during typing finishes the line, and the left arrow goes back. Every question opens on its brief. APT29 questions run from Q1 through Q6, followed by Splunk Q206. The last step of each question names the next one. Green terminal commands came from gpt-oss-120b, light text came from the shell, and the walkthrough notes are our explanations. The Splunk view reconstructs a human analyst’s search. Both examples work offline.

The Splunk search, time range and field counts come from a published analyst walkthrough. The page reconstructs its two field summaries. We checked the IPv4 answer against Cisco’s question file. Only the APT29 section comes from our model run. [Destination IP screenshot](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/docs/official_questions/botsv1/Screenshots/s2_smbip.png) · [Hostname screenshot](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/docs/official_questions/botsv1/Screenshots/s2_smbsvr.png) · [Cisco question and answer](https://github.com/cisco-foundation-ai/Sec-ACE/blob/42492585352c91c528fed11d6b99a0b3e963ed29/environments/splunk-bots/botsv1/challenge.yaml#L323)

From the competition checkout, prepare the verified dataset and investigator image with this command.

```bash
MODAL_PROFILE=era-compute uv run --no-project --python 3.12 \
  --with modal==1.7.0 --with python-dotenv==1.2.1 \
  python competition/incident_detective/modal_eval.py prepare
```

Set `OPENROUTER_API_KEY` in the checkout’s ignored `.env`. Replace `prepare` with `pilot` to run the one-case evaluation. Each invocation of `pilot` starts a new paid attempt. The launcher passes the key to the harness as an ephemeral secret. Only Cisco’s staged evidence goes into the investigator containers.

Use `offline` for the 34 investigations with local evidence (189 questions). Use `splunk` for the three Splunk investigations (136 questions), or `defense` for all 325 questions together. The `splunk` and `defense` commands require the operator’s acceptance of the Splunk license. Set `SEC_ACE_ACCEPT_SPLUNK_LICENSE=1` after reviewing Cisco’s license acknowledgement. Running a stage again starts a new paid attempt.

The baseline pins the model and tokenizer to Hub revision `a9904d24bcc1d289a1950fa9d2b978c47cf903b9` and vLLM 0.27.1 to its image digest. The launcher shuts down inference and evaluation sandboxes after the stage. To inspect a live run in Modal, select `era-compute → halo-competition → sec-ace-defense`. The launcher prints the sandbox IDs. The `sec-ace-defense-data` volume holds the transcripts, per-question grades and protocol under `results/<stage>/<run>/`.

Cisco’s detection and scoping questions, their answers, and these traces are held out of training. `training-data.md` lists the data the model trains on. Report this pilot separately from any future 37-case baseline. The archived results may contain answer keys.

The harness revision is pinned in `modal_eval.py`. The dataset hash in `worker.sh` is checked before extracting the Defense directory. [Cisco’s evaluation harness](https://github.com/cisco-foundation-ai/Sec-ACE/tree/42492585352c91c528fed11d6b99a0b3e963ed29) · [Cisco’s release data and terms](https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/tree/2760e51fab39e7d29df5f0bc6278ccaaec72f7b2)
