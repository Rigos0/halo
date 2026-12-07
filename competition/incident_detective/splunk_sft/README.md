# Train Nemotron on Splunk searches

The pilot fine-tunes Nemotron 3.5 Lightning on 32 demonstrations from eight Okta, AWS and Microsoft 365 log captures. Each example includes a question, the searches an analyst could use, the rows Splunk returned and a final answer. Four examples show the assistant receiving an empty result and recovering. Eight more begin with a failed search handed over by another analyst. The examples are scripted.

Follow `data/README.md` to rebuild the JSONL. From the competition checkout, start a run with a new run ID and the path to that file.

```bash
MODAL_PROFILE=era-compute MODAL_ENVIRONMENT=halo-competition \
  uv run --no-project --python 3.12 --with modal==1.7.0 \
  modal run --detach competition/incident_detective/splunk_sft/modal_job.py \
  --run-id splunk-recovery-example --data ../incident-detective-data/splunk-recovery/train.jsonl
```

The CPU preflight checks the labels produced by Halo's actual collator. The assistant's searches and final answers receive training loss. The user prompt and the rows returned by Splunk are masked. Halo trains a rank-16 LoRA adapter on one H200 for two epochs. The CPU merge produces a checkpoint that vLLM can load.

In Modal, open `era-compute → halo-competition → incident-detective-splunk-sft` for live logs. On the `incident-detective-pilot-results` volume, each run ID has a directory. `audit.json` records the dataset hash and the number of supervised tokens. `training.log` records optimizer steps, `trained.json` lists the losses, and `ready.json` points to the merged checkpoint.

The transfer test uses ten questions on five held-out Google Drive, Duo and GitHub captures. Both models receive the same prompt and up to eight read-only searches per question. Each capture contains three to eight projected events. The test measures whether the model answers questions on unfamiliar fields at this scale. Cisco Sec-ACE Defense is a separate evaluation.

From the checkout, compare the two downloaded result directories.

```bash
python competition/incident_detective/compare_splunk.py BASE_RUN_DIRECTORY TRAINED_RUN_DIRECTORY
```
