# Incident Detective

Track `ft-nemotron`. Model `nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16`. Team lead: @Rigos0.

We tested whether learning complete investigations would help Nemotron submit answers on Windows and Splunk tasks. Filtering individual turns by length had removed many final answers. We now check the full attempt against the grader and Halo token limit before training on its assistant turns. We trained expert LoRA on successful Nemotron attempts alone and with verified Codex examples.

Neither checkpoint met the development thresholds for a full Sec-ACE Defense evaluation. The development cases hold out Windows technique families and the Splunk incident. They share question formats and routine Windows events with training.

[Training and development comparisons](incident_detective/RFT_HANDOFF.md) · [Defense scoring](incident_detective/README.md#run-or-rescore-defense)

No checkpoint has been selected for submission. The data and checkpoints remain private. The public branch, model and dataset cards, final comparison and writeup are pending.

## Acknowledgment

- Rules read and accepted by: @Rigos0, 2026-12-02
