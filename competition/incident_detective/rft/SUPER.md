# Does the 120B model learn from the same 137 examples?

Super tied its base on both Splunk development incidents. On Currentis it gained two answers, lost two and left two more blank. It still received no credit on the eight timing questions. Six answers from each model matched the reference to the second. The original grades stand.

| Checkpoint | Currentis / 45 | Entities and counts / 26 | Blanks on Currentis | Juniper / 15 | Windows / 48 | Total / 108 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Super BF16 | 31 | 22 | 1 | 15 | 24 | 70 |
| `rm-super-01` | 31 | 22 | 3 | 15 | 26 | 72 |

The [paired results](results/super-rm-01/comparison.json) show three gains and one loss on Windows. The stricter precision check counted 23 and 25. Empty completion retries rose from 16 to 48 there. The two Splunk incidents account for none of the overall increase. The server used two B200s per arm. Each arm ran once.

Before training we required at least two more Currentis answers with no loss on entities and counts combined. Windows correct, Windows precise and Juniper correct could each fall by at most one. The Currentis result alone ruled out repeating this recipe. The [hosted comparison](HOSTED.md) helped us choose a model. Here we compared two checkpoints of the same pinned model on the same local server configuration.

## What changed during training

We used [NVIDIA Nemotron 3.5 Super VL 120B A12B BF16](https://huggingface.co/nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-BF16/tree/fb0ee0bc6b3f70342afd8d84cb80dbadbaa8a1fe) and the [selected decisions](README.md) from Lightning. The 137 rows include 45 Windows and 92 Splunk targets. The collator found 32,867 supervised tokens. Halo trained the text model for one epoch on eight B200s with expert parallelism, FP32 gradient reduction, rank 16 LoRA, alpha 32, a peak learning rate of 0.00003 and ten warmup updates. We used one row per rank instead of accumulating eight rows on one GPU.

The optimizer ran 18 steps. The distributed sampler repeated seven rows to fill the last batch. We reconstructed the permutation at seed 42. The token counts matched the logs at steps 1, 5, 10 and 15 and the supervised total of 33,779 at step 18. The two fits started with the same file, but Super saw 912 more supervised tokens.

The [training record](results/super-rm-01/training.json) includes the resolved recipe, log hashes and export checks. Halo folded the text adapters into the checkpoint and reattached the original vision and multi-token prediction weights. The export has the same 43,079 tensor names and tokenizer digest as the base. We checked finite adapter weights and sampled changes in all eight targeted projection types. Samples from untuned normalization weights stayed unchanged. This check covers parts of the weights. We did not test vision quality.

## Reproduce the private comparison

Use `run_incident` and the private Modal profile from [the control instructions](../RFT_HANDOFF.md#reproduce-from-the-private-captures). Set `rows` to the [reconstructed JSONL](README.md#rebuild-from-the-private-experiment-inputs). The run name must be new. The cache step checks the pinned public files and needs space for about 249 GB. The fit and export each need another copy of the weights.

```bash
I=competition/incident_detective
run_incident python "$I/rft/super_job.py" cache
run_incident python "$I/rft/super_job.py" prepare --run-id "$run" --data "$rows"
run_incident python "$I/rft/super_eval.py"
run_incident python "$I/rft/super_job.py" train --run-id "$run"
run_incident python "$I/rft/super_job.py" export --run-id "$run"
run_incident python "$I/rft/super_eval.py" --run-id "$run"
```

Each evaluation used a single vLLM 0.32.0 server on two B200s with tensor parallelism and the same seed, context limit and tool parsers. We served only the language model. Halo wrote `llm_config.use_cache=false` in the export. We left the exported configuration intact and enabled prefix caching in both vLLM launches. In our run we read the checkpoint shards in parallel while they loaded from the remote volume. We overlapped the base evaluation with training, using ten GPUs at the peak. The commands above run sequentially.

Download the six practice result directories printed by the two evaluations. The command checks the checkpoint labels, protocol, run settings, prompt identity and completed traces before pairing grades. It reads no release examples.

```bash
run_incident python "$I/rft/compare_super.py" "$run" \
  --base "$base_windows" "$base_currentis" "$base_juniper" \
  --candidate "$fit_windows" "$fit_currentis" "$fit_juniper"
```
