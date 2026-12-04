# Legal chess play from move history

How long can Qwen3-4B-Instruct-2507 keep playing legal moves with only its color and the moves played so far? Each game starts with four legal opening moves in UCI notation. The referee plays the other side by sampling uniformly from the legal replies. Qwen answers once per turn under greedy decoding. An illegal move, extra prose or an incomplete response ends the game.

A game succeeds when Qwen makes 20 legal moves or the game ends naturally earlier. The report counts early endings separately and records the model's first failure. It also reports how many games reach 1, 5 and 10 legal moves. A legal blunder still earns credit.

## Data

Run from the checkout root with Python 3.12. Choose an output directory outside the checkout.

```bash
python3.12 competition/chess/prepare.py --output ../chess-legality-data/v1
python3.12 -m unittest discover -s competition/chess
```

The generator chooses 8,192 distinct boards after random legal play and labels each history with one legal continuation. It reserves separate four-ply opening positions and two-ply opening families for development, corrections and test. Each split has a SHA-256 digest in the generated provenance file.

The referee uses the unmodified board and move-generation module from python-chess 1.11.2. The included source lets the evaluator run in the stock Halo image. [Upstream package](https://pypi.org/project/chess/1.11.2/) · [Upstream license](vendor/python_chess/LICENSE.txt)

## Run on Modal

Use the `era-compute` profile and the dedicated `halo-competition` environment. The app is `chess-legality` and its private volume is `chess-legality-runs`. Reuse the experiment ID across its stages.

```bash
export MODAL_PROFILE=era-compute
run_chess() {
  uv run --no-project --python 3.12 --with modal==1.6.1 \
    python competition/chess/modal_job.py "$@"
}
run_chess baseline-dev --run-id legality-01
run_chess stage1 --run-id legality-01 --dataset-dir ../chess-legality-data/v1
run_chess stage1-dev --run-id legality-01
run_chess corrections --run-id legality-01
run_chess stage2 --run-id legality-01
run_chess stage2-dev --run-id legality-01
run_chess select --run-id legality-01
run_chess test --run-id legality-01
```

The first score covers 32 openings, both colors and three opponent seeds. After one epoch of supervised LoRA training, the adapter plays 1,024 separate correction games. Each failure supplies one corrected move. The second pass mixes those corrections with an equal number of original examples. The higher development score selects the adapter for testing. A tie selects the first adapter.

To reproduce the selected adapter inside the stock Hopper image, mount a writable scratch volume at `/mnt/chess` and start with a fresh `data` directory path. From the checkout root run:

```bash
python competition/chess/prepare.py --output /mnt/chess/data
python scripts/training/sft.py competition/chess/train.yaml
```

## Score a checkpoint

Inside Halo's Hopper image on one H100, run the evaluator from the checkout root. Give each invocation a fresh output directory.

```bash
PYTHONPATH=$PWD python competition/chess/evaluate.py --split test --model base --output /tmp/legal-base
PYTHONPATH=$PWD python competition/chess/evaluate.py --split test --model /path/to/adapter --output /tmp/legal-trained
python competition/chess/report.py --base /tmp/legal-base --candidate /tmp/legal-trained --output /tmp/legal-pair.json
```

The locked test pairs the base and selected adapter on 128 openings, White and Black, and seeds 42, 43 and 44. Each model gets 768 games. When the players choose different moves, their games can follow different lines. The paired confidence interval resamples whole openings so that colors and opponent seeds from the same opening stay together.

## Measured results

The selected adapter completed 132 of 768 held-out games. It reached 20 legal moves in 129 games, and three games ended naturally earlier. Untouched Qwen completed zero. The paired improvement was 17.1875 percentage points, with an opening-level bootstrap 95% interval of 14.19 to 20.18 points.

| Model | Development successes | Held-out successes |
| --- | ---: | ---: |
| Untouched Qwen | 0 / 192 | 0 / 768 |
| Supervised adapter | 37 / 192 | 132 / 768 |
| Correction adapter | 20 / 192 | Unselected |

The evaluator ran both held-out models in the same H100 job from a clean checkout. The job took 124 seconds with the model cache populated. See `results/held-out.json` for all three seeds, `results/training-loss.png` for training loss, and `results/legality-01.tar.gz` for run receipts, logs, settings and game histories.

The selected adapter is at `runs/legality-01/stage1/attempt-1/training/checkpoint-256` on the competition volume. Its weights have SHA-256 `3e7660f994aecfca58d1c8789cf5d0b1cf92f5d238b7a7bd295a25066ca80bce`.
