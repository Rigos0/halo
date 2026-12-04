# Chess tactics on Modal

Give Qwen a FEN position and ask it to return one move in UCI notation. The training label is the first move of the puzzle solution. Preparation applies the opponent's setup move before it renders the prompt. Lichess releases the puzzle database under CC0. [Source and move convention](https://database.lichess.org/#puzzles)

## Prepare the data

Run from the root of the checkout. Point `data` at a new directory outside the repository. This command verifies the exact prefix of the source CSV used for the experiment. If the monthly database changes, pass `--source /path/to/lichess_db_puzzle.csv.zst` with the matching snapshot. The compressed snapshot has SHA-256 `5ca83388981ff2f480ebc2e18f532bef820ec89312ec0583cd5c19a9d52ef12a`.

```bash
data=../chess-data/2026-12-01/splits
uv run --python 3.12 --script competition/chess/prepare.py --output "$data" \
  --max-source-rows 250000 --train-size 8192 --dev-size 256 --test-size 512 \
  --seed 42 --expect-source-sha256 a4331c0ebd6b2a9b93b009595a6acc1686e5c4998bc58848442d93ed2e5de436
```

Preparation samples one puzzle per game and removes duplicate boards, including color-swapped vertical reflections. It writes the three JSONL splits and their SHA-256 hashes in `provenance.json`. Training reads only `train.jsonl`. Use the development split to choose a recipe and reserve the test split until that choice is fixed.

## Train and evaluate

Use a Modal profile authorized for the workspace paying for the run. The launcher checks the workspace before requesting an H100. Each invocation needs a fresh run ID. The smoke run trains for two steps and reloads the saved adapter in a fresh container for one development puzzle.

```bash
export MODAL_PROFILE=your-profile
workspace=your-workspace
run_chess() {
  uv run --no-project --python 3.12 --with modal==1.6.1 python competition/chess/modal_job.py \
    "$@" --workspace "$workspace" --dataset-dir "$data"
}
run_chess smoke --run-id smoke-01
run_chess train --run-id train-01
run_chess compare --run-id dev-01 --model train-01 --split dev
```

The private Modal Volume `halo-chess-runs` holds the adapter path in `/checkpoints/train-01.txt` and the paired scores in `/scores/dev-01/`. To score the selected adapter on the test split, run `run_chess compare --run-id test-01 --model train-01 --split test`. The comparison runs both models on the same H100 at seeds 42, 43 and 44.

Inside the Halo Hopper 1.3.0 image, the evaluation command for a single model is:

```bash
python competition/chess/evaluate.py --model base --data /path/to/test.jsonl --seed 42
```

Pass a saved adapter directory or its Hub ID as `--model` to score it. Each response must contain one move. The primary metric accepts the reference move and any alternative immediate checkmate. The report also gives the exact-reference percentage, the legal-move percentage and counts for malformed or incomplete responses.
