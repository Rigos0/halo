# Legal chess play from move history

Track `ft-hf`. Model `Qwen/Qwen3-4B-Instruct-2507`. Team lead: @Rigos0.

Qwen receives its color and the move history in UCI notation. It plays a seeded random legal opponent. The referee accepts one legal move per turn. The headline score counts games where Qwen makes 20 legal moves or the game ends naturally earlier. The experiment measures sustained legality. Elo and move quality are outside its scope.

One epoch of Halo LoRA training on generated legal continuations raised the held-out success rate from 0% to 17.1875% on one H100. The first adapter also scored higher than the additional correction pass on the separate development set. The test pairs both colors and three random-opponent seeds by opening.

With the checkout mounted in the Halo Hopper image, set `MODEL` to `base` or the selected adapter directory and `OUTPUT_DIR` to a new scratch directory. Run:

```bash
PYTHONPATH=$PWD python competition/chess/evaluate.py --split test --model "$MODEL" --output "$OUTPUT_DIR"
```

The project reuses Qwen, the Halo Qwen LoRA recipe, and the python-chess rules. Results and replay logs are in `competition/chess/results/`. The checkpoint and dataset remain private. The public branch and writeup are pending.

## Acknowledgment

- Rules read and accepted by: @Rigos0, 2026-12-02
