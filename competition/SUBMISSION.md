# Legal chess play from move history

Track `ft-hf`. Model `Qwen/Qwen3-4B-Instruct-2507`. Team lead: @Rigos0.

Qwen receives its color and the move history in UCI notation. It plays a seeded random legal opponent. The referee accepts one legal move per turn. The headline score counts games where Qwen makes 20 legal moves or the game ends naturally earlier. The experiment measures sustained legality. Elo and move quality are outside its scope.

The training comparison uses Halo LoRA on generated legal continuations and a second pass on corrected mistakes and replay examples. The project reuses Qwen, Halo's Qwen LoRA recipe and python-chess. Measurements, the public checkpoint, writeup and submission branch are pending.

## Acknowledgment

- Rules read and accepted by: @Rigos0, 2026-12-02
