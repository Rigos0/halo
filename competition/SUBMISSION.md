# Chess tactics with Qwen3-4B-Instruct-2507

Track `ft-hf`. Model `Qwen/Qwen3-4B-Instruct-2507`. Team lead: @Rigos0.

Given a FEN position from a Lichess puzzle, the model must return one move in UCI notation. The Halo recipe trains LoRA adapters on the assistant's move. Training, development and test puzzles come from different games. Preparation also removes repeated boards and their color-swapped reflections. [Recipe, data preparation and evaluation commands](chess/README.md)

The evaluation scores the first tactical move and accepts alternative immediate checkmates. It reports legality separately. Full games, Elo and overlap with Qwen's pretraining data are unmeasured.

Training and paired scores are pending. The manifest lists the base model, Halo recipe and Lichess dataset used. The public submission branch and writeup are pending.

## Acknowledgment

- Rules read and accepted by: @Rigos0, 2026-12-02
