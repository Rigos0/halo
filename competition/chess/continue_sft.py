"""Start a new Halo SFT epoch with a trained adapter and a fresh optimizer and schedule."""

import argparse
import logging
import runpy
import sys
from pathlib import Path

from transformers import TrainerCallback
from transformers.trainer import DEFAULT_CALLBACKS

from halo.checkpoint.parallel.adapters import restore_adapters


class InitializeAdapter(TrainerCallback):
    def __init__(self, path):
        self.path = path
        self.loaded = False

    def on_train_begin(self, args, state, control, model, **kwargs):
        if self.loaded or state.global_step != 0:
            raise RuntimeError("The correction epoch must start with a fresh trainer at step zero")
        source = restore_adapters(str(self.path), model, is_cp_mode=False)
        if source is None:
            raise RuntimeError(f"Halo could not restore the adapter from {self.path}")
        self.loaded = True
        logging.getLogger(__name__).info("Initialized correction training from %s at step zero", source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    entry = Path("/workspace/scripts/training/sft.py")
    callback = InitializeAdapter(args.adapter)
    DEFAULT_CALLBACKS.append(callback)
    try:
        sys.argv = [str(entry), str(args.config)]
        runpy.run_path(str(entry), run_name="__main__")
    finally:
        DEFAULT_CALLBACKS.remove(callback)
    if not callback.loaded:
        raise RuntimeError("The SFT trainer did not load the stage-one adapter")


if __name__ == "__main__":
    main()
