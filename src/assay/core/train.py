"""Runs the official kit's trainer unchanged, with one addition: Apple's GPU (MPS) when it is available.

The kit picks CUDA or the CPU. On an Apple machine the trainer's own code, loss, LoRA settings and gates are used as they
are; only the device it trains on changes, in float32 as on the CPU, so the result is the same kind of adapter.

python -m assay.core.train --device mps -- --intent VULNERABILITY_TRIAGE --data <pairs.jsonl> --out runs/<name> ...
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--device", choices=("auto", "mps", "cpu"), default="auto")
    p.add_argument("--kit", default="kit", help="the kit checkout to train with (kit-v2 for MiniCheck lora-v2)")
    a, kit_args = p.parse_known_args()
    sys.path.insert(0, str(ROOT / a.kit))
    import torch
    from float_runtime import train_adapter

    use_mps = a.device == "mps" or (a.device == "auto" and torch.backends.mps.is_available())
    if use_mps:
        def pick_device():
            logging.getLogger(__name__).info("device: mps (float32)")
            return torch.device("mps"), torch.float32
        train_adapter.pick_device = pick_device
    sys.argv = ["train_adapter", *[x for x in kit_args if x != "--"]]
    train_adapter.main()


if __name__ == "__main__":
    main()
