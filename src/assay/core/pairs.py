"""Preference pairs and the leakage-safe split.

A pair carries, besides the kit's three fields, what produced it: the fault that makes the worse answer worse, the
style both answers were rendered in, and a group key (the CVE, for triage). Splits are made by group, so no record
that appears in training ever appears in a test set.
"""
from __future__ import annotations

import hashlib
import json
import random
from collections.abc import Iterable, Sequence
from pathlib import Path

from pydantic import BaseModel, Field

from .text import fits


class Pair(BaseModel):
    prompt: str = Field(min_length=16)
    chosen: str = Field(min_length=8)
    rejected: str = Field(min_length=8)
    fault: str
    style: str
    group: str
    source: str = "generated"

    def kit_row(self) -> dict:
        """What the kit and the evaluation pool read; everything else stays in our records."""
        return {"prompt": self.prompt, "chosen": self.chosen, "rejected": self.rejected}


def clean(pairs: Iterable[Pair], limit: int) -> list[Pair]:
    """Drops pairs that would be cut, that differ in nothing, or that repeat an earlier pair exactly."""
    seen: set[str] = set()
    out: list[Pair] = []
    for p in pairs:
        key = hashlib.sha256(json.dumps(p.kit_row(), sort_keys=True).encode()).hexdigest()
        if p.chosen == p.rejected or key in seen or not fits(p.prompt, p.chosen, p.rejected, limit):
            continue
        seen.add(key)
        out.append(p)
    return out


def split_by_group(pairs: Sequence[Pair], test_share: float, seed: int) -> tuple[list[Pair], list[Pair]]:
    groups = sorted({p.group for p in pairs})
    random.Random(seed).shuffle(groups)
    held = set(groups[: round(len(groups) * test_share)])
    return [p for p in pairs if p.group not in held], [p for p in pairs if p.group in held]


def write(pairs: Sequence[Pair], path: Path) -> str:
    """Writes the kit's JSONL and, beside it, the full records; returns the kit file's sha256."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(p.kit_row(), ensure_ascii=False) + "\n" for p in pairs)
    path.write_text(body)
    path.with_suffix(".records.jsonl").write_text("".join(p.model_dump_json() + "\n" for p in pairs))
    return hashlib.sha256(body.encode()).hexdigest()
