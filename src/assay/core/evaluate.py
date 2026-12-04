"""Scores a trained adapter on a held-out set and breaks the result down, so a weakness shows before the node finds it.

Pairwise accuracy overall, by fault, by question style and by answer style; the "longer answer wins" baseline; and a
bootstrap 95% interval. The adapter is loaded on the kit's pinned MiniCheck base, and texts are rendered, tokenized and
scored with the kit's own render, 512-token cut and reward (logit 1 minus logit 0), so the ordering is the node's.
Run it with the kit's environment (make kit):

kit-v2/.venv/bin/python -m assay.core.evaluate --run runs/<name> --pairs data/pairs/<set>/test.records.jsonl [--limit n]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def load(run: Path, device: str):
    import torch
    from float_runtime.train_adapter import BASE_REVISION, DEFAULT_BASE
    from peft import PeftModel
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(DEFAULT_BASE, revision=BASE_REVISION)
    model = AutoModelForSequenceClassification.from_pretrained(DEFAULT_BASE, revision=BASE_REVISION, num_labels=2,
                                                               dtype=torch.float32, attn_implementation="eager")
    model.config.pad_token_id = tok.pad_token_id
    model = PeftModel.from_pretrained(model, run / "adapter").to(device).eval()
    return model, tok


def scorer(model, tok, device: str, max_length: int):
    import torch
    from float_runtime.train_adapter import _reward, render

    @torch.no_grad()
    def score(prompt: str, answer: str) -> float:
        enc = tok(render(prompt, answer), truncation=True, max_length=max_length, return_tensors="pt").to(device)
        return _reward(model, enc["input_ids"], enc["attention_mask"]).item()
    return score


def bootstrap(hits: list[bool], rounds: int = 2000, seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    means = sorted(sum(rng.choices(hits, k=len(hits))) / len(hits) for _ in range(rounds))
    return means[int(0.025 * rounds)], means[int(0.975 * rounds)]


def breakdown(rows: list[dict], key) -> dict:
    groups: dict[str, list[bool]] = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r["hit"])
    return {k: {"pairs": len(v), "accuracy": round(sum(v) / len(v), 4)} for k, v in sorted(groups.items())}


def main() -> None:
    sys.path.insert(0, str(ROOT / "kit-v2"))
    import torch
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--pairs", type=Path, required=True, help="a .records.jsonl file (pairs with fault and style)")
    p.add_argument("--max-length", type=int, default=512)
    p.add_argument("--limit", type=int, default=None, help="score only the first n pairs, for a quick check")
    p.add_argument("--name", default=None, help="name of this evaluation (default: the pairs file's folder)")
    a = p.parse_args()
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    model, tok = load(a.run, device)
    score = scorer(model, tok, device, a.max_length)

    rows = []
    for line in a.pairs.read_text().splitlines()[:a.limit]:
        pair = json.loads(line)
        margin = score(pair["prompt"], pair["chosen"]) - score(pair["prompt"], pair["rejected"])
        rows.append({**pair, "margin": margin, "hit": margin > 0})
    hits = [r["hit"] for r in rows]
    longer = sum(len(r["chosen"]) > len(r["rejected"]) for r in rows) / len(rows)
    low, high = bootstrap(hits)
    report = {
        "run": str(a.run), "pairs": str(a.pairs), "n": len(rows),
        "accuracy": round(sum(hits) / len(hits), 4), "ci95": [round(low, 4), round(high, 4)],
        "length_baseline": round(max(longer, 1 - longer), 4),
        "by_fault": breakdown(rows, lambda r: r["fault"]),
        "by_question": breakdown(rows, lambda r: r["style"].split("/")[0]),
        "by_answer": breakdown(rows, lambda r: r["style"].split("/")[1]),
        "worst": sorted(({"fault": r["fault"], "margin": round(r["margin"], 3), "prompt": r["prompt"][:120],
                          "chosen": r["chosen"][:200], "rejected": r["rejected"][:200]} for r in rows if not r["hit"]),
                        key=lambda x: x["margin"])[:15],
    }
    name = a.name or a.pairs.parent.name
    (a.run / f"eval-{name}.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("n", "accuracy", "ci95", "length_baseline")}))
    for fault, v in sorted(report["by_fault"].items(), key=lambda kv: kv[1]["accuracy"]):
        print(f"  {fault:22} {v['accuracy']:.3f}  ({v['pairs']})")


if __name__ == "__main__":
    main()
