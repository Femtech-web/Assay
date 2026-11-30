"""Builds VULNERABILITY_TRIAGE preference pairs from a facts snapshot.

python -m assay.domains.vuln_triage.generate --facts data/facts/<date> --n 4000 --seed 7 --out data/pairs/<name>
"""
from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from ...core.pairs import Pair, clean, split_by_group, write
from ...core.text import MAX_TOKENS
from .faults import FAULTS, IRRELEVANT, Context, irrelevant_text, truth
from .model import Vulnerability
from .render import QUESTION_STYLES, Look, answer, look, question, short_summary

QUESTION_WEIGHTS = {"id": 0.10, "json": 0.12, "score": 0.15, "nvd": 0.12, "described": 0.27, "triage": 0.12, "chat": 0.12}
CROSSED_LOOKS = 0.08  # pairs whose answers are written differently, so style alone never decides
DESCRIBED_FAULTS = {"shifted_score", "same_product_record", "cna_score"}
DETAIL_FAULTS = {"wrong_details"}  # judged only against the description in the question


def load(facts: Path) -> list[Vulnerability]:
    return [Vulnerability.model_validate_json(line) for line in (facts / "records.jsonl").read_text().splitlines()]


def context(records: list[Vulnerability]) -> Context:
    truths = {v.cve: t for v in records if (t := truth(v, short_summary(v, 24)))}
    usable = [v for v in records if v.cve in truths]
    by_product: dict[tuple[str, str], list[str]] = defaultdict(list)
    for v in usable:
        by_product[(v.vendor or "", v.product or "")].append(v.cve)
    return Context(records=usable, truths=truths, by_product=dict(by_product))


def _with_fields(lk: Look, needed: tuple[str, ...]) -> Look:
    missing = tuple(f for f in needed if f not in lk.fields)
    if not missing:
        return lk
    return Look(style="json_rich" if lk.style == "json_min" else lk.style, fields=lk.fields + missing,
                severity_case=lk.severity_case, decimals=lk.decimals, seed=lk.seed, extras=lk.extras)


def build(records: list[Vulnerability], n: int, seed: int) -> list[Pair]:
    rng = random.Random(seed)
    ctx = context(records)
    names = list(FAULTS)
    weights = [FAULTS[f][1] for f in names]
    pairs: list[Pair] = []
    attempts = 0
    while len(pairs) < n and attempts < n * 20:
        attempts += 1
        v = rng.choice(ctx.records)
        t = ctx.truths[v.cve]
        fault = rng.choices(names, weights)[0]
        made = FAULTS[fault][0](v, t, ctx, rng)
        if made is None:
            continue
        worse, needed = made
        q_style = rng.choices(list(QUESTION_WEIGHTS), list(QUESTION_WEIGHTS.values()))[0]
        # A wrong but plausible score can only be judged against what the vulnerability is, so most of these pairs
        # carry its description, in the question or in the answers.
        if fault in DESCRIBED_FAULTS and rng.random() < 0.7:
            needed = needed + ("summary",) if rng.random() < 0.5 else needed
            q_style = "described" if "summary" not in needed else q_style
        if fault in DETAIL_FAULTS:
            q_style = "described"
        lk = _with_fields(look(rng, v, t.score), needed)
        other = _with_fields(look(rng, v, t.score), needed) if rng.random() < CROSSED_LOOKS else lk
        chosen, rejected = (answer(t, lk), answer(worse, other)) if rng.random() < 0.5 else (answer(t, other), answer(worse, lk))
        if worse.aside == IRRELEVANT:
            rejected = irrelevant_text(v, rng)
        pairs.append(Pair(prompt=question(v, q_style, rng), chosen=chosen, rejected=rejected, fault=fault,
                          style=f"{q_style}/{lk.style}" + ("/crossed" if other is not lk else ""), group=v.cve))
    return pairs


def main() -> None:
    assert set(QUESTION_WEIGHTS) == set(QUESTION_STYLES)
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--facts", type=Path, required=True)
    p.add_argument("--n", type=int, default=4000)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--test-share", type=float, default=0.15)
    p.add_argument("--max-tokens", type=int, default=MAX_TOKENS)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    pairs = clean(build(load(a.facts), a.n, a.seed), a.max_tokens)
    train, test = split_by_group(pairs, a.test_share, a.seed)
    manifest = {
        "facts": json.loads((a.facts / "manifest.json").read_text())["records_sha256"], "seed": a.seed,
        "train": {"pairs": len(train), "sha256": write(train, a.out / "train.jsonl")},
        "test": {"pairs": len(test), "sha256": write(test, a.out / "test.jsonl")},
        "faults": dict(Counter(p.fault for p in pairs).most_common()),
        "question_styles": dict(Counter(p.style.split("/")[0] for p in pairs).most_common()),
        "answer_styles": dict(Counter(p.style.split("/")[1] for p in pairs).most_common()),
    }
    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: manifest[k] for k in ("train", "test")}), "->", a.out)


if __name__ == "__main__":
    main()
