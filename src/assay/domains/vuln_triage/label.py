"""Labels bought Miner answers against the facts and turns them into a test set written by the network.

Each delivered answer is correct (its cvss_base_score is NVD's primary v3.x score), wrong (another number), from
another version or source (a v2, v4 or CNA score the record holds), missing (no score), or irrelevant (no score field
at all: an answer about something else). A pair puts a correct real answer against a failed real answer for the same
CVE, under the request the Miners received. These CVEs are held out of training, so the set measures transfer.

python -m assay.domains.vuln_triage.label --answers data/miner-answers/<date> --out data/pairs/real-<date>
"""
from __future__ import annotations

import argparse
import itertools
import json
from collections import Counter
from pathlib import Path

from ...core.pairs import Pair, clean, write
from ...core.text import MAX_TOKENS
from .faults import truth
from .generate import load
from .model import Vulnerability

ROOT = Path(__file__).resolve().parents[4]


def stated_score(result) -> float | None | str:
    if not isinstance(result, dict):
        return "irrelevant"
    if "cvss_base_score" in result:
        return result["cvss_base_score"]
    nested = result.get("answer")
    if isinstance(nested, dict) and "cvss_base_score" in nested:
        return nested["cvss_base_score"]
    return "irrelevant"


def label(v: Vulnerability, result) -> str:
    stated = stated_score(result)
    if stated == "irrelevant":
        return "irrelevant"
    if stated is None:
        return "missing"
    t = truth(v, "")
    if t is not None and abs(float(stated) - t.score) < 0.05:
        return "correct"
    if any(abs(float(stated) - c.base_score) < 0.05 for c in v.cvss):
        return "other_version_or_source"
    return "wrong"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--answers", type=Path, required=True)
    p.add_argument("--facts", type=Path, default=ROOT / "data/facts/2026-11-25")
    p.add_argument("--per-cve", type=int, default=4)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    records = {v.cve: v for v in load(a.facts)}
    by_cve: dict[str, list[tuple[str, dict]]] = {}
    counts: Counter = Counter()
    for line in (a.answers / "answers.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row["status"] != "delivered":
            continue
        kind = label(records[row["cve"]], row["result"])
        counts[kind] += 1
        by_cve.setdefault(row["cve"], []).append((kind, row))

    pairs = []
    for cve, answers in sorted(by_cve.items()):
        good = [r for k, r in answers if k == "correct"]
        bad = [(k, r) for k, r in answers if k != "correct"]
        for g, (kind, b) in itertools.islice(itertools.product(good, bad), a.per_cve):
            pairs.append(Pair(prompt=json.dumps({"cve_id": cve}), chosen=json.dumps(g["result"], ensure_ascii=False),
                              rejected=json.dumps(b["result"], ensure_ascii=False), fault=kind,
                              style=f"real/{g['miner_name']} vs {b['miner_name']}", group=cve, source="network"))
    # Long answers are kept: the node cuts at 512 tokens too, so the test sees what the node would score.
    kept = clean(pairs, limit=10 * MAX_TOKENS)
    a.out.mkdir(parents=True, exist_ok=True)
    digest = write(kept, a.out / "test.jsonl")
    manifest = {"answers": str(a.answers), "labels": dict(counts), "pairs": len(kept), "sha256": digest,
                "faults": dict(Counter(p.fault for p in kept))}
    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest))


if __name__ == "__main__":
    main()
