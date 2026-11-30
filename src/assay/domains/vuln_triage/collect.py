"""Buys real VULNERABILITY_TRIAGE answers from Miners, for a test set written by the network instead of by us.

Questions are CVEs from the held-out groups only, so no answer is about a CVE the adapter trained on. Miners are taken
one per host (many share a backend). Every purchase is recorded with its receipt and signal hash; the run stops at the
spending cap. Labelling against the facts happens later (label.py), never here.

TELEGRAPH_DNS=google python -m assay.domains.vuln_triage.collect --payer-keyfile <evm key json> --test data/pairs/v2 \\
    --cves 24 --miners 5 --max-total-usdc 1.0
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ...core.net import pin_dns
from ...core.telegraph import NODE, Delivery, EscrowClient, PolicyError
from .generate import load
from .model import Vulnerability

INTENT = "VULNERABILITY_TRIAGE_GENERAL"
ROOT = Path(__file__).resolve().parents[4]


def miners() -> list[dict]:
    doc = httpx.get(f"{NODE}/engine/v1/intents/{INTENT}", timeout=30).json()
    chosen, hosts = [], set()
    for m in doc["miners"]:
        host = urlparse(m.get("base_url", "")).hostname
        if m.get("compatible") and host and host not in hosts:
            hosts.add(host)
            chosen.append({"id": m["id"], "name": m["name"], "host": host})
    return chosen


def pick_cves(records: list[Vulnerability], held_out: set[str], n: int, rng: random.Random) -> list[Vulnerability]:
    """Half KEV-listed, half not; spread over severities; preferring records whose other scores (v2, v4, the CNA's)
    differ from NVD's, where a careless answer would go wrong."""
    pool = [v for v in records if v.cve in held_out]
    def tricky(v: Vulnerability) -> bool:
        return len({c.base_score for c in v.cvss}) > 1
    picked = []
    for group, count in (([v for v in pool if v.kev], n // 2), ([v for v in pool if not v.kev], n - n // 2)):
        group.sort(key=lambda v: v.cve)
        rng.shuffle(group)
        group.sort(key=lambda v: not tricky(v))  # stable: tricky ones first, shuffled within each kind
        picked += group[:count]
    return picked


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--payer-keyfile", type=Path, required=True, help="JSON with private_key (an EVM key funded in escrow)")
    p.add_argument("--facts", type=Path, default=ROOT / "data/facts/2026-11-25")
    p.add_argument("--test", type=Path, required=True, help="a generated pair set; its test groups are the questions")
    p.add_argument("--cves", type=int, default=24)
    p.add_argument("--miners", type=int, default=5)
    p.add_argument("--max-total-usdc", type=float, required=True)
    p.add_argument("--seed", type=int, default=5)
    a = p.parse_args()
    pin_dns(urlparse(NODE).hostname)

    rng = random.Random(a.seed)
    held_out = {json.loads(line)["group"] for line in (a.test / "test.records.jsonl").read_text().splitlines()}
    cves = pick_cves(load(a.facts), held_out, a.cves, rng)
    panel = miners()
    rng.shuffle(panel)
    panel = panel[: a.miners]
    key = json.loads(a.payer_keyfile.read_text())["private_key"]
    client = EscrowClient(key, max_call_uusdc=20_000, max_total_uusdc=round(a.max_total_usdc * 1_000_000))

    out = ROOT / "data" / "miner-answers" / datetime.now(UTC).date().isoformat()
    out.mkdir(parents=True, exist_ok=True)
    log = (out / "answers.jsonl").open("a")
    bought = failed = 0
    try:
        for v in cves:
            for m in panel:
                try:
                    got = client.ask(INTENT, {"cve_id": v.cve}, m["id"])
                except PolicyError as e:
                    print("stopped:", e)
                    raise SystemExit(0) from e
                row = {"cve": v.cve, "miner_id": m["id"], "miner_name": m["name"], "asked_at": datetime.now(UTC).isoformat()}
                if isinstance(got, Delivery):
                    bought += 1
                    row |= {"status": "delivered", "result": got.body.get("result"), "field_status": got.body.get("field_status"),
                            "delivery": got.body.get("delivery"), "signal_hash": got.body.get("signal_hash"),
                            "receipt_hash": got.receipt.get("receipt_hash"), "epoch_id": got.receipt.get("epoch_id"),
                            "amount_uusdc": got.amount_uusdc}
                else:
                    failed += 1
                    row |= {"status": "not_delivered", "reason": got}
                log.write(json.dumps(row) + "\n")
                log.flush()
                print(v.cve, m["name"][:28], row["status"], row.get("result") if row["status"] == "delivered" else row["reason"][:80])
    finally:
        log.close()
        manifest = {"intent": INTENT, "payer": client.account.address, "spent_uusdc": client.committed, "delivered": bought,
                    "not_delivered": failed, "cves": [v.cve for v in cves], "miners": panel}
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print(json.dumps({k: manifest[k] for k in ("spent_uusdc", "delivered", "not_delivered")}))


if __name__ == "__main__":
    main()
