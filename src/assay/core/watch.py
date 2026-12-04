"""Follows our registrations and anyone else's on the same intent, and keeps our executors warm meanwhile.

Logs a line whenever one of our registrations changes stage, and whenever a registration we don't own appears or
changes on the intent (a challenger). Pings each --warm URL every interval so the node's check never waits on a cold
start. Stops when all of ours are decided, unless --forever (then it keeps watching for challengers).

python -m assay.core.watch --ids 257 --warm https://<executor>/warm [--forever]
"""
from __future__ import annotations

import argparse
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from .net import pin_dns

NODE = "https://devnode.telegraphprotocol.com"
DECIDED = {"canonical", "rejected", "replaced", "deactivated"}
ROOT = Path(__file__).resolve().parents[3]


def entries(intent: str) -> list[dict]:
    doc = httpx.get(f"{NODE}/api/wasm", params={"intent": intent}, timeout=60).json()
    return doc["intents"].get(intent, {}).get("entries", [])


def line(e: dict) -> str:
    return (f"{e['registration_id']} {e['stage']} | {e.get('activation_status')} | score {e.get('eval_score')} "
            f"| champion {e.get('is_champion')} | {(e.get('rejection_reason') or '')[:240]}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--intent", default="VULNERABILITY_TRIAGE")
    p.add_argument("--ids", type=int, nargs="+", required=True)
    p.add_argument("--warm", nargs="*", default=[])
    p.add_argument("--interval", type=int, default=600)
    p.add_argument("--forever", action="store_true")
    p.add_argument("--log", type=Path, default=ROOT / "runs" / "registrations.log")
    a = p.parse_args()
    pin_dns(*{urlparse(u).hostname for u in (NODE, *a.warm)})
    seen: dict[int, str] = {}
    while True:
        try:
            current = entries(a.intent)
        except (httpx.HTTPError, ValueError, KeyError):
            current = None
        if current is not None:
            for e in current:
                text = line(e)
                if seen.get(e["registration_id"]) != text:
                    who = "ours" if e["registration_id"] in a.ids else "other"
                    with a.log.open("a") as f:
                        f.write(f"{datetime.now(UTC):%m-%d %H:%MZ} {who} {text}\n")
                    seen[e["registration_id"]] = text
            ours = [e for e in current if e["registration_id"] in a.ids]
            if not a.forever and len(ours) == len(a.ids) and all(e["stage"] in DECIDED for e in ours):
                return
        for url in a.warm:
            try:
                httpx.get(url, timeout=300)
            except httpx.HTTPError:
                pass
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
