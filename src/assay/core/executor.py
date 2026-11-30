"""Sends an executor what the node's remote check sends, and checks what the node checks.

15 pairs (30 texts) from a held-out set, rendered and tokenized as the node does ([CLS] ... [SEP], at most 512 tokens,
closing [SEP] kept), with the identity fields. It checks HTTP 200, one result per text, the identity echo, the share
of pairs ordered correctly, and the time taken. With --compare it sends the same batch to a second executor (a local
one on the same package) and requires every score to match bit for bit, as validators do.

python -m assay.core.executor --url https://<runnable> --package packages/<v>/<INTENT>.safetensors --pairs <test.jsonl>
"""
from __future__ import annotations

import argparse
import json
import random
import struct
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from eth_hash.auto import keccak

from .net import pin_dns
from .text import MAX_TOKENS, TOKENIZER_SHA256, scored_text, tokenizer

FOUNDATION_HASH = "675c4647469e021e184631ad5bf2b68ca518fcdc192100eee439a420a757300c"


def tokens(text: str) -> list[int]:
    ids = tokenizer().encode(text).ids
    return ids if len(ids) <= MAX_TOKENS else ids[: MAX_TOKENS - 1] + [tokenizer().token_to_id("[SEP]")]


def batch(pairs: list[dict], adapter_hash: str) -> dict:
    texts = [scored_text(p["prompt"], a) for p in pairs for a in (p["chosen"], p["rejected"])]
    return {"batch": [{"tokens": tokens(t)} for t in texts], "foundation_hash": FOUNDATION_HASH,
            "adapter_hash": adapter_hash, "tokenizer_hash": TOKENIZER_SHA256, "input_root": "assay-preflight"}


def send(url: str, body: dict) -> tuple[dict, float]:
    started = time.time()
    response = httpx.post(url, json=body, timeout=httpx.Timeout(30, read=1800))
    elapsed = time.time() - started
    if response.status_code != 200:
        raise SystemExit(f"{url}: HTTP {response.status_code}: {response.text[:300]}")
    return response.json(), elapsed


def as_float(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits))[0]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--url", required=True)
    p.add_argument("--package", type=Path, required=True)
    p.add_argument("--pairs", type=Path, required=True)
    p.add_argument("--n", type=int, default=15)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--compare", default=None, help="a second executor URL whose scores must match bit for bit")
    a = p.parse_args()
    pin_dns(*{urlparse(u).hostname for u in (a.url, a.compare) if u and urlparse(u).hostname not in ('127.0.0.1', 'localhost')})
    adapter_hash = keccak(a.package.read_bytes()).hex()
    rows = [json.loads(line) for line in a.pairs.read_text().splitlines()]
    pairs = random.Random(a.seed).sample(rows, a.n)
    body = batch(pairs, adapter_hash)

    reply, seconds = send(a.url, body)
    results = reply.get("results", [])
    if len(results) != len(body["batch"]) or any("score" not in r for r in results):
        raise SystemExit(f"expected {len(body['batch'])} scores, got {results[:3]}")
    echo = {k: reply.get(k) == body[k] for k in ("foundation_hash", "adapter_hash", "tokenizer_hash")}
    scores = [as_float(r["score"]) for r in results]
    ordered = sum(scores[2 * i] > scores[2 * i + 1] for i in range(a.n))
    report = {"url": a.url, "texts": len(scores), "seconds": round(seconds, 1),
              "max_tokens": max(len(b["tokens"]) for b in body["batch"]), "identity_echo": echo,
              "ordered": f"{ordered}/{a.n}", "passes_70": ordered / a.n >= 0.7}
    if a.compare:
        other, _ = send(a.compare, body)
        report["bit_identical"] = [r["score"] for r in other["results"]] == [r["score"] for r in results]
    print(json.dumps(report, indent=2))
    if not all(echo.values()) or (a.compare and not report["bit_identical"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
