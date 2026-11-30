"""Builds the dated facts snapshot every pair is grounded in.

All CVEs that CISA KEV lists (within the NVD feed years read), plus non-listed CVEs sampled evenly across severity and
EPSS bands, so the set holds as many quiet, low-risk vulnerabilities as loud ones. Writes the records as JSONL and a
manifest with each source's URL, sha256 and retrieval time.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import defaultdict
from datetime import date
from pathlib import Path

from ..model import Vulnerability
from .parse import read_epss, read_kev, read_nvd_feed
from .sources import EPSS_URL, KEV_URL, NVD_FEED_URL, fetch

ROOT = Path(__file__).resolve().parents[5]
EPSS_BANDS = (0.01, 0.1, 0.5)


def epss_band(score: float | None) -> int:
    return sum(score is not None and score >= edge for edge in EPSS_BANDS)


def build(years: range, quiet_per_cell: int, seed: int, out: Path, cache: Path) -> dict:
    kev_file = fetch(KEV_URL, cache, "kev.json")
    epss_file = fetch(EPSS_URL, cache, "epss.csv.gz")
    nvd_files = [fetch(NVD_FEED_URL.format(year=y), cache, f"nvd-{y}.json.gz") for y in years]

    catalog, kev, kev_names = read_kev(kev_file.path)
    model_version, epss = read_epss(epss_file.path)

    listed: list[Vulnerability] = []
    quiet_cells: dict[tuple[str, int], list[Vulnerability]] = defaultdict(list)
    for feed in nvd_files:
        for raw in read_nvd_feed(feed.path):
            vendor, product = kev_names.get(raw["cve"]) or raw["cpe"] or (None, None)
            record = Vulnerability(
                cve=raw["cve"], published=date.fromisoformat(raw["published"]), description=raw["description"],
                vendor=vendor, product=product, cwes=raw["cwes"], cvss=raw["cvss"],
                kev=kev.get(raw["cve"]), epss=epss.get(raw["cve"]), references=raw["references"],
            )
            if record.kev:
                listed.append(record)
            elif vendor and record.epss:
                primary = record.primary_cvss()
                quiet_cells[(primary.severity if primary else "NONE", epss_band(record.epss.score))].append(record)

    rng = random.Random(seed)
    quiet: list[Vulnerability] = []
    for cell in sorted(quiet_cells):
        pool = sorted(quiet_cells[cell], key=lambda r: r.cve)
        quiet.extend(rng.sample(pool, min(quiet_per_cell, len(pool))))

    records = sorted(listed + quiet, key=lambda r: r.cve)
    out.mkdir(parents=True, exist_ok=True)
    body = "".join(r.model_dump_json() + "\n" for r in records)
    (out / "records.jsonl").write_text(body)
    manifest = {
        "built_on": date.today().isoformat(), "seed": seed, "nvd_years": [years.start, years.stop - 1],
        "records": len(records), "kev_listed": len(listed), "not_listed": len(quiet),
        "records_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "sources": [
            {"name": "CISA KEV", "catalog_version": catalog, **_source(kev_file)},
            {"name": "FIRST EPSS", "model_version": model_version, **_source(epss_file)},
            *({"name": f"NVD CVE feed {y}", **_source(f)} for y, f in zip(years, nvd_files, strict=True)),
        ],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def _source(f) -> dict:
    return {"url": f.url, "sha256": f.sha256, "bytes": f.bytes, "retrieved_at": f.retrieved_at}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--from-year", type=int, default=2016)
    p.add_argument("--to-year", type=int, default=date.today().year)
    p.add_argument("--quiet-per-cell", type=int, default=120, help="non-KEV CVEs per (severity, EPSS band) cell")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--cache-date", default=date.today().isoformat(), help="reuse the sources downloaded on this date")
    p.add_argument("--name", default=date.today().isoformat())
    a = p.parse_args()
    out = ROOT / "data" / "facts" / a.name
    m = build(range(a.from_year, a.to_year + 1), a.quiet_per_cell, a.seed, out, ROOT / "data" / "cache" / a.cache_date)
    print(json.dumps({k: m[k] for k in ("records", "kev_listed", "not_listed", "records_sha256")}), "->", out)


if __name__ == "__main__":
    main()
