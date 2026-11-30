"""Downloads of the public record sources, cached by date, each with the sha256 of the exact bytes received."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"


@dataclass(frozen=True)
class Fetched:
    url: str
    path: Path
    sha256: str
    bytes: int
    retrieved_at: str


def fetch(url: str, cache: Path, name: str) -> Fetched:
    """Downloads once per cache directory; a cached file is re-hashed, never trusted by name alone."""
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / name
    if not path.exists():
        part = path.with_suffix(path.suffix + ".part")
        with httpx.stream("GET", url, follow_redirects=True, timeout=httpx.Timeout(60, read=300),
                          headers={"user-agent": "assay-facts/0.1 (+https://github.com/Femtech-web)"}) as response:
            response.raise_for_status()
            with part.open("wb") as out:
                for chunk in response.iter_bytes(1 << 20):
                    out.write(chunk)
        part.rename(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    stamp = datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat(timespec="seconds")
    return Fetched(url=url, path=path, sha256=digest, bytes=path.stat().st_size, retrieved_at=stamp)
