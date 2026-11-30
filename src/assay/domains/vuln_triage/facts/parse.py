"""Readers for the three source formats: CISA KEV JSON, FIRST EPSS CSV and NVD 2.0 JSON feeds."""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
from collections.abc import Iterator
from datetime import date, datetime
from pathlib import Path

from ..model import Cvss, Epss, Kev

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def read_kev(path: Path) -> tuple[str, dict[str, Kev], dict[str, tuple[str, str]]]:
    """The catalog version, each listed CVE's entry, and the vendor and product CISA names for it."""
    doc = json.loads(path.read_text())
    entries: dict[str, Kev] = {}
    names: dict[str, tuple[str, str]] = {}
    for v in doc["vulnerabilities"]:
        entries[v["cveID"]] = Kev(
            date_added=date.fromisoformat(v["dateAdded"]), due_date=date.fromisoformat(v["dueDate"]),
            ransomware="Known" if v.get("knownRansomwareCampaignUse") == "Known" else "Unknown",
            required_action=v["requiredAction"].strip(), vulnerability_name=v["vulnerabilityName"].strip(),
        )
        names[v["cveID"]] = (v["vendorProject"].strip(), v["product"].strip())
    return doc["catalogVersion"], entries, names


def read_epss(path: Path) -> tuple[str, dict[str, Epss]]:
    """The model version and every CVE's score; the first line carries the model and score date."""
    text = gzip.decompress(path.read_bytes()).decode()
    first, _, rest = text.partition("\n")
    meta = dict(part.split(":", 1) for part in first.lstrip("#").split(","))
    scored_on = datetime.fromisoformat(meta["score_date"]).date()
    scores = {row["cve"]: Epss(score=float(row["epss"]), percentile=float(row["percentile"]), scored_on=scored_on)
              for row in csv.DictReader(io.StringIO(rest))}
    return meta["model_version"], scores


_V2_SEVERITY = {"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}


def _cvss(metrics: dict) -> list[Cvss]:
    out: list[Cvss] = []
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for m in metrics.get(key, []):
            data = m["cvssData"]
            severity = data.get("baseSeverity") or m.get("baseSeverity")
            if version == "2.0":
                severity = _V2_SEVERITY.get(str(severity).upper())
            if not severity or m.get("type") not in ("Primary", "Secondary"):
                continue
            out.append(Cvss(version=version, base_score=float(data["baseScore"]), severity=str(severity).upper(),
                            vector=data["vectorString"], source_type=m["type"]))
    return out


def _cpe_vendor_product(cve: dict) -> tuple[str, str] | None:
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    parts = match["criteria"].split(":")
                    if len(parts) > 4:
                        return parts[3].replace("_", " "), parts[4].replace("_", " ")
    return None


def read_nvd_feed(path: Path) -> Iterator[dict]:
    """Analysed, non-rejected CVEs with an English description and at least one CVSS score, as plain dicts."""
    doc = json.loads(gzip.decompress(path.read_bytes()))
    for item in doc["vulnerabilities"]:
        cve = item["cve"]
        if not CVE_ID.match(cve["id"]) or cve.get("vulnStatus") in ("Rejected", "Reserved"):
            continue
        description = next((d["value"].strip() for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        scores = _cvss(cve.get("metrics", {}))
        if not description or not scores or description.startswith("** REJECT"):
            continue
        cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                       if d["value"].startswith("CWE-")})
        yield {
            "cve": cve["id"], "published": cve["published"][:10], "description": description, "cwes": cwes,
            "cvss": scores, "cpe": _cpe_vendor_product(cve),
            "references": [r["url"] for r in cve.get("references", [])][:8],
        }
