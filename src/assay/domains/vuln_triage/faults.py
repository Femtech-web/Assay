"""The ways a VULNERABILITY_TRIAGE answer gets the score wrong.

The intent scores one field: the NVD primary CVSS v3.1 base score. Each fault returns the worse answer's Claim and the
fields that must be shown for the fault to be visible, or None when the record can't carry it (no v2 score to confuse,
no CNA disagreement, ...). Faults are real mistakes: a wrong source, version, scale or record, never noise.
"""
from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .cvss import base_score, severity
from .model import Vulnerability
from .render import Claim

Result = tuple[Claim, tuple[str, ...]] | None


@dataclass(frozen=True)
class Context:
    """The other records a fault may borrow from, and the truth claim for each."""
    records: Sequence[Vulnerability]
    truths: dict[str, Claim]
    by_product: dict[tuple[str, str], list[str]]


def truth(v: Vulnerability, summary: str) -> Claim | None:
    """The answer the intent wants: NVD's own (Primary) v3.x score. Records without one are never the better answer."""
    nvd = next((c for c in v.cvss if c.source_type == "Primary" and c.version in ("3.1", "3.0")), None)
    if nvd is None:
        return None
    return Claim(cve=v.cve, score=nvd.base_score, version=nvd.version, severity=nvd.severity, vector=nvd.vector,
                 source="NVD", summary=summary)


def _other_band(t: Claim, ctx: Context, rng: random.Random) -> Claim:
    """A real record's score from another severity band: a plausible, internally consistent wrong answer."""
    while True:
        other = ctx.truths[rng.choice(ctx.records).cve]
        if other.severity != t.severity and other.cve != t.cve:
            return other


def epss_as_score(v, t, ctx, rng) -> Result:
    if v.epss is None:
        return None
    value = v.epss.score if rng.random() < 0.7 else v.epss.percentile
    return t.but(score=value, score_text=f"{value:.4f}".rstrip("0").rstrip("."), severity=None, vector=None), ()


def _other_version(v, t, version: str, label: str) -> Result:
    other = next((c for c in v.cvss if c.version == version and abs(c.base_score - t.score) >= 0.5), None)
    if other is None:
        return None
    return t.but(score=other.base_score, version=label, severity=other.severity, vector=other.vector), ()


def v2_score(v, t, ctx, rng) -> Result:
    return _other_version(v, t, "2.0", "2.0" if rng.random() < 0.5 else "3.1")


def v4_score(v, t, ctx, rng) -> Result:
    return _other_version(v, t, "4.0", "4.0" if rng.random() < 0.5 else "3.1")


def cna_score(v, t, ctx, rng) -> Result:
    cna = next((c for c in v.cvss if c.source_type == "Secondary" and c.version in ("3.1", "3.0")
                and abs(c.base_score - t.score) >= 0.5), None)
    if cna is None:
        return None
    return t.but(score=cna.base_score, severity=cna.severity, vector=cna.vector, source=v.vendor or "the CNA"), ()


def shifted_score(v, t, ctx, rng) -> Result:
    other = _other_band(t, ctx, rng)
    return t.but(score=other.score, severity=other.severity, vector=other.vector), ()


def same_product_record(v, t, ctx, rng) -> Result:
    """The score of a different CVE in the same product: the record a careless lookup lands on."""
    key = (v.vendor or "", v.product or "")
    options = [c for c in ctx.by_product.get(key, []) if c != v.cve and ctx.truths[c].score != t.score]
    if not options:
        return None
    other = ctx.truths[rng.choice(options)]
    return t.but(score=other.score, severity=other.severity, vector=other.vector), ()


def wrong_id(v, t, ctx, rng) -> Result:
    other = _other_band(t, ctx, rng)
    return other.but(summary=other.summary), ()


def wrong_details(v, t, ctx, rng) -> Result:
    """The right number from the wrong record: another vulnerability's description with the same score, as a lookup
    that landed on a different CVE gives. Asked only with the description in the question, so it can be judged."""
    for _ in range(50):
        other = ctx.truths[rng.choice(ctx.records).cve]
        if other.cve != t.cve and other.score == t.score and other.summary and other.summary != t.summary:
            return t.but(summary=other.summary), ("summary",)
    return None


def severity_mismatch(v, t, ctx, rng) -> Result:
    wrong = rng.choice([s for s in ("LOW", "MEDIUM", "HIGH", "CRITICAL") if s != t.severity])
    return t.but(severity=wrong), ("severity",)


def vector_mismatch(v, t, ctx, rng) -> Result:
    for _ in range(50):
        vec = ctx.truths[rng.choice(ctx.records).cve].vector
        if vec and vec.startswith("CVSS:3") and abs(base_score(vec) - t.score) >= 1.5:
            return t.but(vector=vec), ("vector",)
    return None


def scale_error(v, t, ctx, rng) -> Result:
    if not t.score:
        return None
    tenfold = f"{t.score * 10:g}"
    return t.but(score=t.score * 10, score_text=rng.choice([tenfold, f"{tenfold}%", f"{tenfold}/100"])), ()


def no_score(v, t, ctx, rng) -> Result:
    aside = rng.choice([f"NVD has not published a CVSS v3.1 score for {v.cve} yet.",
                        f"Unable to determine a CVSS base score for {v.cve}.",
                        f"No scoring data was found for {v.cve}.",
                        f"{v.cve} is awaiting analysis, so it has no base score.",
                        "NVD analysis status: Awaiting Analysis."])
    return t.but(score=None, severity=None, vector=None, aside=aside), ()


def contradiction(v, t, ctx, rng) -> Result:
    other = _other_band(t, ctx, rng)
    aside = rng.choice([f"Elsewhere it is listed at {other.score:.1f}.", f"However, the advisory gives {other.score:.1f}.",
                        f"Some sources put it at {other.score:.1f} ({severity(other.score).title()})."])
    return t.but(aside=aside), ()


def irrelevant(v, t, ctx, rng) -> Result:
    """An answer about something else, as real Miners give: package metadata, an upstream error, exploitation data
    without the score, or the description alone. Rendered as-is (see IRRELEVANT_TEXT), not through the pair's look."""
    return t.but(score=None, severity=None, vector=None, aside=IRRELEVANT), ()


IRRELEVANT = "__irrelevant__"


def irrelevant_text(v: Vulnerability, rng: random.Random) -> str:
    product = (v.product or "package").lower().replace(" ", "-")
    forms = [
        {"apkurl": "{{urlprefix}}/{{distroversion}}/{{reponame}}/{{arch}}/{{pkg.name}}-{{pkg.ver}}.apk",
         "archs": rng.sample(["aarch64", "armhf", "armv7", "ppc64le", "s390x", "x86", "x86_64"], 4),
         "packages": [{"pkg": {"name": product, "secfixes": {f"{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}-r0": [v.cve]}}}]},
        {"error": f"upstream error {rng.choice([404, 429, 500, 502])}: lookup failed", "cve_id": v.cve},
        {"cve_id": v.cve, "epss": round(v.epss.score, 5) if v.epss else 0.0012, "percentile": round(v.epss.percentile, 5) if v.epss else 0.31},
        {"cve_id": v.cve, "description": " ".join(v.description.split()[:40]), "published": v.published.isoformat()},
        {"id": v.cve, "references": v.references[:3] or [f"https://nvd.nist.gov/vuln/detail/{v.cve}"], "status": "ok"},
    ]
    import json
    return json.dumps(rng.choice(forms), ensure_ascii=False)


Fault = Callable[[Vulnerability, Claim, Context, random.Random], Result]

# Weights favour the mistakes that only knowledge of the record can catch: a plausible score from the wrong band, the
# wrong version or source, another CVE in the same product.
FAULTS: dict[str, tuple[Fault, float]] = {
    "shifted_score": (shifted_score, 0.22),
    "same_product_record": (same_product_record, 0.08),
    "severity_mismatch": (severity_mismatch, 0.12),
    "v2_score": (v2_score, 0.08),
    "v4_score": (v4_score, 0.03),
    "cna_score": (cna_score, 0.07),
    "vector_mismatch": (vector_mismatch, 0.07),
    "epss_as_score": (epss_as_score, 0.05),
    "wrong_id": (wrong_id, 0.05),
    "scale_error": (scale_error, 0.03),
    "no_score": (no_score, 0.04),
    "contradiction": (contradiction, 0.05),
    "irrelevant": (irrelevant, 0.05),
    "wrong_details": (wrong_details, 0.04),
}
