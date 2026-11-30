"""How a triage question is asked and how an answer is written.

An answer is rendered from a Claim: what it states. Both answers in a pair are rendered with the same Look (style,
field set, order, casing, number format), so the worse answer differs from the better one only in what it claims.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field, replace

from .model import Vulnerability


@dataclass(frozen=True)
class Claim:
    cve: str
    score: float | None
    version: str | None = "3.1"
    severity: str | None = None
    vector: str | None = None
    source: str | None = "NVD"
    summary: str | None = None
    # Extra text a fault adds: a second, contradicting score, or why no score is given.
    aside: str | None = None
    score_text: str | None = None  # how the score is written when not a plain number (e.g. "98%")

    def but(self, **changes) -> Claim:
        return replace(self, **changes)


@dataclass(frozen=True)
class Look:
    style: str
    fields: tuple[str, ...]
    severity_case: str
    decimals: int
    seed: int
    extras: dict = field(default_factory=dict)


QUESTION_STYLES = ("id", "json", "score", "nvd", "described", "triage", "chat")
ANSWER_STYLES = ("json_min", "json_rich", "line", "prose", "bullets", "markdown", "report")
# A closing line an assistant-style report adds; the same one in both answers of a pair.
REPORT_CLOSERS = ("Prioritise remediation based on your exposure.", "Check whether an affected version is deployed before acting.",
                  "Apply the vendor's fix where one is available.", "Re-check NVD before filing, as scores can be revised.")
OPTIONAL_FIELDS = ("severity", "version", "vector", "source", "summary")


def short_summary(v: Vulnerability, words: int = 36) -> str:
    parts = v.description.split()
    return " ".join(parts[:words]) + ("…" if len(parts) > words else "")


def question(v: Vulnerability, style: str, rng: random.Random) -> str:
    product = f" ({v.vendor} {v.product})" if v.vendor and v.product and rng.random() < 0.5 else ""
    match style:
        case "id":
            # The request's one parameter; a bare ID is shorter than the 16 characters the evaluation pool accepts.
            return rng.choice([f"cve_id: {v.cve}", f"CVE ID: {v.cve}", f"{v.cve} CVSS v3.1"])
        case "json":
            return json.dumps({"cve_id": v.cve})
        case "score":
            return rng.choice([f"What is the CVSS v3.1 base score of {v.cve}?", f"CVSS v3.1 base score for {v.cve}?",
                               f"How severe is {v.cve}? Give its CVSS v3.1 base score."])
        case "nvd":
            return rng.choice([f"Look up the NVD primary CVSS v3.1 base score for {v.cve}{product}.",
                               f"Report the NVD CVSS v3.1 base score of {v.cve}{product}, from NVD's own analysis."])
        case "described":
            return f"{v.cve}{product}: {short_summary(v)} What is its CVSS v3.1 base score?"
        case "triage":
            return rng.choice([f"Triage {v.cve}{product}: give its CVSS v3.1 base score and severity.",
                               f"We found {v.cve}{product} on a production host. What is its CVSS v3.1 base score?"])
        case "chat":
            return rng.choice([f"Can you tell me how bad {v.cve}{product} is? I need the CVSS v3.1 base score for our report.",
                               f"Our scanner flagged {v.cve}{product}. What's the official CVSS base score?",
                               f"hey, what's the cvss score for {v.cve.lower()}?",
                               f"Quick check: NVD base score for {v.cve}?"])
    raise ValueError(style)


def neutral_note(v: Vulnerability, rng: random.Random, score: float | None = None) -> str:
    """A true statement either answer may carry. It uses the same constructions as the faults' asides ("the advisory
    gives", "listed at", "some sources put it at", "analysis"), with numbers that agree with the record, so a wrong answer
    is told apart by what its numbers say, never by its wording."""
    options = [f"Published {v.published.isoformat()}.", "Elsewhere, vendors may publish scores of their own.",
               "However, exploitation status is tracked separately, in CISA's KEV catalog.",
               "NVD analysis status: Analyzed."]
    if score is not None:
        options += [f"NVD lists it at {score:.1f}.", f"The advisory gives the same score, {score:.1f}.",
                    f"Some sources put it at {score:.1f} as well."]
    if v.epss:
        options.append(f"EPSS: {v.epss.score:.4f} ({v.epss.percentile:.0%} percentile) as of {v.epss.scored_on.isoformat()}.")
    options.append(f"CISA KEV lists it since {v.kev.date_added.isoformat()}." if v.kev else "It is not in CISA's KEV catalog.")
    return rng.choice(options)


def other_scores(v: Vulnerability, score: float | None) -> list[dict]:
    """The record's other published scores, each labelled with its version and scorer, as many tools list them beside
    the base score. Shown in both answers of a pair, so a v2 or v4 vector is never a tell by itself: what counts is
    which number the answer gives as the base score."""
    out = []
    for c in v.cvss:
        if c.version in ("2.0", "4.0") or (c.source_type == "Secondary" and c.base_score != score):
            out.append({"version": c.version, "score": c.base_score, "vector": c.vector,
                        "by": "NVD" if c.source_type == "Primary" else (v.vendor or "the CNA")})
    return out[:2]


def look(rng: random.Random, v: Vulnerability, score: float | None = None) -> Look:
    style = rng.choice(ANSWER_STYLES)
    fields = tuple(f for f in OPTIONAL_FIELDS if rng.random() < {"severity": 0.7, "version": 0.6, "vector": 0.4,
                                                                  "source": 0.5, "summary": 0.35}[f])
    if style == "json_min":
        fields = ()
    extras: dict = {"note": neutral_note(v, rng, score)} if rng.random() < 0.4 else {}
    if style != "json_min" and (others := other_scores(v, score)) and rng.random() < 0.35:
        extras["others"] = others
    return Look(style=style, fields=fields, severity_case=rng.choice(["upper", "title"]), decimals=rng.choice([1, 1, 1, 2]),
                seed=rng.randrange(1 << 30), extras=extras)


def _num(score: float, decimals: int) -> str:
    return f"{score:.{decimals}f}"


def _sev(sev: str | None, case: str) -> str | None:
    return None if sev is None else (sev.upper() if case == "upper" else sev.title())


def answer(c: Claim, lk: Look) -> str:
    rng = random.Random(lk.seed)
    score = c.score_text or (None if c.score is None else _num(c.score, lk.decimals))
    sev = _sev(c.severity, lk.severity_case) if "severity" in lk.fields else None
    vec = c.vector if "vector" in lk.fields else None
    ver = c.version if "version" in lk.fields else None
    src = c.source if "source" in lk.fields else None
    summ = c.summary if "summary" in lk.fields else None
    notes = " ".join(n for n in (c.aside, lk.extras.get("note")) if n) or None

    if lk.style in ("json_min", "json_rich"):
        body: dict = {"cve_id": c.cve, "cvss_base_score": None if score is None else (score if c.score_text else float(score))}
        if lk.style == "json_rich":
            for key, value in (("severity", sev), ("cvss_version", ver), ("vector", vec), ("source", src), ("summary", summ)):
                if value is not None:
                    body[key] = value
        if lk.extras.get("others"):
            body["other_scores"] = [{"cvss_version": o["version"], "score": o["score"], "by": o["by"]} for o in lk.extras["others"]]
        if notes:
            body["note"] = notes
        return json.dumps(body, ensure_ascii=False)

    if score is None:
        lead = c.aside or f"No CVSS v3.1 base score is available for {c.cve}."
        extra = lk.extras.get("note")  # the claim's aside is already the lead
    else:
        extra = notes
        version_text = f"CVSS v{ver}" if ver else "CVSS"
        sev_text = f" ({sev})" if sev else ""
        src_text = f" according to {src}" if src else ""
        lead = {
            "line": f"{c.cve}: {version_text} base score {score}{sev_text}",
            "prose": f"{c.cve} has a {version_text} base score of {score}{sev_text}{src_text}.",
            "bullets": f"- CVE: {c.cve}\n- {version_text} base score: {score}" + (f"\n- Severity: {sev}" if sev else ""),
            "markdown": (f"**{c.cve}** has a {version_text} base score of **{score}**{sev_text}{src_text}." if lk.seed % 2 else
                         f"## {c.cve}\n\n**{version_text} base score:** {score}{sev_text}"),
            "report": (f"{summ} " if summ else "") + (f"{src} rates {c.cve} at" if src else f"{c.cve} is rated")
                      + f" {score}{sev_text} on {version_text}.",
        }[lk.style]
    if extra:
        lead += {"bullets": "\n- Note: ", "markdown": "\n\n_Note:_ "}.get(lk.style, " ") + extra
    tail: list[str] = []
    if lk.extras.get("others"):
        listed = "; ".join(f"CVSS v{o['version']} {o['score']:.1f} from {o['by']} ({o['vector']})" for o in lk.extras["others"])
        tail.append({"bullets": f"- Other scores: {listed}", "markdown": f"- **Other scores:** {listed}"}.get(lk.style, f"Other scores: {listed}."))
    if lk.style == "bullets":
        tail += [f"- Vector: {vec}"] if vec else []
        tail += [f"- Source: {src}"] if src and score is not None else []
        tail += [f"- Summary: {summ}"] if summ else []
        return "\n".join([lead, *tail])
    if lk.style == "markdown":
        tail += [f"- **Vector:** `{vec}`"] if vec else []
        tail += [f"- **Source:** {src}"] if src and score is not None else []
        tail += [f"- **Summary:** {summ}"] if summ else []
        return lead + ("\n\n" + "\n".join(tail) if tail else "")
    if vec:
        tail.append(rng.choice([f"Vector: {vec}.", f"Vector string {vec}."]))
    if summ and not (lk.style == "report" and score is not None):
        tail.append(summ)
    if lk.style == "report":
        tail.append(random.Random(lk.seed + 1).choice(REPORT_CLOSERS))
    return " ".join([lead, *tail])
