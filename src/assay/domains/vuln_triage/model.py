"""The facts a triage answer is judged against, one record per CVE, as published by its sources on a stated date."""
from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Cvss(BaseModel):
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    base_score: float = Field(ge=0, le=10)
    severity: Severity
    vector: str
    # Who scored it: NVD's own analysis ("Primary") or the CNA that published the CVE ("Secondary").
    source_type: Literal["Primary", "Secondary"]


class Kev(BaseModel):
    """CISA's Known Exploited Vulnerabilities catalog entry: listing means exploitation in the wild is confirmed."""
    date_added: date
    due_date: date
    ransomware: Literal["Known", "Unknown"]
    required_action: str
    vulnerability_name: str


class Epss(BaseModel):
    """FIRST EPSS: the modelled probability of exploitation activity in the next 30 days, and its percentile."""
    score: float = Field(ge=0, le=1)
    percentile: float = Field(ge=0, le=1)
    scored_on: date


class Vulnerability(BaseModel):
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    published: date
    description: str
    vendor: str | None
    product: str | None
    cwes: list[str]
    cvss: list[Cvss]
    kev: Kev | None
    epss: Epss | None
    references: list[str]

    def primary_cvss(self) -> Cvss | None:
        """The score most answers quote: CVSS v3.x when there is one (NVD's own before the CNA's), else what exists."""
        order = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
        ranked = sorted(self.cvss, key=lambda c: (order[c.version], c.source_type != "Primary"))
        return next((c for c in ranked if c.version != "4.0"), ranked[0] if ranked else None)
