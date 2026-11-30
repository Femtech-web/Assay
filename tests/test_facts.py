import gzip
import json
from datetime import date

from assay.domains.vuln_triage.facts.parse import read_epss, read_kev, read_nvd_feed

# Small hand-made files in each source's real format; the identifiers are real, the values are fixtures.


def test_kev_entries_carry_dates_ransomware_and_names(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({"catalogVersion": "2026.11.25", "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 RCE",
         "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known",
         "requiredAction": "Apply updates per vendor instructions. ", "shortDescription": "x", "notes": "", "cwes": []},
        {"cveID": "CVE-2023-0001", "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "Widget bug",
         "dateAdded": "2023-01-02", "dueDate": "2023-01-23", "knownRansomwareCampaignUse": "Unknown",
         "requiredAction": "Patch.", "shortDescription": "y", "notes": "", "cwes": []},
    ]}))
    catalog, entries, names = read_kev(path)
    assert catalog == "2026.11.25"
    assert entries["CVE-2021-44228"].ransomware == "Known"
    assert entries["CVE-2021-44228"].date_added == date(2021, 12, 10)
    assert entries["CVE-2021-44228"].required_action == "Apply updates per vendor instructions."
    assert names["CVE-2023-0001"] == ("Acme", "Widget")


def test_epss_reads_the_model_and_score_date_from_the_first_line(tmp_path):
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(gzip.compress(b"#model_version:v2025.03.14,score_date:2026-11-25T12:55:00Z\n"
                                   b"cve,epss,percentile\nCVE-2021-44228,0.94358,0.99952\nCVE-2023-0001,0.00043,0.12\n"))
    model, scores = read_epss(path)
    assert model == "v2025.03.14"
    assert scores["CVE-2021-44228"].score == 0.94358
    assert scores["CVE-2023-0001"].scored_on == date(2026, 11, 25)


def _feed(tmp_path, *items):
    path = tmp_path / "nvd.json.gz"
    path.write_bytes(gzip.compress(json.dumps({"vulnerabilities": [{"cve": c} for c in items]}).encode()))
    return path


def test_nvd_keeps_every_scored_version_and_skips_unscored_or_rejected(tmp_path):
    scored = {
        "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features ..."}],
        "metrics": {
            "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                               "cvssData": {"version": "3.1", "baseScore": 10.0, "baseSeverity": "CRITICAL",
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
            "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "baseSeverity": "HIGH",
                              "cvssData": {"version": "2.0", "baseScore": 9.3, "vectorString": "AV:N/AC:M/Au:N/C:C/I:C/A:C"}}],
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "NVD-CWE-Other"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"}]}]}],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
    }
    unscored = {"id": "CVE-2026-0002", "published": "2026-01-01T00:00:00", "vulnStatus": "Awaiting Analysis",
                "descriptions": [{"lang": "en", "value": "Something."}], "metrics": {}}
    rejected = {**scored, "id": "CVE-2026-0003", "vulnStatus": "Rejected"}
    rows = list(read_nvd_feed(_feed(tmp_path, scored, unscored, rejected)))
    assert [r["cve"] for r in rows] == ["CVE-2021-44228"]
    row = rows[0]
    assert [(c.version, c.base_score, c.severity) for c in row["cvss"]] == [("3.1", 10.0, "CRITICAL"), ("2.0", 9.3, "HIGH")]
    assert row["cwes"] == ["CWE-502"]
    assert row["cpe"] == ("apache", "log4j")
