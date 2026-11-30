import pytest

from assay.domains.vuln_triage.cvss import base_score, roundup, severity

# Reference vectors with the base scores NVD publishes for them.
CASES = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # CVE-2021-44228, Log4Shell
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # typical reflected XSS
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),  # typical remote DoS
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),  # typical local privilege escalation
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
]


@pytest.mark.parametrize(("vector", "score"), CASES)
def test_base_scores_match_published_values(vector, score):
    assert base_score(vector) == score


def test_roundup_follows_the_specification():
    assert roundup(4.02) == 4.1 and roundup(4.0) == 4.0 and roundup(4.000000000001) == 4.0


def test_severity_bands():
    assert [severity(s) for s in (0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == \
        ["NONE", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def test_a_v2_vector_is_refused():
    with pytest.raises(ValueError):
        base_score("AV:N/AC:M/Au:N/C:C/I:C/A:C")
