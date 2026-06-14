from app import cvss


def test_known_critical_vector_scores_9_8() -> None:
    score = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8
    assert cvss.severity_for_score(score) == "critical"


def test_scope_changed_vector() -> None:
    # Example from the CVSS v3.1 spec (CVE-2014-0160-style scope change).
    score = cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert score == 6.1
    assert cvss.severity_for_score(score) == "medium"


def test_low_severity_vector() -> None:
    score = cvss.base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert score is not None
    assert 0.1 <= score < 4.0
    assert cvss.severity_for_score(score) == "low"


def test_invalid_vector_returns_none() -> None:
    assert cvss.base_score("not-a-vector") is None
    assert cvss.severity_for_vector("CVSS:3.1/AV:N") is None
