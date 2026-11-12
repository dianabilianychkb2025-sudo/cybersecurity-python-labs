"""Тести аналізу даних та правила варіанта 5."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from labs.lab04 import analysis

VARIANT: int = 5
CVE_ID: str = "CVE-2099-10001"
THRESHOLD: float = 7.0
SAMPLE_SCORE: float = 9.8
PRIMARY_SCORE: float = 9.8
FIRST_SECONDARY_SCORE: float = 5.3


@pytest.mark.parametrize(
    ("score", "impact", "expected_decision"),
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant_5_threshold_and_impact(
    sample_payload: dict[str, Any],
    score: float,
    impact: str,
    expected_decision: str,
) -> None:
    """Перевіряє межу порога 7.0 і значення confidentialityImpact."""
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["confidentialityImpact"] = impact

    snapshot = copy.deepcopy(sample_payload)
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert sample_payload == snapshot
    assert report["decision"] == expected_decision
    assert report["observed"] == impact
    assert report["rule"] == {
        "threshold": THRESHOLD,
        "field": "confidentialityImpact",
        "expected": "HIGH",
    }


def test_record_not_found() -> None:
    """Порожній список vulnerabilities формує стан not_found."""
    payload: dict[str, Any] = {
        "startIndex": 0,
        "totalResults": 0,
        "vulnerabilities": [],
    }
    record = analysis.extract_record(payload, CVE_ID)
    assert record is None

    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report == {
        "cve_id": CVE_ID,
        "variant": VARIANT,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": THRESHOLD,
            "field": "confidentialityImpact",
            "expected": "HIGH",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_status_ignores_scores(
    sample_payload: dict[str, Any],
) -> None:
    """Статус Rejected формує decision='rejected' без аналізу оцінок."""
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert (
        report["description"]
        == "Synthetic vulnerability for offline API testing."
    )
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_vuln_status_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутній vulnStatus формує insufficient_data без аналізу оцінок."""
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_metrics_or_target_field_returns_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутність оцінок v3.1 або поля варіанта дає insufficient_data."""
    no_metrics = copy.deepcopy(sample_payload)
    del no_metrics["vulnerabilities"][0]["cve"]["metrics"]
    rec1 = analysis.extract_record(no_metrics, CVE_ID)
    rep1 = analysis.build_report(rec1, CVE_ID, VARIANT)
    assert rep1["decision"] == "insufficient_data"
    assert rep1["score"] is None
    assert rep1["observed"] is None

    no_field = copy.deepcopy(sample_payload)
    del no_field["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["confidentialityImpact"]
    rec2 = analysis.extract_record(no_field, CVE_ID)
    rep2 = analysis.build_report(rec2, CVE_ID, VARIANT)
    assert rep2["decision"] == "insufficient_data"
    assert rep2["score"] == SAMPLE_SCORE
    assert rep2["observed"] is None


@pytest.mark.parametrize(
    "bad_impact",
    [None, 123, True, "CRITICAL", "high", ""],
)
def test_invalid_target_field_raises_value_error(
    sample_payload: dict[str, Any],
    bad_impact: Any,
) -> None:
    """Некоректний тип або значення поля варіанта викликає ValueError."""
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["confidentialityImpact"] = bad_impact

    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "bad_score",
    ["9.8", True, False, -0.1, 10.1, float("nan"), float("inf")],
)
def test_invalid_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    """Нечислове, булеве або позадіапазонне baseScore викликає ValueError."""
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_primary_metric_priority_over_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перша оцінка Primary має пріоритет над попередньою Secondary."""
    secondary_metric = {
        "source": "secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": (
                "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:NONE/I:NONE/A:NONE"
            ),
            "confidentialityImpact": "NONE",
            "baseScore": 2.0,
        },
    }
    metrics_list = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ]
    metrics_list.insert(0, secondary_metric)

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == PRIMARY_SCORE
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_first_metric_used_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """За відсутності Primary обирається перша оцінка cvssMetricV31."""
    first = {
        "source": "first@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "confidentialityImpact": "LOW",
            "baseScore": FIRST_SECONDARY_SCORE,
        },
    }
    second = {
        "source": "second@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "confidentialityImpact": "HIGH",
            "baseScore": PRIMARY_SCORE,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first,
        second,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == FIRST_SECONDARY_SCORE
    assert report["score_source"] == "first@example.org"
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"
