"""Валідація відповіді NVD API та застосування правила варіанта."""

from __future__ import annotations

import math
from typing import Any

MIN_SCORE: float = 0.0
MAX_SCORE: float = 10.0
MAX_VULNERABILITIES: int = 1
EXPECTED_CVSS_VERSION: str = "3.1"

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {
        "threshold": 7.0,
        "field": "confidentialityImpact",
        "expected": "HIGH",
    },
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {
        "threshold": 6.0,
        "field": "confidentialityImpact",
        "expected": "LOW",
    },
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_FIELD_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _empty_internal_record(
    cve_id: str,
    vuln_status: str | None,
    description: str | None,
) -> dict[str, Any]:
    """Повертає внутрішній запис без оцінки CVSS."""
    return {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "description": description,
        "has_cvss": False,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    """Повертає перший непорожній англійський опис або None."""
    if "descriptions" not in cve_obj:
        return None
    descriptions = cve_obj["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле 'descriptions' має бути списком.")

    selected: str | None = None
    for entry in descriptions:
        if not isinstance(entry, dict):
            raise ValueError("Елемент 'descriptions' має бути словником.")
        lang = entry.get("lang")
        value = entry.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Поля 'lang' та 'value' мають бути рядками.")
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _validate_optional_nonempty_str(
    container: dict[str, Any],
    key: str,
) -> str | None:
    """Перевіряє необов'язкове текстове поле на непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле '{key}' має бути непорожнім рядком.")
    return value


def _extract_cve_object(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє верхній рівень відповіді NVD та повертає словник cve."""
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD має бути JSON-об'єктом.")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("Відповідь NVD має містити список 'vulnerabilities'.")
    if len(vulnerabilities) > MAX_VULNERABILITIES:
        raise ValueError("Очікується 0 або 1 елемент у 'vulnerabilities'.")
    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("Запис вразливості має містити словник 'cve'.")

    cve_obj: dict[str, Any] = item["cve"]
    if cve_obj.get("id") != cve_id:
        raise ValueError("Ідентифікатор 'cve.id' не збігається із запитаним.")
    return cve_obj


def _extract_v31_metrics(cve_obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Перевіряє та повертає список оцінок cvssMetricV31."""
    if "metrics" not in cve_obj:
        return []
    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле 'metrics' має бути словником.")
    if "cvssMetricV31" not in metrics:
        return []
    v31_metrics = metrics["cvssMetricV31"]
    if not isinstance(v31_metrics, list):
        raise ValueError("Поле 'cvssMetricV31' має бути списком.")
    for metric in v31_metrics:
        if not isinstance(metric, dict):
            raise ValueError("Елемент 'cvssMetricV31' має бути словником.")
    return v31_metrics


def _parse_selected_metric(selected_metric: dict[str, Any]) -> dict[str, Any]:
    """Валідує поля вибраної оцінки CVSS v3.1."""
    cvss_data = selected_metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("У вибраній оцінці відсутній словник 'cvssData'.")

    raw_score = cvss_data.get("baseScore")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        raise ValueError("Поле 'baseScore' має бути числом.")
    if not math.isfinite(raw_score) or not (
        MIN_SCORE <= raw_score <= MAX_SCORE
    ):
        raise ValueError("Поле 'baseScore' має бути в межах 0..10.")

    cvss_version = _validate_optional_nonempty_str(cvss_data, "version")
    if cvss_version is not None and cvss_version != EXPECTED_CVSS_VERSION:
        raise ValueError("Поле 'cvssData.version' має дорівнювати '3.1'.")

    return {
        "cvss_version": cvss_version,
        "score": float(raw_score),
        "score_source": _validate_optional_nonempty_str(
            selected_metric,
            "source",
        ),
        "vector": _validate_optional_nonempty_str(cvss_data, "vectorString"),
        "cvss_data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній словник запису або None.

    Структура внутрішнього словника:
    cve_id, vuln_status, description, has_cvss, cvss_version, score,
    score_source, vector, cvss_data.
    """
    cve_obj = _extract_cve_object(payload, cve_id)
    if cve_obj is None:
        return None

    vuln_status = _validate_optional_nonempty_str(cve_obj, "vulnStatus")
    description = _extract_english_description(cve_obj)
    if vuln_status is None or vuln_status == "Rejected":
        return _empty_internal_record(cve_id, vuln_status, description)

    v31_metrics = _extract_v31_metrics(cve_obj)
    if not v31_metrics:
        return _empty_internal_record(cve_id, vuln_status, description)

    selected_metric = next(
        (m for m in v31_metrics if m.get("type") == "Primary"),
        v31_metrics[0],
    )
    parsed = _parse_selected_metric(selected_metric)
    return {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "description": description,
        "has_cvss": True,
        **parsed,
    }


def _base_report(
    cve_id: str,
    variant: int,
    rule: dict[str, Any],
    decision: str,
) -> dict[str, Any]:
    """Формує базовий словник звіту з null-полями запису."""
    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": decision,
    }


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Застосовує правило варіанта до внутрішнього запису та повертає звіт."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")

    rule = dict(VARIANT_RULES[variant])
    if record is None:
        return _base_report(cve_id, variant, rule, "not_found")

    vuln_status = record["vuln_status"]
    description = record["description"]
    if vuln_status == "Rejected":
        report = _base_report(cve_id, variant, rule, "rejected")
        report["description"] = description
        report["vuln_status"] = vuln_status
        return report

    if vuln_status is None or not record["has_cvss"]:
        report = _base_report(cve_id, variant, rule, "insufficient_data")
        report["description"] = description
        report["vuln_status"] = vuln_status
        return report

    cvss_data = record["cvss_data"]
    if not isinstance(cvss_data, dict):
        raise ValueError("Некоректний словник 'cvss_data' у записі.")

    field_name: str = rule["field"]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": record["cvss_version"],
        "score": record["score"],
        "score_source": record["score_source"],
        "vector": record["vector"],
        "rule": rule,
        "observed": None,
        "decision": "insufficient_data",
    }
    if field_name not in cvss_data:
        return report

    observed_value = cvss_data[field_name]
    if (
        not isinstance(observed_value, str)
        or observed_value not in ALLOWED_FIELD_VALUES[field_name]
    ):
        raise ValueError(f"Недопустиме значення поля '{field_name}'.")

    is_match = (
        record["score"] >= rule["threshold"]
        and observed_value == rule["expected"]
    )
    report["observed"] = observed_value
    report["decision"] = "review" if is_match else "other"
    return report
