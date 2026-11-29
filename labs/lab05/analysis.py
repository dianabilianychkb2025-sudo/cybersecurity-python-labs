"""Очищення та статистичний аналіз записів лабораторної роботи №5."""

import math
from datetime import date

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
MISSING_Y_TOKENS = {"", "-", "\u2014", "\u2013"}
ISO_DATE_LEN = 10
MIN_UNIQUE_VALUES = 2
MIN_PEARSON_PAIRS = 3

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
CLEAN_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class CalculationError(ValueError):
    """Помилка числових або статистичних обчислень."""


def _is_valid_iso_date(value: str) -> bool:
    if len(value) != ISO_DATE_LEN or value[4] != "-" or value[7] != "-":
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _parse_non_negative_float(raw_text: str) -> float | None:
    normalized = raw_text.strip().replace(",", ".")
    if not normalized:
        return None
    try:
        val = float(normalized)
    except ValueError:
        return None
    if not math.isfinite(val) or val < 0.0:
        return None
    return val


def _validate_single_row(
    row: dict[str, object],
) -> tuple[str | None, dict[str, object] | None]:
    record_id = str(row.get("record_id") or "").strip()
    observed_at = str(row.get("observed_at") or "").strip()
    group = str(row.get("group") or "").strip()
    x_raw = str(row.get("x") or "").strip()
    y_raw = str(row.get("y") or "").strip()

    if not record_id:
        return "missing record_id", None
    if not _is_valid_iso_date(observed_at):
        return "invalid observed_at date", None
    if group not in ALLOWED_GROUPS:
        return "invalid group", None

    x_num = _parse_non_negative_float(x_raw)
    if x_num is None:
        return "invalid or negative x", None

    if y_raw in MISSING_Y_TOKENS:
        y_num = float("nan")
    else:
        parsed_y = _parse_non_negative_float(y_raw)
        if parsed_y is None:
            return "invalid or negative y", None
        y_num = parsed_y

    cleaned_row: dict[str, object] = {
        "source_file": str(row.get("source_file") or ""),
        "card_index": int(row.get("card_index") or 0),
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": float(x_num),
        "y": float(y_num),
    }
    return None, cleaned_row


def clean_records(
    raw_records: list[dict[str, object]],
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищає первинні записи та повертає clean, rejected і метрики."""
    raw_count = len(raw_records)
    raw_df = (
        pd.DataFrame(raw_records, columns=RAW_COLUMNS)
        if raw_records
        else pd.DataFrame(columns=RAW_COLUMNS)
    )

    valid_rows: list[dict[str, object]] = []
    rejected_rows: list[dict[str, object]] = []

    for row in raw_df.to_dict(orient="records"):
        reason, cleaned_row = _validate_single_row(row)
        if reason is not None:
            rej_row = {col: row.get(col, "") for col in RAW_COLUMNS}
            rej_row["reason"] = reason
            rejected_rows.append(rej_row)
        elif cleaned_row is not None:
            valid_rows.append(cleaned_row)

    rejected_df = (
        pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)
        if rejected_rows
        else pd.DataFrame(columns=REJECTED_COLUMNS)
    )
    rejected_count = len(rejected_df)

    if valid_rows:
        valid_df = pd.DataFrame(valid_rows, columns=CLEAN_COLUMNS)
        before_dedup = len(valid_df)
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"],
            keep="first",
        ).reset_index(drop=True)
        duplicate_count = before_dedup - len(clean_df)
    else:
        clean_df = pd.DataFrame(columns=CLEAN_COLUMNS)
        duplicate_count = 0

    clean_df["x"] = pd.to_numeric(clean_df["x"], errors="coerce")
    clean_df["y"] = pd.to_numeric(clean_df["y"], errors="coerce")

    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise CalculationError(
            "Порушено інваріант кількостей записів після очищення",
        )

    quality = {
        "raw_count": int(raw_count),
        "rejected_count": int(rejected_count),
        "duplicate_count": int(duplicate_count),
        "clean_count": int(clean_count),
        "missing_y_count": int(missing_y_count),
    }
    return clean_df, rejected_df, quality


def _pearson_for_pair(
    x_series: pd.Series,
    y_series: pd.Series,
) -> dict[str, object]:
    mask = x_series.notna() & y_series.notna()
    pairs = int(mask.sum())
    if pairs < MIN_PEARSON_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}

    x_vals = x_series[mask].to_numpy(dtype=float)
    y_vals = y_series[mask].to_numpy(dtype=float)

    if (
        np.unique(x_vals).size < MIN_UNIQUE_VALUES
        or np.unique(y_vals).size < MIN_UNIQUE_VALUES
    ):
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    res = pearsonr(x_vals, y_vals)
    r_val = float(res.statistic)
    if not math.isfinite(r_val):
        raise CalculationError(
            "Коефіцієнт кореляції Пірсона не є скінченним числом",
        )

    return {"pairs": pairs, "r": r_val, "status": "ok"}


def _build_group_summary(
    clean_df: pd.DataFrame,
    threshold: float,
) -> tuple[pd.DataFrame, dict[str, dict[str, object]]]:
    group_rows: list[dict[str, object]] = []
    by_group_corr: dict[str, dict[str, object]] = {}

    if not clean_df.empty:
        for grp_name, grp_df in clean_df.groupby("group", sort=True):
            grp_str = str(grp_name)
            rows_cnt = int(len(grp_df))
            known_s = grp_df["y"].dropna()
            known_cnt = int(len(known_s))
            missing_cnt = int(grp_df["y"].isna().sum())

            if known_cnt > 0:
                mean_g = float(np.mean(known_s.to_numpy(dtype=float)))
                median_g = float(np.median(known_s.to_numpy(dtype=float)))
                above_cnt = int((known_s >= threshold).sum())
            else:
                mean_g = None
                median_g = None
                above_cnt = 0

            group_rows.append(
                {
                    "group": grp_str,
                    "rows": rows_cnt,
                    "known_y": known_cnt,
                    "missing_y": missing_cnt,
                    "mean_y": mean_g,
                    "median_y": median_g,
                    "above_count": above_cnt,
                },
            )
            by_group_corr[grp_str] = _pearson_for_pair(
                grp_df["x"],
                grp_df["y"],
            )

    group_summary_df = (
        pd.DataFrame(group_rows, columns=SUMMARY_COLUMNS)
        .sort_values("group", ascending=True)
        .reset_index(drop=True)
        if group_rows
        else pd.DataFrame(columns=SUMMARY_COLUMNS)
    )
    return group_summary_df, by_group_corr


def analyze_records(
    clean_df: pd.DataFrame,
    threshold: float,
    variant: int,
    quality: dict[str, int] | None = None,
) -> dict[str, object]:
    """Будує зведення по групах, метрики NumPy і кореляцію Пірсона."""
    group_summary_df, by_group_corr = _build_group_summary(clean_df, threshold)

    known_all = (
        clean_df["y"].dropna().to_numpy(dtype=float)
        if not clean_df.empty
        else np.array([], dtype=float)
    )
    if known_all.size > 0:
        overall_mean = float(np.mean(known_all))
        overall_std = float(np.std(known_all, ddof=0))
        if not math.isfinite(overall_mean) or not math.isfinite(overall_std):
            raise CalculationError(
                "Середнє або стандартне відхилення не є скінченними числами",
            )
        numpy_summary: dict[str, float | None] = {
            "mean_y": overall_mean,
            "std_y": overall_std,
        }
    else:
        numpy_summary = {"mean_y": None, "std_y": None}

    overall_corr = (
        _pearson_for_pair(clean_df["x"], clean_df["y"])
        if not clean_df.empty
        else {"pairs": 0, "r": None, "status": "insufficient_data"}
    )

    resolved_quality = (
        quality
        if quality is not None
        else {
            "raw_count": int(len(clean_df)),
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": int(len(clean_df)),
            "missing_y_count": int(clean_df["y"].isna().sum())
            if not clean_df.empty
            else 0,
        }
    )

    return {
        "variant": int(variant),
        "threshold": threshold,
        "quality": resolved_quality,
        "group_summary_df": group_summary_df,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }
