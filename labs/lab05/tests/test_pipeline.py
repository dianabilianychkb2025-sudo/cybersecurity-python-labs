"""Тести для перевірки парсингу, очищення та аналізу варіанта 5."""

from pathlib import Path

import numpy as np
import pytest

from labs.lab05.analysis import analyze_records, clean_records
from labs.lab05.main import run_pipeline
from labs.lab05.parsing import parse_page

EXPECTED_RAW_COUNT = 40
EXPECTED_REJECTED_COUNT = 4
EXPECTED_DUPLICATE_COUNT = 2
EXPECTED_CLEAN_COUNT = 34
EXPECTED_MISSING_Y_COUNT = 2
EXPECTED_CORR_PAIRS = 32
EXPECTED_THRESHOLD_SAMPLE = 30
EXPECTED_THRESHOLD_V05 = 50
EXPECTED_MEAN_SAMPLE = 20.0
EXPECTED_MEDIAN_SAMPLE = 20.0
EXPECTED_STD_SAMPLE = 10.0
EXPECTED_ABOVE_SAMPLE = 1
EXPECTED_NEG_CORR = -1.0


def test_parse_page_container_and_outside_ignored() -> None:
    """Перевіряє розбір карток усередині main#measurements."""
    html = """
    <div class="outside">
      <article class="measurement" data-id="OUT-1">
        <span class="x">1</span><span class="y">10</span>
      </article>
    </div>
    <main id="measurements">
      <article class="measurement" data-id="V05-001">
        <time datetime="2026-05-01">2026-05-01</time>
        <span class="group">group-1</span>
        <span class="x">12,5</span>
        <span class="y">60,0</span>
      </article>
    </main>
    """
    rows = parse_page(html, "page_1.html")
    assert len(rows) == 1
    assert rows[0]["record_id"] == "V05-001"
    assert rows[0]["x"] == "12,5"
    assert rows[0]["y"] == "60,0"


def test_clean_records_comma_missing_y_and_invalid_y() -> None:
    """Перевіряє десяткову кому, пропуск y та відхилення некоректного y."""
    expected_clean = 2
    expected_rejected = 1
    expected_y = 52.5

    raw_rows = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V05-001",
            "observed_at": "2026-05-01",
            "group": "group-1",
            "x": "6,0",
            "y": "52,5",
        },
        {
            "source_file": "page_1.html",
            "card_index": 2,
            "record_id": "V05-002",
            "observed_at": "2026-05-02",
            "group": "group-1",
            "x": "3",
            "y": "",
        },
        {
            "source_file": "page_1.html",
            "card_index": 3,
            "record_id": "V05-003",
            "observed_at": "2026-05-03",
            "group": "group-1",
            "x": "4",
            "y": "abc",
        },
    ]
    cleaned, rejected, quality = clean_records(raw_rows)
    assert len(cleaned) == expected_clean
    assert len(rejected) == expected_rejected
    assert cleaned.iloc[0]["y"] == pytest.approx(expected_y)
    assert np.isnan(cleaned.iloc[1]["y"])
    assert quality["rejected_count"] == expected_rejected


def test_deduplicate_by_record_id_keeps_first() -> None:
    """Перевіряє збереження першої появи при дублікаті record_id."""
    expected_clean = 1
    expected_dups = 1

    raw_rows = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V05-010",
            "observed_at": "2026-05-01",
            "group": "group-2",
            "x": "10",
            "y": "55",
        },
        {
            "source_file": "page_2.html",
            "card_index": 1,
            "record_id": "V05-010",
            "observed_at": "2026-05-02",
            "group": "group-2",
            "x": "20",
            "y": "70",
        },
    ]
    cleaned, _, quality = clean_records(raw_rows)
    assert len(cleaned) == expected_clean
    assert cleaned.iloc[0]["source_file"] == "page_1.html"
    assert quality["duplicate_count"] == expected_dups


def test_sample_case_section_6_2() -> None:
    """Перевіряє контрольний приклад з методички."""
    expected_pairs = 2

    rows = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "S-1",
            "observed_at": "2026-05-01",
            "group": "group-1",
            "x": "1",
            "y": "10",
        },
        {
            "source_file": "page_1.html",
            "card_index": 2,
            "record_id": "S-2",
            "observed_at": "2026-05-02",
            "group": "group-1",
            "x": "2",
            "y": "",
        },
        {
            "source_file": "page_1.html",
            "card_index": 3,
            "record_id": "S-3",
            "observed_at": "2026-05-03",
            "group": "group-1",
            "x": "3",
            "y": "30",
        },
    ]
    cleaned, _, _ = clean_records(rows)
    summary = analyze_records(
        cleaned,
        threshold=EXPECTED_THRESHOLD_SAMPLE,
        variant=5,
    )
    grp_row = summary["group_summary_df"].iloc[0]
    assert grp_row["mean_y"] == pytest.approx(EXPECTED_MEAN_SAMPLE)
    assert grp_row["median_y"] == pytest.approx(EXPECTED_MEDIAN_SAMPLE)
    assert grp_row["above_count"] == EXPECTED_ABOVE_SAMPLE
    assert summary["numpy_summary"]["std_y"] == pytest.approx(
        EXPECTED_STD_SAMPLE,
    )
    assert summary["correlation"]["overall"] == {
        "pairs": expected_pairs,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_correlation() -> None:
    """Перевіряє обчислення від'ємної кореляції Пірсона."""
    pairs_xy = [(1, 3), (2, 2), (3, 1)]
    rows = [
        {
            "source_file": "page_1.html",
            "card_index": idx + 1,
            "record_id": f"N-{idx + 1}",
            "observed_at": f"2026-05-0{idx + 1}",
            "group": "group-1",
            "x": str(x_val),
            "y": str(y_val),
        }
        for idx, (x_val, y_val) in enumerate(pairs_xy)
    ]
    cleaned, _, _ = clean_records(rows)
    summary = analyze_records(
        cleaned,
        threshold=EXPECTED_THRESHOLD_V05,
        variant=5,
    )
    r_val = summary["correlation"]["overall"]["r"]
    assert summary["correlation"]["overall"]["status"] == "ok"
    assert r_val is not None and np.isclose(r_val, EXPECTED_NEG_CORR)


def test_full_variant_05_pipeline(tmp_path: Path) -> None:
    """Перевіряє повний пайплайн на даних 5-го варіанта."""
    input_dir = Path("labs/lab05/data/variant_05")
    out_dir = tmp_path / "run_01"
    summary = run_pipeline(input_dir=input_dir, output_dir=out_dir)
    q = summary["quality"]
    assert q["raw_count"] == EXPECTED_RAW_COUNT
    assert q["rejected_count"] == EXPECTED_REJECTED_COUNT
    assert q["duplicate_count"] == EXPECTED_DUPLICATE_COUNT
    assert q["clean_count"] == EXPECTED_CLEAN_COUNT
    assert q["missing_y_count"] == EXPECTED_MISSING_Y_COUNT
    assert summary["correlation"]["overall"]["pairs"] == EXPECTED_CORR_PAIRS
    assert (
        summary["correlation"]["by_group"]["group-4"]["status"]
        == "constant_input"
    )
