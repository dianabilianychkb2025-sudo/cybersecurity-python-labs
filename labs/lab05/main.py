"""CLI-точка входу та пайплайн лабораторної роботи №5."""

import argparse
import json
import sys
from pathlib import Path

from shared.student import VARIANT_NUMBER

from labs.lab05.analysis import (
    CalculationError,
    analyze_records,
    clean_records,
)
from labs.lab05.parsing import PageStructureError, parse_page

VARIANT_THRESHOLDS: dict[int, float] = {
    1: 1000,
    2: 20000,
    3: 500,
    4: 5000,
    5: 50,
    6: 20000,
    7: 24,
    8: 500,
    9: 15,
    10: 20,
    11: 50,
    12: 35,
    13: 400,
    14: 30,
    15: 500,
}


class PipelineError(Exception):
    """Контрольована помилка виконання лабораторної роботи."""


def get_variant_config() -> tuple[int, float]:
    """Повертає номер варіанта та поріг T зі shared/student.py."""
    variant = int(VARIANT_NUMBER)
    if variant not in VARIANT_THRESHOLDS:
        raise PipelineError(
            f"Невідомий номер варіанта у shared/student.py: {variant}",
        )
    return variant, VARIANT_THRESHOLDS[variant]


def _read_utf8_file(path: Path) -> str:
    if not path.is_file():
        raise PipelineError(f"Відсутній вхідний файл: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise PipelineError(
            f"Неправильне кодування UTF-8 у файлі: {path}",
        ) from exc
    except OSError as exc:
        raise PipelineError(
            f"Не вдалося прочитати файл {path}: {exc}",
        ) from exc


def _validate_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            raise PipelineError(
                f"Шлях призначення не є каталогом: {output_dir}",
            )
        if any(output_dir.iterdir()):
            raise PipelineError(
                f"Каталог результатів непорожній: {output_dir}",
            )


def run_pipeline(input_dir: Path, output_dir: Path) -> dict[str, object]:
    """Виконує повний цикл розбору, очищення, аналізу та запису файлів."""
    variant, threshold = get_variant_config()
    _validate_output_dir(output_dir)

    page_1_path = input_dir / "page_1.html"
    page_2_path = input_dir / "page_2.html"

    html_1 = _read_utf8_file(page_1_path)
    html_2 = _read_utf8_file(page_2_path)

    try:
        raw_records = parse_page(html_1, "page_1.html") + parse_page(
            html_2,
            "page_2.html",
        )
        clean_df, rejected_df, quality = clean_records(raw_records)
        if clean_df.empty:
            raise PipelineError(
                "Після очищення не залишилося жодного придатного запису",
            )
        analysis = analyze_records(
            clean_df,
            threshold=threshold,
            variant=variant,
            quality=quality,
        )
    except (PageStructureError, CalculationError) as exc:
        raise PipelineError(str(exc)) from exc

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean_df.to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8",
        )
        rejected_df.to_csv(
            output_dir / "rejected.csv",
            index=False,
            encoding="utf-8",
        )
        analysis["group_summary_df"].to_csv(
            output_dir / "group_summary.csv",
            index=False,
            encoding="utf-8",
        )

        summary_payload = {
            "variant": analysis["variant"],
            "threshold": analysis["threshold"],
            "quality": analysis["quality"],
            "numpy_summary": analysis["numpy_summary"],
            "correlation": analysis["correlation"],
        }
        summary_text = json.dumps(
            summary_payload,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        (output_dir / "summary.json").write_text(
            summary_text + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise PipelineError(
            f"Помилка запису до каталогу {output_dir}: {exc}",
        ) from exc

    return {
        "variant": summary_payload["variant"],
        "threshold": summary_payload["threshold"],
        "quality": summary_payload["quality"],
        "numpy_summary": summary_payload["numpy_summary"],
        "correlation": summary_payload["correlation"],
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Парсинг та аналіз даних лабораторної роботи №5",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="Каталог із page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Новий або порожній каталог для результатів",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Обробляє аргументи командного рядка та запускає пайплайн."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        run_pipeline(args.input_dir, args.output_dir)
    except PipelineError as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1
    print(f"Успішно сформовано результати у каталозі: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
