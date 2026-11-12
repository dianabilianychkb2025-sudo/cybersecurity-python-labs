"""Інтерфейс командного рядка для аналізу запису вразливості NVD CVE."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests
from shared.student import VARIANT_NUMBER

from labs.lab04 import analysis, api_client

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
MIN_VARIANT: int = 1
MAX_VARIANT: int = 15
EXIT_SUCCESS: int = 0
EXIT_DATA_ERROR: int = 1
EXIT_ARG_ERROR: int = 2

STATIC_ERROR_MESSAGES: tuple[tuple[type[Exception], str], ...] = (
    (
        requests.exceptions.Timeout,
        "Помилка мережі: вичерпано час очікування відповіді NVD API.",
    ),
    (
        requests.exceptions.ConnectionError,
        "Помилка мережі: не вдалося підключитися до NVD API.",
    ),
    (
        requests.exceptions.JSONDecodeError,
        "Помилка даних: відповідь NVD API не є коректним JSON.",
    ),
    (
        requests.exceptions.RequestException,
        "Помилка мережевого запиту до NVD API.",
    ),
    (
        OSError,
        "Помилка читання локального файла з відповіддю NVD.",
    ),
    (
        json.JSONDecodeError,
        "Помилка даних: локальний файл містить некоректний JSON.",
    ),
)


def load_response(path: str | Path) -> Any:
    """Читає локальний UTF-8 JSON-файл із відповіддю NVD."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    return json.loads(raw_text)


def _is_valid_variant(value: Any) -> bool:
    """Перевіряє, що номер варіанта є цілим числом від 1 до 15."""
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and MIN_VARIANT <= value <= MAX_VARIANT
    )


def _build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Аналіз запису про вразливість із NVD CVE API 2.0.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Шлях до локального JSON-файла відповіді NVD.",
    )
    return parser


def _format_error(exc: Exception) -> str:
    """Формує безпечне повідомлення про помилку без витоку секретів."""
    if isinstance(exc, requests.exceptions.HTTPError):
        status = (
            exc.response.status_code
            if exc.response is not None
            else "невідомий"
        )
        return f"Помилка HTTP під час запиту до NVD API (статус {status})."
    if isinstance(exc, api_client.UnexpectedStatusError):
        return f"Помилка HTTP: неочікуваний статус ({exc.status_code})."
    if isinstance(exc, ValueError):
        return f"Помилка перевірки даних: {exc}"
    for exc_type, message in STATIC_ERROR_MESSAGES:
        if isinstance(exc, exc_type):
            return message
    return "Помилка опрацювання даних."


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI; повертає код завершення (0, 1 або 2)."""
    if not _is_valid_variant(VARIANT_NUMBER):
        print(
            "Помилка конфігурації: VARIANT_NUMBER має бути від 1 до 15.",
            file=sys.stderr,
        )
        return EXIT_ARG_ERROR

    args = _build_parser().parse_args(argv)
    if CVE_PATTERN.fullmatch(args.cve) is None:
        print(
            "Помилка аргументів: --cve має відповідати CVE-YYYY-NNNN.",
            file=sys.stderr,
        )
        return EXIT_ARG_ERROR

    try:
        payload = (
            load_response(args.input)
            if args.input is not None
            else api_client.fetch_response(args.cve)
        )
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except (
        requests.exceptions.RequestException,
        api_client.UnexpectedStatusError,
        OSError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        print(_format_error(exc), file=sys.stderr)
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_SUCCESS


if __name__ == "__main__":
    raise SystemExit(main())
