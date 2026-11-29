"""Парсинг HTML-сторінок для лабораторної роботи №5."""

from bs4 import BeautifulSoup


class PageStructureError(ValueError):
    """Помилка структури HTML-сторінки."""


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Виділяє первинні записи з HTML-рядка без читання файлів."""
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise PageStructureError(
            f"Відсутній контейнер main#measurements у {source_file}",
        )

    cards = container.select("article.measurement")
    if not cards:
        raise PageStructureError(
            f"Відсутні картки article.measurement у {source_file}",
        )

    records: list[dict[str, object]] = []
    for idx, card in enumerate(cards, start=1):
        record_id = (card.get("data-id") or "").strip()

        time_el = card.select_one("time")
        observed_at = (
            (time_el.get("datetime") or "").strip()
            if time_el is not None
            else ""
        )

        group_el = card.select_one(".group")
        group = (
            group_el.get_text(" ", strip=True) if group_el is not None else ""
        )

        x_el = card.select_one(".x")
        x_val = x_el.get_text(" ", strip=True) if x_el is not None else ""

        y_el = card.select_one(".y")
        y_val = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": idx,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            },
        )

    return records
