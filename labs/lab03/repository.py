"""Модуль доступу до даних (Repository Pattern) з параметризованими SQL."""

import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection


def get_all_categories() -> list[dict[str, Any]]:
    """Отримати список усіх категорій, відсортованих за id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC",
        )
        return [dict(row) for row in cursor.fetchall()]


def get_category_by_id(category_id: int) -> dict[str, Any] | None:
    """Отримати категорію за id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?", (category_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_category_by_name(name: str) -> dict[str, Any] | None:
    """Отримати категорію за назвою."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(
            "SELECT id, name FROM categories WHERE name = ?", (name,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            cursor = connection.execute(
                "INSERT INTO categories (name) VALUES (?)", (name,),
            )
            cat_id = cursor.lastrowid
        cursor = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?", (cat_id,),
        )
        return dict(cursor.fetchone())


def delete_category(category_id: int) -> bool:
    """Видалити категорію за id."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM categories WHERE id = ?", (category_id,),
        )
        return cursor.rowcount > 0


def get_record_by_id(record_id: int) -> dict[str, Any] | None:
    """Отримати один запис за id з приєднанням назви категорії."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(
            """
            SELECT r.id, r.code, r.title, r.category_id,
                   r.value, r.status, c.name as category_name
            FROM records r
            JOIN categories c ON r.category_id = c.id
            WHERE r.id = ?
            """,
            (record_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_record_by_code(code: str) -> dict[str, Any] | None:
    """Отримати запис за його унікальним кодом."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(
            "SELECT id, code FROM records WHERE code = ?", (code,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_records(# noqa: PLR0913, PLR0917
    category_id: int | None = None,
    status: str | None = None,
    min_value: int | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрами та пагінацією."""
    query = """
        SELECT r.id, r.code, r.title, r.category_id,
               r.value, r.status, c.name as category_name
        FROM records r
        JOIN categories c ON r.category_id = c.id
    """
    conditions = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)

    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    """Створити один запис."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            """
            INSERT INTO records (code, title, category_id, value, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
            ),
        )
        record_id = cursor.lastrowid
    return get_record_by_id(record_id)  # type: ignore


def replace_record(
    record_id: int, data: dict[str, Any],
) -> dict[str, Any] | None:
    """Повністю оновити змінювані поля запису."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE records
            SET code = ?, title = ?, category_id = ?, value = ?, status = ?
            WHERE id = ?
            """,
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
                record_id,
            ),
        )
        if cursor.rowcount == 0:
            return None
    return get_record_by_id(record_id)


def delete_record(record_id: int) -> bool:
    """Видалити запис за id."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?", (record_id,),
        )
        return cursor.rowcount > 0


def create_records_bulk(
    records_data: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Пакетне створення записів в одній транзакції."""
    created_ids = []
    with closing(get_connection()) as connection, connection:
        for data in records_data:
            cursor = connection.execute(
                """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                ),
            )
            created_ids.append(cursor.lastrowid)

    res = []
    for r_id in created_ids:
        rec = get_record_by_id(r_id)
        if rec:
            res.append(rec)
    return res
