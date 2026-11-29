"""Модуль початкового заповнення бази даних навчальними даними."""

import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

BASE_DIR = Path(__file__).resolve().parent
SEED_JSON_PATH = BASE_DIR / "data" / "seed.json"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def seed_database() -> None:
    """Заповнити базу початковими даними в одній транзакції."""
    initialize_database()

    if not SEED_JSON_PATH.exists():
        logger.error("Файл початкових даних seed.json не знайдено.")
        return

    with SEED_JSON_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)

    categories = data.get("categories", [])
    records = data.get("records", [])

    with closing(get_connection()) as connection:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM categories")
        count = cursor.fetchone()[0]

        if count > 0:
            logger.info("База даних вже містить дані. Заповнення скасовано.")
            return

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(cat["id"], cat["name"]) for cat in categories],
                )
                connection.executemany(
                    """
                    INSERT INTO records
                    (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        )
                        for rec in records
                    ],
                )
            logger.info("Базу даних успішно заповнено початковими даними.")
        except sqlite3.IntegrityError as error:
            logger.error(
                "Помилка цілісності даних під час заповнення: %s", error,
            )
        except sqlite3.Error as error:
            logger.error("Помилка бази даних: %s", error)


if __name__ == "__main__":
    seed_database()
