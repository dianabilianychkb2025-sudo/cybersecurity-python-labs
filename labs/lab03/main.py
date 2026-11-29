"""Головний модуль FastAPI-застосунку."""

from contextlib import asynccontextmanager

import shared.student as student_module
from fastapi import FastAPI
from labs.lab03.config import DOMAIN, THRESHOLD, UNIT, VARIANT_NUMBER
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Життєвий цикл застосунку: ініціалізація бази під час запуску."""
    initialize_database()
    yield

app = FastAPI(
    title=f"API: {DOMAIN}",
    description=(
        f"Сервіс Варіанта {VARIANT_NUMBER}. Одиниця вимірювання: {UNIT}. "
        f"Прикладний поріг реагування: {THRESHOLD}."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", tags=["System"])
def ping():
    """Перевірка доступності API."""
    return {"status": "ok"}


@app.get("/student", tags=["System"])
def get_student():
    """Дані про студента з shared/student.py."""
    if hasattr(student_module, "get_student_info"):
        return student_module.get_student_info()

    return {
        "student_name": getattr(
            student_module,
            "STUDENT_NAME",
            getattr(student_module, "student_name", "Діана Білянич"),
        ),
        "group_name": getattr(
            student_module,
            "GROUP_NAME",
            getattr(student_module, "group_name", "Група"),
        ),
        "variant_number": getattr(
            student_module,
            "VARIANT_NUMBER",
            getattr(student_module, "variant_number", VARIANT_NUMBER),
        ),
    }
