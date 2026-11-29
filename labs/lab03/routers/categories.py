"""Маршрути API для категорій."""

import sqlite3

from fastapi import APIRouter, HTTPException, Response, status
from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead])
def read_categories():
    """Отримати список категорій, відсортований за id."""
    return repository.get_all_categories()


@router.post(
    "", response_model=CategoryRead, status_code=status.HTTP_201_CREATED,
)
def create_category(category: CategoryCreate):
    """Створити нову категорію."""
    if repository.get_category_by_name(category.name):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Категорія з такою назвою вже існує",
        )
    return repository.create_category(category.name)


@router.delete("/{category_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_category(category_id: int):
    """Видалити порожню категорію."""
    if category_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ID категорії має бути додатним",
        )
    if not repository.get_category_by_id(category_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Категорію не знайдено",
        )
    try:
        repository.delete_category(category_id)
    except sqlite3.IntegrityError as err:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Неможливо видалити категорію, "
                "оскільки вона містить записи"
            ),
        ) from err
    return Response(status_code=status.HTTP_204_NO_CONTENT)
