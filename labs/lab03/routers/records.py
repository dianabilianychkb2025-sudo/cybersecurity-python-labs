"""Маршрути API для записів обліку засобів захисту."""

import sqlite3

from fastapi import APIRouter, HTTPException, Query, Response, status
from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])

MAX_BULK_RECORDS = 100


@router.get("", response_model=list[RecordRead])
def read_records( # noqa: PLR0913, PLR0917
    category_id: int | None = Query(None, gt=0),
    status: str | None = Query(None),
    min_value: int | None = Query(None, ge=0),
    q: str | None = Query(None, min_length=1, max_length=120),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):  # noqa: PLR0913, PLR0917
    """Отримати список записів із фільтрами та пагінацією."""
    if status is not None and status not in ["new", "in_progress", "done"]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Недозволений статус",
        )
    return repository.get_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/{record_id}", response_model=RecordRead)
def read_record(record_id: int):
    """Отримати окремий запис за id."""
    if record_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ID має бути додатним",
        )
    record = repository.get_record_by_id(record_id)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Запис не знайдено",
        )
    return record


@router.post(
    "", response_model=RecordRead, status_code=status.HTTP_201_CREATED,
)
def create_record(record: RecordCreate):
    """Створити один новий запис."""
    if not repository.get_category_by_id(record.category_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Вказану категорію не знайдено",
        )
    if repository.get_record_by_code(record.code):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом вже існує",
        )
    return repository.create_record(record.model_dump())


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(record_id: int, record: RecordReplace):
    """Повностю замінити змінювані поля запису."""
    if record_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ID має бути додатним",
        )
    if not repository.get_record_by_id(record_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Запис не знайдено",
        )
    if not repository.get_category_by_id(record.category_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Вказану категорію не знайдено",
        )

    existing_code = repository.get_record_by_code(record.code)
    if existing_code and existing_code["id"] != record_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Запис із таким кодом вже існує",
        )

    updated = repository.replace_record(record_id, record.model_dump())
    return updated


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: int):
    """Видалити запис."""
    if record_id <= 0:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ID має бути додатним",
        )
    if not repository.delete_record(record_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Запис не знайдено",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
)
def create_records_bulk(records: list[RecordCreate]):
    """Пакетне створення записів з атомарним збереженням."""
    if not (1 <= len(records) <= MAX_BULK_RECORDS):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Кількість елементів пакета "
                f"має бути від 1 до {MAX_BULK_RECORDS}"
            ),
        )

    codes_in_batch = set()
    for rec in records:
        if rec.code in codes_in_batch:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Дубльований код у пакеті: {rec.code}",
            )
        codes_in_batch.add(rec.code)

        if not repository.get_category_by_id(rec.category_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Категорію з id={rec.category_id} не знайдено",
            )

        if repository.get_record_by_code(rec.code):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Запис із кодом {rec.code} вже існує у базі",
            )

    try:
        return repository.create_records_bulk(
            [r.model_dump() for r in records],
        )
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Помилка цілісності транзакції: {error}",
        ) from error
