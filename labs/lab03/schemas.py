"""Pydantic-моделі для перевірки вхідних та вихідних даних API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class CategoryBase(BaseModel):
    """Базова модель категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    name: str = Field(min_length=2, max_length=40)


class CategoryCreate(CategoryBase):
    """Модель для створення категорії."""


class CategoryRead(CategoryBase):
    """Модель для читання категорії."""

    id: int = Field(gt=0)


class RecordCreate(BaseModel):
    """Модель для створення запису (Варіант 5: value — int >= 0)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: int = Field(ge=0)
    status: Literal["new", "in_progress", "done"]


class RecordReplace(RecordCreate):
    """Модель для повної заміни запису (PUT)."""


class RecordRead(RecordCreate):
    """Модель для читання запису з розширеними полями."""

    id: int = Field(gt=0)
    category_name: str
