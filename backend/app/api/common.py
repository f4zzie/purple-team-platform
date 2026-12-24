"""Shared request types and explicit serialisation. Only listed fields ever leave the API."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Any, Literal, Protocol

from fastapi import Query
from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, StringConstraints
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session


def _printable(value: str) -> str:
    if any((ord(c) < 32 and c not in "\n\r\t") or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("must not contain control characters")
    return value


Clean = AfterValidator(_printable)
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100), Clean]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300), Clean]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000), Clean]
Source = Annotated[str, StringConstraints(min_length=1, max_length=600_000), Clean]
Uuid = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")]
Origin = Literal["synthetic", "lab"]
Filter = Annotated[str, Query(max_length=200), Clean]
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Row(Protocol):
    def __getattribute__(self, name: str, /) -> Any: ...


def pick(row: _Row, *names: str) -> dict[str, Any]:
    return {name: getattr(row, name) for name in names}


def page(db: Session, query: Select[*tuple[Any, ...]], limit: int, offset: int) -> tuple[Sequence[Any], int]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    return db.execute(query.limit(limit).offset(offset)).all(), total


__all__ = [
    "AwareDatetime",
    "Body",
    "Clean",
    "Filter",
    "Limit",
    "Name",
    "Note",
    "Offset",
    "Origin",
    "Source",
    "Title",
    "Uuid",
    "page",
    "pick",
]
