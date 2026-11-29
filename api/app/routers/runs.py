"""Analysis runs and their inventory (read-only views; M2)."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status

from app.models import AnalysisRun
from app.schemas import InventoryItemOut, InventoryPageOut, RunDetailOut, RunOut
from app.security.deps import DbDep, WorkspaceReader
from app.services import views

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["runs"])

RUN_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Run not found")
Kind = Literal[
    "user",
    "group",
    "role",
    "managed_policy",
    "inline_policy",
    "access_key",
    "password_policy",
    "bucket",
    "account_bpa",
    "trail",
]


def _run(db: DbDep, workspace_id: uuid.UUID, run_id: uuid.UUID) -> AnalysisRun:
    try:
        return views.get_run(db, workspace_id, run_id)
    except views.NotFoundError:
        raise RUN_NOT_FOUND from None


@router.get("/runs", response_model=list[RunOut])
def list_runs(
    access: WorkspaceReader,
    db: DbDep,
    account_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[RunOut]:
    return views.list_runs(db, access.workspace.id, account_id, limit)


@router.get("/runs/{run_id}", response_model=RunDetailOut)
def get_run(run_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> RunDetailOut:
    return views.run_detail(db, _run(db, access.workspace.id, run_id))


@router.get("/runs/{run_id}/inventory", response_model=InventoryPageOut)
def list_inventory(
    run_id: uuid.UUID,
    access: WorkspaceReader,
    db: DbDep,
    kind: Kind | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> InventoryPageOut:
    run = _run(db, access.workspace.id, run_id)
    return views.inventory(db, run, kind=kind, query=q, limit=limit, offset=offset)


@router.get("/runs/{run_id}/inventory/{item_id}", response_model=InventoryItemOut)
def get_inventory_item(
    run_id: uuid.UUID, item_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> InventoryItemOut:
    run = _run(db, access.workspace.id, run_id)
    try:
        return views.inventory_item(db, run, item_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Item not found") from None
