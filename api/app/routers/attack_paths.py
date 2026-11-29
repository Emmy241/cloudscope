"""Attack paths (read-only; M5)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.schemas import AttackPathOut, AttackPathsPageOut
from app.security.deps import DbDep, WorkspaceReader
from app.services import attack_paths, views

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["attack-paths"])


@router.get("/runs/{run_id}/attack-paths", response_model=AttackPathsPageOut)
def list_attack_paths(run_id: uuid.UUID, access: WorkspaceReader, db: DbDep) -> AttackPathsPageOut:
    try:
        run = views.get_run(db, access.workspace.id, run_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found") from None
    return attack_paths.list_paths(db, run)


@router.get("/runs/{run_id}/attack-paths/{path_id}", response_model=AttackPathOut)
def get_attack_path(
    run_id: uuid.UUID, path_id: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> AttackPathOut:
    try:
        run = views.get_run(db, access.workspace.id, run_id)
        return attack_paths.get_path(db, run, path_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from None
