"""Snapshot comparison and report export (read-only; M6)."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Response, status

from app import audit
from app.security.deps import DbDep, WorkspaceReader
from app.services import compare as compare_service
from app.services import finding_export, reports, views

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["reports"])

MEDIA = {
    "json": "application/json",
    "md": "text/markdown",
    "finding-exchange-v1": "application/json",
}
EXTENSION = {"json": "json", "md": "md", "finding-exchange-v1": "json"}


def _compare(
    db: DbDep, access: WorkspaceReader, run_id: uuid.UUID, base: uuid.UUID
) -> dict[str, Any]:
    try:
        current = views.get_run(db, access.workspace.id, run_id)
        return compare_service.compare_runs(db, access.workspace.id, base, current)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found") from None
    except compare_service.NotComparableError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None


@router.get("/runs/{run_id}/compare")
def compare_runs(
    run_id: uuid.UUID, base: uuid.UUID, access: WorkspaceReader, db: DbDep
) -> dict[str, Any]:
    """Compare this run (current) with `base`. Both must belong to the workspace and cover
    the same AWS account."""
    return _compare(db, access, run_id, base)


@router.get(
    "/runs/{run_id}/report",
    response_class=Response,
    responses={200: {"content": {"application/json": {}, "text/markdown": {}}}},
)
def export_report(
    run_id: uuid.UUID,
    access: WorkspaceReader,
    db: DbDep,
    format: Literal["json", "md", "finding-exchange-v1"] = "json",
    compare_to: uuid.UUID | None = None,
) -> Response:
    try:
        run = views.get_run(db, access.workspace.id, run_id)
    except views.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found") from None
    comparison = _compare(db, access, run_id, compare_to) if compare_to else None
    try:
        report = reports.build(db, run, comparison)
    except reports.ReportNotReadyError:
        raise HTTPException(status.HTTP_409_CONFLICT, "The run has not finished analysis") from None
    if format == "finding-exchange-v1":
        # ControlRoom's contract; the same gates (finished run, audit, headers) apply.
        body = reports.to_json(finding_export.export(db, run, comparison))
        name = f"cloudscope-run-{run.number}-findings.json"
    else:
        body = reports.to_json(report) if format == "json" else reports.to_markdown(report)
        name = f"cloudscope-run-{run.number}-report.{EXTENSION[format]}"
    audit.record(
        db,
        action="report.exported",
        actor_id=access.user.id,
        workspace_id=access.workspace.id,
        resource_type="analysis_run",
        resource_id=run.id,
        details={
            "number": run.number,
            "format": format,
            "compare_to": str(compare_to) if compare_to else None,
            "redactions": report["redactions"],
        },
    )
    db.commit()
    return Response(
        content=body,
        media_type=f"{MEDIA[format]}; charset=utf-8",
        headers={
            "Content-Disposition": (f'attachment; filename="{name}"'),
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
